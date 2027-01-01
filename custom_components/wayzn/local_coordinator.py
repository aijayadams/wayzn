"""Local mode: talk to the door's own controller over the LAN.

The Wayzn cloud is gone; the door now runs the wayzn-brain firmware (aijayadams/wayzn-afterlife,
docs/API.md). This coordinator speaks its small HTTP API and offers the same
interface the cover entity already uses with the cloud coordinator:
``data["state"]``, ``stale``, ``last_update_success``, ``diagnostics`` and
``async_send_command()``.

Two devices serve that API: the wayzn-brain ESP32 on Wayzn's board (the ESP32 Add-on), and our own control board
(the Board swap), which adds ``"device": "control-board"`` and lists what it can do in ``features``. Anything only
one of them has must depend on what the door reports, so an ESP32 Add-on door keeps working exactly as it is.

Principles (AGENTS.md): never show a stale state (unknown instead); commands are
always sent whatever the believed state; open is retried; a command that doesn't
reach its target is surfaced, never silent; the door's own faults (including oscillation: 3
reversals in 2 min), a lost position and a dead thermal sensor are surfaced as notifications.
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import timedelta
from typing import Any, Dict, Optional

import aiohttp
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, HomeAssistantError
from homeassistant.helpers.aiohttp_client import async_get_clientsession
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .const import CONF_HOST, CONF_SECURE, CONF_TOKEN, DOMAIN
from .door_link import DoorLink, NotEncrypted

_LOGGER = logging.getLogger(__name__)

POLL_IDLE = timedelta(seconds=1)  # the door's presence/obstruction are live signals (~50 ms per poll)
POLL_ACTIVE = timedelta(seconds=1)  # while moving and for a while after a command
ACTIVE_AFTER_COMMAND_S = 30
HTTP_TIMEOUT_S = 4
OPEN_ATTEMPTS = 3  # never lock a dog out: retry an open on network errors
STALE_STATUS_MS = 15000  # the brain already reports unknown past this; double check here
COMMAND_VERIFY_DELAYS = (5, 15, 30)
# A close the door accepted while the doorway was occupied runs once it clears (the door gives up
# after 5 min), so check over a longer window before calling it failed.
PENDING_CLOSE_VERIFY_DELAYS = (30, 120, 320)
DEVICE_CONTROL_BOARD = "control-board"
NOTIFY_COMMAND_ID = "wayzn_command_failed"
NOTIFY_FAULT_ID = "wayzn_fault"
NOTIFY_POSITION_ID = "wayzn_position_unknown"
NOTIFY_ARM_ID = "wayzn_arm_sensor"
NOTIFY_SENSOR_ID = "wayzn_sensor_down"
DOOR_ALERT_AFTER_S = 120  # position unknown / sensor down this long (a reboot or calibration is shorter)
NOTIFY_LINK_ID = "wayzn_brain_unreachable"
LINK_ALERT_AFTER_S = 120


class LocalBrainCoordinator(DataUpdateCoordinator):
    """Polls the wayzn-brain status endpoint and sends commands."""

    def __init__(self, hass: HomeAssistant, config_entry) -> None:
        super().__init__(hass, _LOGGER, name=f"{DOMAIN}_local", update_interval=POLL_IDLE)
        self.config_entry = config_entry
        self._host: str = config_entry.data[CONF_HOST]
        self._token: str = config_entry.data[CONF_TOKEN]
        session = async_get_clientsession(hass)
        secure = config_entry.data.get(CONF_SECURE) or None
        # Commands have a conversation of their own: an open never waits for a slow poll.
        self._polls = DoorLink(session, self._host, self._token, secure, HTTP_TIMEOUT_S)
        self._commands = DoorLink(session, self._host, self._token, secure, HTTP_TIMEOUT_S)
        self.key_changing = False  # the options are replacing the door's key: a refusal now means nothing
        self._stale = True
        self._stale_reason: Optional[str] = "no status yet"
        self._stale_since: Optional[float] = time.time()
        self._last_poll_at: Optional[float] = None
        self._last_ok_at: Optional[float] = None
        self._raw: Dict[str, Any] = {}
        self._active_until = 0.0
        self._command_seq = 0
        self._consecutive_command_failures = 0
        self._command_anomaly_active = False
        self._fault: Optional[str] = None
        self._bad_since: Dict[str, float] = {}
        self._alerts: set = set()
        self._link_alert_active = False

    # ------------------------------------------------------------------ http
    async def _request(
        self, method: str, path: str, body: Optional[Dict[str, Any]] = None
    ) -> tuple[int, Dict[str, Any]]:
        return await self._commands.request(method, path, body)

    def _learn_from_poll(self, body: Dict[str, Any]) -> None:
        """Whether the door speaks encrypted: kept with the entry once it does, asked again after an update."""
        secure = self._polls.secure
        if secure and not self.config_entry.data.get(CONF_SECURE):
            _LOGGER.info("wayzn-brain at %s: encrypted from now on", self._host)
            self.hass.config_entries.async_update_entry(
                self.config_entry, data={**self.config_entry.data, CONF_SECURE: True}
            )
        if secure is not None:
            self._commands.secure = secure
        if self._raw and body.get("firmware") != self._raw.get("firmware"):
            self._polls.look_again()
            self._commands.look_again()

    # ------------------------------------------------------------------ poll
    async def _async_update_data(self) -> Dict[str, Any]:
        self._last_poll_at = time.time()
        try:
            status, body = await self._polls.request("GET", "/api/status")
        except NotEncrypted:
            self._enter_stale(
                "the door doesn't speak encrypted any more, so it isn't sent the key; if you put older firmware on it, "
                "type its key again in the door's options"
            )
            self._check_link_alert()
            return {"state": "unknown"}
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            self._enter_stale(f"door unreachable: {e.__class__.__name__}")
            self._check_link_alert()
            # Keep the entity available (HA skips service calls to unavailable entities;
            # an open must still be attempted) but report an honest unknown.
            return {"state": "unknown"}
        if status == 401 and self.key_changing:
            return self.data or {"state": "unknown"}
        if status == 401:
            # "not claimed" (factory reset) or "unauthorized" (claimed again since, or a wrong token).
            # Never a remembered state: HA marks the entities unavailable and starts a reauth, which
            # claims the door again or takes a typed token.
            reason = body.get("reason") or "unauthorized"
            self._enter_stale(f"API token rejected: {reason}")
            raise ConfigEntryAuthFailed(f"wayzn-brain rejected the API token: {reason}")
        if status != 200:
            self._enter_stale(f"HTTP {status}")
            return {"state": "unknown"}

        self._last_ok_at = time.time()
        self._clear_link_alert()
        self._learn_from_poll(body)
        self._raw = body
        state = body.get("state", "unknown")
        age = body.get("status_age_ms")
        old = isinstance(age, (int, float)) and age > STALE_STATUS_MS
        if (body.get("engaged") is False or body.get("staying_put")) and not old:
            # The arm is swung up, or the door was told to stay put after a power cut: it is reporting fine, but it
            # can't know where the panel is. So its settings and sensors stay good.
            self._exit_stale()
            if body.get("engaged") is False:
                state = "unknown"
        elif state == "unknown" or (isinstance(age, (int, float)) and age > STALE_STATUS_MS):
            self._enter_stale(f"door reports {state} (detail {body.get('detail')}, status age {age} ms)")
            state = "unknown"
        else:
            self._exit_stale()
        self._check_door_alerts(body)
        moving = state in ("opening", "closing")
        active = moving or time.monotonic() < self._active_until
        self.update_interval = POLL_ACTIVE if active else POLL_IDLE
        return {"state": state, "brain": body}

    # ------------------------------------------------------------------ which device
    @property
    def brain(self) -> Dict[str, Any]:
        """The door's last good status, for what doesn't go out of date (which board, what it can do)."""
        return self._raw

    @property
    def is_control_board(self) -> bool:
        return self._raw.get("device") == DEVICE_CONTROL_BOARD

    def has_feature(self, name: str) -> bool:
        return name in (self._raw.get("features") or [])

    @property
    def disengaged(self) -> bool:
        """The arm is swung up off the panel (control board only)."""
        return self._raw.get("engaged") is False

    # ------------------------------------------------------------------ staleness
    @property
    def stale(self) -> bool:
        return self._stale

    def _enter_stale(self, reason: str) -> None:
        if not self._stale:
            _LOGGER.warning("wayzn-brain state unknown: %s", reason)
            self._stale_since = time.time()
        self._stale = True
        self._stale_reason = reason

    def _exit_stale(self) -> None:
        if self._stale:
            _LOGGER.info("wayzn-brain state fresh again (was: %s)", self._stale_reason)
        self._stale = False
        self._stale_reason = None
        self._stale_since = None

    def _check_link_alert(self) -> None:
        since = self._last_ok_at or self._stale_since or time.time()
        if not self._link_alert_active and time.time() - since > LINK_ALERT_AFTER_S:
            self._link_alert_active = True
            self._notify(
                NOTIFY_LINK_ID,
                "Dog door not reachable",
                f"Home Assistant can't reach the dog door ({self._host}) for over "
                f"{LINK_ALERT_AFTER_S}s. Its state is unknown; open/close commands may not arrive.",
            )

    def _clear_link_alert(self) -> None:
        if self._link_alert_active:
            self._link_alert_active = False
            self._dismiss(NOTIFY_LINK_ID)

    # ------------------------------------------------------------------ door alerts
    def _check_door_alerts(self, b: Dict[str, Any]) -> None:
        """The door's own problems, as notifications: a latched fault at once (the door then holds
        itself open; oscillation is one), a lost position or a dead sensor after 2 min."""
        fault = b.get("fault")
        if fault and fault != self._fault:
            _LOGGER.error("DOG DOOR FAULT: %s", fault)
            self._notify(
                NOTIFY_FAULT_ID,
                "Dog door fault",
                f"The dog door latched a fault: {fault}. It holds itself open and won't close until "
                "the fault is cleared. Check the door, then press its 'Clear fault' button.",
            )
        elif not fault and self._fault:
            _LOGGER.info("wayzn-brain fault cleared (was: %s)", self._fault)
            self._dismiss(NOTIFY_FAULT_ID)
        self._fault = fault or None
        self._sustained(
            NOTIFY_POSITION_ID, b.get("position") not in (None, "known") and b.get("engaged") is not False,
            "Dog door doesn't know its position",
            f"The dog door is staying put: {b['staying_put']}."
            if b.get("staying_put") else
            "The dog door doesn't know where it is and hasn't found out by itself. Check that nothing is in "
            "its way, then open it: that finds the open end again."
            if b.get("device") == DEVICE_CONTROL_BOARD else
            "The dog door has lost its position (motor controller restarted?). It still opens for a dog, "
            "but won't close until it is calibrated (console `cal`).",
        )
        self._sustained(
            NOTIFY_ARM_ID, bool(b.get("staying_put")) and b.get("position") == "known",
            "Dog door only moves by its button",
            f"The dog door is staying put: {b.get('staying_put')}. If a dog is outside, somebody has to let it in. "
            "To use the door from here again, turn off 'Only move with the arm sensor working'.",
        )
        self._sustained(
            NOTIFY_SENSOR_ID, b.get("grideye_ok") is False,
            "Dog door can't see the doorway",
            "The dog door's thermal sensor isn't reading. Auto-open doesn't work and the door won't close.",
        )

    def _sustained(self, nid: str, bad: bool, title: str, message: str) -> None:
        now = time.time()
        if not bad:
            self._bad_since.pop(nid, None)
            if nid in self._alerts:
                self._alerts.discard(nid)
                self._dismiss(nid)
            return
        since = self._bad_since.setdefault(nid, now)
        if nid not in self._alerts and now - since >= DOOR_ALERT_AFTER_S:
            self._alerts.add(nid)
            _LOGGER.error("%s", title)
            self._notify(nid, title, message)

    async def async_clear_fault(self) -> None:
        """POST /api/clear_fault, then confirm the door reports no fault."""
        try:
            status, body = await self._request("POST", "/api/clear_fault")
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise HomeAssistantError(f"Dog door unreachable: {e}") from e
        if status != 200 or not body.get("ok"):
            raise HomeAssistantError(f"Dog door refused clear fault: {body.get('reason') or status}")
        await self.async_refresh()
        left = ((self.data or {}).get("brain") or {}).get("fault")
        if left:
            raise HomeAssistantError(f"Dog door still reports a fault: {left}")
        _LOGGER.info("wayzn-brain fault cleared from Home Assistant")

    async def async_maintenance(self, action: str) -> None:
        """POST /api/calibrate (auto_zero now) or /api/relearn (Grid-EYE background). The door
        refuses a calibration unless it is still, the doorway clear and no fault latched: say why."""
        if action not in ("calibrate", "relearn"):
            raise HomeAssistantError(f"unknown action {action}")
        try:
            status, body = await self._request("POST", f"/api/{action}")
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise HomeAssistantError(f"Dog door unreachable: {e}") from e
        if status == 401:
            raise HomeAssistantError("Dog door rejected the API token")
        if status != 200 or not body.get("ok"):
            raise HomeAssistantError(f"Dog door refused {action}: {body.get('reason') or f'HTTP {status}'}")
        _LOGGER.info("wayzn-brain %s started from Home Assistant", action)
        if action == "calibrate":  # it moves for ~90 s: poll fast meanwhile
            self._active_until = time.monotonic() + 120
            self.update_interval = POLL_ACTIVE
        await self.async_request_refresh()

    # ------------------------------------------------------------------ commands
    async def async_send_command(self, command: str) -> None:
        """Send open/close. Always sent, whatever we believe the state is."""
        if command not in ("open", "close", "stop"):
            raise HomeAssistantError(f"unknown command {command}")
        self._command_seq += 1
        seq = self._command_seq
        finding = self._raw.get("position") == "unknown"  # it finds the open end first: that takes longer
        self._active_until = time.monotonic() + ACTIVE_AFTER_COMMAND_S
        attempts = OPEN_ATTEMPTS if command == "open" else 1
        last_err: Optional[Exception] = None
        for attempt in range(1, attempts + 1):
            try:
                status, body = await self._request("POST", f"/api/{command}")
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                last_err = e
                _LOGGER.warning("wayzn-brain %s attempt %d/%d failed: %s", command, attempt, attempts, e)
                await asyncio.sleep(1)
                continue
            if status == 200 and body.get("ok"):
                _LOGGER.info("wayzn-brain accepted %s%s", command,
                             f" ({body['reason']})" if body.get("reason") else "")
                self.update_interval = POLL_ACTIVE
                await self.async_request_refresh()
                if command != "stop":
                    pending = command == "close" and "waiting" in (body.get("reason") or "")
                    slow = pending or finding
                    self._schedule_verification(command, seq, PENDING_CLOSE_VERIFY_DELAYS if slow else COMMAND_VERIFY_DELAYS)
                return
            reason = body.get("reason") or f"HTTP {status}"
            if status == 401:
                raise HomeAssistantError("Dog door rejected the API token")
            # Refused on purpose (e.g. close while the doorway is occupied): say why.
            _LOGGER.warning("wayzn-brain refused %s: %s", command, reason)
            raise HomeAssistantError(f"Dog door refused {command}: {reason}")
        self._consecutive_command_failures += 1
        self._notify(
            NOTIFY_COMMAND_ID,
            "Dog door didn't get the command",
            f"'{command}' could not be delivered to the door ({self._host}) after {attempts} "
            f"attempt(s): {last_err}. If a dog is waiting, check the door now.",
        )
        self._command_anomaly_active = True
        raise HomeAssistantError(f"Dog door unreachable: {last_err}")

    async def async_set_auto(self, on: bool) -> None:
        """Turn the door's Grid-EYE auto-open on/off, then confirm it took."""
        last_err: Optional[Exception] = None
        for attempt in range(1, 4):
            try:
                status, body = await self._request("POST", "/api/auto", {"on": on})
                if status == 200 and body.get("ok"):
                    break
                raise HomeAssistantError(f"Dog door refused auto {'on' if on else 'off'}: {body.get('reason') or status}")
            except (aiohttp.ClientError, asyncio.TimeoutError) as e:
                last_err = e
                await asyncio.sleep(1)
        else:
            raise HomeAssistantError(f"Dog door unreachable: {last_err}")
        await self.async_refresh()
        got = ((self.data or {}).get("brain") or {}).get("auto")
        if got is not on:
            raise HomeAssistantError(f"Dog door reports auto={got} after setting it {on}")
        _LOGGER.info("wayzn-brain auto-open %s", "on" if on else "off")

    @property
    def encrypted(self) -> Optional[bool]:
        """Whether the door's last answer came encrypted; None = no fresh answer to tell from."""
        return None if self._stale else self._polls.secure is True

    @property
    def settings(self) -> Dict[str, Any]:
        """The door's settings as last reported in /api/status (empty if unknown)."""
        if self._stale:
            return {}
        return ((self.data or {}).get("brain") or {}).get("settings") or {}

    async def async_set_settings(self, changes: Dict[str, Any]) -> None:
        """POST /api/settings (all or nothing on the door), then confirm every value took."""
        try:
            status, body = await self._request("POST", "/api/settings", changes)
        except (aiohttp.ClientError, asyncio.TimeoutError) as e:
            raise HomeAssistantError(f"Dog door unreachable: {e}") from e
        if status != 200 or not body.get("ok"):
            raise HomeAssistantError(f"Dog door refused {changes}: {body.get('reason') or status}")
        await self.async_refresh()
        got = self.settings
        for k, v in changes.items():
            have = got.get(k)
            same = abs(have - v) <= 0.051 if isinstance(v, float) and isinstance(have, (int, float)) else have == v
            if not same:
                raise HomeAssistantError(f"Dog door reports {k}={have} after setting it to {v}")
        _LOGGER.info("wayzn-brain settings changed: %s", changes)

    def _schedule_verification(self, command: str, seq: int, delays=COMMAND_VERIFY_DELAYS) -> None:
        target = "open" if command == "open" else "closed"
        for delay in delays:
            final = delay == delays[-1]
            self.hass.loop.call_later(
                delay,
                lambda d=delay, f=final: self.hass.async_create_task(self._verify(seq, target, d, f)),
            )

    async def _verify(self, seq: int, target: str, delay: int, final: bool) -> None:
        if seq != self._command_seq:
            return  # superseded by a newer command
        await self.async_request_refresh()
        state = (self.data or {}).get("state")
        if state == target:
            self._consecutive_command_failures = 0
            if self._command_anomaly_active:
                self._command_anomaly_active = False
                self._dismiss(NOTIFY_COMMAND_ID)
            return
        if not final:
            return
        brain = (self.data or {}).get("brain") or {}
        if target == "closed" and brain.get("close_pending") and delay < PENDING_CLOSE_VERIFY_DELAYS[-1]:
            # The close met a dog and reopened; the door will try again by itself. Not a failure yet.
            self._schedule_verification("close", seq, PENDING_CLOSE_VERIFY_DELAYS)
            return
        if brain.get("engaged") is False:
            return  # the arm was swung up meanwhile: shown as such, not as a failed command
        self._consecutive_command_failures += 1
        _LOGGER.error(
            "DOG DOOR COMMAND FAILED: not %s %ds after the command (state=%s, detail=%s, fault=%s)",
            target, delay, state, brain.get("detail"), brain.get("fault"),
        )
        if not self._command_anomaly_active:
            self._command_anomaly_active = True
            self._notify(
                NOTIFY_COMMAND_ID,
                "Dog door didn't reach the commanded state",
                f"Told to be '{target}', but after {delay}s it reports '{state}' "
                f"(detail: {brain.get('detail')}, fault: {brain.get('fault')}). "
                "If a dog is waiting at the door, check it now.",
            )

    # ------------------------------------------------------------------ notifications
    def _notify(self, nid: str, title: str, message: str) -> None:
        self.hass.async_create_task(
            self.hass.services.async_call(
                "persistent_notification", "create",
                {"notification_id": nid, "title": title, "message": message},
            )
        )

    def _dismiss(self, nid: str) -> None:
        self.hass.async_create_task(
            self.hass.services.async_call("persistent_notification", "dismiss", {"notification_id": nid})
        )

    # ------------------------------------------------------------------ diagnostics
    @property
    def diagnostics(self) -> Dict[str, Any]:
        def iso(ts: Optional[float]) -> Optional[str]:
            return time.strftime("%Y-%m-%dT%H:%M:%S", time.localtime(ts)) if ts else None

        b = self._raw
        return {
            "mode": "local",
            "host": self._host,
            "encrypted": self.encrypted,
            "stale": self._stale,
            "stale_reason": self._stale_reason,
            "stale_since": iso(self._stale_since),
            "last_poll_at": iso(self._last_poll_at),
            "last_ok_at": iso(self._last_ok_at),
            "consecutive_command_failures": self._consecutive_command_failures,
            "fault": self._fault,
            "alerts": sorted(self._alerts),
            "door_detail": b.get("detail"),
            "door_position": b.get("position"),
            "door_fault": b.get("fault"),
            "door_occupied": b.get("occupied"),
            "door_presence": b.get("presence"),
            "door_auto": b.get("auto"),
            "door_hold": b.get("hold"),
            "door_close_pending": b.get("close_pending"),
            "door_grideye_ok": b.get("grideye_ok"),
            "door_status_age_ms": b.get("status_age_ms"),
            "door_uptime_s": b.get("uptime_s"),
            "door_device": b.get("device"),
            "door_engaged": b.get("engaged"),
            "door_staying_put": b.get("staying_put"),
        }

    def start_streaming(self) -> None:  # interface parity with the cloud coordinator
        return

    def stop_streaming(self) -> None:
        return
