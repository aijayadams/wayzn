"""Config flow for Wayzn integration."""

import asyncio
import logging
from typing import Any, Dict, Optional, Tuple

import voluptuous as vol
from homeassistant import config_entries
from homeassistant.config_entries import ConfigFlowResult
from homeassistant.core import callback
from homeassistant.helpers import config_validation as cv

try:  # Home Assistant draws a QR code in the form (newer releases); without it the code is shown as text only
    from homeassistant.helpers.selector import QrCodeSelector
except ImportError:  # pragma: no cover - older Home Assistant
    QrCodeSelector = None

from .const import (
    CONF_HOST,
    CONF_MODE,
    CONF_SECURE,
    CONF_TOKEN,
    DEFAULT_LOCAL_HOST,
    DEFAULT_LOCAL_LABEL,
    MODE_LOCAL,
    CONF_AGENTURL,
    CONF_API_KEY,
    CONF_DEVICE_ID,
    CONF_DEVICE_LABEL,
    CONF_EMAIL,
    CONF_KNUM,
    CONF_PASSWORD,
    CONF_QR_CODE,
    CONF_WKEY,
    DOMAIN,
    ERROR_AUTH_FAILED,
    ERROR_CANNOT_CONNECT,
    ERROR_DEVICE_NOT_FOUND,
    ERROR_CLAIM_REFUSED,
    ERROR_CLAIM_UNSUPPORTED,
    ERROR_INVALID_QR,
    ERROR_INVALID_TOKEN,
)

_LOGGER = logging.getLogger(__name__)

# How long the door may take to forget its Matter pairings (seconds between looks, and how many looks).
MATTER_FORGET_WAIT = 2
MATTER_FORGET_TRIES = 10


# ----------------------------------------------------------------------
# Local mode: talking to the door (setup, reauth, options)
# ----------------------------------------------------------------------


async def _door_token(hass, host: str, typed: str, secure: bool = False) -> Tuple[Dict[str, Any], Optional[str]]:
    """A token the door accepts, typed in or claimed: (what the entry keeps of it, None), or ({}, error key).

    secure: this door has spoken encrypted before, so it isn't asked in plain."""
    token = (typed or "").strip()
    if not token:
        token, error = await _door_claim(hass, host, secure)
        if error:
            return {}, error
    return await _door_check(hass, host, token, secure)


async def _door_claim(hass, host: str, secure: bool = False) -> Tuple[Optional[str], Optional[str]]:
    """POST /api/claim (no token): the door answers with its token while it is unclaimed or for
    2 minutes after its setup button was held 5 s. Older firmware has no such route."""
    try:
        status, body = await _door_link(hass, host, None, secure).request("POST", "/api/claim")
    except Exception as e:  # unreachable, DNS, timeout
        _LOGGER.error("wayzn-brain not reachable at %s: %s", host, e)
        return None, ERROR_CANNOT_CONNECT
    token = body.get("token") if isinstance(body, dict) else None
    if status == 200 and body.get("ok") and isinstance(token, str) and token:
        _LOGGER.info("wayzn-brain at %s claimed: Home Assistant has its token", host)
        return token, None
    if status == 403:
        _LOGGER.info("wayzn-brain at %s is already claimed: %s", host, body.get("reason"))
        return None, ERROR_CLAIM_REFUSED
    _LOGGER.info("wayzn-brain at %s can't be claimed (HTTP %s): older firmware, the token must be typed in",
                 host, status)
    return None, ERROR_CLAIM_UNSUPPORTED


async def _door_check(hass, host: str, token: str, secure: bool = False) -> Tuple[Dict[str, Any], Optional[str]]:
    """GET /api/status with the token: what the entry keeps when the door answers with its state, or an error key."""
    link = _door_link(hass, host, token, secure)
    try:
        status, body = await link.request("GET", "/api/status")
    except Exception as e:  # unreachable, DNS, timeout
        _LOGGER.error("wayzn-brain not reachable at %s: %s", host, e)
        return {}, ERROR_CANNOT_CONNECT
    if status == 401:
        return {}, ERROR_INVALID_TOKEN
    if status != 200 or "state" not in body:
        return {}, ERROR_CANNOT_CONNECT
    return {CONF_TOKEN: token, CONF_SECURE: bool(link.secure)}, None


def _resolve(host: str) -> set:
    """The addresses a host name (or address) resolves to; empty if it doesn't."""
    import socket

    h = host.split("://")[-1].split("/")[0]
    if h.startswith("["):
        h = h[1:].split("]")[0]
    elif h.count(":") == 1:  # name:port
        h = h.split(":")[0]
    try:
        return {i[4][0].split("%")[0] for i in socket.getaddrinfo(h, None)}
    except (OSError, UnicodeError):
        return set()


def _door_link(hass, host: str, token: Optional[str], secure: bool = False):
    from homeassistant.helpers.aiohttp_client import async_get_clientsession

    from .door_link import DoorLink

    return DoorLink(async_get_clientsession(hass), host, token, secure or None)


class WayznConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for Wayzn."""

    VERSION = 1

    @staticmethod
    @callback
    def async_get_options_flow(config_entry) -> "WayznOptionsFlow":
        return WayznOptionsFlow()

    @classmethod
    @callback
    def async_supports_options_flow(cls, config_entry) -> bool:
        """Only a local door has options (its key)."""
        return config_entry.data.get(CONF_MODE) == MODE_LOCAL

    def __init__(self):
        """Initialize the config flow."""
        self._credentials: Dict[str, str] = {}
        self._device_info: Dict[str, Any] = {}
        self._reauth_entry = None
        self._discovered: Dict[str, Any] = {}

    async def async_step_user(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """Choose: the local wayzn-brain door, or the (retired) Wayzn cloud."""
        return self.async_show_menu(step_id="user", menu_options=["local", "cloud"])

    async def async_step_local(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """Local mode: the door's own wayzn-brain HTTP API on the LAN.

        Leave the token empty and the door hands Home Assistant its token (POST /api/claim). An older
        door has no claim: its token is typed in, as before.
        """
        errors: Dict[str, str] = {}
        if user_input is not None:
            host = user_input[CONF_HOST].strip()
            device_id = user_input[CONF_DEVICE_ID].strip()
            # Before any claim: a claim replaces the door's token, so never claim for an entry we'd then abort.
            await self.async_set_unique_id(device_id)
            self._abort_if_unique_id_configured()
            kept, error = await _door_token(self.hass, host, user_input.get(CONF_TOKEN, ""))
            if error:
                errors["base"] = error
            else:
                label = user_input[CONF_DEVICE_LABEL].strip()
                return self._create_local_entry(host, kept, device_id, label)
        last = user_input or {}
        return self.async_show_form(
            step_id="local",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_HOST, default=last.get(CONF_HOST, DEFAULT_LOCAL_HOST)): cv.string,
                    vol.Optional(CONF_TOKEN, default=last.get(CONF_TOKEN, "")): cv.string,
                    vol.Required(CONF_DEVICE_LABEL, default=last.get(CONF_DEVICE_LABEL, DEFAULT_LOCAL_LABEL)): cv.string,
                    vol.Required(CONF_DEVICE_ID, default=last.get(CONF_DEVICE_ID, "wayzn-brain")): cv.string,
                }
            ),
            errors=errors,
        )

    def _create_local_entry(self, host: str, kept: Dict[str, Any], device_id: str, label: str) -> ConfigFlowResult:
        return self.async_create_entry(
            title=label,
            data={
                CONF_MODE: MODE_LOCAL,
                CONF_HOST: host,
                **kept,
                CONF_DEVICE_ID: device_id,
                CONF_DEVICE_LABEL: label,
            },
        )

    # ------------------------------------------------------------------
    # Local mode: found on the network (zeroconf _wayzn._tcp, newer firmware)
    # ------------------------------------------------------------------

    async def async_step_zeroconf(self, discovery_info) -> ConfigFlowResult:
        """A door announced itself: TXT model=addon|boardswap, claimed=0|1; the host name is the door's."""
        props = {
            (k.decode() if isinstance(k, bytes) else str(k)): (v.decode() if isinstance(v, bytes) else v)
            for k, v in (getattr(discovery_info, "properties", None) or {}).items()
        }
        hostname = (getattr(discovery_info, "hostname", None) or "").rstrip(".")
        name = hostname[: -len(".local")] if hostname.endswith(".local") else hostname
        if not name:
            name = (getattr(discovery_info, "name", None) or "").split(".")[0]
        if not name:
            return self.async_abort(reason="cannot_connect")
        host = str(getattr(discovery_info, "host", None) or "") or hostname
        if ":" in host:  # IPv6: a URL needs brackets; the .local name is simpler and works
            host = hostname or f"{name}.local"
        names = {name, f"{name}.local", hostname}

        # Every address the door announced, to compare with what a stored host name resolves to.
        found_ips = {str(a) for a in (getattr(discovery_info, "ip_addresses", None) or [])}
        found_ips.add(str(getattr(discovery_info, "host", None) or ""))
        found_ips.discard("")

        # Already set up, under any unique id (entries added by hand use the device id typed then)?
        for entry in self._async_current_entries(include_ignore=False):
            if entry.data.get(CONF_MODE) != MODE_LOCAL:
                continue
            stored = entry.data.get(CONF_HOST)
            same = entry.unique_id == name or stored in names or stored == host
            if not same and stored and found_ips:
                # Added by another name (a DNS name of the home network, say): the same door if that name
                # resolves to an address the door announced. Only a lookup: no token goes anywhere.
                same = bool(found_ips & await self.hass.async_add_executor_job(_resolve, stored))
                if same:
                    return self.async_abort(reason="already_configured")
            if same:
                if stored != host and stored not in names:
                    # The door's address changed (a name the user typed is left as it is).
                    _LOGGER.info("wayzn-brain %s moved: %s -> %s", name, stored, host)
                    self.hass.config_entries.async_update_entry(entry, data={**entry.data, CONF_HOST: host})
                    self.hass.async_create_task(self.hass.config_entries.async_reload(entry.entry_id))
                return self.async_abort(reason="already_configured")

        await self.async_set_unique_id(name)
        self._abort_if_unique_id_configured(updates={CONF_HOST: host})
        self._discovered = {
            CONF_HOST: host,
            "name": name,
            "claimed": str(props.get("claimed", "")) == "1",
            "model": props.get("model", ""),
        }
        self.context["title_placeholders"] = {"name": name}
        return await self.async_step_zeroconf_confirm()

    async def async_step_zeroconf_confirm(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """Confirm adding the discovered door; claim it (with the button hint if it's already claimed)."""
        d = self._discovered
        errors: Dict[str, str] = {}
        if user_input is not None:
            kept, error = await _door_token(self.hass, d[CONF_HOST], user_input.get(CONF_TOKEN, ""))
            if error:
                errors["base"] = error
                if error == ERROR_CLAIM_REFUSED:
                    d["claimed"] = True
            else:
                label = (user_input.get(CONF_DEVICE_LABEL) or DEFAULT_LOCAL_LABEL).strip()
                return self._create_local_entry(d[CONF_HOST], kept, d["name"], label)
        last = user_input or {}
        fields = {vol.Required(CONF_DEVICE_LABEL, default=last.get(CONF_DEVICE_LABEL, DEFAULT_LOCAL_LABEL)): cv.string}
        if d["claimed"]:
            fields[vol.Optional(CONF_TOKEN, default=last.get(CONF_TOKEN, ""))] = cv.string
        return self.async_show_form(
            step_id="zeroconf_claimed" if d["claimed"] else "zeroconf_confirm",
            data_schema=vol.Schema(fields),
            errors=errors,
            description_placeholders={"name": d["name"], "host": d[CONF_HOST]},
        )

    async def async_step_zeroconf_claimed(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """The same confirm, for a door that is already claimed (hold its setup button first)."""
        return await self.async_step_zeroconf_confirm(user_input)

    async def async_step_cloud(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """Handle the cloud step - collect Firebase credentials."""
        errors: Dict[str, str] = {}

        if user_input is not None:
            # Validate credentials
            try:
                from .wayzn_client import wayzn_core as core

                email = user_input[CONF_EMAIL]
                password = user_input[CONF_PASSWORD]
                api_key = user_input[CONF_API_KEY]

                # Test authentication
                auth = await self.hass.async_add_executor_job(
                    core.fb_sign_in_email_password, email, password, api_key
                )

                if not auth.get("idToken"):
                    errors["base"] = ERROR_AUTH_FAILED
                else:
                    # Store credentials for next step
                    self._credentials = {
                        CONF_EMAIL: email,
                        CONF_PASSWORD: password,
                        CONF_API_KEY: api_key,
                    }
                    return await self.async_step_device()

            except Exception as e:
                _LOGGER.error("Authentication failed: %s", e)
                errors["base"] = ERROR_AUTH_FAILED

        return self.async_show_form(
            step_id="cloud",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_EMAIL): cv.string,
                    vol.Required(CONF_PASSWORD): cv.string,
                    vol.Required(CONF_API_KEY): cv.string,
                }
            ),
            errors=errors,
        )

    async def async_step_device(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """Handle the device step - collect QR code."""
        errors: Dict[str, str] = {}

        if user_input is not None:
            try:
                from .wayzn_client import wayzn_core as core

                qr_code = user_input[CONF_QR_CODE]

                # Parse QR code
                qr_data = await self.hass.async_add_executor_job(
                    core.parse_qr, qr_code
                )

                device_id = qr_data["device_id"]

                # Check if already configured
                await self.async_set_unique_id(device_id)
                self._abort_if_unique_id_configured()

                # Fetch agent URL
                try:
                    auth = await self.hass.async_add_executor_job(
                        core.fb_sign_in_email_password,
                        self._credentials[CONF_EMAIL],
                        self._credentials[CONF_PASSWORD],
                        self._credentials[CONF_API_KEY],
                    )
                    id_token = auth.get("idToken")

                    agenturl = await self.hass.async_add_executor_job(
                        core.fetch_device_agenturl, device_id, id_token
                    )

                    # Store device info
                    self._device_info = {
                        CONF_DEVICE_ID: device_id,
                        CONF_DEVICE_LABEL: qr_data["label"],
                        CONF_WKEY: qr_data["wkey"],
                        CONF_KNUM: qr_data["knum"],
                        CONF_AGENTURL: agenturl,
                        "qr": qr_code,
                    }

                    # Create config entry
                    return self.async_create_entry(
                        title=qr_data["label"],
                        data={
                            **self._credentials,
                            **self._device_info,
                        },
                    )

                except Exception as e:
                    _LOGGER.error("Failed to fetch device info: %s", e)
                    errors["base"] = ERROR_DEVICE_NOT_FOUND

            except Exception as e:
                _LOGGER.error("Invalid QR code format: %s", e)
                errors["base"] = ERROR_INVALID_QR

        return self.async_show_form(
            step_id="device",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_QR_CODE): cv.string,
                }
            ),
            errors=errors,
        )

    # ------------------------------------------------------------------
    # Reauth flow — triggered by HA when ConfigEntryAuthFailed is raised
    # ------------------------------------------------------------------

    async def async_step_reauth(
        self, entry_data: Dict[str, Any]
    ) -> ConfigFlowResult:
        """Handle reauth trigger from HA (credentials expired / API key invalid)."""
        self._reauth_entry = self.hass.config_entries.async_get_entry(
            self.context["entry_id"]
        )
        if self._reauth_entry.data.get(CONF_MODE) == MODE_LOCAL:
            return await self.async_step_reauth_local()
        return await self.async_step_reauth_confirm()

    async def async_step_reauth_local(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """The door no longer accepts our token (factory reset, or claimed again): claim it, or type a token."""
        entry = self._reauth_entry
        host = entry.data[CONF_HOST]
        errors: Dict[str, str] = {}
        if user_input is not None:
            kept, error = await _door_token(
                self.hass, host, user_input.get(CONF_TOKEN, ""), entry.data.get(CONF_SECURE, False)
            )
            if error:
                errors["base"] = error
            else:
                self.hass.config_entries.async_update_entry(entry, data={**entry.data, **kept})
                await self.hass.config_entries.async_reload(entry.entry_id)
                return self.async_abort(reason="reauth_successful")
        return self.async_show_form(
            step_id="reauth_local",
            data_schema=vol.Schema({vol.Optional(CONF_TOKEN, default=""): cv.string}),
            errors=errors,
            description_placeholders={"host": host, "name": entry.data.get(CONF_DEVICE_LABEL, host)},
        )

    async def async_step_reauth_confirm(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """Show reauth form and validate new credentials."""
        errors: Dict[str, str] = {}

        if user_input is not None:
            try:
                from .wayzn_client import wayzn_core as core

                entry = self._reauth_entry
                email = entry.data[CONF_EMAIL]
                password = user_input[CONF_PASSWORD]
                api_key = user_input.get(CONF_API_KEY, entry.data.get(CONF_API_KEY, ""))

                # Test authentication with the new credentials
                auth = await self.hass.async_add_executor_job(
                    core.fb_sign_in_email_password, email, password, api_key
                )

                if not auth.get("idToken"):
                    errors["base"] = ERROR_AUTH_FAILED
                else:
                    # Auth succeeded — update the config entry with new credentials
                    new_data = {**entry.data}
                    new_data[CONF_PASSWORD] = password
                    if api_key:
                        new_data[CONF_API_KEY] = api_key

                    self.hass.config_entries.async_update_entry(
                        entry, data=new_data
                    )
                    await self.hass.config_entries.async_reload(entry.entry_id)
                    return self.async_abort(reason="reauth_successful")

            except Exception as e:
                _LOGGER.error("Reauth failed: %s", e)
                errors["base"] = ERROR_AUTH_FAILED

        # Pre-fill the current API key so the user can see / change it
        current_api_key = ""
        if self._reauth_entry:
            current_api_key = self._reauth_entry.data.get(CONF_API_KEY, "")

        return self.async_show_form(
            step_id="reauth_confirm",
            data_schema=vol.Schema(
                {
                    vol.Required(CONF_PASSWORD): cv.string,
                    vol.Optional(CONF_API_KEY, default=current_api_key): cv.string,
                }
            ),
            errors=errors,
            description_placeholders={
                "email": self._reauth_entry.data.get(CONF_EMAIL, "") if self._reauth_entry else "",
            },
        )


class WayznOptionsFlow(config_entries.OptionsFlow):
    """Local door: show its key (the API token, also its OTA password), or type a new one.

    The key is shown only in this form, never logged.
    """

    async def async_step_init(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        if self.config_entry.data.get(CONF_MODE) != MODE_LOCAL:
            return self.async_abort(reason="not_local")
        return self.async_show_menu(step_id="init", menu_options=["show_key", "new_key", "set_key", "matter"])

    async def async_step_matter(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """The door's own Matter pairing code (Board swap), and ways to open pairing and to forget every pairing."""
        entry = self.config_entry
        link = _door_link(
            self.hass, entry.data[CONF_HOST], entry.data.get(CONF_TOKEN, ""), entry.data.get(CONF_SECURE, False)
        )
        errors: Dict[str, str] = {}
        try:
            if user_input is not None:
                forget = user_input.get("forget_pairings")
                if not forget and not user_input.get("open_pairing"):
                    return self.async_create_entry(data=dict(entry.options))
                # Forgetting opens pairing too.
                status, body = await link.request("POST", "/api/matter/forget" if forget else "/api/matter/open")
                if forget and status == 404:
                    errors["base"] = "matter_no_forget"
                elif status != 200 or not body.get("ok"):
                    errors["base"] = "matter_not_ready"
                elif forget:
                    # The radio removes them one by one and restarts.
                    for _ in range(MATTER_FORGET_TRIES):
                        await asyncio.sleep(MATTER_FORGET_WAIT)
                        status, body = await link.request("GET", "/api/matter")
                        if status == 200 and body.get("fabrics") == 0 and body.get("window_open"):
                            break
                    else:
                        errors["base"] = "matter_not_forgotten"
            status, body = await link.request("GET", "/api/matter")
        except Exception:  # noqa: BLE001 - the door can't be reached
            return self.async_abort(reason="cannot_connect")
        if status == 404:
            return self.async_abort(reason="no_matter")
        if status == 401:
            return self.async_abort(reason="invalid_token")
        ready = status == 200 and body.get("ok")
        if not ready:
            errors["base"] = "matter_not_ready"
        manual = str(body.get("manual", "")) if ready else ""
        if len(manual) == 11:
            manual = f"{manual[:4]}-{manual[4:7]}-{manual[7:]}"
        fields: Dict[Any, Any] = {}
        if ready and QrCodeSelector is not None and body.get("qr"):
            fields[vol.Optional("qr_code")] = QrCodeSelector(
                {"data": str(body["qr"]), "scale": 6, "error_correction_level": "medium"}
            )
        fields[vol.Optional("open_pairing", default=False)] = bool
        fields[vol.Optional("forget_pairings", default=False)] = bool
        return self.async_show_form(
            step_id="matter",
            data_schema=vol.Schema(fields),
            errors=errors,
            description_placeholders={
                "manual": manual or "-",
                "qr": str(body.get("qr", "-")) if ready else "-",
                "window": "open" if body.get("window_open") else "closed",
                "fabrics": str(body.get("fabrics", "?")),
            },
        )

    async def async_step_show_key(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        if user_input is not None:
            return self.async_create_entry(data=dict(self.config_entry.options))
        return self.async_show_form(
            step_id="show_key",
            data_schema=vol.Schema({}),
            description_placeholders={
                "key": self.config_entry.data.get(CONF_TOKEN, ""),
                "host": self.config_entry.data.get(CONF_HOST, ""),
            },
        )

    async def async_step_new_key(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        """The door makes a new key and gives it to us encrypted. The old one works until the new one is first used."""
        entry = self.config_entry
        host = entry.data[CONF_HOST]
        errors: Dict[str, str] = {}
        if user_input is not None:
            new, error = await self._ask_for_key(entry, host)
            if new:
                coordinator = self.hass.data.get(DOMAIN, {}).get(entry.entry_id)
                if coordinator:
                    coordinator.key_changing = True  # its polls still use the old key
                try:
                    for _ in range(15):  # it only takes a new key while it is still: a move lasts up to 20 s or so
                        kept, error = await _door_check(self.hass, host, new, True)
                        if error != ERROR_CANNOT_CONNECT:
                            break
                        await asyncio.sleep(2)
                    if not error:
                        _LOGGER.info("wayzn-brain at %s: the door has a new key", host)
                        self.hass.config_entries.async_update_entry(entry, data={**entry.data, **kept})
                        return self.async_create_entry(data=dict(entry.options))
                    if (await _door_check(self.hass, host, entry.data[CONF_TOKEN], True))[1]:
                        # It may or may not have taken it: the new key must not get lost.
                        return self.async_show_form(step_id="set_key", errors={"base": "new_key_unsure"},
                                                    data_schema=vol.Schema({vol.Required(CONF_TOKEN, default=new): cv.string}))
                finally:
                    if coordinator:
                        coordinator.key_changing = False
            errors["base"] = error or ERROR_CANNOT_CONNECT
        return self.async_show_form(step_id="new_key", data_schema=vol.Schema({}), errors=errors,
                                    description_placeholders={"host": host})

    async def _ask_for_key(self, entry, host: str) -> Tuple[Optional[str], Optional[str]]:
        link = _door_link(self.hass, host, entry.data[CONF_TOKEN], entry.data.get(CONF_SECURE, False))
        try:
            status, _ = await link.request("GET", "/api/status")
            if not link.secure:
                return None, "not_encrypted"  # never a new key in plain
            if status == 200:
                status, body = await link.request("POST", "/api/key")
        except Exception as e:  # noqa: BLE001 - unreachable
            _LOGGER.error("wayzn-brain at %s: no new key: %s", host, e)
            return None, ERROR_CANNOT_CONNECT
        if status == 401:
            return None, ERROR_INVALID_TOKEN
        if status != 200 or not body.get("token"):
            return None, "new_key_refused"
        return str(body["token"]), None

    async def async_step_set_key(
        self, user_input: Optional[Dict[str, Any]] = None
    ) -> ConfigFlowResult:
        errors: Dict[str, str] = {}
        entry = self.config_entry
        if user_input is not None:
            token = (user_input.get(CONF_TOKEN) or "").strip()
            # Typed by the owner: also the way back for a door that has older firmware again.
            kept, error = await _door_check(self.hass, entry.data[CONF_HOST], token) if token else ({}, ERROR_INVALID_TOKEN)
            if error:
                errors["base"] = error
            else:
                _LOGGER.info("wayzn-brain at %s: door key changed from the options", entry.data[CONF_HOST])
                # The entry reloads (update listener) with the new key.
                self.hass.config_entries.async_update_entry(entry, data={**entry.data, **kept})
                return self.async_create_entry(data=dict(entry.options))
        return self.async_show_form(
            step_id="set_key",
            data_schema=vol.Schema({vol.Required(CONF_TOKEN): cv.string}),
            errors=errors,
        )
