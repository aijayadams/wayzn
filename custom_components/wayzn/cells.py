"""The live view of the thermal sensor's cells for the dashboard card (www/wayzn-cells-card.js), and muting them.

Over Home Assistant's websocket, not as entities: sixteen numbers a second would fill the history for nothing.
Local mode only. The door keeps the muted cells itself (its `muted_cells` setting, wayzn-afterlife docs/API.md).
"""

from pathlib import Path
from typing import Any, Dict, Optional

import voluptuous as vol
from homeassistant.components import frontend, websocket_api
from homeassistant.components.http import StaticPathConfig
from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError

from .const import DOMAIN
from .local_coordinator import LocalBrainCoordinator

CELLS = 16
CARD = Path(__file__).parent / "www" / "wayzn-cells-card.js"
CARD_URL = f"/{DOMAIN}/wayzn-cells-card.js"
READY = f"{DOMAIN}_cells_ready"


async def async_setup_cells(hass: HomeAssistant) -> None:
    """Offer the card and its commands, once however many doors there are."""
    if hass.data.get(READY):
        return
    hass.data[READY] = True
    await hass.http.async_register_static_paths([StaticPathConfig(CARD_URL, str(CARD), False)])
    changed = await hass.async_add_executor_job(lambda: int(CARD.stat().st_mtime))
    frontend.add_extra_js_url(hass, f"{CARD_URL}?v={changed}")
    websocket_api.async_register_command(hass, ws_subscribe)
    websocket_api.async_register_command(hass, ws_mute)
    websocket_api.async_register_command(hass, ws_view)


def _door(hass: HomeAssistant, entry_id: Optional[str]) -> Optional[LocalBrainCoordinator]:
    """The door asked for, or the first local one."""
    doors = {k: c for k, c in hass.data.get(DOMAIN, {}).items() if isinstance(c, LocalBrainCoordinator)}
    return doors.get(entry_id) if entry_id else next(iter(doors.values()), None)


def cells_now(door: LocalBrainCoordinator) -> Dict[str, Any]:
    """What the card shows. Nothing is passed on from a door whose state isn't fresh."""
    if door.stale:
        return {"available": False, "reason": "The door can't be reached."}
    muted = door.settings.get("muted_cells")
    if muted is None or "cell_heat" not in door.brain:
        return {"available": False, "reason": "The door's firmware is too old for this: update it."}
    return {
        "available": True,
        "heat": door.brain["cell_heat"],
        "dogs": door.brain.get("cell_dogs") or [0] * CELLS,
        "muted": muted,
        "view": door.settings.get("cell_view"),  # None: this firmware has only the whole view
        "level": door.settings.get("occupied_threshold") or 0.6,
    }


def with_cell(muted: int, cell: int, off: bool) -> int:
    """The muted cells with one more, or one less. At least one has to stay on."""
    new = muted | 1 << cell if off else muted & ~(1 << cell)
    if new == (1 << CELLS) - 1:
        raise HomeAssistantError("At least one cell has to stay on")
    return new


@websocket_api.websocket_command(
    {vol.Required("type"): f"{DOMAIN}/cells/subscribe", vol.Optional("entry_id"): str}
)
@callback
def ws_subscribe(hass: HomeAssistant, connection, msg: Dict[str, Any]) -> None:
    """The cells now, and again after every poll of the door."""
    door = _door(hass, msg.get("entry_id"))
    if door is None:
        connection.send_error(msg["id"], "not_found", "No such door in local mode")
        return

    @callback
    def send() -> None:
        connection.send_message(websocket_api.event_message(msg["id"], cells_now(door)))

    connection.subscriptions[msg["id"]] = door.async_add_listener(send)
    connection.send_result(msg["id"])
    send()


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/cells/mute",
        vol.Optional("entry_id"): str,
        vol.Required("cell"): vol.All(int, vol.Range(min=0, max=CELLS - 1)),
        vol.Required("muted"): bool,
    }
)
@websocket_api.require_admin  # a muted cell is one the door may close on a dog in
@websocket_api.async_response
async def ws_mute(hass: HomeAssistant, connection, msg: Dict[str, Any]) -> None:
    """Mute one cell, or turn it back on."""
    await _change(hass, connection, msg, "muted_cells", lambda now: with_cell(now, msg["cell"], msg["muted"]))


@websocket_api.websocket_command(
    {
        vol.Required("type"): f"{DOMAIN}/cells/view",
        vol.Optional("entry_id"): str,
        vol.Required("view"): vol.All(int, vol.Range(min=0, max=2)),
    }
)
@websocket_api.require_admin
@websocket_api.async_response
async def ws_view(hass: HomeAssistant, connection, msg: Dict[str, Any]) -> None:
    """Spread the cells over the whole view (0) or one half of it (1, 2). The door turns every cell back on."""
    await _change(hass, connection, msg, "cell_view", lambda now: msg["view"])


async def _change(hass: HomeAssistant, connection, msg: Dict[str, Any], setting: str, new) -> None:
    door = _door(hass, msg.get("entry_id"))
    now = None if door is None or door.stale else door.settings.get(setting)
    if now is None:
        connection.send_error(msg["id"], "not_available", "The door can't be reached, or its firmware is too old")
        return
    try:
        await door.async_set_settings({setting: new(now)})
    except HomeAssistantError as e:
        connection.send_error(msg["id"], "door_refused", str(e))
        return
    connection.send_result(msg["id"])
