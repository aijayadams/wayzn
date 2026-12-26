"""The sensor view card's websocket commands (cells.py)."""

import sys
import types

import pytest


_made = []


def _module(name, **attrs):
    mod = types.ModuleType(name)
    mod.__dict__.update(attrs)
    if name not in sys.modules:
        _made.append(name)
    return sys.modules.setdefault(name, mod)


# The small slice of HA that cells.py touches.
_module("voluptuous", Required=lambda k: k, Optional=lambda k: k, All=lambda *a: a, Range=lambda **k: k)
_ws = _module(
    "homeassistant.components.websocket_api",
    websocket_command=lambda schema: lambda f: f,
    require_admin=lambda f: setattr(f, "admin", True) or f,
    async_response=lambda f: f,
    event_message=lambda i, event: {"id": i, "event": event},
    async_register_command=lambda hass, f: hass.commands.append(f),
)
_front = _module("homeassistant.components.frontend", add_extra_js_url=lambda hass, url: hass.urls.append(url))
_module("homeassistant.components.http", StaticPathConfig=lambda *a: a)
_parts = sys.modules["homeassistant.components"]
_parts.websocket_api, _parts.frontend = _ws, _front
_aio = types.ModuleType("homeassistant.helpers.aiohttp_client")
_aio.async_get_clientsession = lambda hass: getattr(hass, "session", None)
sys.modules.setdefault("homeassistant.helpers.aiohttp_client", _aio)

from homeassistant.exceptions import HomeAssistantError  # noqa: E402
from custom_components.wayzn import cells  # noqa: E402

for _name in _made:  # the other tests bring their own
    del sys.modules[_name]

HEAT = [0.1] * 8 + [1.4] + [0.1] * 7


class Door(cells.LocalBrainCoordinator):
    """Only what the card's side needs of the real one."""

    stale = False
    brain: dict = {}
    settings: dict = {}

    def __init__(self, muted=0, refuse=None):
        self.brain = {"cell_heat": HEAT, "cell_dogs": [0] * 8 + [7] + [0] * 7}
        self.settings = {"muted_cells": muted, "cell_view": 0, "occupied_threshold": 0.6}
        self.listeners, self.sent, self.refuse = [], [], refuse

    def async_add_listener(self, f):
        self.listeners.append(f)
        return lambda: self.listeners.remove(f)

    async def async_set_settings(self, changes):
        if self.refuse:
            raise HomeAssistantError(self.refuse)
        self.sent.append(changes)


class Connection:
    def __init__(self):
        self.subscriptions, self.events, self.results, self.errors = {}, [], [], []

    def send_message(self, m):
        self.events.append(m["event"])

    def send_result(self, i):
        self.results.append(i)

    def send_error(self, i, code, text):
        self.errors.append(code)


def _hass(**doors):
    return types.SimpleNamespace(data={"wayzn": {"cloud": object(), **doors}})


def test_view_follows_every_poll_and_ends():
    door, c = Door(muted=3), Connection()
    cells.ws_subscribe(_hass(a=door), c, {"id": 5})
    assert c.results == [5]
    assert c.events == [{"available": True, "heat": HEAT, "dogs": door.brain["cell_dogs"], "muted": 3, "view": 0, "level": 0.6}]
    door.stale = True
    door.listeners[0]()
    assert not c.events[1]["available"] and "heat" not in c.events[1]  # nothing old is passed on
    c.subscriptions[5]()
    assert not door.listeners


def test_older_firmware_is_said():
    door = Door()
    del door.settings["muted_cells"]
    assert "firmware" in cells.cells_now(door)["reason"]


def test_which_door():
    a, b, c = Door(), Door(muted=1), Connection()
    cells.ws_subscribe(_hass(a=a, b=b), c, {"id": 1, "entry_id": "b"})
    assert c.events[0]["muted"] == 1
    cells.ws_subscribe(_hass(a=a, b=b), c, {"id": 2})
    assert c.events[1]["muted"] == 0
    cells.ws_subscribe(_hass(a=a), c, {"id": 3, "entry_id": "cloud"})
    cells.ws_subscribe(_hass(), c, {"id": 4})
    assert c.errors == ["not_found"] * 2


@pytest.mark.parametrize("now, cell, off, sent", [(0, 8, True, 256), (257, 8, False, 1), (256, 8, True, 256), (0x7FFE, 0, True, 0x7FFF)])
def test_mute(run, now, cell, off, sent):
    door, c = Door(muted=now), Connection()
    run(cells.ws_mute(_hass(a=door), c, {"id": 1, "cell": cell, "muted": off}))
    assert door.sent == [{"muted_cells": sent}] and c.results == [1]
    assert cells.ws_mute.admin


def test_mute_refused(run):
    last, stale, old, says_no, c = Door(muted=0x7FFF), Door(), Door(), Door(refuse="no"), Connection()
    stale.stale = True
    del old.settings["muted_cells"]
    for door in (last, stale, old, says_no):
        run(cells.ws_mute(_hass(a=door), c, {"id": 1, "cell": 15, "muted": True}))
        assert not door.sent
    assert c.errors == ["door_refused", "not_available", "not_available", "door_refused"] and not c.results


def test_view(run):
    door, old, c = Door(muted=3), Door(), Connection()
    run(cells.ws_view(_hass(a=door), c, {"id": 1, "view": 1}))
    assert door.sent == [{"cell_view": 1}] and c.results == [1] and cells.ws_view.admin
    del old.settings["cell_view"]
    assert cells.cells_now(old)["view"] is None and cells.cells_now(old)["available"]
    run(cells.ws_view(_hass(a=old), c, {"id": 2, "view": 1}))
    assert not old.sent and c.errors == ["not_available"]


def test_offered_once(run):
    paths = []

    async def static(p):
        paths.extend(p)

    async def job(f):
        return f()

    hass = types.SimpleNamespace(data={}, commands=[], urls=[], async_add_executor_job=job,
                                 http=types.SimpleNamespace(async_register_static_paths=static))
    run(cells.async_setup_cells(hass))
    run(cells.async_setup_cells(hass))
    assert len(paths) == len(hass.urls) == 1 and len(hass.commands) == 3
    assert hass.urls[0].startswith(paths[0][0] + "?v=")
