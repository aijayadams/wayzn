"""Tests for talking to a door encrypted (door_link.py), against a door made of the same Noise library's other side.

The live test at the end only reads the status of the door in WAYZN_BRAIN_HOST with WAYZN_BRAIN_TOKEN.
"""

import asyncio
import hashlib
import json
import os

import aiohttp
import pytest
from noise.connection import NoiseConnection

from test_local import FakeSession, _Resp, _status  # noqa: E402
from test_local_setup import HOST, TOKEN, FakeEntries, _flow, _local_entry, _manual, step

from custom_components.wayzn import local_coordinator as lc
from custom_components.wayzn.door_link import DoorLink, NotEncrypted

UNAUTHORIZED = (401, {"ok": False, "reason": "unauthorized", "noise": 1})


class NoiseDoor:
    """A door that speaks encrypted, as docs/API.md says. ``old`` = it runs firmware that can't."""

    def __init__(self, key=TOKEN, claimable=False):
        self.key, self.claimable, self.old = key, claimable, False
        self.talks, self.asked, self.wire, self.fail = {}, [], [], []
        self.firmware = "Dec 1"
        self.n = 0
        self.next = None

    def restart(self):
        self.talks = {}

    def request(self, method, url, headers=None, timeout=None, json=None, data=None):
        path = "/" + url.split("//", 1)[1].split("/", 1)[1]
        self.wire.append((method, path, headers or {}, data))
        if self.fail:
            raise self.fail.pop(0)
        return Text(*self.answer(method, path, headers or {}, data))

    def answer(self, method, path, headers, data):
        if path.startswith("/api/"):
            right = headers.get("Authorization") == f"Bearer {self.key}"
            return self.api(method, path, None) if right else (401, {"ok": False, "reason": "unauthorized"})
        if self.old:
            return 404, {"ok": False, "reason": "not found"}
        if path == "/noise/talk":
            noise = self.talks.get(data[:8])
            if noise is None:
                return 410, {"ok": False, "reason": "start again"}
            first, _, body = bytes(noise[0].decrypt(bytes.fromhex(data[8:]))).decode().partition("\n")
            code, reply = self.api(*first.split(" "), body, noise[1])
            return 200, bytes(noise[0].encrypt(f"{code}\n{json.dumps(reply)}".encode())).hex()
        kind = path.rsplit("/", 1)[1]
        if kind == "key" and not self.key:
            return 401, {"ok": False, "reason": "not claimed", "noise": 1}
        noise = NoiseConnection.from_name(
            b"Noise_NNpsk0_25519_ChaChaPoly_SHA256" if kind == "key" else b"Noise_NN_25519_ChaChaPoly_SHA256"
        )
        noise.set_as_responder()
        noise.set_prologue(b"wayzn door %s 1" % kind.encode())
        if kind == "key":
            noise.set_psks(psk=hashlib.sha256(self.key.encode()).digest())
        noise.start_handshake()
        try:
            noise.read_message(bytes.fromhex(data))
        except Exception:
            if not self.next or kind != "key":
                return UNAUTHORIZED
            self.key, self.next, self.talks = self.next, None, {}  # as if first used
            return self.answer(method, path, headers, data)
        self.n += 1
        self.talks[f"{self.n:08x}"] = noise, kind
        return 200, f"{self.n:08x}" + bytes(noise.write_message()).hex()

    def api(self, method, path, body, kind="key"):
        self.asked.append((method, path, json.loads(body) if body else None))
        if path == "/api/claim":
            if not self.claimable:
                return 403, {"ok": False, "reason": "claimed"}
            self.key, self.claimable = TOKEN, False
            return 200, {"ok": True, "token": TOKEN}
        assert kind == "key"
        if path == "/api/key":
            self.next = "n" * 52
            return 200, {"ok": True, "token": self.next}
        if path == "/api/status":
            return _status(firmware=self.firmware)
        return 200, {"ok": True}

    def in_plain(self):
        return [w for w in self.wire if w[1].startswith("/api/") or w[2]]


class Text(_Resp):
    async def text(self):
        return self._body if isinstance(self._body, str) else json.dumps(self._body)


def test_nothing_readable_leaves_home_assistant(run):
    door = NoiseDoor()
    link = DoorLink(door, HOST, TOKEN)
    assert run(link.request("GET", "/api/status"))[1]["state"] == "closed"
    assert run(link.request("POST", "/api/auto", {"on": True})) == (200, {"ok": True})
    assert link.secure and door.asked == [("GET", "/api/status", None), ("POST", "/api/auto", {"on": True})]
    assert not door.in_plain() and [w[1] for w in door.wire] == ["/noise/key", "/noise/talk", "/noise/talk"]
    sent = "".join(w[3] for w in door.wire)
    assert TOKEN not in sent and TOKEN.encode().hex() not in sent and b"/api/".hex() not in sent


def test_a_restarted_door_gets_a_new_conversation(run):
    door = NoiseDoor()
    link = DoorLink(door, HOST, TOKEN)
    run(link.request("GET", "/api/status"))
    door.restart()
    assert run(link.request("POST", "/api/open")) == (200, {"ok": True})
    assert door.asked[-1] == ("POST", "/api/open", None)


def test_a_lost_answer_starts_a_new_conversation(run):
    door = NoiseDoor()
    link = DoorLink(door, HOST, TOKEN)
    run(link.request("GET", "/api/status"))
    door.fail = [asyncio.TimeoutError()]
    with pytest.raises(asyncio.TimeoutError):
        run(link.request("GET", "/api/status"))
    assert run(link.request("GET", "/api/status"))[0] == 200


def test_another_key_is_refused_and_never_tried_in_plain(run):
    door = NoiseDoor()
    link = DoorLink(door, HOST, "b" * 52)
    assert run(link.request("GET", "/api/status")) == UNAUTHORIZED
    assert not door.in_plain() and not door.asked


def test_somebody_without_the_key_can_not_answer(run):
    class Fake(NoiseDoor):
        def answer(self, *a):
            return 200, "00000001" + "ab" * 48

    link = DoorLink(Fake(), HOST, TOKEN)
    with pytest.raises(aiohttp.ClientError):
        run(link.request("GET", "/api/status"))


@pytest.mark.parametrize("answer", [(404, {}), (401, {"ok": False, "reason": "unauthorized"})])
def test_an_older_door_still_works_in_plain(run, answer):
    session = FakeSession({"/noise/key": [answer], "/api/status": [_status(), _status()]})
    link = DoorLink(session, HOST, TOKEN)
    for _ in range(2):
        assert run(link.request("GET", "/api/status"))[0] == 200
    assert link.secure is False and [c[1] for c in session.calls] == ["/noise/key", "/api/status", "/api/status"]


def test_a_door_that_spoke_encrypted_gets_nothing_in_plain(run):
    door = NoiseDoor()
    link = DoorLink(door, HOST, TOKEN)
    run(link.request("GET", "/api/status"))
    door.old = True
    door.restart()
    link._noise = None
    for _ in range(3):
        with pytest.raises(NotEncrypted):
            run(link.request("POST", "/api/open"))
    assert not door.in_plain()


def _coordinator(hass, door, **data):
    entry = _local_entry(token=TOKEN, **data)
    hass.session, hass.config_entries = door, FakeEntries([entry])
    return lc.LocalBrainCoordinator(hass, entry), entry


def test_the_entry_remembers_and_a_disguised_door_is_unknown(hass, run):
    door = NoiseDoor()
    c, entry = _coordinator(hass, door)
    run(c.async_refresh())
    assert c.data["state"] == "closed" and entry.data["secure"] is True
    door.old = True
    c, entry = _coordinator(hass, door, secure=True)
    run(c.async_refresh())
    assert c.data["state"] == "unknown" and c.stale and "encrypted" in c.diagnostics["stale_reason"]
    assert entry.reauths == 0 and not door.in_plain()


def test_a_door_that_learned_it_with_an_update_is_encrypted_from_then_on(hass, run):
    door = NoiseDoor()
    door.old = True
    c, entry = _coordinator(hass, door)
    run(c.async_refresh())
    assert c.data["state"] == "closed" and not entry.data.get("secure")
    door.old, door.firmware = False, "Dec 2"
    run(c.async_refresh())  # it sees the new firmware
    run(c.async_refresh())
    before = len(door.in_plain())
    run(c.async_send_command("open"))
    assert entry.data["secure"] is True and len(door.in_plain()) == before and door.asked[-1][1] == "/api/open"


def test_a_new_door_is_claimed_encrypted(hass, run):
    door = NoiseDoor(key=None, claimable=True)
    flow = _flow(hass, {})
    hass.session = door
    res = step(run, flow.async_step_local(_manual()))
    assert res["type"] == "create_entry" and res["data"]["token"] == TOKEN and res["data"]["secure"] is True
    assert not door.in_plain() and TOKEN not in str(door.wire)


def test_a_reset_door_is_claimed_again_encrypted(hass, run):
    door = NoiseDoor(key=None, claimable=True)
    c, entry = _coordinator(hass, door, secure=True)
    run(c.async_refresh())
    assert entry.reauths == 1 and "not claimed" in c.diagnostics["stale_reason"]
    flow = _flow(hass, {}, entries=[entry])
    hass.session, flow.context = door, {"entry_id": "e1", "source": "reauth"}
    step(run, flow.async_step_reauth(entry.data))
    assert step(run, flow.async_step_reauth_local({"token": ""}))["reason"] == "reauth_successful"
    assert entry.data["token"] == TOKEN and entry.data["secure"] is True and not door.in_plain()


def test_typing_the_key_again_is_the_way_back_to_an_older_door(hass, run):
    from custom_components.wayzn import config_flow as cf

    door = NoiseDoor()
    door.old = True
    entry = _local_entry(token=TOKEN, secure=True)
    hass.session, hass.config_entries = door, FakeEntries([entry])
    flow = cf.WayznOptionsFlow()
    flow.hass, flow.config_entry = hass, entry
    assert run(flow.async_step_set_key({"token": TOKEN}))["type"] == "create_entry"
    assert entry.data["secure"] is False


def _options(hass, door, entry, coordinator=None):
    from custom_components.wayzn import config_flow as cf

    flow = cf.WayznOptionsFlow()
    flow.hass, flow.config_entry = hass, entry
    hass.data = {"wayzn": {entry.entry_id: coordinator}}
    return flow


def test_the_key_is_replaced(hass, run):
    door = NoiseDoor()
    c, entry = _coordinator(hass, door)
    run(c.async_refresh())
    flow = _options(hass, door, entry, c)
    assert run(flow.async_step_new_key())["type"] == "form" and door.key == TOKEN
    assert run(flow.async_step_new_key({}))["type"] == "create_entry"
    assert entry.data["token"] == door.key == "n" * 52 and entry.data["secure"] is True
    assert not c.key_changing and entry.reauths == 0 and "n" * 52 not in str(door.wire) and not door.in_plain()


def test_a_poll_while_the_key_changes_asks_nobody_for_a_key(hass, run):
    door = NoiseDoor()
    c, entry = _coordinator(hass, door)
    run(c.async_refresh())
    door.key, door.talks, c.key_changing = "n" * 52, {}, True
    run(c.async_refresh())
    assert entry.reauths == 0 and c.data["state"] == "closed"
    c.key_changing = False
    run(c.async_refresh())
    assert entry.reauths == 1


def test_no_new_key_in_plain(hass, run):
    door = NoiseDoor()
    door.old = True
    _, entry = _coordinator(hass, door)
    res = run(_options(hass, door, entry).async_step_new_key({}))
    assert res["errors"] == {"base": "not_encrypted"} and entry.data["token"] == TOKEN
    assert ("POST", "/api/key", None) not in door.asked


def test_a_new_key_is_not_lost_when_the_door_goes_away(hass, run, monkeypatch):
    from custom_components.wayzn import config_flow as cf

    async def at_once(_):
        pass

    monkeypatch.setattr(cf.asyncio, "sleep", at_once)
    door = NoiseDoor()
    _, entry = _coordinator(hass, door, secure=True)
    api = door.api

    def then_gone(method, path, body, kind="key"):
        if path == "/api/key":
            door.fail = [aiohttp.ClientError()] * 20
        return api(method, path, body, kind)

    door.api = then_gone
    res = run(_options(hass, door, entry).async_step_new_key({}))
    assert res["step_id"] == "set_key" and res["errors"] == {"base": "new_key_unsure"}
    assert entry.data["token"] == TOKEN
    door.fail = []
    assert run(_options(hass, door, entry).async_step_set_key({"token": "n" * 52}))["type"] == "create_entry"
    assert entry.data["token"] == "n" * 52


def test_home_assistant_shows_whether_the_door_is_encrypted(hass, run):
    door = NoiseDoor()
    c, _ = _coordinator(hass, door)
    assert c.encrypted is None  # not heard from yet
    run(c.async_refresh())
    assert c.encrypted is True and c.diagnostics["encrypted"] is True
    door.fail = [asyncio.TimeoutError()] * 9
    run(c.async_refresh())
    assert c.encrypted is None  # nothing fresh to tell from

    door = NoiseDoor()
    door.old = True
    c, _ = _coordinator(hass, door)
    run(c.async_refresh())
    assert c.encrypted is False


@pytest.mark.skipif(not os.environ.get("WAYZN_BRAIN_HOST"), reason="no door given")
def test_live(run):
    async def go():
        async with aiohttp.ClientSession() as session:
            link = DoorLink(session, os.environ["WAYZN_BRAIN_HOST"], os.environ["WAYZN_BRAIN_TOKEN"])
            for _ in range(20):
                status, body = await link.request("GET", "/api/status")
                assert status == 200 and "state" in body
            other = DoorLink(session, os.environ["WAYZN_BRAIN_HOST"], "b" * 52, link.secure)
            assert (await other.request("GET", "/api/status"))[0] == 401
            print("encrypted:", link.secure, body.get("version"))

    asyncio.run(go())
