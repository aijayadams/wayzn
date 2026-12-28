"""Tests for setting up a local door without typing its token: the claim (POST /api/claim), zeroconf
discovery, reauth after the door stops accepting our token, and the options that show the door key.

Older firmware has no claim and answers 404: its token is typed in, as before.
"""

import types

import pytest

from homeassistant.data_entry_flow import AbortFlow  # conftest stub
from test_local import FakeSession, _status  # noqa: E402

from custom_components.wayzn import config_flow as cf
from custom_components.wayzn import local_coordinator as lc

HOST = "192.0.2.10"
TOKEN = "a" * 52  # a placeholder in the door's format (52 base32 characters)
CLAIMED = (403, {"ok": False, "reason": "claimed: hold the BOOT button 5 s to claim it again"})
CLAIM_OK = (200, {"ok": True, "token": TOKEN})
OLD_FIRMWARE = (404, {"ok": False, "reason": "not found"})


class FakeEntry:
    def __init__(self, data, unique_id=None, entry_id="e1"):
        self.data, self.unique_id, self.entry_id = dict(data), unique_id, entry_id
        self.options = {}
        self.reauths = 0

    def async_start_reauth(self, hass):
        self.reauths += 1


class FakeEntries:
    def __init__(self, entries=()):
        self.entries = list(entries)
        self.reloaded = []

    def async_get_entry(self, entry_id):
        return next(e for e in self.entries if e.entry_id == entry_id)

    def async_update_entry(self, entry, data):
        entry.data = dict(data)

    async def async_reload(self, entry_id):
        self.reloaded.append(entry_id)


def _local_entry(**kw):
    data = {"mode": "local", "host": HOST, "token": "old", "device_id": "wayzn-brain", "label": "Dog Door"}
    data.update(kw)
    return FakeEntry(data, unique_id=data["device_id"])


def _flow(hass, script, entries=(), cls=cf.WayznConfigFlow):
    hass.session = FakeSession(script)
    hass.config_entries = FakeEntries(entries)
    flow = cls()
    flow.hass = hass
    flow.context = {}
    return flow


def step(run, coro):
    """Run a flow step; an AbortFlow raised inside comes back as HA shows it: an abort."""
    try:
        return run(coro)
    except AbortFlow as e:
        return {"type": "abort", "reason": e.reason}


def _manual(token=""):
    return {"host": HOST, "token": token, "label": "Dog Door", "device_id": "wayzn-brain"}


def _paths(hass):
    return [(c[0], c[1]) for c in hass.session.calls]


# --- adding by address -------------------------------------------------------------------------------

def test_empty_token_claims_the_door_and_stores_its_token(hass, run):
    flow = _flow(hass, {"/api/claim": [CLAIM_OK], "/api/status": [_status()]})
    res = step(run, flow.async_step_local(_manual()))
    assert res["type"] == "create_entry" and res["data"]["token"] == TOKEN
    assert res["data"]["mode"] == "local" and res["data"]["host"] == HOST
    assert _paths(hass) == [("POST", "/api/claim"), ("GET", "/api/status")]
    assert "Authorization" not in hass.session.calls[0][2]  # the claim carries no token
    assert hass.session.calls[1][2]["Authorization"] == f"Bearer {TOKEN}"


def test_claimed_door_asks_for_the_button_then_the_retry_works(hass, run):
    flow = _flow(hass, {"/api/claim": [CLAIMED, CLAIM_OK], "/api/status": [_status()]})
    res = step(run, flow.async_step_local(_manual()))
    assert res["type"] == "form" and res["errors"] == {"base": "claim_refused"}
    # the owner holds the setup button 5 s and submits again
    res = step(run, flow.async_step_local(_manual()))
    assert res["type"] == "create_entry" and res["data"]["token"] == TOKEN


@pytest.mark.parametrize("old", [OLD_FIRMWARE, (401, {"ok": False, "reason": "unauthorized"})])
def test_old_firmware_needs_the_token_typed_and_that_still_works(hass, run, old):
    flow = _flow(hass, {"/api/claim": [old], "/api/status": [_status()]})
    res = step(run, flow.async_step_local(_manual()))
    assert res["type"] == "form" and res["errors"] == {"base": "claim_unsupported"}
    res = step(run, flow.async_step_local(_manual("typed-token")))
    assert res["type"] == "create_entry" and res["data"]["token"] == "typed-token"
    assert _paths(hass)[-1] == ("GET", "/api/status")


def test_typed_token_is_never_replaced_by_a_claim(hass, run):
    flow = _flow(hass, {"/api/status": [(401, {"ok": False, "reason": "unauthorized"})]})
    res = step(run, flow.async_step_local(_manual("wrong")))
    assert res["errors"] == {"base": "invalid_token"} and _paths(hass) == [("GET", "/api/status")]


def test_no_claim_for_a_door_that_is_already_set_up(hass, run):
    # A claim replaces the door's token: never claim and then abort.
    flow = _flow(hass, {}, entries=[_local_entry()])
    res = step(run, flow.async_step_local(_manual()))
    assert res == {"type": "abort", "reason": "already_configured"} and hass.session.calls == []


def test_unreachable_door(hass, run):
    import aiohttp
    flow = _flow(hass, {"/api/claim": [aiohttp.ClientConnectionError("down")]})
    res = step(run, flow.async_step_local(_manual()))
    assert res["errors"] == {"base": "cannot_connect"}


# --- found on the network ---------------------------------------------------------------------------

def _found(claimed="0", host=HOST, hostname="wayzn-esp.local."):
    return types.SimpleNamespace(
        host=host, hostname=hostname, port=80, type="_wayzn._tcp.local.",
        name="wayzn-esp._wayzn._tcp.local.", properties={"model": "addon", "claimed": claimed},
    )


def test_new_door_is_found_confirmed_and_claimed(hass, run):
    flow = _flow(hass, {"/api/claim": [CLAIM_OK], "/api/status": [_status()]})
    res = step(run, flow.async_step_zeroconf(_found()))
    assert res["type"] == "form" and res["step_id"] == "zeroconf_confirm"
    assert flow.context["title_placeholders"] == {"name": "wayzn-esp"} and hass.session.calls == []
    res = step(run, flow.async_step_zeroconf_confirm({"label": "Dog Door"}))
    assert res["type"] == "create_entry" and res["unique_id"] == "wayzn-esp"
    assert res["data"] == {"mode": "local", "host": HOST, "token": TOKEN, "device_id": "wayzn-esp",
                           "label": "Dog Door", "secure": False}


def test_found_door_that_is_claimed_asks_for_the_button(hass, run):
    flow = _flow(hass, {"/api/claim": [CLAIMED, CLAIM_OK], "/api/status": [_status()]})
    res = step(run, flow.async_step_zeroconf(_found(claimed="1")))
    assert res["step_id"] == "zeroconf_claimed"
    res = step(run, flow.async_step_zeroconf_claimed({"label": "Dog Door", "token": ""}))
    assert res["type"] == "form" and res["errors"] == {"base": "claim_refused"}
    res = step(run, flow.async_step_zeroconf_claimed({"label": "Dog Door", "token": ""}))
    assert res["type"] == "create_entry" and res["data"]["token"] == TOKEN


def test_found_door_already_added_by_hand_updates_its_address(hass, run):
    # Added by hand under the device id typed then, at an address the door has since left.
    entry = _local_entry(host="192.0.2.99")
    entry.unique_id = "wayzn-esp"
    flow = _flow(hass, {}, entries=[entry])
    res = step(run, flow.async_step_zeroconf(_found()))
    assert res == {"type": "abort", "reason": "already_configured"}
    assert entry.data["host"] == HOST and entry.data["token"] == "old"
    run(hass.run_tasks())
    assert hass.config_entries.reloaded == ["e1"] and hass.session.calls == []


def test_found_door_added_by_hand_by_name_is_not_duplicated(hass, run):
    entry = _local_entry(host="wayzn-esp.local")  # unique id "wayzn-brain", the old default
    flow = _flow(hass, {}, entries=[entry])
    res = step(run, flow.async_step_zeroconf(_found()))
    assert res == {"type": "abort", "reason": "already_configured"}
    assert entry.data["host"] == "wayzn-esp.local" and not hass.tasks  # a name the user typed is kept


def test_found_door_by_its_address_is_not_duplicated(hass, run):
    entry = _local_entry()  # host is the discovered IP
    flow = _flow(hass, {}, entries=[entry])
    assert step(run, flow.async_step_zeroconf(_found()))["reason"] == "already_configured"


def test_found_door_added_by_a_dns_name_for_its_address_is_not_duplicated(hass, run, monkeypatch):
    # added by hand as a name of the home network, which the door doesn't announce: it resolves to the door's address
    monkeypatch.setattr(cf, "_resolve", lambda h: {HOST} if h == "door.example.test" else set())
    entry = _local_entry(host="door.example.test")
    flow = _flow(hass, {}, entries=[entry])
    assert step(run, flow.async_step_zeroconf(_found(hostname="wayzn-control.local.")))["reason"] == "already_configured"
    assert entry.data["host"] == "door.example.test" and hass.session.calls == []


def test_found_door_is_new_when_the_stored_name_resolves_elsewhere(hass, run, monkeypatch):
    monkeypatch.setattr(cf, "_resolve", lambda h: {"192.0.2.99"})
    flow = _flow(hass, {}, entries=[_local_entry(host="other.example.test")])
    res = step(run, flow.async_step_zeroconf(_found(hostname="wayzn-control.local.")))
    assert res["type"] == "form"


def test_resolve_strips_ports_and_brackets():
    assert cf._resolve("127.0.0.1:80") == {"127.0.0.1"} and cf._resolve("[::1]:80") == {"::1"}
    assert cf._resolve("no-such-host.invalid") == set()


# --- reauth: the door stops accepting our token ---------------------------------------------------

def test_not_claimed_after_a_factory_reset_starts_a_reauth_that_claims_again(hass, run):
    entry = _local_entry()
    hass.session = FakeSession({"/api/status": [(401, {"ok": False, "reason": "not claimed"})]})
    c = lc.LocalBrainCoordinator(hass, entry)
    run(c.async_refresh())
    # Never a remembered state: unavailable, flagged unknown, and HA asked to reauth.
    assert not c.last_update_success and c.stale and entry.reauths == 1
    assert "not claimed" in c.diagnostics["stale_reason"]

    flow = _flow(hass, {"/api/claim": [CLAIM_OK], "/api/status": [_status()]}, entries=[entry])
    flow.context = {"entry_id": "e1", "source": "reauth"}
    res = step(run, flow.async_step_reauth(entry.data))
    assert res["type"] == "form" and res["step_id"] == "reauth_local"
    res = step(run, flow.async_step_reauth_local({"token": ""}))
    assert res == {"type": "abort", "reason": "reauth_successful"}
    assert entry.data["token"] == TOKEN and hass.config_entries.reloaded == ["e1"]


def test_reauth_on_a_door_claimed_elsewhere_asks_for_the_button_or_a_typed_token(hass, run):
    entry = _local_entry()
    flow = _flow(hass, {"/api/claim": [CLAIMED], "/api/status": [_status()]}, entries=[entry])
    flow.context = {"entry_id": "e1", "source": "reauth"}
    step(run, flow.async_step_reauth(entry.data))
    res = step(run, flow.async_step_reauth_local({"token": ""}))
    assert res["errors"] == {"base": "claim_refused"} and entry.data["token"] == "old"
    res = step(run, flow.async_step_reauth_local({"token": "typed-token"}))
    assert res["reason"] == "reauth_successful" and entry.data["token"] == "typed-token"


def test_first_refresh_auth_failure_reaches_ha_for_local_entries(hass, run, monkeypatch):
    # async_setup_entry must let ConfigEntryAuthFailed through for a local door so HA starts the reauth.
    from homeassistant.exceptions import ConfigEntryAuthFailed
    import custom_components.wayzn as integ

    class Coord:
        def __init__(self, hass, entry):
            pass

        async def async_config_entry_first_refresh(self):
            raise ConfigEntryAuthFailed("not claimed")

    monkeypatch.setattr(lc, "LocalBrainCoordinator", Coord)
    hass.data = {}
    with pytest.raises(ConfigEntryAuthFailed):
        run(integ.async_setup_entry(hass, _local_entry()))


# --- options: show the door key (also the OTA password) --------------------------------------------

def _options(hass, entry, script=None):
    hass.session = FakeSession(script or {})
    hass.config_entries = FakeEntries([entry])
    flow = cf.WayznOptionsFlow()
    flow.hass = hass
    flow.config_entry = entry
    return flow


def test_a_changed_entry_reloads_through_home_assistant(hass, run, monkeypatch):
    # By hand (unload + set up) it ran into the reload the reauth asks for, and the entry ended "Failed to unload".
    import custom_components.wayzn as integration

    async def by_hand(*_):
        raise AssertionError("reloaded by hand")

    monkeypatch.setattr(integration, "async_unload_entry", by_hand)
    monkeypatch.setattr(integration, "async_setup_entry", by_hand)
    entry = _local_entry()
    hass.config_entries = FakeEntries([entry])
    run(integration.async_reload_entry(hass, entry))
    assert hass.config_entries.reloaded == [entry.entry_id]


def test_options_only_for_local_doors():
    assert cf.WayznConfigFlow.async_supports_options_flow(_local_entry())
    assert not cf.WayznConfigFlow.async_supports_options_flow(FakeEntry({"email": "x"}))


def test_options_show_the_door_key(hass, run, caplog):
    entry = _local_entry(token=TOKEN)
    flow = _options(hass, entry)
    res = run(flow.async_step_init())
    assert res["type"] == "menu" and res["menu_options"] == ["show_key", "new_key", "set_key", "matter"]
    res = run(flow.async_step_show_key())
    assert res["description_placeholders"]["key"] == TOKEN and TOKEN not in caplog.text
    res = run(flow.async_step_show_key({}))
    assert res["type"] == "create_entry" and entry.data["token"] == TOKEN and hass.session.calls == []


def test_options_set_a_new_key_only_if_the_door_takes_it(hass, run, caplog):
    entry = _local_entry()
    flow = _options(hass, entry, {"/api/status": [(401, {"ok": False, "reason": "unauthorized"}), _status()]})
    res = run(flow.async_step_set_key({"token": "wrong"}))
    assert res["errors"] == {"base": "invalid_token"} and entry.data["token"] == "old"
    res = run(flow.async_step_set_key({"token": TOKEN}))
    assert res["type"] == "create_entry" and entry.data["token"] == TOKEN
    assert hass.session.calls[-1][2]["Authorization"] == f"Bearer {TOKEN}" and TOKEN not in caplog.text


MATTER = (200, {"ok": True, "qr": "MT:EXAMPLE", "manual": "12345678901", "window_open": False, "fabrics": 1})


def test_options_show_the_matter_code(hass, run):
    entry = _local_entry(token=TOKEN)
    flow = _options(hass, entry)
    hass.session = FakeSession({"/api/matter": [MATTER]})
    res = run(flow.async_step_matter())
    ph = res["description_placeholders"]
    assert res["type"] == "form" and ph["manual"] == "1234-567-8901" and ph["window"] == "closed" and ph["fabrics"] == "1"
    qr = [v for k, v in res["data_schema"].schema.items() if str(k) == "qr_code"]
    assert qr and qr[0].config["data"] == "MT:EXAMPLE"  # drawn as a QR code by Home Assistant
    assert hass.session.calls[-1][2] == {"Authorization": "Bearer " + TOKEN}  # behind the door key


def test_options_open_matter_pairing(hass, run):
    entry = _local_entry(token=TOKEN)
    flow = _options(hass, entry)
    opened = (200, dict(MATTER[1], window_open=True))
    hass.session = FakeSession({"/api/matter/open": [(200, {"ok": True})], "/api/matter": [opened]})
    res = run(flow.async_step_matter({"open_pairing": True}))
    assert res["type"] == "form" and res["description_placeholders"]["window"] == "open" and not res["errors"]
    assert ("POST", "/api/matter/open") in _paths(hass)
    hass.session = FakeSession({})
    assert run(flow.async_step_matter({"open_pairing": False}))["type"] == "create_entry"


def test_options_forget_the_matter_pairings(hass, run, monkeypatch):
    monkeypatch.setattr(cf, "MATTER_FORGET_WAIT", 0)
    monkeypatch.setattr(cf, "MATTER_FORGET_TRIES", 2)
    flow = _options(hass, _local_entry(token=TOKEN))
    done = (200, dict(MATTER[1], window_open=True, fabrics=0))
    hass.session = FakeSession({"/api/matter/forget": [(200, {"ok": True})], "/api/matter": [MATTER, done, done]})
    res = run(flow.async_step_matter({"forget_pairings": True, "open_pairing": True}))
    assert res["description_placeholders"]["fabrics"] == "0" and not res["errors"]
    assert ("POST", "/api/matter/forget") in _paths(hass) and ("POST", "/api/matter/open") not in _paths(hass)
    # Never says they are gone while the door doesn't.
    hass.session = FakeSession({"/api/matter/forget": [(200, {"ok": True})], "/api/matter": [MATTER] * 3})
    assert run(flow.async_step_matter({"forget_pairings": True}))["errors"] == {"base": "matter_not_forgotten"}
    hass.session = FakeSession({"/api/matter/forget": [(404, {"ok": False})], "/api/matter": [MATTER]})
    assert run(flow.async_step_matter({"forget_pairings": True}))["errors"] == {"base": "matter_no_forget"}


def test_options_matter_on_a_door_without_it(hass, run):
    flow = _options(hass, _local_entry(token=TOKEN))
    hass.session = FakeSession({"/api/matter": [(404, {"ok": False, "reason": "not found"})]})
    assert run(flow.async_step_matter())["reason"] == "no_matter"
    hass.session = FakeSession({"/api/matter": [(503, {"ok": False, "reason": "not yet"})]})
    assert run(flow.async_step_matter())["errors"] == {"base": "matter_not_ready"}
