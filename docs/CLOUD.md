# Cloud mode: a door as Wayzn made it

For a door that still uses Wayzn's cloud. **It stops working when Wayzn shuts down in March 2027,** like Wayzn's own app. A door with the
ESP32 Add-on or the Board swap uses [local mode](../README.md#add-your-door) instead.

## Add the door

[Install the integration](../README.md#install), then go to **Settings → Devices & services → Add integration → Wayzn** and choose **Wayzn
cloud (retired)**. You need:

- **Email and password:** your Wayzn account.
- **Firebase API key:** Firebase is the Google service behind Wayzn's app. The key is in the app's own `GoogleService-Info.plist`.
- **QR code:** the text in the QR code on your device (`QR-Code:base64key:knum:device_id:label`). `zbarimg photo.png` reads it from a photo.

## What you get

All entities belong to the door's device. Settings sensors refresh on every
coordinator poll (at most every 120s); door state also updates in real time
over SSE. Like the cover, every entity goes **unavailable** when the cloud
data is stale, and a field the door didn't report shows **unknown**, never a
default.

| Entity | Type | Shows |
|---|---|---|
| Dog Door | cover | Door state; open/close |
| Schedule today | sensor | Today's windows, e.g. `00:00–05:30, 07:30–20:51`; attributes hold every day, `enabled`, `timezone` |
| In schedule window | binary_sensor | On while the clock is inside one of today's windows (re-evaluated each minute; independent of "Schedule enabled") |
| Schedule enabled | binary_sensor | `ScheduleEnabled` |
| Dog size | sensor | small / medium / large |
| Motion sensitivity | sensor | % as the app's slider shows it; attribute `detection_threshold` (raw) |
| Motion detection area | image | The 4×5 detection grid as the app draws it, door on the left: green = enabled, light grey = disabled, orange / dark grey = motion right now (live) |
| Detection cell row R col C | switch ×20 (config) | Enable/disable each cell; see below |
| Open distance | sensor | Inches; attributes `max_open_distance_in`, `open_to_counts` |
| Hold open time | sensor | e.g. `15 s`, `2 min`, `Remain open`; attribute `seconds` |
| Auto-open on motion / pet tag (home / away) | binary_sensor ×4 | The app's open-mode settings |
| Away mode, Obstruction detection, Physical button | binary_sensor | The matching settings |
| Firmware (Imp / motor controller / pet tag receiver), Pet tag receiver, Location automation | diagnostic | Versions and receiver connectivity |

Detection cells are the only setting HA can change so far. Each cell switch
reads the door's current value, sends the app's `updateMask` command, and
waits for the door to report the change (up to 30s). If it doesn't, the
action fails and a persistent notification says so. Other settings: use the
[command line](CLI.md).

Live motion: the door streams the detection grid whenever its sensor sees
motion, so the image updates in real time (no polling). These updates never
delay the regular poll that the staleness checks rely on.

A dashboard card that mirrors the app (live image on top, tap-to-toggle grid
below) is in [dashboard-motion-detection.yaml](dashboard-motion-detection.yaml).

## Staleness and self-healing

The door rewrites its Firebase `TimeStamp` about every 10s, even when idle.
If a poll succeeds but that `TimeStamp` is more than 5 minutes old, the door
has stopped reporting to the cloud ("WAYZN STALE" in the log). The cover then
**stays available with state unknown**, so Home Assistant can still send
open/close (HA skips service calls to unavailable entities). The cover goes
**unavailable** only when our own link fails (sign-in or poll errors). Settings
entities go unavailable in both cases. While stale the integration:

- keeps polling;
- forces a Firebase re-sign-in and restarts the stream at once, then after 5,
  10, 20, 40 and every 60 minutes ("WAYZN STALE RECOVERY attempt #n");
- logs "WAYZN STILL STALE" every 10 minutes with the TimeStamp age, the
  stream state and the attempt count.

It recovers on the first poll with a fresh `TimeStamp`.

Despite the log wording ("the door has not reported"), `TimeStamp` measures
the Wayzn **cloud agent**, not the door: during a 3-minute unplug on 2026-10-25
it stayed fresh. See [PROTOCOL.md](PROTOCOL.md#liveness-and-the-2026-10-24-freeze)
for the 2026-10-24 freeze, both repro attempts, and the open question of how to
tell when the door itself is offline. Manual workaround for a freeze: **open
the Wayzn app** (that ended the 2026-10-24 freeze).

A dead or silent stream doesn't make data stale on its own, because the
10s poll keeps it fresh. The watchdog restarts the stream immediately three
times, then backs off (60/120/240/300s).
Firebase sign-ins are paced: after a success, at most one per 5 minutes until
the token expires; after failures, 30/60/120/240/300s apart. Only rejected
credentials trigger HA's re-authentication flow.
