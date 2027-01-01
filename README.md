# Wayzn Client 🚪🐕

A Python CLI and Home Assistant integration for controlling Wayzn smart petdoors via Firebase and Electric Imp.

> **Wayzn is shutting down its service in March 2027.** When it does, the
> cloud mode of this integration (and the Wayzn app) will stop working. The
> Home Assistant integration also has a **local mode** for doors running a
> replacement controller; see [Local mode](#local-mode-wayzn-brain).

### Keeping the hardware alive: wayzn-afterlife

[aijayadams/wayzn-afterlife](https://github.com/aijayadams/wayzn-afterlife)
is the place to discuss keeping Wayzn doors working after the shutdown: the
hardware reverse engineering, the replacement ESP32 brain (the wayzn-brain
firmware), and its HTTP API ([docs/API.md](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/API.md)).
If you own a Wayzn door, please open an issue there.

## Overview

### Python CLI
- 🔐 Authenticate with Firebase
- 📱 Register devices from QR codes
- 🔍 Check device status
- 🔓 Open/close your petdoor remotely
- 🗓️ Read the door's schedule
- ⚙️ Change settings (dog size so far), verified by read-back
- 🔬 Debug Firebase RTDB directly

### Home Assistant Integration
- 🏠 Integrate Wayzn devices as cover entities in Home Assistant
- 🔐 Config flow for easy setup
- 📊 Real-time status updates
- 🎛️ Open/close controls from Home Assistant UI
- 🗓️ Schedule and door settings as read-only sensors (see below)
- 🔌 Support for multiple devices
- 📡 Local mode: control a door running the wayzn-brain firmware over the LAN, no cloud

## Installation

### Python CLI

#### Requirements
- Python 3.7+
- Dependencies: `click`, `requests`

```bash
pip install -r requirements.txt
```

#### Optional Tools
- `zbarimg` - For scanning QR codes from images (Debian/Ubuntu: `apt install zbar-tools`)

### Home Assistant Integration

#### Installation

Needs Home Assistant 2024.11 or later.

With [HACS](https://hacs.xyz): **HACS → ⋮ → Custom repositories**, add `https://github.com/aijayadams/wayzn` as an
**Integration**, then search for **Wayzn**, **Download**, and restart Home Assistant.

By hand:

1. Copy the `custom_components/wayzn/` directory to your Home Assistant `config/custom_components/` directory
2. Restart Home Assistant
3. Go to Settings → Integrations → Add Integration
4. Search for "Wayzn"
5. Choose **Local (wayzn-brain on the door)** or **Wayzn cloud**, then follow the config flow

#### Local mode (wayzn-brain)

Local mode talks to a door whose Electric Imp module has been replaced by an
ESP32 controller running the wayzn-brain firmware from
[wayzn-afterlife](https://github.com/aijayadams/wayzn-afterlife). The
integration uses the controller's HTTP API on your LAN instead of the Wayzn
cloud, so it keeps working after the shutdown.

It also works with that project's own replacement control board. The integration recognises which of the two
the door has from what the door reports, and shows what only the control board can do when it is there.

Setup: first put the firmware on the door and join it to your Wi-Fi, as the
[pairing and setup guide](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/PAIRING.md)
explains. Then:

- **Found automatically**: a door with current firmware announces itself on your network, so Home
  Assistant shows it under Settings → Devices & services → **Discovered**. Press **Add** and submit. A new
  (or factory-reset) door gives Home Assistant its key at once. If the door is already set up, hold the
  door's setup button for 5 seconds first (ESP32 Add-on: the BOOT button on the ESP32 board, inside the
  case; press it only while the door is running), then submit within 2 minutes.
- **By address**: Settings → Devices & services → Add Integration → **Wayzn** →
  **Local (wayzn-brain on the door)**, enter the door's **Host or IP**, and leave **API token** empty.
  The door hands over its key the same way (hold the setup button first if it is already set up).
- **Older firmware** can't hand over its key: type the door's API token (the `api_token` from its
  `secrets.ini`) in the **API token** box, as before.

Either way, the flow checks the door answers `/api/status` with that key before creating the entry.

**The door key.** The key Home Assistant got from the door is the door's API token, and also the
password for its over-the-air firmware updates. To see it: Settings → Devices & services → Wayzn →
**Configure** → **Show the door key**. The same menu has **Change the door key**, to type in a new one, and
**Replace the door key with a new one**, which has the door make another; the old one then stops working everywhere.
Keep the key private: anyone who has it can open the door.

**Encryption.** With door firmware newer than 2026.12.23 everything between Home Assistant and the door is encrypted (with
[Noise](https://noiseprotocol.org)), and once a door has been, Home Assistant never talks to it unencrypted again.
The **Connection** sensor on the door's page shows it. A door that was set up with older firmware still accepts its
old key unencrypted from others: choose **Replace the door key with a new one** once, and it takes only encrypted
requests from then on.

**Matter (Board swap).** The same menu has **Show the Matter pairing code**: the door's own 11-digit code, made by
its Thread radio (no longer Matter's public test code), whether pairing is open, and how many controllers it is
paired with. Tick **Open pairing for 15 minutes** and submit to let another Matter controller (Apple Home, Google
Home) add the door. If pairing gets stuck, tick **Forget every Matter pairing** instead: every Matter app then has to add
the door again (door firmware 2026.12.28.1 or later). An ESP32 Add-on has no Matter radio, so this says so.

**Sensor view.** With firmware that reports it, a dashboard card shows live what the door's thermal sensor sees, in 16 cells.
Edit a dashboard → **Add card** → **Wayzn sensor view**. An administrator can press a cell to mute it: heat there no longer opens
the door or keeps it open. Mute only cells no dog uses: the door doesn't see a dog there, and only the motor's force limit would
stop it closing on one. The card warns about cells that noticed a dog
([more](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/DETECTION.md#muted-cells)). With more than one door, add
`entry_id:` to the card's YAML. The grid is drawn as seen from inside, facing the door; if the DOOR bar is on the wrong side,
add `door_side: right`. If the door itself fills half of the view, press **Put all 16 cells on the other half**: the cells get
finer, and the half with the door is ignored. If the card isn't in the list after an update, reload the browser page.

**If the door stops accepting the key** (after a factory reset, or when something else claimed the door),
its entities go unavailable rather than show an old state, and Home Assistant asks you to reconnect it
(a repair under Settings). Submit with the token empty, after holding the door's setup button for 5
seconds if the door wasn't reset, or type the door's key.

| Entity | Type | Shows |
|---|---|---|
| Dog Door | cover | Door state (open / closed / opening / closing / unknown); open/close |
| Auto open | switch | The door's own thermal-sensor auto-open (it opens when it sees a dog and closes after). The setting lives on the door; turn it on/off from HA automations to schedule it. Off stops automatic opening and closing; HA open/close still work |
| Auto close | switch (config) | After a sensor-triggered open, close once the doorway has been clear for the hold time (only while Auto open is on) |
| Obstruction detection | switch (config) | The thermal sensor blocks and reverses closing when the doorway isn't clear. Off leaves only the door motor's current limit |
| Find its place after a power cut | switch (config) | Control board only. On (as it comes): when the power is back, the door opens all the way by itself to find its position, and closes again only if Auto open and Auto close are both on, or when told to. Off: it stays still, its state unknown, until you open or close it, somebody presses its button, or a dog wants out while Auto open is on. Even a close opens it all the way first |
| Only move with the arm sensor working | switch (config) | Control board only, off as it comes. If the sensor that tells whether the arm is up fails, only the button on the door moves it. Home Assistant can't then, **not even to let a dog in**; you get a notification |
| Hold open time | number (config), 3-600 s | How long the doorway must be clear before an auto-close |
| Open position | number (config), 2.7-16.8 in | How far the door opens, in inches. With the control board, up to the door's full travel |
| Presence threshold | number (config), 0.3-10 | Thermal score that means "a dog wants out" (lower = more sensitive) |
| Presence | binary sensor (motion) | The door's thermal sensor sees a dog that wants out (what triggers auto open) |
| Obstruction | binary sensor (occupancy) | The doorway isn't clear: the door won't close, and a closing door reverses |
| Fault | binary sensor (problem) | On while the door has a latched fault (`reason` attribute); it then holds itself open and refuses closes. Unknown when the door isn't reporting |
| Connection | sensor (diagnostic) | "Encrypted (Noise)" or "Not encrypted": how Home Assistant talks to the door. Unknown until the door has answered |
| Arm engaged | binary sensor | Control board only. Off from when the arm is swung up off the panel until it is back down and the door's button is pressed: the door is then moved by hand, its state is unknown, and it refuses commands and ignores dogs |
| Clear fault | button | Clears a fault the door latched (it holds itself open until then) |
| Recalibrate | button (config) | The door runs its calibration (auto_zero) now: ~90 s, the door moves. Refused unless the door is still, the doorway clear and no fault latched |
| Relearn doorway background | button (config) | The Grid-EYE takes the next 2 s as the empty doorway (press with the doorway clear). The door also does this by itself when the whole view has drifted warm while reading occupied |
| Expected travel | number (config), in | The door's full travel. A calibration that measures more than 2 % off is rejected and retried (3 failures: fault); also the travel the door uses when it zeroes itself as closed after its motor controller restarts at the closed end mid-calibration. 0 = none. Set it from the Travel sensor after a good calibration |
| Calibration stall allowance | number (config), in | When a power-up calibration ends by stalling at the closed end (the door is jammed into the frame there), the door is zeroed this far further closed, so later closes don't overcurrent-reverse at the very end. 0.039 in on our door |
| Travel | sensor, in | Full travel as the door's motor controller last measured it |
| Occupied threshold | number (config), 0.2-5 | The safety level that blocks and reverses closing; must not exceed the presence threshold |

The integration polls the controller every second. If the controller is unreachable or its status is
old, the state is **unknown**, never a guess, and the cover stays available so
open/close can still be sent. Opens are retried on network errors; a command
the door doesn't carry out, an unreachable controller, a fault the door latched
(including oscillation), a door that has lost its position or a thermal sensor
that isn't reading raises a persistent notification. The cloud-only
entities below (schedule, settings, detection grid) don't exist in local mode.

#### Cloud mode configuration
The integration uses a config flow UI - no manual config file needed!
For **Wayzn cloud** you'll need:
- **Email**: Your Wayzn account email
- **Password**: Your Wayzn account password
- **Firebase API Key**: Get from Wayzn's Firebase console
- **QR Code**: Scan the QR code from your device (format: `QR-Code:base64key:knum:device_id:label`)

#### Entities (cloud mode)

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
| Detection cell row R col C | switch ×20 (configuration) | Enable/disable each cell; see below |
| Open distance | sensor | Inches; attributes `max_open_distance_in`, `open_to_counts` |
| Hold open time | sensor | e.g. `15 s`, `2 min`, `Remain open`; attribute `seconds` |
| Auto-open on motion / pet tag (home / away) | binary_sensor ×4 | The app's open-mode settings |
| Away mode, Obstruction detection, Physical button | binary_sensor | The matching settings |
| Firmware (Imp / motor controller / pet tag receiver), Pet tag receiver, Location automation | diagnostic | Versions and receiver connectivity |

Detection cells are the only setting HA can change so far. Each cell switch
reads the door's current value, sends the app's `updateMask` command, and
waits for the door to report the change (up to 30s). If it doesn't, the
action fails and a persistent notification says so. Other settings: use the
CLI.

Live motion: the door streams the detection grid whenever its sensor sees
motion, so the image updates in real time (no polling). These updates never
delay the regular poll that the staleness checks rely on.

A dashboard card that mirrors the app (live image on top, tap-to-toggle grid
below) is in [docs/dashboard-motion-detection.yaml](docs/dashboard-motion-detection.yaml).

#### Staleness and self-healing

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
it stayed fresh. See [docs/PROTOCOL.md](docs/PROTOCOL.md#liveness-and-the-2026-10-24-freeze)
for the 2026-10-24 freeze, both repro attempts, and the open question of how to
tell when the door itself is offline. Manual workaround for a freeze: **open
the Wayzn app** (that ended the 2026-10-24 freeze).

A dead or silent stream doesn't make data stale on its own, because the
10s poll keeps it fresh. The watchdog restarts the stream immediately three
times, then backs off (60/120/240/300s).
Firebase sign-ins are paced: after a success, at most one per 5 minutes until
the token expires; after failures, 30/60/120/240/300s apart. Only rejected
credentials trigger HA's re-authentication flow.

Tests: `pip install -r requirements-dev.txt && python -m pytest tests`
(Home Assistant is stubbed; no HA install needed).

## Configuration

### Python CLI Setup

1. **Create config file:**
   ```bash
   cp wayzn_config.json.sample wayzn_config.json
   ```

2. **Edit `wayzn_config.json` with your details:**
   ```json
   {
     "firebase": {
       "email": "your-email@gmail.com",
       "password": "your-wayzn-password",
       "api_key": "AIza......"
     },
     "device_registry": {}
   }
   ```

   Where:
   - **email/password**: Wayzn account credentials
   - **api_key**: [Wayzn Firebase Project ID](https://firebase.google.com/docs/projects/api-keys), Wayzn ship this in `GoogleService-Info.plist`.
   - **device_registry**: Auto-populated when you import devices (see below)

## Quick Start

### Login
```bash
python wayzn.py login
```

Shows your Firebase auth token and user ID. The token is cached for future commands.

### Register a Device 📝

1. **Get the QR code from your device**

2. **Extract QR data from an image:**
   ```bash
   zbarimg your_qr_photo.png
   ```
   This outputs something like: `QR-Code:base64key:2:400000001234abcd:Dog Door`

3. **Import the device:**
   ```bash
   python wayzn.py import-qr --qr "QR-Code:base64key:2:400000001234abcd:Dog Door"
   ```

   This:
   - Parses the QR code
   - Authenticates with Firebase
   - Fetches the agent URL from the nonce database
   - Stores the device in your local registry

### List Devices 📋
```bash
python wayzn.py devices
```

Shows all registered devices with IDs and labels.

### Check Status 📊
```bash
python wayzn.py status
```

Shows current device status (open, closed, opening, closing).

Use `--verbose` for the full Firebase response:
```bash
python wayzn.py status --verbose
```

### Control Devices 🎛️

**Open the petdoor:**
```bash
python wayzn.py control open
```

**Close the petdoor:**
```bash
python wayzn.py control close
```

If you have multiple devices, specify one:
```bash
python wayzn.py control open --device-id 4000000012345abcd
```

### Read the Schedule 🗓️
```bash
python wayzn.py schedule          # human-readable
python wayzn.py schedule --json   # structured
```

Shows, per day (Sun–Sat), the windows during which the door operates via
motion detection and connected devices. Outside every window it does not
auto-open. Read-only. Format details: [docs/PROTOCOL.md](docs/PROTOCOL.md#schedule).

### Change Settings ⚙️
```bash
python wayzn.py settings dog-size small    # small | medium | large
python wayzn.py settings detection-cell 2 4 on   # row 1-5 (top down), col 1-4 (from the door)
```

Each setter sends a signed command to the door, then polls the device state
until the field reads back as written; it exits non-zero if it doesn't within
30s, and stops without retrying if the agent reports a bad key (a bad key can
cost one of the door's 20 key slots). Only allowlisted setters exist; see
[docs/PROTOCOL.md](docs/PROTOCOL.md#commands) for which commands are verified.

## Advanced Usage 🔧

### Debug Commands

Inspect Firebase RTDB directly:

```bash
# Shallow query (keys only)
python wayzn.py debug scan --login-local

# Get specific path
python wayzn.py debug get <token> app /devices

# Patch (update) data
python wayzn.py debug patch <token> app /path '{"key": "value"}'

# Capture all device-related data
python wayzn.py debug discover --login-local --outdir captures
```

### Force Re-authentication

Bypass cache and log in again:
```bash
python wayzn.py --force-login login
```

### Custom Config Path

Use a different config file:
```bash
python wayzn.py --config /path/to/custom_config.json devices
```

## Architecture 🏗️

- **custom_components/wayzn/**: The Home Assistant integration. Its
  `wayzn_client/` package is the shared library (`wayzn_core.py`) and CLI
  (`cli.py`), so the CLI and HA always run the same code.
- **wayzn.py**: Convenience entrypoint for the CLI
- **AGENTS.md**: Governing principles (state honesty, bias to open); read before changing the integration
- **docs/PROTOCOL.md**: What we know about the Wayzn cloud/device protocol
- **wayzn_config.json**: Static configuration (credentials, device registry)
- **.wayzn_auth_cache.json**: Auto-managed auth token cache (do not edit)

## How It Works

### Device Control Flow 🔄

1. **Parse QR Code** → Extract device ID, encryption key, etc.
2. **Authenticate** → Get Firebase ID token (cached for reuse)
3. **Fetch Agent URL** → Query nonce database for device's Electric Imp agent URL
4. **Resolve Context** → Load device properties and current nonce from Firebase
5. **Sign Command** → Compute HMAC-SHA256 signature of command with nonce
6. **Send Request** → POST to agent URL with signed headers
7. **Get Response** → Device executes command and returns status

### Authentication 🔐

- Uses Firebase Identity Toolkit (email/password)
- Tokens cached locally with expiry tracking
- Auto-refreshes when expired

## Troubleshooting

### "No ID token or credentials found"
- Check `wayzn_config.json` exists and has `firebase.email`/`firebase.password`
- Try `--force-login` to clear cache and re-authenticate

### "No Firebase API key found in config"
- Add `api_key` to the `firebase` section of `wayzn_config.json`
- Get it from Firebase Console → Project Settings → Web API Key

### "No agenturl found in nonce DB"
- Device may not be properly registered with Wayzn backend
- Try importing the QR code again

### "HTTP 401" on control commands
- Token may have expired or be invalid
- Try `--force-login` to refresh authentication

## Requirements

Create a `requirements.txt`:
```
click>=8.0.0
requests>=2.25.0
```

Or install directly:
```bash
pip install click requests
```

## Thank you

Built for smart home control for friends with paws. Use responsibly! 🏠

---

Made with ❤️ for petdoor enthusiasts 🐱🐶

## Licence

[MIT](LICENSE).
