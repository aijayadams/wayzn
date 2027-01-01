# The command line, for Wayzn's cloud

`wayzn.py` controls a door that still uses Wayzn's cloud, from a terminal. **It stops working when Wayzn shuts down in March 2027.** For a
door with our firmware, use [`tools/door.py`](https://github.com/aijayadams/wayzn-afterlife/blob/main/docs/DEBUGGING.md) in the main project.

## Install

Needs Python 3.7 or later. `zbarimg` is optional: it reads QR codes from pictures (Debian/Ubuntu: `apt install zbar-tools`).

```bash
pip install -r requirements.txt
```

## Set it up

1. **Create config file:**
   ```bash
   cp wayzn_config.json.sample wayzn_config.json
   ```

2. **Edit `wayzn_config.json` with your details:**
   ```json
   {
     "firebase": {
       "email": "you@example.com",
       "password": "your-wayzn-password",
       "api_key": "AIza......"
     },
     "device_registry": {}
   }
   ```

   Where:
   - **email/password**: Wayzn account credentials
   - **api_key**: Wayzn's Firebase API key, from the Wayzn app's own `GoogleService-Info.plist`
   - **device_registry**: Auto-populated when you import devices (see below)

## Use it

### Sign in
```bash
python wayzn.py login
```

Shows your Firebase auth token and user ID. The token is cached for future commands.

### Register a door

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

### List doors
```bash
python wayzn.py devices
```

Shows all registered devices with IDs and labels.

### Check its state
```bash
python wayzn.py status
```

Shows current device status (open, closed, opening, closing).

Use `--verbose` for the full Firebase response:
```bash
python wayzn.py status --verbose
```

### Open and close

**Open:**
```bash
python wayzn.py control open
```

**Close:**
```bash
python wayzn.py control close
```

If you have multiple devices, specify one:
```bash
python wayzn.py control open --device-id 4000000012345abcd
```

### Read the schedule
```bash
python wayzn.py schedule          # human-readable
python wayzn.py schedule --json   # structured
```

Shows, per day (Sun–Sat), the windows during which the door operates via
motion detection and connected devices. Outside every window it does not
auto-open. Read-only. Format details: [PROTOCOL.md](PROTOCOL.md#schedule).

### Change settings
```bash
python wayzn.py settings dog-size small    # small | medium | large
python wayzn.py settings detection-cell 2 4 on   # row 1-5 (top down), col 1-4 (from the door)
```

Each setter sends a signed command to the door, then polls the device state
until the field reads back as written; it exits non-zero if it doesn't within
30s, and stops without retrying if the agent reports a bad key (a bad key can
cost one of the door's 20 key slots). Only allowlisted setters exist; see
[PROTOCOL.md](PROTOCOL.md#commands) for which commands are verified.

## More

### Look at the raw data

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

### Sign in again

```bash
python wayzn.py --force-login login
```

### Use another config file

```bash
python wayzn.py --config /path/to/custom_config.json devices
```

## How it works

### Sending a command

1. **Parse QR Code** → Extract device ID, encryption key, etc.
2. **Authenticate** → Get Firebase ID token (cached for reuse)
3. **Fetch Agent URL** → Query nonce database for device's Electric Imp agent URL
4. **Resolve Context** → Load device properties and current nonce from Firebase
5. **Sign Command** → Compute HMAC-SHA256 signature of command with nonce
6. **Send Request** → POST to agent URL with signed headers
7. **Get Response** → Device executes command and returns status

### Authentication

- Uses Firebase Identity Toolkit (email/password)
- Tokens cached locally with expiry tracking
- Auto-refreshes when expired

## Troubleshooting

### "No ID token or credentials found"
- Check `wayzn_config.json` exists and has `firebase.email`/`firebase.password`
- Try `--force-login` to clear cache and re-authenticate

### "No Firebase API key found in config"
- Add `api_key` to the `firebase` section of `wayzn_config.json`
- It is in the Wayzn app's own `GoogleService-Info.plist`

### "No agenturl found in nonce DB"
- Device may not be properly registered with Wayzn backend
- Try importing the QR code again

### "HTTP 401" on control commands
- Token may have expired or be invalid
- Try `--force-login` to refresh authentication
