"""Constants for Wayzn integration."""

DOMAIN = "wayzn"

# Config entry keys
CONF_EMAIL = "email"
CONF_PASSWORD = "password"
CONF_API_KEY = "api_key"
CONF_QR_CODE = "qr_code"
CONF_DEVICE_ID = "device_id"
CONF_DEVICE_LABEL = "label"
CONF_WKEY = "wkey"
CONF_KNUM = "knum"
CONF_AGENTURL = "agenturl"

# Local mode (wayzn-brain firmware on the door; API: aijayadams/wayzn-afterlife docs/API.md)
CONF_MODE = "mode"
MODE_CLOUD = "cloud"
MODE_LOCAL = "local"
CONF_HOST = "host"
CONF_TOKEN = "token"
CONF_SECURE = "secure"  # the door has spoken encrypted: never in plain again
DEFAULT_LOCAL_HOST = "wayzn-esp.local"
DEFAULT_LOCAL_LABEL = "Dog Door"  # the device name; the cover is named after it (cover.dog_door)

# Defaults
DEFAULT_POLL_INTERVAL = 30  # seconds
DEFAULT_TIMEOUT = 20  # seconds

# Platforms
PLATFORMS = ["cover", "sensor", "binary_sensor", "image", "switch"]
LOCAL_PLATFORMS = ["cover", "switch", "number", "sensor", "binary_sensor", "button"]  # the door, its switches and its tunable settings

# Error messages
ERROR_AUTH_FAILED = "auth_failed"
ERROR_INVALID_QR = "invalid_qr"
ERROR_DEVICE_NOT_FOUND = "device_not_found"
ERROR_CANNOT_CONNECT = "cannot_connect"
# Local mode: the door's claim (POST /api/claim gives Home Assistant the door's token)
ERROR_INVALID_TOKEN = "invalid_token"
ERROR_CLAIM_REFUSED = "claim_refused"  # already claimed: hold the door's setup button 5 s, then retry
ERROR_CLAIM_UNSUPPORTED = "claim_unsupported"  # older firmware: the token has to be typed in
