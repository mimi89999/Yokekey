# config.py - Device identity and capabilities.

# USB descriptors
# VID 0x1209 / PID 0x0001 from https://pid.codes (open-source test range).
USB_VID          = 0x1209
USB_PID          = 0x0001
USB_MANUFACTURER = "Yokekey"
USB_PRODUCT      = "Yokekey FIDO2"

# Boot options
KEEP_REPL = False

# Firmware version (reported in CTAPHID_INIT)
FW_MAJOR = 0
FW_MINOR = 1
FW_BUILD = 0

# AAGUID: 16-byte authenticator model identifier
AAGUID = bytes.fromhex("37715f2a560848e798ce53942a238c4c")

# Authenticator capabilities
# Supported extensions, e.g. ["hmac-secret", "credProtect"]
CTAP_EXTENSIONS = []

MAX_MSG_SIZE = 1200           # max incoming CBOR message (bytes)
MAX_CREDENTIAL_COUNT  = 8     # max allowList / excludeList entries
MAX_CREDENTIAL_ID_LEN = 128

# CTAP2 option flags for authenticatorGetInfo.
OPTIONS = {
    "rk":   False,     # discoverable / resident credentials
    "plat": False,     # platform authenticator
    # "clientPin" is set dynamically by authenticatorGetInfo
}

ALGORITHMS = [
    {"alg": -7, "type": "public-key"},   # ES256 (P-256)
]

TRANSPORTS = ["usb"]

# User presence (physical button)
# GPIO pin number connected to the UP button.  The button should short the
# pin to GND; an internal pull-up is enabled.
UP_BUTTON_PIN  = 27           # GPIO27 / D1 on XIAO-style RP2350 boards
UP_TIMEOUT_MS  = 30000        # 30 s timeout waiting for button press
