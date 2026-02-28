# manifest.py - Freeze MP FIDO2 application into the firmware image.
#
# Usage (from the MicroPython port build directory):
#
#   make FROZEN_MANIFEST=/absolute/path/to/yokekey/manifest.py \
#        USER_C_MODULES=/absolute/path/to/yokekey/cmod/micropython.cmake \
#        BOARD=... all
#
# This pulls in the port's default manifest first, then freezes all
# the Python files needed by the authenticator.  The result is a
# single firmware image - no mpremote file copying required.

# Include the port's standard manifest (built-in modules, stdlib, etc.)
include("$(PORT_DIR)/boards/manifest.py")

# Freeze the usb-device package from micropython-lib (provides
# usb.device.core used by usb_fido.py / boot.py).
require("usb-device")

# Freeze the authenticator application.
# "." is relative to the directory containing this manifest file.
freeze(".", (
    "authenticator.py",
    "boot.py",
    "cbor.py",
    "client_pin.py",
    "config.py",
    "credentials.py",
    "ctap_defs.py",
    "ctap_hid.py",
    "ec_p256.py",
    "get_assertion.py",
    "get_info.py",
    "crypto_utils.py",
    "main.py",
    "make_credential.py",
    "pairing.py",
    "pin_protocol.py",
    "pin_store.py",
    "reset.py",
    "selection.py",
    "usb_fido.py",
    "user_presence.py",
))
