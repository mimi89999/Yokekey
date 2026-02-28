# pin_store.py - Persistent PIN hash and retry counter on flash.
#
# Stores the LEFT(SHA-256(PIN), 16) hash and retries counter as a
# small binary file on the MicroPython filesystem.  The authenticator
# never sees the raw PIN - only the 16-byte hash.
#
# File layout ("/pin_state", 18 bytes):
#   version (1 B) || pin_hash (16 B) || retries (1 B)
#
# If the file does not exist the PIN has not been set.

import os

_PATH = "/pin_state"
_VERSION = 0x01
_PIN_HASH_LEN = 16
_MAX_RETRIES = 8          # CTAP2 spec default
_FILE_LEN = 1 + _PIN_HASH_LEN + 1   # 18 bytes


# Low-level read / write
def _read():
    """Return (pin_hash, retries) or None if no PIN is set."""
    try:
        with open(_PATH, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if len(data) != _FILE_LEN or data[0] != _VERSION:
        return None
    pin_hash = data[1 : 1 + _PIN_HASH_LEN]
    retries = data[1 + _PIN_HASH_LEN]
    return (bytes(pin_hash), retries)


def _write(pin_hash, retries):
    """Write pin state atomically (write-to-temp, then rename)."""
    data = bytes([_VERSION]) + pin_hash + bytes([retries])
    tmp = _PATH + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.rename(tmp, _PATH)


# Public API
def is_set():
    """Return True if a PIN has been configured."""
    return _read() is not None


def get_hash():
    """Return the stored 16-byte PIN hash, or None."""
    state = _read()
    return state[0] if state else None


def get_retries():
    """Return current retry count (0 = blocked), or _MAX_RETRIES if unset."""
    state = _read()
    return state[1] if state else _MAX_RETRIES


def store(pin_hash):
    """Set (or replace) the PIN hash and reset retries to max.

    *pin_hash* must be exactly 16 bytes: LEFT(SHA-256(utf8(PIN)), 16).
    """
    if len(pin_hash) != _PIN_HASH_LEN:
        raise ValueError("pin_hash must be 16 bytes")
    _write(pin_hash, _MAX_RETRIES)


def decrement_retries():
    """Decrement and persist the retry counter.  Returns new value.

    Call this *before* checking the PIN so a power-loss during
    verification still counts as an attempt (spec §6.5.5.7 step 4).
    """
    state = _read()
    if state is None:
        return 0
    pin_hash, retries = state
    if retries > 0:
        retries -= 1
    _write(pin_hash, retries)
    return retries


def reset_retries():
    """Reset retry counter to maximum (call after successful PIN use)."""
    state = _read()
    if state is None:
        return
    _write(state[0], _MAX_RETRIES)


def reset():
    """Erase PIN state entirely (factory reset)."""
    for path in (_PATH, _PATH + ".tmp"):
        try:
            os.remove(path)
        except OSError:
            pass
