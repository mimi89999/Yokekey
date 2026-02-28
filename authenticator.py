# authenticator.py - CTAP2 command registry and dispatch.
#
# New commands can be added in separate files using the @command
# decorator.  See main.py for the registration pattern.

import cbor
from user_presence import Cancelled
from ctap_defs import (
    CTAPError,
    CTAP2_OK,
    CTAP2_ERR_INVALID_COMMAND,
    CTAP2_ERR_INVALID_CBOR,
    CTAP2_ERR_KEEPALIVE_CANCEL,
    CTAP2_ERR_OTHER,
)


# Command registry
_registry = {}     # cmd_byte -> handler(params) -> dict | None


def command(cmd_byte):
    """Register a function as the handler for a CTAP2 command.

    The handler receives a decoded CBOR dict (or None) and should return
    a dict (auto-encoded), None (OK with no payload), or raise CTAPError.
    """
    def _decorator(fn):
        _registry[cmd_byte] = fn
        return fn
    return _decorator


# Dispatch (called by CTAPHIDHandler)
def process(payload):
    """Process a raw CTAP2 CBOR payload.  Never raises."""
    if len(payload) < 1:
        return bytes([CTAP2_ERR_INVALID_CBOR])

    cmd_byte = payload[0]
    raw_params = payload[1:]

    handler = _registry.get(cmd_byte)
    if handler is None:
        return bytes([CTAP2_ERR_INVALID_COMMAND])

    params = None
    if raw_params:
        try:
            params = cbor.decode(raw_params)
        except Exception:
            return bytes([CTAP2_ERR_INVALID_CBOR])

    try:
        result = handler(params)
    except CTAPError as exc:
        return bytes([exc.code])
    except Cancelled:
        return bytes([CTAP2_ERR_KEEPALIVE_CANCEL])
    except Exception as exc:
        print("[auth] cmd 0x{:02X} error: {}".format(cmd_byte, exc))
        return bytes([CTAP2_ERR_OTHER])

    if result is None:
        return bytes([CTAP2_OK])
    try:
        return bytes([CTAP2_OK]) + cbor.encode(result)
    except Exception as exc:
        print("[auth] CBOR encode error:", exc)
        return bytes([CTAP2_ERR_OTHER])
