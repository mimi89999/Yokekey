# get_info.py - authenticatorGetInfo (0x04).

import authenticator
import pin_store
import pin_protocol
from ctap_defs import (
    CMD_GET_INFO,
    INFO_VERSIONS, INFO_EXTENSIONS, INFO_AAGUID, INFO_OPTIONS,
    INFO_MAX_MSG_SIZE, INFO_MAX_CRED_COUNT, INFO_MAX_CRED_ID_LEN,
    INFO_TRANSPORTS, INFO_ALGORITHMS, INFO_PIN_UV_AUTH_PROTOCOLS,
    INFO_MIN_PIN_LENGTH,
)
from config import (
    AAGUID, CTAP_EXTENSIONS,
    MAX_MSG_SIZE, MAX_CREDENTIAL_COUNT, MAX_CREDENTIAL_ID_LEN,
    OPTIONS, ALGORITHMS, TRANSPORTS,
)

# Hardcoded: determined by what the firmware actually implements,
# not a user-configurable knob.
_VERSIONS = ["FIDO_2_1", "FIDO_2_0"]

# Derived from the protocol objects registered in pin_protocol.
_PIN_PROTOCOLS = sorted(pin_protocol.supported_versions(), reverse=True)

_MIN_PIN_LENGTH = 4    # code-points, matches client_pin._MIN_PIN_LEN


@authenticator.command(CMD_GET_INFO)
def get_info(_params):
    """authenticatorGetInfo - CTAP2 §6.4."""
    info = {
        INFO_VERSIONS:        _VERSIONS,
        INFO_AAGUID:          AAGUID,
        INFO_MAX_MSG_SIZE:    MAX_MSG_SIZE,
        INFO_MAX_CRED_COUNT:  MAX_CREDENTIAL_COUNT,
        INFO_MAX_CRED_ID_LEN: MAX_CREDENTIAL_ID_LEN,
        INFO_TRANSPORTS:      TRANSPORTS,
        INFO_ALGORITHMS:      ALGORITHMS,
        INFO_MIN_PIN_LENGTH:  _MIN_PIN_LENGTH,
    }

    if CTAP_EXTENSIONS:
        info[INFO_EXTENSIONS] = CTAP_EXTENSIONS

    if _PIN_PROTOCOLS:
        info[INFO_PIN_UV_AUTH_PROTOCOLS] = _PIN_PROTOCOLS

    opts = {k: v for k, v in OPTIONS.items() if v is not None}
    opts["up"] = True   # mandatory per CTAP2 §6.2.2

    # clientPin: True = PIN is set, False = supported but not yet set.
    opts["clientPin"] = pin_store.is_set()

    # pinUvAuthToken: always True for CTAP 2.1 authenticators with
    # clientPin support (§6.4 option IDs).
    opts["pinUvAuthToken"] = True

    # makeCredUvNotRqd: non-discoverable credentials without UV are
    # allowed when the RP doesn't request UV.
    opts["makeCredUvNotRqd"] = True

    # alwaysUv: False - we don't force UV on every operation.
    opts["alwaysUv"] = False

    if opts:
        info[INFO_OPTIONS] = opts

    return info
