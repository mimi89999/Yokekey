# pairing.py - Linked FIDO authenticator pairing (vendor command 0x40).
#
# Implements ECDH-based pairing between two hardware authenticators
# so they share a group_secret from which all credential keys are
# derived.  No private key material is ever transmitted.
#
# Subcommands:
#   0x00 - Solo init:   generate a random group_secret (single device)
#   0x01 - Pair begin:  generate ephemeral ECDH keypair, return pubkey
#   0x02 - Pair finish: receive peer pubkey, derive group_secret via ECDH
#
# Pairing flow (two authenticators A, B):
#   1. A: pair_begin  -> pubA
#   2. B: pair_begin  -> pubB
#   3. A: pair_finish(pubB)  -> group_secret stored
#   4. B: pair_finish(pubA)  -> group_secret stored
#
# The group_secret is stored on flash.

import hashlib
import os

import authenticator
import ec_p256
import user_presence
from crypto_utils import hmac_sha256, hkdf_sha256
from ctap_defs import (
    CTAPError,
    CMD_LINK_DEVICE,
    CTAP2_ERR_MISSING_PARAMETER,
    CTAP2_ERR_INVALID_PARAMETER,
    CTAP2_ERR_INVALID_SUBCOMMAND,
    CTAP2_ERR_NOT_ALLOWED,
    CTAP2_ERR_USER_ACTION_TIMEOUT,
    LD_SUB_COMMAND, LD_PEER_PUBLIC_KEY,
    LD_SUB_SOLO_INIT, LD_SUB_PAIR_BEGIN, LD_SUB_PAIR_FINISH,
    LD_RESP_PUBLIC_KEY,
)

# Flash storage for group_secret
#
# File layout ("/group_secret", 33 bytes):
#   version (1 B) || group_secret (32 B)

_PATH = "/group_secret"
_VERSION = 0x01
_SECRET_LEN = 32
_FILE_LEN = 1 + _SECRET_LEN   # 33 bytes

# Cached in RAM after first read so credentials.py doesn't hit flash
# on every operation.
_cached_secret = None


def _read():
    """Return the stored 32-byte group_secret, or None."""
    try:
        with open(_PATH, "rb") as f:
            data = f.read()
    except OSError:
        return None
    if len(data) != _FILE_LEN or data[0] != _VERSION:
        return None
    return bytes(data[1:])


def _write(secret):
    """Persist a 32-byte group_secret (atomic write)."""
    global _cached_secret
    data = bytes([_VERSION]) + secret
    tmp = _PATH + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.rename(tmp, _PATH)
    _cached_secret = secret


def get_group_secret():
    """Return the 32-byte group_secret, or None if not paired."""
    global _cached_secret
    if _cached_secret is None:
        _cached_secret = _read()
    return _cached_secret


def is_paired():
    """Return True if a group_secret has been established."""
    return get_group_secret() is not None


def clear():
    """Erase group_secret (factory reset)."""
    global _cached_secret
    _cached_secret = None
    for path in (_PATH, _PATH + ".tmp"):
        try:
            os.remove(path)
        except OSError:
            pass


# Ephemeral pairing keypair (RAM only)
_pair_priv = None      # int - ephemeral private scalar
_pair_pub = None       # (x_int, y_int)


def _generate_pair_keypair():
    """Generate and cache an ephemeral P-256 keypair for pairing."""
    global _pair_priv, _pair_pub
    raw = os.urandom(32)
    _pair_priv = int.from_bytes(raw, "big") % (ec_p256.N - 1) + 1
    _pair_pub = ec_p256.private_to_public(_pair_priv)


def _clear_pair_keypair():
    global _pair_priv, _pair_pub
    _pair_priv = None
    _pair_pub = None


def _sort_pubkeys(a_x, a_y, b_x, b_y):
    """Return (lower, higher) public key bytes for deterministic context."""
    a = a_x.to_bytes(32, "big") + a_y.to_bytes(32, "big")
    b = b_x.to_bytes(32, "big") + b_y.to_bytes(32, "big")
    if a <= b:
        return a + b
    return b + a


def _pub_to_cose(pub):
    """Encode a (x_int, y_int) public key as a COSE_Key map."""
    x, y = pub
    return {
        1:  2,          # kty: EC2
        3: -25,         # alg: ECDH-ES+HKDF-256 (informational)
       -1:  1,          # crv: P-256
       -2:  x.to_bytes(32, "big"),
       -3:  y.to_bytes(32, "big"),
    }


def _cose_to_xy(cose):
    """Extract (x_bytes, y_bytes) from a COSE_Key map.  Validates shape."""
    if not isinstance(cose, dict):
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
    # kty must be EC2 (2), crv must be P-256 (1)
    if cose.get(1) != 2 or cose.get(-1) != 1:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
    x = cose.get(-2)
    y = cose.get(-3)
    if (not isinstance(x, (bytes, bytearray)) or len(x) != 32 or
            not isinstance(y, (bytes, bytearray)) or len(y) != 32):
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
    return bytes(x), bytes(y)


# Vendor CTAP command
@authenticator.command(CMD_LINK_DEVICE)
def link_device(params):
    """authenticatorLinkDevice - vendor command 0x40."""
    if params is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    sub = params.get(LD_SUB_COMMAND)
    if sub is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    if sub == LD_SUB_SOLO_INIT:
        return _solo_init()
    elif sub == LD_SUB_PAIR_BEGIN:
        return _pair_begin()
    elif sub == LD_SUB_PAIR_FINISH:
        return _pair_finish(params)
    else:
        raise CTAPError(CTAP2_ERR_INVALID_SUBCOMMAND)


def _solo_init():
    """Subcommand 0x00 - initialise as sole device.

    Generates a random 32-byte group_secret so the authenticator can
    operate without a paired partner.  Requires user presence.
    """
    if not user_presence.check():
        raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)

    secret = os.urandom(_SECRET_LEN)
    _write(secret)
    _clear_pair_keypair()
    return None


def _pair_begin():
    """Subcommand 0x01 - begin ECDH pairing.

    Generates an ephemeral P-256 keypair and returns the public key
    as a COSE_Key map.  The private key is held in RAM until
    pair_finish is called.  Requires user presence.
    """
    if not user_presence.check():
        raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)

    _generate_pair_keypair()
    return {LD_RESP_PUBLIC_KEY: _pub_to_cose(_pair_pub)}


def _pair_finish(params):
    """Subcommand 0x02 - complete ECDH pairing.

    Receives the peer's public key, computes the ECDH shared secret,
    and derives group_secret via HKDF.  Requires user presence and a
    prior pair_begin on this device.
    """
    if _pair_priv is None or _pair_pub is None:
        raise CTAPError(CTAP2_ERR_NOT_ALLOWED)

    peer_cose = params.get(LD_PEER_PUBLIC_KEY)
    if peer_cose is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    peer_x, peer_y = _cose_to_xy(peer_cose)

    if not user_presence.check():
        raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)

    # ECDH - the C module validates the peer point is on the curve.
    shared_x = ec_p256.ecdh(_pair_priv, peer_x, peer_y)

    # Deterministic context: "FIDO-LINK-v1" || sort(own_pub, peer_pub)
    my_x, my_y = _pair_pub
    peer_x_int = int.from_bytes(peer_x, "big")
    peer_y_int = int.from_bytes(peer_y, "big")
    sorted_pubs = _sort_pubkeys(my_x, my_y, peer_x_int, peer_y_int)
    context = b"FIDO-LINK-v1" + sorted_pubs

    secret = hkdf_sha256(shared_x, context)
    _write(secret)

    # Return own public key so the caller can relay it to the peer
    # (useful when the pairing host mediates both sides).
    own_cose = _pub_to_cose(_pair_pub)
    _clear_pair_keypair()
    return {LD_RESP_PUBLIC_KEY: own_cose}
