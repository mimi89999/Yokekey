# client_pin.py - authenticatorClientPIN (0x06).
#
# Implements CTAP2 §6.5 sub-commands for PIN lifecycle using both
# PIN/UV Auth Protocol 1 and Protocol 2.
#
# Sub-commands implemented:
#   0x01  getPinRetries     - return current retry counter
#   0x02  getKeyAgreement   – return authenticator ECDH public key
#   0x03  setPIN            - set initial PIN
#   0x04  changePIN         - change existing PIN
#   0x05  getPINToken       - obtain encrypted pinToken (superseded)
#   0x09  getPinUvAuthTokenUsingPinWithPermissions  (CTAP 2.1)
#
# Per-boot ephemeral state: one ECDH key pair (shared across both
# protocols) and one pinToken, regenerated on each getPINToken and
# after every successful setPIN / changePIN.

import hashlib
import os
import time

import authenticator
import ec_p256
import pin_store
import pin_protocol
from credentials import ct_equal
from ctap_defs import (
    CTAPError,
    CMD_CLIENT_PIN,
    CTAP2_ERR_MISSING_PARAMETER,
    CTAP2_ERR_INVALID_PARAMETER,
    CTAP2_ERR_PIN_INVALID,
    CTAP2_ERR_PIN_BLOCKED,
    CTAP2_ERR_PIN_AUTH_INVALID,
    CTAP2_ERR_PIN_AUTH_BLOCKED,
    CTAP2_ERR_PIN_NOT_SET,
    CTAP2_ERR_PIN_POLICY_VIOLATION,
    CTAP2_ERR_PIN_TOKEN_EXPIRED,
    CTAP2_ERR_INVALID_SUBCOMMAND,
    CTAP2_ERR_NOT_ALLOWED,
    CTAP2_ERR_UNAUTHORIZED_PERM,
)


# ClientPIN parameter / response map keys (§6.5)
_CP_PIN_UV_AUTH_PROTOCOL = 0x01
_CP_SUB_COMMAND          = 0x02
_CP_KEY_AGREEMENT        = 0x03
_CP_PIN_UV_AUTH_PARAM    = 0x04
_CP_NEW_PIN_ENC          = 0x05
_CP_PIN_HASH_ENC         = 0x06
_CP_PERMISSIONS          = 0x09
_CP_PERMISSIONS_RPID     = 0x0A

_CR_KEY_AGREEMENT        = 0x01
_CR_PIN_UV_AUTH_TOKEN    = 0x02
_CR_PIN_RETRIES          = 0x03

# Sub-command numbers
_SC_GET_PIN_RETRIES   = 0x01
_SC_GET_KEY_AGREEMENT = 0x02
_SC_SET_PIN           = 0x03
_SC_CHANGE_PIN        = 0x04
_SC_GET_PIN_TOKEN     = 0x05
_SC_GET_PUAT_USING_PIN_WITH_PERMS = 0x09

# PIN policy
_MIN_PIN_LEN = 4          # minimum code-points
_MAX_PIN_LEN = 63         # maximum PIN bytes before padding

# Per-boot power-cycle blocking
_PIN_AUTH_BLOCK_LIMIT = 3
_consecutive_failures = 0

# pinUvAuthToken permissions (§6.5.2.1)
PERM_MC   = 0x01   # makeCredential
PERM_GA   = 0x02   # getAssertion
PERM_CM   = 0x04   # credentialManagement
PERM_BE   = 0x08   # bioEnrollment
PERM_LBW  = 0x10   # largeBlobWrite
PERM_ACFG = 0x20   # authenticatorConfig

# pinUvAuthToken usage timer (§6.5.2.1, §6.5.3.2)
# The token expires 30 seconds after its first use.
_PUAT_INITIAL_USAGE_TIME_LIMIT = 30_000  # ms
_puat_in_use = False
_puat_usage_timer_ms = 0     # ticks_ms snapshot of first use


# Per-boot ephemeral key pair and pinToken
def _generate_key_pair():
    raw = os.urandom(32)
    priv = int.from_bytes(raw, "big") % (ec_p256.N - 1) + 1
    pub = ec_p256.private_to_public(priv)
    return priv, ec_p256.encode_pubkey_cose(pub)


_auth_priv, _auth_cose = _generate_key_pair()

# pinToken is always 32 bytes internally; Protocol 1 uses the first 16.
_pin_token = os.urandom(32)
# Which protocol was used for the last getPINToken (needed for
# verify_pin_auth called later by makeCredential / getAssertion).
_pin_token_proto = None
# Permissions granted to the current pinUvAuthToken.
_pin_token_permissions = 0
# Optional RP ID the token is bound to (None = any RP).
_pin_token_rp_id = None


def _regenerate():
    """Regenerate ECDH key pair and pinToken (§6.5.4 step 1)."""
    global _auth_priv, _auth_cose, _pin_token, _pin_token_proto
    global _pin_token_permissions, _pin_token_rp_id
    global _puat_in_use, _puat_usage_timer_ms
    _auth_priv, _auth_cose = _generate_key_pair()
    _pin_token = os.urandom(32)
    _pin_token_proto = None
    _pin_token_permissions = 0
    _pin_token_rp_id = None
    _puat_in_use = False
    _puat_usage_timer_ms = 0


def _regenerate_token():
    """Generate a new pinUvAuthToken only (§6.5.5.7.1 / §6.5.5.7.2).

    Called on every successful getPINToken / getPinUvAuthTokenUsingPin.
    Does NOT regenerate the ECDH key pair.
    """
    global _pin_token, _pin_token_proto, _pin_token_permissions
    global _pin_token_rp_id, _puat_in_use, _puat_usage_timer_ms
    _pin_token = os.urandom(32)
    _pin_token_proto = None
    _pin_token_permissions = 0
    _pin_token_rp_id = None
    _puat_in_use = False
    _puat_usage_timer_ms = 0


def _get_pin_token(proto):
    """Return the pinToken slice appropriate for *proto*."""
    return _pin_token[:proto.TOKEN_LENGTH]


# pinUvAuthToken state maintenance (§6.5.3.2)
def begin_using_puat():
    """Mark the pinUvAuthToken as in-use and start the usage timer.

    Called the first time the token is consumed after issuance.
    """
    global _puat_in_use, _puat_usage_timer_ms
    if not _puat_in_use:
        _puat_in_use = True
        _puat_usage_timer_ms = time.ticks_ms()


def clear_puat_permissions_except_lbw():
    """Clear all permissions except largeBlobWrite (§6.5.3.2).

    Called after a successful MC or GA that consumed the token.
    """
    global _pin_token_permissions
    _pin_token_permissions &= PERM_LBW


def _check_puat_expired():
    """Return True if the in-use token has exceeded its time limit."""
    if not _puat_in_use:
        return False
    elapsed = time.ticks_diff(time.ticks_ms(), _puat_usage_timer_ms)
    return elapsed > _PUAT_INITIAL_USAGE_TIME_LIMIT


# Helpers
def _require_proto(params):
    """Look up and return the protocol object from params.  Raises on error."""
    version = params.get(_CP_PIN_UV_AUTH_PROTOCOL)
    if version is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)
    proto = pin_protocol.get(version)
    if proto is None:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
    return proto


def _check_retries():
    global _consecutive_failures
    if pin_store.get_retries() == 0:
        raise CTAPError(CTAP2_ERR_PIN_BLOCKED)
    if _consecutive_failures >= _PIN_AUTH_BLOCK_LIMIT:
        raise CTAPError(CTAP2_ERR_PIN_AUTH_BLOCKED)


def _decrypt_new_pin(proto, enc_key, new_pin_enc):
    """Decrypt and validate newPinEnc.  Returns raw PIN bytes."""
    if len(new_pin_enc) != proto.NEW_PIN_ENC_LEN:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
    padded = proto.decrypt(enc_key, new_pin_enc)
    pin = padded.rstrip(b"\x00")
    if len(pin) > _MAX_PIN_LEN:
        raise CTAPError(CTAP2_ERR_PIN_POLICY_VIOLATION)
    # Minimum PIN length is in Unicode code points, not bytes (§5.6.1)
    try:
        code_points = len(pin.decode("utf-8"))
    except (UnicodeError, ValueError):
        raise CTAPError(CTAP2_ERR_PIN_POLICY_VIOLATION)
    if code_points < _MIN_PIN_LEN:
        raise CTAPError(CTAP2_ERR_PIN_POLICY_VIOLATION)
    return pin


def _pin_hash(pin_bytes):
    """LEFT(SHA-256(PIN), 16)."""
    return hashlib.sha256(pin_bytes).digest()[:16]


def _verify_pin_hash_enc(proto, enc_key, pin_hash_enc):
    """Decrypt pinHashEnc, compare to stored hash.  Manages retries."""
    global _consecutive_failures

    if len(pin_hash_enc) != proto.PIN_HASH_ENC_LEN:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)

    # Decrement *before* check (spec §6.5.5.7 step 4)
    retries = pin_store.decrement_retries()

    decrypted = proto.decrypt(enc_key, pin_hash_enc)
    stored = pin_store.get_hash()

    if not ct_equal(decrypted, stored):
        _consecutive_failures += 1
        # Regenerate ECDH key pair so this shared secret can't be
        # reused for further brute-force attempts (§6.5.5.7.1 step 9.1).
        _regenerate()
        if retries == 0:
            raise CTAPError(CTAP2_ERR_PIN_BLOCKED)
        if _consecutive_failures >= _PIN_AUTH_BLOCK_LIMIT:
            raise CTAPError(CTAP2_ERR_PIN_AUTH_BLOCKED)
        raise CTAPError(CTAP2_ERR_PIN_INVALID)

    _consecutive_failures = 0
    pin_store.reset_retries()


# Sub-command implementations
def _get_pin_retries(params):
    """0x01 - getPinRetries."""
    return {_CR_PIN_RETRIES: pin_store.get_retries()}


def _get_key_agreement(params):
    """0x02 - getKeyAgreement.

    Validates that pinUvAuthProtocol is present and supported (§6.5.5.4).
    """
    _require_proto(params)
    return {_CR_KEY_AGREEMENT: _auth_cose}


def _set_pin(params):
    """0x03 - setPIN.  Only allowed when no PIN is configured."""
    if pin_store.is_set():
        raise CTAPError(CTAP2_ERR_NOT_ALLOWED)

    proto        = _require_proto(params)
    platform_key = params.get(_CP_KEY_AGREEMENT)
    new_pin_enc  = params.get(_CP_NEW_PIN_ENC)
    pin_auth     = params.get(_CP_PIN_UV_AUTH_PARAM)

    if platform_key is None or new_pin_enc is None or pin_auth is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    hmac_key, enc_key = proto.encapsulate(_auth_priv, platform_key)

    # Verify: pinUvAuthParam == authenticate(hmac_key, newPinEnc)
    if not proto.verify(hmac_key, bytes(new_pin_enc), pin_auth):
        raise CTAPError(CTAP2_ERR_PIN_AUTH_INVALID)

    pin = _decrypt_new_pin(proto, enc_key, new_pin_enc)
    pin_store.store(_pin_hash(pin))
    _regenerate()
    return None


def _change_pin(params):
    """0x04 - changePIN."""
    if not pin_store.is_set():
        raise CTAPError(CTAP2_ERR_PIN_NOT_SET)

    _check_retries()

    proto         = _require_proto(params)
    platform_key  = params.get(_CP_KEY_AGREEMENT)
    pin_hash_enc  = params.get(_CP_PIN_HASH_ENC)
    new_pin_enc   = params.get(_CP_NEW_PIN_ENC)
    pin_auth      = params.get(_CP_PIN_UV_AUTH_PARAM)

    if (platform_key is None or pin_hash_enc is None or
            new_pin_enc is None or pin_auth is None):
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    hmac_key, enc_key = proto.encapsulate(_auth_priv, platform_key)

    # Verify: pinAuth == authenticate(hmac_key, newPinEnc || pinHashEnc)
    msg = bytes(new_pin_enc) + bytes(pin_hash_enc)
    if not proto.verify(hmac_key, msg, pin_auth):
        raise CTAPError(CTAP2_ERR_PIN_AUTH_INVALID)

    _verify_pin_hash_enc(proto, enc_key, pin_hash_enc)

    pin = _decrypt_new_pin(proto, enc_key, new_pin_enc)
    pin_store.store(_pin_hash(pin))
    _regenerate()
    return None


def _get_pin_token_cmd(params):
    """0x05 - getPINToken (superseded, kept for CTAP 2.0 backwards compat).

    Token obtained this way is granted all permissions with no RP binding.
    """
    global _pin_token_proto, _pin_token_permissions, _pin_token_rp_id

    if not pin_store.is_set():
        raise CTAPError(CTAP2_ERR_PIN_NOT_SET)

    _check_retries()

    proto        = _require_proto(params)
    platform_key = params.get(_CP_KEY_AGREEMENT)
    pin_hash_enc = params.get(_CP_PIN_HASH_ENC)

    if platform_key is None or pin_hash_enc is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    hmac_key, enc_key = proto.encapsulate(_auth_priv, platform_key)

    _verify_pin_hash_enc(proto, enc_key, pin_hash_enc)

    # §6.5.5.7.1 step: Generate a new pinUvAuthToken.
    _regenerate_token()

    # Encrypt the pinToken (sliced to protocol length) with enc_key
    token = _get_pin_token(proto)
    enc_token = proto.encrypt(enc_key, token)

    _pin_token_proto = proto
    # Superseded sub-command: grant all permissions, no RP binding.
    _pin_token_permissions = 0xFF
    _pin_token_rp_id = None
    return {_CR_PIN_UV_AUTH_TOKEN: enc_token}


def _get_puat_using_pin_with_perms(params):
    """0x09 - getPinUvAuthTokenUsingPinWithPermissions (CTAP 2.1 §6.5.5.7.2).

    Returns a pinUvAuthToken scoped to the requested permissions and
    optional RP ID.
    """
    global _pin_token_proto, _pin_token_permissions, _pin_token_rp_id

    if not pin_store.is_set():
        raise CTAPError(CTAP2_ERR_PIN_NOT_SET)

    _check_retries()

    proto        = _require_proto(params)
    platform_key = params.get(_CP_KEY_AGREEMENT)
    pin_hash_enc = params.get(_CP_PIN_HASH_ENC)
    permissions  = params.get(_CP_PERMISSIONS)
    rp_id        = params.get(_CP_PERMISSIONS_RPID)

    if platform_key is None or pin_hash_enc is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)
    if permissions is None or permissions == 0:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    # Validate permissions: reject any we don't support.
    _SUPPORTED_PERMS = PERM_MC | PERM_GA
    if permissions & ~_SUPPORTED_PERMS:
        raise CTAPError(CTAP2_ERR_UNAUTHORIZED_PERM)

    hmac_key, enc_key = proto.encapsulate(_auth_priv, platform_key)

    _verify_pin_hash_enc(proto, enc_key, pin_hash_enc)

    # §6.5.5.7.2 step: Generate a new pinUvAuthToken.
    _regenerate_token()

    # Encrypt the pinToken (sliced to protocol length) with enc_key
    token = _get_pin_token(proto)
    enc_token = proto.encrypt(enc_key, token)

    _pin_token_proto = proto
    _pin_token_permissions = permissions
    _pin_token_rp_id = rp_id
    return {_CR_PIN_UV_AUTH_TOKEN: enc_token}


# pinAuth verification for MakeCredential / GetAssertion
def verify_pin_auth(pin_uv_auth_proto, pin_uv_auth_param,
                    client_data_hash, permission, rp_id=None):
    """Verify pinUvAuthParam sent with MakeCredential / GetAssertion.

    pin_uv_auth_proto: protocol version int (1 or 2).
    permission: required permission bit (PERM_MC or PERM_GA).
    rp_id: the RP ID string for RP-bound token validation.
    Raises CTAPError on failure.
    """
    proto = pin_protocol.get(pin_uv_auth_proto)
    if proto is None:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)

    # The platform must use the same protocol it used for getPINToken.
    if _pin_token_proto is None or proto.VERSION != _pin_token_proto.VERSION:
        raise CTAPError(CTAP2_ERR_PIN_AUTH_INVALID)

    # §6.5.3.2: Check if the token has expired.
    if _check_puat_expired():
        raise CTAPError(CTAP2_ERR_PIN_TOKEN_EXPIRED)

    # Validate expected tag length for this protocol version
    if len(pin_uv_auth_param) != proto.AUTH_TAG_LENGTH:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)

    token = _get_pin_token(proto)
    expected = proto.authenticate(token, bytes(client_data_hash))
    if not ct_equal(bytes(pin_uv_auth_param), expected):
        raise CTAPError(CTAP2_ERR_PIN_AUTH_INVALID)

    # §6.1.2 / §6.2.2: Verify the token has the required permission.
    if not (_pin_token_permissions & permission):
        raise CTAPError(CTAP2_ERR_PIN_AUTH_INVALID)

    # §6.1.2 / §6.2.2: If the token has an RP ID, it must match.
    if _pin_token_rp_id is not None and rp_id is not None:
        if _pin_token_rp_id != rp_id:
            raise CTAPError(CTAP2_ERR_PIN_AUTH_INVALID)

    # §6.5.3.2: Mark the token as in-use (starts usage timer on first use).
    begin_using_puat()


# Sub-command dispatch
_SUBCOMMANDS = {
    _SC_GET_PIN_RETRIES:   _get_pin_retries,
    _SC_GET_KEY_AGREEMENT: _get_key_agreement,
    _SC_SET_PIN:           _set_pin,
    _SC_CHANGE_PIN:        _change_pin,
    _SC_GET_PIN_TOKEN:     _get_pin_token_cmd,
    _SC_GET_PUAT_USING_PIN_WITH_PERMS: _get_puat_using_pin_with_perms,
}


@authenticator.command(CMD_CLIENT_PIN)
def client_pin(params):
    """authenticatorClientPIN - CTAP2 §6.5."""
    if params is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    sub = params.get(_CP_SUB_COMMAND)
    if sub is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    handler = _SUBCOMMANDS.get(sub)
    if handler is None:
        raise CTAPError(CTAP2_ERR_INVALID_SUBCOMMAND)

    return handler(params)
