# get_assertion.py - authenticatorGetAssertion (0x02).
#
# Searches the allowList for a credential belonging to this device
# and the requested RP, re-derives the private key, and signs the
# assertion.  Only non-resident (server-side) credentials are
# supported - an allowList with at least one valid entry is required.

import hashlib
import authenticator
import client_pin
from client_pin import PERM_GA
import credentials
import ec_p256
import pin_store
import user_presence
from config import MAX_CREDENTIAL_COUNT, MAX_CREDENTIAL_ID_LEN
from ctap_defs import (
    CTAPError,
    CMD_GET_ASSERTION,
    CMD_GET_NEXT_ASSERTION,
    CTAP2_ERR_MISSING_PARAMETER,
    CTAP2_ERR_INVALID_PARAMETER,
    CTAP2_ERR_NO_CREDENTIALS,
    CTAP2_ERR_LIMIT_EXCEEDED,
    CTAP2_ERR_OPERATION_DENIED,
    CTAP2_ERR_NOT_ALLOWED,
    CTAP2_ERR_USER_ACTION_TIMEOUT,
    CTAP2_ERR_PIN_INVALID,
    CTAP2_ERR_PIN_NOT_SET,
    CTAP2_ERR_PIN_AUTH_INVALID,
    CTAP2_ERR_INVALID_OPTION,
    GA_RP_ID, GA_CLIENT_DATA_HASH, GA_ALLOW_LIST,
    GA_OPTIONS, GA_PIN_UV_AUTH_PARAM, GA_PIN_UV_AUTH_PROTO,
    GA_RESP_CREDENTIAL, GA_RESP_AUTH_DATA,
    GA_RESP_SIGNATURE,
    FLAG_UP, FLAG_UV,
)


def _find_credential(allow_list, rp_hash):
    """Return the first valid credential descriptor from *allow_list*.

    Silently skips entries with oversized credential IDs per §6.2.2.
    """
    for desc in allow_list:
        cred_id = desc.get("id") if isinstance(desc, dict) else None
        if cred_id is None:
            continue
        if len(cred_id) > MAX_CREDENTIAL_ID_LEN:
            continue
        if credentials.verify_credential_id(cred_id, rp_hash):
            return desc
    return None


@authenticator.command(CMD_GET_ASSERTION)
def get_assertion(params):
    """authenticatorGetAssertion - CTAP2 §6.2."""
    if params is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    # 1. Parse required parameters
    rp_id = params.get(GA_RP_ID)
    client_data_hash = params.get(GA_CLIENT_DATA_HASH)

    if rp_id is None or client_data_hash is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    if not isinstance(client_data_hash, (bytes, bytearray)) or len(client_data_hash) != 32:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)

    # 2. Compute rpIdHash
    rp_hash = credentials.rp_id_hash(rp_id)

    # 3. Locate a matching credential
    allow_list = params.get(GA_ALLOW_LIST, [])
    if not allow_list:
        # No resident keys -> must have an allowList
        raise CTAPError(CTAP2_ERR_NO_CREDENTIALS)

    if len(allow_list) > MAX_CREDENTIAL_COUNT:
        raise CTAPError(CTAP2_ERR_LIMIT_EXCEEDED)

    matched = _find_credential(allow_list, rp_hash)
    if matched is None:
        raise CTAPError(CTAP2_ERR_NO_CREDENTIALS)

    cred_id = matched["id"]

    # 4. Check options (§6.2.2 step 5)
    options = params.get(GA_OPTIONS, {})
    need_up = options.get("up", True)

    # §6.2.2 step 5.3: "uv" option - we have no built-in UV method.
    if options.get("uv"):
        raise CTAPError(CTAP2_ERR_INVALID_OPTION)

    # 5. PIN/UV auth verification (§6.2.2 steps 1, 2, 8–9)
    pin_uv_auth_param = params.get(GA_PIN_UV_AUTH_PARAM)
    pin_uv_auth_proto = params.get(GA_PIN_UV_AUTH_PROTO)
    uv_performed = False

    if pin_uv_auth_param is not None:
        if len(pin_uv_auth_param) == 0:
            # Zero-length probe: platform is asking whether PIN is needed.
            # §6.2.2 step 1: request evidence of user interaction first.
            if not user_presence.check():
                raise CTAPError(CTAP2_ERR_OPERATION_DENIED)
            if pin_store.is_set():
                raise CTAPError(CTAP2_ERR_PIN_INVALID)
            else:
                raise CTAPError(CTAP2_ERR_PIN_NOT_SET)
        # Non-empty pinUvAuthParam - verify it
        if pin_uv_auth_proto is None:
            raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)
        # Raises CTAP2_ERR_PIN_AUTH_INVALID on mismatch
        client_pin.verify_pin_auth(
            pin_uv_auth_proto, pin_uv_auth_param, client_data_hash,
            PERM_GA, rp_id,
        )
        uv_performed = True
    # Note: "uv: True" without pinUvAuthParam was already rejected above.
    # For GA, no UV is required when pinUvAuthParam is absent - the
    # platform can do a silent assertion (pre-flight) or authenticate
    # without UV per the spec.

    # 6. User presence
    if need_up:
        if not user_presence.check():
            raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)

    # 7. Re-derive private key
    priv_int = credentials.recover_privkey(cred_id, rp_hash)

    # 8. Build authenticator data
    sign_count = credentials.next_sign_count()
    flags = FLAG_UP if need_up else 0
    if uv_performed:
        flags |= FLAG_UV
    auth_data = credentials.build_auth_data(rp_hash, flags, sign_count)

    # 9. Sign
    sig_base = auth_data + bytes(client_data_hash)
    sig_hash = hashlib.sha256(sig_base).digest()
    r, s = ec_p256.ecdsa_sign(priv_int, sig_hash)
    sig_der = ec_p256.encode_der_sig(r, s)

    # 10. Clear pinUvAuthToken permissions (§6.2.2)
    if uv_performed:
        client_pin.clear_puat_permissions_except_lbw()

    # 11. Build response
    # §6.2.2: numberOfCredentials MUST NOT be present when credentials
    # were located via allowList (non-discoverable).
    resp = {
        GA_RESP_CREDENTIAL: {
            "type": "public-key",
            "id":   bytes(cred_id),
        },
        GA_RESP_AUTH_DATA:        auth_data,
        GA_RESP_SIGNATURE:        sig_der,
    }

    return resp


# authenticatorGetNextAssertion (0x08)
# We only ever match a single non-resident credential, so there is never
# a "next" assertion.  Register the command so the response is NOT_ALLOWED
# rather than INVALID_COMMAND (which would confuse conformance tests).

@authenticator.command(CMD_GET_NEXT_ASSERTION)
def get_next_assertion(_params):
    """authenticatorGetNextAssertion - CTAP2 §6.3."""
    raise CTAPError(CTAP2_ERR_NOT_ALLOWED)
