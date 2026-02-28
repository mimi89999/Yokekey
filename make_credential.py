# make_credential.py - authenticatorMakeCredential (0x01).
#
# Creates a new non-resident credential.  The private key is derived
# deterministically from the device secret + RP ID + a random nonce,
# so nothing is stored on the authenticator.
#
# Attestation format: "packed" self-attestation (the credential key
# signs its own attestation statement).

import hashlib
import authenticator
import cbor
import client_pin
from client_pin import PERM_MC
import credentials
import ec_p256
import pin_store
import user_presence
from config import MAX_CREDENTIAL_COUNT, MAX_CREDENTIAL_ID_LEN
from ctap_defs import (
    CTAPError,
    CMD_MAKE_CREDENTIAL,
    CTAP2_ERR_MISSING_PARAMETER,
    CTAP2_ERR_INVALID_PARAMETER,
    CTAP2_ERR_UNSUPPORTED_ALGORITHM,
    CTAP2_ERR_CREDENTIAL_EXCLUDED,
    CTAP2_ERR_LIMIT_EXCEEDED,
    CTAP2_ERR_OPERATION_DENIED,
    CTAP2_ERR_USER_ACTION_TIMEOUT,
    CTAP2_ERR_PIN_INVALID,
    CTAP2_ERR_PIN_NOT_SET,
    CTAP2_ERR_PIN_AUTH_INVALID,
    CTAP2_ERR_UNSUPPORTED_OPTION,
    CTAP2_ERR_INVALID_OPTION,
    MC_CLIENT_DATA_HASH, MC_RP, MC_USER,
    MC_PUB_KEY_CRED_PARAMS, MC_EXCLUDE_LIST,
    MC_OPTIONS, MC_PIN_UV_AUTH_PARAM, MC_PIN_UV_AUTH_PROTO,
    MC_RESP_FMT, MC_RESP_AUTH_DATA, MC_RESP_ATT_STMT,
    FLAG_UP, FLAG_UV, FLAG_AT,
)

# ES256 COSE algorithm identifier
_ALG_ES256 = -7


def _check_alg_support(pub_key_cred_params):
    """Return True if ES256 is among the requested algorithms."""
    for entry in pub_key_cred_params:
        if (entry.get("type") == "public-key" and
                entry.get("alg") == _ALG_ES256):
            return True
    return False


@authenticator.command(CMD_MAKE_CREDENTIAL)
def make_credential(params):
    """authenticatorMakeCredential - CTAP2 §6.1."""
    if params is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    # 1. Parse required parameters
    client_data_hash = params.get(MC_CLIENT_DATA_HASH)
    rp = params.get(MC_RP)
    user = params.get(MC_USER)
    pub_key_cred_params = params.get(MC_PUB_KEY_CRED_PARAMS)

    if (client_data_hash is None or rp is None or
            user is None or pub_key_cred_params is None):
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)

    if not isinstance(client_data_hash, (bytes, bytearray)) or len(client_data_hash) != 32:
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)

    rp_id = rp.get("id")
    if rp_id is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)
    if not isinstance(rp_id, str):
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)

    # Validate user.id: must be a byte string of 1–64 bytes (WebAuthn §5.4.3).
    user_id = user.get("id")
    if user_id is None:
        raise CTAPError(CTAP2_ERR_MISSING_PARAMETER)
    if not isinstance(user_id, (bytes, bytearray)) or not (1 <= len(user_id) <= 64):
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)

    # 2. Validate algorithm support
    if not _check_alg_support(pub_key_cred_params):
        raise CTAPError(CTAP2_ERR_UNSUPPORTED_ALGORITHM)

    # 3. Compute rpIdHash
    rp_hash = credentials.rp_id_hash(rp_id)

    # 4. Process excludeList
    exclude_list = params.get(MC_EXCLUDE_LIST, [])
    if len(exclude_list) > MAX_CREDENTIAL_COUNT:
        raise CTAPError(CTAP2_ERR_LIMIT_EXCEEDED)
    for desc in exclude_list:
        cred_id = desc.get("id") if isinstance(desc, dict) else None
        if cred_id is None:
            continue
        if len(cred_id) > MAX_CREDENTIAL_ID_LEN:
            continue
        if credentials.verify_credential_id(cred_id, rp_hash):
            # Spec §6.1 step 7: collect UP *then* return error
            if not user_presence.check():
                raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)
            raise CTAPError(CTAP2_ERR_CREDENTIAL_EXCLUDED)

    # 5. Check options (§6.1.2 step 5)
    options = params.get(MC_OPTIONS, {})

    # §6.1.2 step 5.3: "uv" option - we have no built-in UV method.
    if options.get("uv"):
        raise CTAPError(CTAP2_ERR_INVALID_OPTION)

    # §6.1.2 step 5.5: "rk" option
    if options.get("rk"):
        # We only support non-resident keys
        raise CTAPError(CTAP2_ERR_UNSUPPORTED_OPTION)

    # §6.1.2 step 5.7: "up" must be true (or absent) for MC.
    if "up" in options and not options["up"]:
        raise CTAPError(CTAP2_ERR_INVALID_OPTION)

    # 6. PIN/UV auth verification (§6.1.2 steps 1, 2, 7–11)
    pin_uv_auth_param = params.get(MC_PIN_UV_AUTH_PARAM)
    pin_uv_auth_proto = params.get(MC_PIN_UV_AUTH_PROTO)
    uv_performed = False

    if pin_uv_auth_param is not None:
        if len(pin_uv_auth_param) == 0:
            # Zero-length probe: platform is asking whether PIN is needed.
            # §6.1.2 step 1: request evidence of user interaction first.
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
            PERM_MC, rp_id,
        )
        uv_performed = True
    else:
        # pinUvAuthParam is absent.
        # §6.1.2 step 10: makeCredUvNotRqd - allow non-discoverable
        # credentials without UV when rk=false and uv=false.
        #   (options.rk would have been rejected above; uv=true
        #    would have been rejected above; so both are false here.)
        # If makeCredUvNotRqd is true we skip straight to excludeList
        # processing (step 12) without requiring PIN.
        if not pin_store.is_set():
            # No PIN configured and no built-in UV -> not protected,
            # proceed without UV (step 4 already set uv=false).
            pass
        else:
            # Authenticator is protected by clientPin.
            # §6.1.2 step 10: makeCredUvNotRqd=true + rk=false +
            # uv=false + pinUvAuthParam absent -> skip to step 12.
            # (We advertise makeCredUvNotRqd=true in getInfo.)
            pass

    # 7. User presence
    if not user_presence.check():
        raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)

    # 8. Generate credential
    cred_id, priv_int, pub_point = credentials.create_credential_id(rp_hash)

    # 9. Build authenticator data
    cose_key = ec_p256.encode_pubkey_cose(pub_point)
    attested = credentials.build_attested_cred_data(cred_id, cose_key)
    sign_count = credentials.next_sign_count()
    flags = FLAG_UP | FLAG_AT
    if uv_performed:
        flags |= FLAG_UV
    auth_data = credentials.build_auth_data(rp_hash, flags, sign_count, attested)

    # 10. Self-attestation signature
    sig_base = auth_data + bytes(client_data_hash)
    sig_hash = hashlib.sha256(sig_base).digest()
    r, s = ec_p256.ecdsa_sign(priv_int, sig_hash)
    sig_der = ec_p256.encode_der_sig(r, s)

    # 11. Clear pinUvAuthToken permissions (§6.1.2)
    if uv_performed:
        client_pin.clear_puat_permissions_except_lbw()

    # 12. Build response
    return {
        MC_RESP_FMT:       "packed",
        MC_RESP_AUTH_DATA:  auth_data,
        MC_RESP_ATT_STMT:  {
            "alg": _ALG_ES256,
            "sig": sig_der,
        },
    }
