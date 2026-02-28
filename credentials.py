# credentials.py - Non-resident credential key derivation.
#
# Credential IDs are self-contained: a random nonce plus an HMAC tag
# that binds the credential to its RP.  The private key is re-derived
# deterministically from (group_secret, rp_id_hash, nonce) and never
# stored.
#
# Credential ID layout (64 bytes):
#   nonce (32 B) || mac (32 B)
#
# Where:
#   privkey = HMAC-SHA256(group_secret, "credkey" || rp_id_hash || nonce)
#   mac     = HMAC-SHA256(group_secret, "credmac" || rp_id_hash || nonce)

import hashlib
import os
import struct
import cbor
import ec_p256
import pairing
from config import AAGUID
from ctap_defs import CTAPError, CTAP2_ERR_NOT_ALLOWED
from crypto_utils import hmac_sha256

# Constant-time comparison
def ct_equal(a, b):
    """Constant-time byte comparison.  Returns True iff a == b."""
    if len(a) != len(b):
        return False
    result = 0
    for x, y in zip(a, b):
        result |= x ^ y
    return result == 0


# RP ID hashing
def rp_id_hash(rp_id):
    """SHA-256 of the RP ID (UTF-8 string)."""
    return hashlib.sha256(rp_id.encode("utf-8") if isinstance(rp_id, str) else rp_id).digest()


# Group secret access
def _get_secret():
    """Return the 32-byte group_secret, or raise if not paired."""
    secret = pairing.get_group_secret()
    if secret is None:
        raise CTAPError(CTAP2_ERR_NOT_ALLOWED)
    return secret


# Credential ID creation / verification
def _derive_mac(rp_hash, nonce):
    return hmac_sha256(_get_secret(), b"credmac" + rp_hash + nonce)


def _derive_privkey_bytes(rp_hash, nonce):
    return hmac_sha256(_get_secret(), b"credkey" + rp_hash + nonce)


def _privkey_int(rp_hash, nonce):
    """Derive the private scalar from RP hash and nonce (mod N, ≥ 1)."""
    raw = _derive_privkey_bytes(rp_hash, nonce)
    k = int.from_bytes(raw, "big") % (ec_p256.N - 1) + 1
    return k


def create_credential_id(rp_hash):
    """Generate a new credential ID and return (cred_id, priv_int, pub_point).

    cred_id is 64 bytes:  nonce(32) || mac(32)
    """
    nonce = os.urandom(32)
    mac = _derive_mac(rp_hash, nonce)
    cred_id = nonce + mac
    priv = _privkey_int(rp_hash, nonce)
    pub = ec_p256.private_to_public(priv)
    return bytes(cred_id), priv, pub


def verify_credential_id(cred_id, rp_hash):
    """Return True if *cred_id* is valid for the given RP."""
    if len(cred_id) != 64:
        return False
    nonce = cred_id[:32]
    mac = cred_id[32:]
    return ct_equal(_derive_mac(rp_hash, nonce), mac)


def recover_privkey(cred_id, rp_hash):
    """Re-derive the private scalar from a verified credential ID."""
    nonce = cred_id[:32]
    return _privkey_int(rp_hash, nonce)


# Authenticator data builders
def next_sign_count():
    """Return the signature counter value (always zero)."""
    return 0


def build_auth_data(rp_hash, flags, sign_count, attested_cred=None):
    """Construct the authenticator data blob (§6.1 / §6.2).

    *attested_cred* is the raw attestedCredentialData bytes (only for
    makeCredential).
    """
    data = rp_hash + bytes([flags]) + struct.pack(">I", sign_count)
    if attested_cred is not None:
        data += attested_cred
    return data


def build_attested_cred_data(cred_id, cose_key_cbor):
    """Build the attestedCredentialData segment.

    aaguid(16) || credIdLen(2 BE) || credId || coseKey(CBOR)
    """
    return AAGUID + struct.pack(">H", len(cred_id)) + cred_id + cbor.encode(cose_key_cbor)
