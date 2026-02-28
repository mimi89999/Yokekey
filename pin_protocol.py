# pin_protocol.py - PIN/UV Auth Protocol 1 & 2 (CTAP2.1 §6.5.4).
#
# Each protocol object exposes five operations on shared secrets
# derived by ECDH:
#
#   encapsulate(priv, peer_cose)  -> (hmac_key, enc_key)
#   encrypt(enc_key, plaintext)   -> ciphertext
#   decrypt(enc_key, ciphertext)  -> plaintext
#   authenticate(key, message)    -> tag
#   verify(key, message, tag)     -> bool
#
# Protocol 1:  shared = SHA-256(ECDH.x)  -> same key for HMAC & AES.
#              AES-256-CBC, IV = 0.   HMAC tag = LEFT(HMAC-SHA256, 16).
#
# Protocol 2:  HKDF-SHA-256(ECDH.x) -> separate HMAC key & AES key.
#              AES-256-CBC, random IV prepended to ciphertext.
#              HMAC tag = full HMAC-SHA-256 (32 bytes).

import hashlib
import os

import ec_p256
from credentials import ct_equal
from crypto_utils import hmac_sha256
from ctap_defs import CTAPError, CTAP2_ERR_INVALID_PARAMETER

try:
    from ucryptolib import aes as _aes_cls
except ImportError:
    from cryptolib import aes as _aes_cls

_AES_CBC = 2          # ucryptolib mode constant
_IV_ZERO = b"\x00" * 16


# Shared helpers
def _parse_cose_pubkey(cose_key):
    """Extract (x_bytes, y_bytes) from a COSE_Key dict."""
    if not isinstance(cose_key, dict):
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
    x = cose_key.get(-2)
    y = cose_key.get(-3)
    if (not isinstance(x, (bytes, bytearray)) or len(x) != 32 or
            not isinstance(y, (bytes, bytearray)) or len(y) != 32):
        raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
    return bytes(x), bytes(y)


def _ecdh_shared_point(auth_priv, peer_cose_key):
    """Run ECDH and return the raw x-coordinate (32 bytes)."""
    x, y = _parse_cose_pubkey(peer_cose_key)
    return ec_p256.ecdh(auth_priv, x, y)


# Protocol 1


class PinProtoV1:
    VERSION          = 1
    TOKEN_LENGTH     = 16     # pinToken byte count
    AUTH_TAG_LENGTH  = 16     # authenticate() output length
    NEW_PIN_ENC_LEN  = 64     # expected newPinEnc size
    PIN_HASH_ENC_LEN = 16     # expected pinHashEnc size

    @staticmethod
    def encapsulate(auth_priv, peer_cose_key):
        """Derive shared secret.  Returns (hmac_key, enc_key).

        Protocol 1 uses a single SHA-256(ECDH.x) for both roles.
        """
        z = _ecdh_shared_point(auth_priv, peer_cose_key)
        shared = hashlib.sha256(z).digest()
        return shared, shared

    @staticmethod
    def encrypt(enc_key, plaintext):
        return _aes_cls(enc_key, _AES_CBC, _IV_ZERO).encrypt(plaintext)

    @staticmethod
    def decrypt(enc_key, ciphertext):
        if len(ciphertext) == 0 or len(ciphertext) % 16 != 0:
            raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
        return _aes_cls(enc_key, _AES_CBC, _IV_ZERO).decrypt(ciphertext)

    @staticmethod
    def authenticate(key, message):
        return hmac_sha256(key, message)[:16]

    @staticmethod
    def verify(key, message, tag):
        return ct_equal(PinProtoV1.authenticate(key, message), tag)


# Protocol 2


class PinProtoV2:
    VERSION          = 2
    TOKEN_LENGTH     = 32     # pinToken byte count
    AUTH_TAG_LENGTH  = 32     # authenticate() output length
    NEW_PIN_ENC_LEN  = 80     # 16 (IV) + 64 (padded PIN)
    PIN_HASH_ENC_LEN = 32     # 16 (IV) + 16 (hash)

    @staticmethod
    def encapsulate(auth_priv, peer_cose_key):
        """HKDF-SHA-256 key derivation.  Returns (hmac_key, enc_key)."""
        z = _ecdh_shared_point(auth_priv, peer_cose_key)

        # HKDF-Extract
        salt = b"\x00" * 32
        prk = hmac_sha256(salt, z)

        # HKDF-Expand  (L = 32 -> single HMAC block each)
        hmac_key = hmac_sha256(prk, b"CTAP2 HMAC key\x01")
        enc_key  = hmac_sha256(prk, b"CTAP2 AES key\x01")
        return hmac_key, enc_key

    @staticmethod
    def encrypt(enc_key, plaintext):
        iv = os.urandom(16)
        ct = _aes_cls(enc_key, _AES_CBC, iv).encrypt(plaintext)
        return iv + ct

    @staticmethod
    def decrypt(enc_key, ciphertext):
        if len(ciphertext) < 32 or len(ciphertext) % 16 != 0:
            raise CTAPError(CTAP2_ERR_INVALID_PARAMETER)
        iv = ciphertext[:16]
        return _aes_cls(enc_key, _AES_CBC, iv).decrypt(ciphertext[16:])

    @staticmethod
    def authenticate(key, message):
        return hmac_sha256(key, message)       # full 32 bytes

    @staticmethod
    def verify(key, message, tag):
        return ct_equal(PinProtoV2.authenticate(key, message), tag)


# Protocol look-up


_PROTOCOLS = {
    PinProtoV1.VERSION: PinProtoV1,
    PinProtoV2.VERSION: PinProtoV2,
}


def get(version):
    """Return the protocol object for *version*, or None."""
    return _PROTOCOLS.get(version)


def supported_versions():
    """Return a list of supported protocol version numbers."""
    return list(_PROTOCOLS.keys())
