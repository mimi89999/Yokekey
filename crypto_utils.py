# crypto_utils.py - HMAC-SHA256 and HKDF-SHA256 utilities.

import hashlib


def sha256(msg):
    """SHA-256 digest."""
    return hashlib.sha256(msg).digest()


def hmac_sha256(key, msg):
    """RFC 2104 HMAC-SHA-256."""
    block = 64
    if len(key) > block:
        key = sha256(key)
    key = key + b"\x00" * (block - len(key))
    o_pad = bytes(b ^ 0x5C for b in key)
    i_pad = bytes(b ^ 0x36 for b in key)
    return sha256(o_pad + sha256(i_pad + msg))


def hkdf_sha256(ikm, info, salt=None):
    """HKDF-SHA256 producing 32 bytes.  *salt* defaults to 32 zero bytes.

    Only a single expand block is computed (counter = 0x01), which is
    sufficient for a 32-byte output.
    """
    if salt is None:
        salt = b"\x00" * 32
    # Extract
    prk = hmac_sha256(salt, ikm)
    # Expand (single block)
    return hmac_sha256(prk, info + b"\x01")
