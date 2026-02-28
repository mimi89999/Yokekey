# ec_p256.py - NIST P-256 ECDSA via the _ec_p256 C module (mbedtls).
#
# EC math is done in C for constant-time operation; this file handles
# int <-> bytes conversions and COSE/DER encoding.

import _ec_p256

# curve order
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


# key derivation
def private_to_public(priv):
    """Return (x, y) public key for an integer private key."""
    priv_bytes = priv.to_bytes(32, "big")
    xy = _ec_p256.compute_public_key(priv_bytes)
    x = int.from_bytes(xy[:32], "big")
    y = int.from_bytes(xy[32:], "big")
    return (x, y)


# signing
def ecdsa_sign(priv, hash32, k_bytes=None):
    """ECDSA sign.  Returns (r, s) with low-S normalisation.

    k_bytes is ignored; the nonce comes from mbedtls ctr_drbg.
    """
    priv_bytes = priv.to_bytes(32, "big")
    rs = _ec_p256.sign(priv_bytes, bytes(hash32))
    r = int.from_bytes(rs[:32], "big")
    s = int.from_bytes(rs[32:], "big")
    return (r, s)


# ECDH
def ecdh(priv, peer_x, peer_y):
    """Return 32-byte x-coordinate of priv * (peer_x, peer_y).

    Peer point is validated on the curve inside the C module.
    """
    priv_bytes = priv.to_bytes(32, "big")
    peer_pub = bytes(peer_x) + bytes(peer_y)
    return _ec_p256.ecdh(priv_bytes, peer_pub)


# COSE encoding
def encode_pubkey_cose(pub):
    """Build a COSE_Key dict for ES256 from (x_int, y_int)."""
    x, y = pub
    return {
        1:  2,          # kty: EC2
        3: -7,          # alg: ES256
       -1:  1,          # crv: P-256
       -2:  x.to_bytes(32, "big"),
       -3:  y.to_bytes(32, "big"),
    }


# DER signature encoding
def _int_to_der_int(v):
    """Encode a non-negative integer as a DER INTEGER payload."""
    b = v.to_bytes(32, "big").lstrip(b"\x00") or b"\x00"
    if b[0] & 0x80:
        b = b"\x00" + b
    return b


def encode_der_sig(r, s):
    """DER-encode an ECDSA signature from (r, s) ints."""
    rb = _int_to_der_int(r)
    sb = _int_to_der_int(s)
    inner = bytes([0x02, len(rb)]) + rb + bytes([0x02, len(sb)]) + sb
    return bytes([0x30, len(inner)]) + inner
