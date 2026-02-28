#!/usr/bin/env python3
"""yokekey_pair - Initialise, reset, and pair a yokekey authenticator.

Usage:
    yokekey_pair.py solo          Solo-init (random group_secret, single device)
    yokekey_pair.py reset         Factory reset (erase group_secret + PIN)
    yokekey_pair.py pair          Pair with a simulated second authenticator
                                  and print the resulting group_secret

Requires: pip install fido2 cryptography
"""

import argparse
import hashlib
import hmac
import sys

from cryptography.hazmat.primitives.asymmetric import ec
from fido2.ctap2 import Ctap2
from fido2.hid import CtapHidDevice

# Vendor command constants (must match ctap_defs.py)
CMD_LINK_DEVICE    = 0x40
LD_SUB_COMMAND     = 0x01
LD_PEER_PUBLIC_KEY = 0x02
LD_RESP_PUBLIC_KEY = 0x01

LD_SUB_SOLO_INIT   = 0x00
LD_SUB_PAIR_BEGIN  = 0x01
LD_SUB_PAIR_FINISH = 0x02

CMD_RESET = 0x07


# Helpers
def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    return hmac.new(key, msg, hashlib.sha256).digest()


def hkdf_sha256(ikm: bytes, info: bytes, salt: bytes | None = None) -> bytes:
    """HKDF-SHA256 producing 32 bytes (single expand block)."""
    if salt is None:
        salt = b"\x00" * 32
    prk = hmac_sha256(salt, ikm)
    return hmac_sha256(prk, info + b"\x01")


def sort_pubkeys(ax: bytes, ay: bytes, bx: bytes, by: bytes) -> bytes:
    """Concatenate two public keys in sorted order (same as pairing.py)."""
    a = ax + ay
    b = bx + by
    return (a + b) if a <= b else (b + a)


def pub_to_cose(x: bytes, y: bytes) -> dict:
    """Build a COSE_Key map from raw x, y coordinates (32 bytes each)."""
    return {
        1:  2,      # kty: EC2
        3: -25,     # alg: ECDH-ES+HKDF-256
       -1:  1,      # crv: P-256
       -2:  x,
       -3:  y,
    }


def cose_to_xy(cose: dict) -> tuple[bytes, bytes]:
    """Extract (x, y) from a COSE_Key map."""
    return bytes(cose[-2]), bytes(cose[-3])


def hex32(data: bytes) -> str:
    """Format 32 bytes as a hex string with spaces every 8 bytes."""
    h = data.hex()
    return " ".join(h[i:i+16] for i in range(0, len(h), 16))


# Device discovery
def open_device() -> Ctap2:
    """Find and open the first FIDO HID device."""
    devices = list(CtapHidDevice.list_devices())
    if not devices:
        print("Error: no FIDO HID device found.", file=sys.stderr)
        sys.exit(1)
    if len(devices) > 1:
        print(f"Found {len(devices)} devices, using the first one.",
              file=sys.stderr)
    dev = devices[0]
    d = dev.descriptor
    print(f"Using: {d.product_name or '?'} ({d.vid:#06x}:{d.pid:#06x})")
    return Ctap2(dev)


def on_keepalive(status: int) -> None:
    if status == 2:
        print("  Touch the authenticator...", end="\r", flush=True)


# Commands
def cmd_solo(ctap: Ctap2) -> None:
    """Solo-init: generate a random group_secret on the device."""
    print("Sending solo-init (subcommand 0x00)...")
    ctap.send_cbor(
        CMD_LINK_DEVICE,
        {LD_SUB_COMMAND: LD_SUB_SOLO_INIT},
        on_keepalive=on_keepalive,
    )
    print("Solo-init complete.  Device has a fresh random group_secret.")


def cmd_reset(ctap: Ctap2) -> None:
    """Factory reset: erase group_secret and PIN state."""
    print("Sending authenticatorReset (0x07)...")
    ctap.send_cbor(CMD_RESET, on_keepalive=on_keepalive)
    print("Reset complete.  group_secret and PIN erased.")


def cmd_pair(ctap: Ctap2) -> None:
    """Pair with a simulated authenticator and print the group_secret."""

    # 1. Generate the simulated authenticator's keypair locally.
    sim_key = ec.generate_private_key(ec.SECP256R1())
    sim_pub = sim_key.public_key()
    sim_numbers = sim_pub.public_numbers()
    sim_x = sim_numbers.x.to_bytes(32, "big")
    sim_y = sim_numbers.y.to_bytes(32, "big")
    print("Simulated authenticator keypair generated.")

    # 2. pair_begin on the real authenticator -> get its public key.
    print("Sending pair_begin (subcommand 0x01)...")
    resp = ctap.send_cbor(
        CMD_LINK_DEVICE,
        {LD_SUB_COMMAND: LD_SUB_PAIR_BEGIN},
        on_keepalive=on_keepalive,
    )
    dev_cose = resp[LD_RESP_PUBLIC_KEY]
    dev_x, dev_y = cose_to_xy(dev_cose)
    print(f"  Device pubkey X: {dev_x.hex()}")
    print(f"  Device pubkey Y: {dev_y.hex()}")

    # 3. pair_finish on the real authenticator with simulated pubkey.
    print("Sending pair_finish (subcommand 0x02)...")
    ctap.send_cbor(
        CMD_LINK_DEVICE,
        {
            LD_SUB_COMMAND: LD_SUB_PAIR_FINISH,
            LD_PEER_PUBLIC_KEY: pub_to_cose(sim_x, sim_y),
        },
        on_keepalive=on_keepalive,
    )
    print("  Device has stored its group_secret.")

    # 4. Compute the same group_secret locally (simulated side).
    #    ECDH: shared_x = sim_priv * dev_pub
    dev_pub = ec.EllipticCurvePublicNumbers(
        int.from_bytes(dev_x, "big"),
        int.from_bytes(dev_y, "big"),
        ec.SECP256R1(),
    ).public_key()
    shared_key = sim_key.exchange(ec.ECDH(), dev_pub)  # raw x-coordinate

    sorted_pubs = sort_pubkeys(sim_x, sim_y, dev_x, dev_y)
    context = b"FIDO-LINK-v1" + sorted_pubs
    group_secret = hkdf_sha256(shared_key, context)

    print()
    print("-" * 60)
    print("Pairing complete!  Both sides derived the same group_secret.")
    print()
    print(f"  group_secret = {hex32(group_secret)}")
    print()
    print("The simulated authenticator can now derive identical")
    print("credential keys for any relying party.")
    print("-" * 60)


# CLI
def main() -> None:
    parser = argparse.ArgumentParser(
        description="Initialise, reset, or pair a yokekey authenticator.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("solo",  help="Solo-init (random group_secret)")
    sub.add_parser("reset", help="Factory reset")
    sub.add_parser("pair",  help="Pair with simulated authenticator")
    args = parser.parse_args()

    ctap = open_device()

    if args.command == "solo":
        cmd_solo(ctap)
    elif args.command == "reset":
        cmd_reset(ctap)
    elif args.command == "pair":
        cmd_pair(ctap)


if __name__ == "__main__":
    main()
