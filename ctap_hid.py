# ctap_hid.py - CTAP HID transport layer (§11).
#
# Packet framing, multi-packet reassembly, channel management,
# and HID-level command dispatch (INIT, PING, WINK, CANCEL).
#
# CBOR commands are NOT processed here.  When a complete CBOR
# message arrives it is buffered and can be retrieved by the main
# loop via get_pending_cbor().  The main loop processes the command
# (which may block on user presence) and feeds the response back
# through frame_cbor_response().

import struct
import time
from ctap_defs import (
    PACKET_SIZE, INIT_DATA_LEN, CONT_DATA_LEN,
    CID_BROADCAST, TRANSACTION_TIMEOUT_MS,
    CTAPHID_INIT, CTAPHID_PING, CTAPHID_CBOR,
    CTAPHID_CANCEL, CTAPHID_WINK,
    CTAPHID_ERROR, CTAPHID_KEEPALIVE,
    CAP_WINK, CAP_CBOR, CAP_NMSG,
    HIDERR_INVALID_CMD, HIDERR_INVALID_LEN,
    HIDERR_INVALID_SEQ, HIDERR_MSG_TIMEOUT,
    HIDERR_CHANNEL_BUSY, HIDERR_INVALID_CID, HIDERR_OTHER,
)
from config import FW_MAJOR, FW_MINOR, FW_BUILD, MAX_MSG_SIZE


# Packet framing (module-level, reusable)
def _frame(cid, cmd, payload):
    """Split a response into 64-byte HID IN reports."""
    packets = []
    total = len(payload)

    pkt = bytearray(PACKET_SIZE)
    struct.pack_into(">I", pkt, 0, cid)
    pkt[4] = 0x80 | cmd
    struct.pack_into(">H", pkt, 5, total)
    chunk = payload[:INIT_DATA_LEN]
    pkt[7:7 + len(chunk)] = chunk
    packets.append(bytes(pkt))

    offset = INIT_DATA_LEN
    seq = 0
    while offset < total:
        pkt = bytearray(PACKET_SIZE)
        struct.pack_into(">I", pkt, 0, cid)
        pkt[4] = seq & 0x7F
        chunk = payload[offset:offset + CONT_DATA_LEN]
        pkt[5:5 + len(chunk)] = chunk
        packets.append(bytes(pkt))
        offset += CONT_DATA_LEN
        seq += 1

    return packets


def _error_packet(cid, code):
    """Single-packet CTAPHID_ERROR response."""
    pkt = bytearray(PACKET_SIZE)
    struct.pack_into(">I", pkt, 0, cid)
    pkt[4] = 0x80 | CTAPHID_ERROR
    struct.pack_into(">H", pkt, 5, 1)
    pkt[7] = code
    return bytes(pkt)


# Public framing helpers (used by the main loop)
def frame_cbor_response(cid, resp_bytes):
    """Frame a CTAP2 CBOR response for *cid*."""
    return _frame(cid, CTAPHID_CBOR, resp_bytes)


def keepalive_packet(cid, status):
    """Build a single CTAPHID_KEEPALIVE packet."""
    pkt = bytearray(PACKET_SIZE)
    struct.pack_into(">I", pkt, 0, cid)
    pkt[4] = 0x80 | CTAPHID_KEEPALIVE
    struct.pack_into(">H", pkt, 5, 1)       # payload length = 1
    pkt[7] = status
    return bytes(pkt)


# Channel manager
class _ChannelManager:
    """Allocates and tracks CTAP HID channel IDs.
    CID 0 and 0xFFFFFFFF are reserved; IDs start at 1 with safe wraparound.
    At most _MAX_CHANNELS are tracked; when the limit is reached the oldest
    half is evicted (a simple amortised strategy that avoids per-alloc cost).
    """
    _MAX_CHANNELS = 16

    def __init__(self):
        self._next = 1
        self._active = []          # ordered by allocation time

    def allocate(self):
        cid = self._next
        self._next += 1
        if self._next == 0 or self._next >= CID_BROADCAST:
            self._next = 1
        if len(self._active) >= self._MAX_CHANNELS:
            # Evict the oldest half
            self._active = self._active[self._MAX_CHANNELS // 2:]
        self._active.append(cid)
        return cid

    def ensure(self, cid):
        """Mark *cid* as active (used on re-INIT of existing channel)."""
        if cid not in self._active:
            if len(self._active) >= self._MAX_CHANNELS:
                self._active = self._active[self._MAX_CHANNELS // 2:]
            self._active.append(cid)

    def is_valid(self, cid):
        return cid in self._active


# Main handler
class CTAPHIDHandler:
    """Stateful CTAP HID handler.

    Feed raw 64-byte OUT reports via process_packet().
    Call check_timeout() from the main loop to enforce the 500 ms
    transaction idle timeout.

    CBOR commands are *not* processed inline - they are deferred so
    the main loop can handle them cooperatively (sending keepalives
    and draining the TX queue while a command blocks on user presence).

    Use get_pending_cbor() to retrieve a waiting CBOR message and
    frame_cbor_response() to build the reply packets.
    """

    def __init__(self):
        self._channels = _ChannelManager()

        # Reassembly state
        self._rx_cid   = None
        self._rx_cmd   = None
        self._rx_total = 0
        self._rx_buf   = bytearray()
        self._rx_seq   = 0
        self._rx_ts    = 0

        # Deferred CBOR command
        self._cbor_cid     = None
        self._cbor_payload = None

        # Set by CTAPHID_CANCEL; cleared by get_pending_cbor().
        self.cancel_pending = False

    # Public API

    def process_packet(self, pkt):
        """Process one 64-byte HID OUT report.  Returns response packets."""
        if len(pkt) < PACKET_SIZE:
            pkt = bytes(pkt) + b'\x00' * (PACKET_SIZE - len(pkt))

        cid = struct.unpack(">I", pkt[0:4])[0]
        flag = pkt[4]

        if flag & 0x80:
            return self._on_init_packet(cid, flag, pkt)
        return self._on_cont_packet(cid, flag, pkt)

    def check_timeout(self):
        """Returns a timeout error packet list, or [] if nothing pending."""
        if self._rx_cid is None:
            return []
        if time.ticks_diff(time.ticks_ms(), self._rx_ts) > TRANSACTION_TIMEOUT_MS:
            err = [_error_packet(self._rx_cid, HIDERR_MSG_TIMEOUT)]
            self._reset_rx()
            return err
        return []

    def get_pending_cbor(self):
        """Return *(cid, payload)* if a CBOR command is waiting, else None.

        Clears the pending state so it is only returned once.
        Also resets the cancel flag for the new command.
        """
        if self._cbor_cid is not None:
            cid, payload = self._cbor_cid, self._cbor_payload
            self._cbor_cid = None
            self._cbor_payload = None
            self.cancel_pending = False
            return (cid, payload)
        return None

    # Packet handling

    def _on_init_packet(self, cid, flag, pkt):
        cmd = flag & 0x7F
        total = struct.unpack(">H", pkt[5:7])[0]
        chunk = pkt[7:7 + min(total, INIT_DATA_LEN)]

        # Broadcast INIT is always processed (spec: host error recovery)
        if cmd == CTAPHID_INIT and cid == CID_BROADCAST:
            self._reset_rx()
            return self._dispatch(cid, cmd, bytes(chunk[:total]))

        # CID 0 is reserved; reject it.
        if cid == 0:
            return [_error_packet(cid, HIDERR_INVALID_CID)]

        # Different CID while transaction in progress
        if self._rx_cid is not None and cid != self._rx_cid:
            return [_error_packet(cid, HIDERR_CHANNEL_BUSY)]

        # Same CID restarts the transaction
        if self._rx_cid is not None:
            self._reset_rx()

        # Non-INIT commands on an unallocated CID are invalid.
        # (INIT on a non-broadcast CID re-syncs and self-registers,
        #  so it is allowed through.)
        if cmd != CTAPHID_INIT and not self._channels.is_valid(cid):
            return [_error_packet(cid, HIDERR_INVALID_CID)]

        # Reject oversized messages before buffering
        if total > MAX_MSG_SIZE:
            return [_error_packet(cid, HIDERR_INVALID_LEN)]

        if total <= INIT_DATA_LEN:
            return self._dispatch(cid, cmd, bytes(chunk))

        # Multi-packet: start reassembly
        self._rx_cid   = cid
        self._rx_cmd   = cmd
        self._rx_total = total
        self._rx_buf   = bytearray(chunk)
        self._rx_seq   = 0
        self._rx_ts    = time.ticks_ms()
        return []

    def _on_cont_packet(self, cid, flag, pkt):
        seq = flag & 0x7F

        if self._rx_cid is None:
            return [_error_packet(cid, HIDERR_INVALID_CID)]

        if cid != self._rx_cid:
            return [_error_packet(cid, HIDERR_CHANNEL_BUSY)]

        if seq != self._rx_seq:
            self._reset_rx()
            return [_error_packet(cid, HIDERR_INVALID_SEQ)]

        remaining = self._rx_total - len(self._rx_buf)
        self._rx_buf += pkt[5:5 + min(CONT_DATA_LEN, remaining)]
        self._rx_seq += 1
        self._rx_ts = time.ticks_ms()

        if len(self._rx_buf) >= self._rx_total:
            payload = bytes(self._rx_buf[:self._rx_total])
            cid_out, cmd_out = self._rx_cid, self._rx_cmd
            self._reset_rx()
            return self._dispatch(cid_out, cmd_out, payload)

        return []

    # Command dispatch

    def _dispatch(self, cid, cmd, payload):
        try:
            if cmd == CTAPHID_INIT:
                return self._handle_init(cid, payload)
            if cmd == CTAPHID_PING:
                return _frame(cid, CTAPHID_PING, payload)
            if cmd == CTAPHID_CBOR:
                # Defer to the main loop for cooperative processing.
                self._cbor_cid = cid
                self._cbor_payload = payload
                return []
            if cmd == CTAPHID_CANCEL:
                self.cancel_pending = True
                return []
            if cmd == CTAPHID_WINK:
                return _frame(cid, CTAPHID_WINK, b'')
            return [_error_packet(cid, HIDERR_INVALID_CMD)]
        except Exception as exc:
            print("[ctaphid] dispatch error:", exc)
            return [_error_packet(cid, HIDERR_OTHER)]

    # CTAPHID_INIT

    def _handle_init(self, cid, payload):
        """Allocate or re-confirm a channel.

        Request:  8-byte nonce
        Response: nonce(8) | cid(4) | protocol(1) | ver(3) | caps(1)
        """
        if len(payload) < 8:
            return [_error_packet(cid, HIDERR_INVALID_LEN)]

        nonce = payload[:8]

        if cid == CID_BROADCAST:
            new_cid = self._channels.allocate()
        else:
            new_cid = cid
            self._channels.ensure(cid)

        resp = bytearray(17)
        resp[0:8] = nonce
        struct.pack_into(">I", resp, 8, new_cid)
        resp[12] = 2                      # CTAPHID protocol version
        resp[13] = FW_MAJOR
        resp[14] = FW_MINOR
        resp[15] = FW_BUILD
        resp[16] = CAP_WINK | CAP_CBOR | CAP_NMSG

        return _frame(cid, CTAPHID_INIT, bytes(resp))

    def _reset_rx(self):
        self._rx_cid   = None
        self._rx_cmd   = None
        self._rx_total = 0
        self._rx_buf   = bytearray()
        self._rx_seq   = 0
        self._rx_ts    = 0
