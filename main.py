# main.py - Entry point for the CTAP2 HID authenticator.
#
# Stack: USB HID -> CTAP HID framing -> main loop -> authenticator -> CBOR.
#
# The USB OUT callback only does fast, non-blocking HID work (INIT,
# PING, reassembly).  Complete CBOR messages are buffered by
# CTAPHIDHandler and processed in the main loop, which can send
# KEEPALIVE packets and drain the TX queue while a command blocks
# on user presence.
#
# To add a new CTAP2 command, create a file with an
# @authenticator.command handler and import it below.

import time
import usb_fido
import ctap_hid
import authenticator
import user_presence

from config import USB_VID, USB_PID, USB_PRODUCT
from ctap_defs import KEEPALIVE_STATUS_UP_NEEDED

# Import extension modules here
import get_info
import make_credential
import get_assertion
import client_pin
import reset
import selection
import pairing

TX_QUEUE_LIMIT       = 64      # drop oldest if host isn't reading
_KEEPALIVE_INTERVAL  = 100     # ms between KEEPALIVE packets


def main():
    fido = usb_fido.get_interface()
    user_presence.init()

    handler = ctap_hid.CTAPHIDHandler()

    # TX queue: HID-level responses (INIT, PING, WINK, errors) are
    # queued here from the USB callback and drained by the main loop.
    # CBOR responses and keepalives are also added here.
    tx_queue = []

    def on_rx(data):
        """USB OUT callback - fast, non-blocking."""
        try:
            responses = handler.process_packet(data)
            tx_queue.extend(responses)
        except Exception as exc:
            print("[main] packet error:", exc)

    fido.on_rx = on_rx

    def drain_tx():
        """Send queued HID IN reports to the host."""
        while len(tx_queue) > TX_QUEUE_LIMIT:
            tx_queue.pop(0)
        sent = 0
        while sent < len(tx_queue):
            try:
                fido.send(tx_queue[sent])
                sent += 1
            except OSError:
                break
        if sent:
            del tx_queue[:sent]

    def process_cbor(cid, payload):
        """Process a CBOR command cooperatively.

        Installs a poll callback that sends KEEPALIVE(UP_NEEDED) and
        drains the TX queue while waiting for user presence.  Also
        checks the HID handler's cancel flag so that CTAPHID_CANCEL
        can abort the operation.
        """
        last_ka = [0]

        def poll():
            now = time.ticks_ms()
            if time.ticks_diff(now, last_ka[0]) >= _KEEPALIVE_INTERVAL:
                ka = ctap_hid.keepalive_packet(cid, KEEPALIVE_STATUS_UP_NEEDED)
                tx_queue.append(ka)
                last_ka[0] = now
            drain_tx()
            if handler.cancel_pending:
                user_presence.cancel()

        user_presence.set_poll(poll)
        try:
            resp = authenticator.process(payload)
        finally:
            user_presence.set_poll(None)

        tx_queue.extend(ctap_hid.frame_cbor_response(cid, resp))

    print("[main] FIDO2 ready  VID=0x{:04X} PID=0x{:04X} '{}'".format(
        USB_VID, USB_PID, USB_PRODUCT))

    while True:
        # 1. Enforce HID reassembly timeout
        timeout_pkts = handler.check_timeout()
        if timeout_pkts:
            tx_queue.extend(timeout_pkts)

        # 2. Process a deferred CBOR command (may block on user presence)
        pending = handler.get_pending_cbor()
        if pending:
            cid, payload = pending
            process_cbor(cid, payload)

        # 3. Send queued packets to the host
        drain_tx()

        time.sleep_ms(1)


main()
