# usb_fido.py - USB HID FIDO2 interface for MicroPython ≥ 1.23 on RP2350.
#
# FIDO report descriptor per FIDO Alliance HID Protocol Spec §4:
# two 64-byte reports (IN + OUT), no report IDs.

import struct
import time
import machine
import usb.device
from usb.device.core import Interface, split_bmRequestType
from config import USB_VID, USB_PID, USB_MANUFACTURER, USB_PRODUCT

_EP_IN_FLAG = const(1 << 7)

# Control transfer stages
_STAGE_SETUP = const(1)
_STAGE_ACK = const(3)

# bmRequestType type field
_REQ_TYPE_STANDARD = const(0x0)
_REQ_TYPE_CLASS = const(0x1)

# HID descriptor types
_DESC_HID_TYPE = const(0x21)
_DESC_REPORT_TYPE = const(0x22)

# HID class requests
_REQ_GET_IDLE = const(0x02)
_REQ_GET_PROTOCOL = const(0x03)
_REQ_GET_DESCRIPTOR = const(0x06)
_REQ_SET_REPORT = const(0x09)
_REQ_SET_IDLE = const(0x0A)
_REQ_SET_PROTOCOL = const(0x0B)

# Interface class/subclass/protocol for FIDO HID
_CLASS_HID = const(0x03)
_SUBCLASS_NONE = const(0x00)
_PROTOCOL_NONE = const(0x00)

# IN + OUT interrupt endpoints
_NUM_EPS = const(2)

FIDO_REPORT_DESC = bytes([
    0x06, 0xD0, 0xF1,   # Usage Page (FIDO Alliance - 0xF1D0)
    0x09, 0x01,          # Usage (U2F HID Authenticator Device)
    0xA1, 0x01,          # Collection (Application)
    0x09, 0x20,          #   Usage (Input Report Data)
    0x15, 0x00,          #   Logical Minimum (0)
    0x26, 0xFF, 0x00,    #   Logical Maximum (255)
    0x75, 0x08,          #   Report Size (8)
    0x95, 0x40,          #   Report Count (64)
    0x81, 0x02,          #   Input (Data, Variable, Absolute)
    0x09, 0x21,          #   Usage (Output Report Data)
    0x15, 0x00,          #   Logical Minimum (0)
    0x26, 0xFF, 0x00,    #   Logical Maximum (255)
    0x75, 0x08,          #   Report Size (8)
    0x95, 0x40,          #   Report Count (64)
    0x91, 0x02,          #   Output (Data, Variable, Absolute)
    0xC0,                # End Collection
])

# Singleton created by init_usb(), shared with main.py via get_interface().
_fido_iface = None


class FIDOHIDInterface(Interface):
    """FIDO2/CTAP USB HID interface.

    Set on_rx to a callback to receive 64-byte OUT reports.
    Call send() to transmit 64-byte IN reports.
    """

    def __init__(self):
        super().__init__()
        self.on_rx = None
        self._in_ep = None
        self._out_ep = None
        self._out_buf = bytearray(64)
        self._set_report_buf = bytearray(64)
        self._idle_rate = 0
        self._protocol = 1  # 0 = boot, 1 = report; default report

    #  descriptor construction

    def num_eps(self):
        return _NUM_EPS

    def desc_cfg(self, desc, itf_num, ep_num, strs):
        i_str = len(strs)
        strs.append("FIDO2 HID")

        desc.interface(
            itf_num,
            _NUM_EPS,
            _CLASS_HID,
            _SUBCLASS_NONE,
            _PROTOCOL_NONE,
            i_str,
        )

        # HID descriptor (9 bytes, one subordinate report descriptor)
        desc.pack(
            "<BBHBBBH",
            9,                            # bLength
            _DESC_HID_TYPE,               # bDescriptorType
            0x0110,                       # bcdHID  1.10
            0,                            # bCountryCode
            1,                            # bNumDescriptors
            _DESC_REPORT_TYPE,            # bDescriptorType (report)
            len(FIDO_REPORT_DESC),        # wDescriptorLength
        )

        # IN endpoint (device -> host), 64-byte interrupt
        self._in_ep = ep_num | _EP_IN_FLAG
        desc.endpoint(self._in_ep, "interrupt", 64, 5)

        # OUT endpoint (host -> device), 64-byte interrupt
        self._out_ep = ep_num + 1
        desc.endpoint(self._out_ep, "interrupt", 64, 5)

    #  lifecycle

    def on_open(self):
        super().on_open()
        self._submit_out()

    #  interrupt transfers

    def _submit_out(self):
        """Arm the OUT endpoint with a receive buffer."""
        self.submit_xfer(self._out_ep, self._out_buf, self._out_cb)

    def _out_cb(self, ep, result, xferred_bytes):
        """Completion callback for the OUT interrupt endpoint."""
        if result == 0 and self.on_rx:
            self.on_rx(bytes(self._out_buf[:xferred_bytes]))
        if self.is_open():
            self._submit_out()

    def send(self, data, timeout_ms=100):
        """Send a 64-byte IN report to the host.

        Returns True on success, False on timeout or if not open.
        """
        deadline = time.ticks_add(time.ticks_ms(), timeout_ms)
        while self.is_open() and self.xfer_pending(self._in_ep):
            if time.ticks_diff(deadline, time.ticks_ms()) <= 0:
                return False
            machine.idle()
        if not self.is_open():
            return False
        self.submit_xfer(self._in_ep, data)
        return True

    #  control transfers

    def on_interface_control_xfer(self, stage, request):
        bmRequestType, bRequest, wValue, _, wLength = struct.unpack(
            "BBHHH", request
        )
        _, req_type, _ = split_bmRequestType(bmRequestType)

        if stage == _STAGE_SETUP:
            return self._handle_setup(req_type, bRequest, wValue, wLength)

        if stage == _STAGE_ACK:
            return self._handle_ack(req_type, bRequest, wValue, wLength)

        return True  # allow DATA stage to proceed

    def _handle_setup(self, req_type, bRequest, wValue, wLength):
        if req_type == _REQ_TYPE_STANDARD:
            if bRequest == _REQ_GET_DESCRIPTOR:
                dtype = wValue >> 8
                if dtype == _DESC_HID_TYPE:
                    return self._hid_descriptor()
                if dtype == _DESC_REPORT_TYPE:
                    self._protocol = 1
                    return FIDO_REPORT_DESC
        elif req_type == _REQ_TYPE_CLASS:
            if bRequest == _REQ_GET_IDLE:
                return bytes([self._idle_rate])
            if bRequest == _REQ_GET_PROTOCOL:
                return bytes([self._protocol])
            if bRequest in (_REQ_SET_IDLE, _REQ_SET_PROTOCOL):
                return True
            if bRequest == _REQ_SET_REPORT:
                return self._set_report_buf
        return False  # STALL unsupported requests

    def _handle_ack(self, req_type, bRequest, wValue, wLength):
        if req_type == _REQ_TYPE_CLASS:
            if bRequest == _REQ_SET_IDLE:
                self._idle_rate = wValue >> 8
            elif bRequest == _REQ_SET_PROTOCOL:
                self._protocol = wValue
            elif bRequest == _REQ_SET_REPORT:
                report_data = self._set_report_buf
                if wLength < len(report_data):
                    report_data = memoryview(self._set_report_buf)[:wLength]
                if self.on_rx:
                    self.on_rx(bytes(report_data))
        return True

    def _hid_descriptor(self):
        """Build and return the 9-byte HID descriptor."""
        buf = bytearray(9)
        struct.pack_into(
            "<BBHBBBH",
            buf, 0,
            9,                        # bLength
            _DESC_HID_TYPE,           # bDescriptorType
            0x0110,                   # bcdHID  1.10
            0,                        # bCountryCode
            1,                        # bNumDescriptors
            _DESC_REPORT_TYPE,        # bDescriptorType (report)
            len(FIDO_REPORT_DESC),    # wDescriptorLength
        )
        return buf


def init_usb(keep_repl=False):
    """Create the FIDO HID interface and bring up the USB stack.

    Must be called from boot.py so the device enumerates before the
    default CDC (REPL) stack is initialised.

    The interface instance is stored as a module-level singleton;
    retrieve it later with get_interface().
    """
    global _fido_iface
    _fido_iface = FIDOHIDInterface()

    usb.device.get().init(
        _fido_iface,
        builtin_driver=keep_repl,
        manufacturer_str=USB_MANUFACTURER,
        product_str=USB_PRODUCT,
        id_vendor=USB_VID,
        id_product=USB_PID,
    )


def get_interface():
    """Return the FIDOHIDInterface created by init_usb().

    Raises RuntimeError if init_usb() has not been called yet (i.e.
    boot.py is missing or didn't run).
    """
    if _fido_iface is None:
        raise RuntimeError("init_usb() not called - is boot.py installed?")
    return _fido_iface
