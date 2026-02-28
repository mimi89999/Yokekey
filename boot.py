# boot.py - Claim USB as FIDO HID *before* the default CDC stack starts.
#
# MicroPython initialises the built-in USB CDC (REPL) between boot.py and
# main.py.  By calling usb.device.get().init() here we prevent the default
# serial device from ever enumerating - the host sees the FIDO HID gadget
# straight away.
#
# Recovery: hold BOOTSEL while plugging in -> UF2 mode -> re-flash firmware.

from config import KEEP_REPL
import usb_fido

usb_fido.init_usb(keep_repl=KEEP_REPL)
