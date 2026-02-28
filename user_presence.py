# user_presence.py - User-presence check via physical button.
#
# Polls a GPIO pin (active-low, internal pull-up) and calls an
# optional *poll* callback while waiting so the caller can do
# housekeeping (send keepalives, drain TX queue, etc.).

import time
import machine
from config import UP_BUTTON_PIN, UP_TIMEOUT_MS

_button  = None     # machine.Pin instance
_poll_fn = None     # optional callback invoked every ~5 ms during wait
_cancel  = False    # set by cancel() to abort the current UP wait


class Cancelled(Exception):
    """Raised by check() when the operation is cancelled via CTAPHID_CANCEL."""
    pass


# Setup
def init():
    """Call once at startup.  Configures the GPIO pin with pull-up."""
    global _button
    _button = machine.Pin(UP_BUTTON_PIN, machine.Pin.IN, machine.Pin.PULL_UP)


def set_poll(fn):
    """Install (or clear) the poll callback for the next UP wait.

    *fn* is called roughly every 5 ms while check() is blocking.
    Pass None to clear.
    """
    global _poll_fn, _cancel
    _poll_fn = fn
    _cancel = False


def cancel():
    """Signal the current (or next) UP wait to abort.

    Called from the CTAPHID_CANCEL handler via the main-loop poll
    callback.  The next or current check() will raise Cancelled.
    """
    global _cancel
    _cancel = True


# Public API
def check(timeout_ms=None):
    """Wait for user to press the button.

    Calls the poll callback (if set) periodically while waiting.
    Returns True if the button was pressed, False on timeout.
    Raises Cancelled if cancel() was called during the wait.
    """
    global _cancel

    if timeout_ms is None:
        timeout_ms = UP_TIMEOUT_MS

    if _button is None:
        # Not initialised - fall through (allows desktop testing)
        return True

    deadline = time.ticks_add(time.ticks_ms(), timeout_ms)

    while time.ticks_diff(deadline, time.ticks_ms()) > 0:
        if _cancel:
            _cancel = False
            raise Cancelled()

        # Button is active-low (pressed = 0) with internal pull-up
        if _button.value() == 0:
            # Simple debounce: wait for release
            while _button.value() == 0:
                time.sleep_ms(10)
            return True

        if _poll_fn:
            _poll_fn()

        time.sleep_ms(5)

    return False
