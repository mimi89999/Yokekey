# reset.py - authenticatorReset (0x07).
#
# Erases the group_secret established during pairing and the PIN
# state, rendering all previously derived credentials unusable.
# The authenticator must be re-paired before it can create new
# credentials.
#
# Per §6.6 the reset command requires user presence and is only
# accepted within 10 seconds of power-up.

import time

import authenticator
import pairing
import pin_store
import user_presence
from ctap_defs import (
    CTAPError,
    CMD_RESET,
    CTAP2_ERR_NOT_ALLOWED,
    CTAP2_ERR_USER_ACTION_TIMEOUT,
)

# §6.6: reset is only accepted shortly after power-up.
_RESET_WINDOW_MS = 10_000
_boot_ticks = time.ticks_ms()


@authenticator.command(CMD_RESET)
def reset(_params):
    """authenticatorReset - CTAP2 §6.6."""
    # §6.6 step 1: reject if outside the post-boot window.
    if time.ticks_diff(time.ticks_ms(), _boot_ticks) > _RESET_WINDOW_MS:
        raise CTAPError(CTAP2_ERR_NOT_ALLOWED)

    if not user_presence.check():
        raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)

    pairing.clear()
    pin_store.reset()
    return None
