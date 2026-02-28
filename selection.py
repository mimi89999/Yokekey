# selection.py - authenticatorSelection (0x0B).
#
# CTAP 2.1 §6.9: the platform sends this to let the user pick which
# authenticator to use when multiple are attached.  The authenticator
# waits for user presence and returns success.

import authenticator
import user_presence
from ctap_defs import (
    CTAPError,
    CMD_SELECTION,
    CTAP2_ERR_USER_ACTION_TIMEOUT,
    CTAP2_ERR_OPERATION_DENIED,
)


@authenticator.command(CMD_SELECTION)
def selection(_params):
    """authenticatorSelection - CTAP2 §6.9.

    Wait for user presence and return CTAP2_OK.
    """
    if not user_presence.check():
        raise CTAPError(CTAP2_ERR_USER_ACTION_TIMEOUT)
    return None
