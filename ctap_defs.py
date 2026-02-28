# ctap_defs.py - CTAP protocol constants.
#
# CTAP HID transport constants, commands, error codes (§11)
# CTAP2 command bytes, status codes, GetInfo map keys (§6–8)
# MakeCredential / GetAssertion parameter and response map keys
# CTAPError exception for command handlers


# CTAP HID TRANSPORT (§11)


PACKET_SIZE   = 64     # bytes per HID report
INIT_DATA_LEN = 57     # payload bytes in an initialisation packet
CONT_DATA_LEN = 59     # payload bytes in a continuation packet

CID_BROADCAST = 0xFFFFFFFF

# The spec requires abandoning incomplete messages after this period.
TRANSACTION_TIMEOUT_MS = 500

# CTAP HID commands (bit 7 set on wire)
CTAPHID_PING      = 0x01
CTAPHID_MSG       = 0x03   # CTAP1 / U2F
CTAPHID_LOCK      = 0x04
CTAPHID_INIT      = 0x06
CTAPHID_WINK      = 0x08
CTAPHID_CBOR      = 0x10
CTAPHID_CANCEL    = 0x11
CTAPHID_KEEPALIVE = 0x3B
CTAPHID_ERROR     = 0x3F

# CTAP HID keepalive status codes
KEEPALIVE_STATUS_PROCESSING = 0x01
KEEPALIVE_STATUS_UP_NEEDED  = 0x02

# CTAP HID capabilities (INIT response byte)
CAP_WINK = 0x01
CAP_CBOR = 0x04     # device speaks CTAP2
CAP_NMSG = 0x08     # device does NOT speak CTAP1/U2F MSG

# CTAP HID error codes
HIDERR_INVALID_CMD   = 0x01
HIDERR_INVALID_PAR   = 0x02
HIDERR_INVALID_LEN   = 0x03
HIDERR_INVALID_SEQ   = 0x04
HIDERR_MSG_TIMEOUT   = 0x05
HIDERR_CHANNEL_BUSY  = 0x06
HIDERR_LOCK_REQUIRED = 0x0A
HIDERR_INVALID_CID   = 0x0B
HIDERR_OTHER         = 0x7F


# CTAP2 PROTOCOL (§6–8)


# Command bytes (first byte inside a CBOR payload)
CMD_MAKE_CREDENTIAL       = 0x01
CMD_GET_ASSERTION         = 0x02
CMD_GET_INFO              = 0x04
CMD_CLIENT_PIN            = 0x06
CMD_RESET                 = 0x07
CMD_GET_NEXT_ASSERTION    = 0x08
CMD_BIO_ENROLLMENT        = 0x09
CMD_CREDENTIAL_MANAGEMENT = 0x0A
CMD_SELECTION             = 0x0B
CMD_LARGE_BLOBS           = 0x0C
CMD_CONFIG                = 0x0D
# 0x40–0x7F reserved for vendor-specific commands
CMD_LINK_DEVICE               = 0x40

# Status codes
CTAP2_OK                        = 0x00
CTAP2_ERR_INVALID_COMMAND       = 0x01
CTAP2_ERR_INVALID_PARAMETER     = 0x02
CTAP2_ERR_INVALID_LENGTH        = 0x03
CTAP2_ERR_INVALID_SEQ           = 0x04
CTAP2_ERR_TIMEOUT               = 0x05
CTAP2_ERR_CHANNEL_BUSY          = 0x06
CTAP2_ERR_LOCK_REQUIRED         = 0x0A
CTAP2_ERR_INVALID_CHANNEL       = 0x0B
CTAP2_ERR_CBOR_UNEXPECTED_TYPE  = 0x11
CTAP2_ERR_INVALID_CBOR          = 0x12
CTAP2_ERR_MISSING_PARAMETER     = 0x14
CTAP2_ERR_LIMIT_EXCEEDED        = 0x15
CTAP2_ERR_UNSUPPORTED_EXTENSION = 0x16
CTAP2_ERR_CREDENTIAL_EXCLUDED   = 0x19
CTAP2_ERR_PROCESSING            = 0x21
CTAP2_ERR_INVALID_CREDENTIAL    = 0x22
CTAP2_ERR_USER_ACTION_PENDING   = 0x23
CTAP2_ERR_OPERATION_PENDING     = 0x24
CTAP2_ERR_NO_OPERATIONS         = 0x25
CTAP2_ERR_UNSUPPORTED_ALGORITHM = 0x26
CTAP2_ERR_OPERATION_DENIED      = 0x27
CTAP2_ERR_KEY_STORE_FULL        = 0x28
CTAP2_ERR_NO_OPERATION_PENDING  = 0x2A
CTAP2_ERR_UNSUPPORTED_OPTION    = 0x2B
CTAP2_ERR_INVALID_OPTION        = 0x2C
CTAP2_ERR_KEEPALIVE_CANCEL      = 0x2D
CTAP2_ERR_NO_CREDENTIALS        = 0x2E
CTAP2_ERR_USER_ACTION_TIMEOUT   = 0x2F
CTAP2_ERR_NOT_ALLOWED           = 0x30
CTAP2_ERR_PIN_INVALID           = 0x31
CTAP2_ERR_PIN_BLOCKED           = 0x32
CTAP2_ERR_PIN_AUTH_INVALID      = 0x33
CTAP2_ERR_PIN_AUTH_BLOCKED      = 0x34
CTAP2_ERR_PIN_NOT_SET           = 0x35
CTAP2_ERR_PIN_REQUIRED          = 0x36
CTAP2_ERR_PIN_POLICY_VIOLATION  = 0x37
CTAP2_ERR_PIN_TOKEN_EXPIRED     = 0x38
CTAP2_ERR_REQUEST_TOO_LARGE     = 0x39
CTAP2_ERR_ACTION_TIMEOUT        = 0x3A
CTAP2_ERR_UP_REQUIRED           = 0x3B
CTAP2_ERR_UV_BLOCKED            = 0x3C
CTAP2_ERR_INTEGRITY_FAILURE     = 0x3D
CTAP2_ERR_INVALID_SUBCOMMAND   = 0x3E
CTAP2_ERR_UV_INVALID            = 0x3F
CTAP2_ERR_UNAUTHORIZED_PERM     = 0x40
CTAP2_ERR_OTHER                 = 0x7F

# authenticatorGetInfo response map keys (§6.4)
INFO_VERSIONS              = 0x01
INFO_EXTENSIONS            = 0x02
INFO_AAGUID                = 0x03
INFO_OPTIONS               = 0x04
INFO_MAX_MSG_SIZE          = 0x05
INFO_PIN_UV_AUTH_PROTOCOLS = 0x06
INFO_MAX_CRED_COUNT        = 0x07
INFO_MAX_CRED_ID_LEN       = 0x08
INFO_TRANSPORTS            = 0x09
INFO_ALGORITHMS            = 0x0A
INFO_MAX_LARGE_BLOB        = 0x0B
INFO_FORCE_PIN_CHANGE      = 0x0C
INFO_MIN_PIN_LENGTH        = 0x0D
INFO_FIRMWARE_VERSION      = 0x0E
INFO_MAX_CRED_BLOB_LEN     = 0x0F
INFO_MAX_RPIDS_MIN_PIN     = 0x10
INFO_UV_MODALITY           = 0x12
INFO_REMAINING_DISC_CREDS  = 0x14

# authenticatorMakeCredential request map keys (§6.1)
MC_CLIENT_DATA_HASH    = 0x01
MC_RP                  = 0x02
MC_USER                = 0x03
MC_PUB_KEY_CRED_PARAMS = 0x04
MC_EXCLUDE_LIST        = 0x05
MC_EXTENSIONS          = 0x06
MC_OPTIONS             = 0x07
MC_PIN_UV_AUTH_PARAM   = 0x08
MC_PIN_UV_AUTH_PROTO    = 0x09

# authenticatorMakeCredential response map keys
MC_RESP_FMT       = 0x01
MC_RESP_AUTH_DATA  = 0x02
MC_RESP_ATT_STMT   = 0x03

# authenticatorGetAssertion request map keys (§6.2)
GA_RP_ID               = 0x01
GA_CLIENT_DATA_HASH    = 0x02
GA_ALLOW_LIST          = 0x03
GA_EXTENSIONS          = 0x04
GA_OPTIONS             = 0x05
GA_PIN_UV_AUTH_PARAM   = 0x06
GA_PIN_UV_AUTH_PROTO    = 0x07

# authenticatorGetAssertion response map keys
GA_RESP_CREDENTIAL          = 0x01
GA_RESP_AUTH_DATA           = 0x02
GA_RESP_SIGNATURE           = 0x03
GA_RESP_USER                = 0x04
GA_RESP_NUMBER_OF_CREDS     = 0x05

# Authenticator data flags
FLAG_UP = 0x01     # User Present
FLAG_UV = 0x04     # User Verified
FLAG_AT = 0x40     # Attested credential data included
FLAG_ED = 0x80     # Extension data included


# authenticatorLinkDevice (vendor 0x40) request map keys
LD_SUB_COMMAND      = 0x01
LD_PEER_PUBLIC_KEY  = 0x02   # COSE_Key map (peer's P-256 public key)

# authenticatorLinkDevice subcommands
LD_SUB_SOLO_INIT    = 0x00   # initialise as sole device (random secret)
LD_SUB_PAIR_BEGIN   = 0x01   # generate ephemeral keypair, return public key
LD_SUB_PAIR_FINISH  = 0x02   # receive peer public key, compute group_secret

# authenticatorLinkDevice response map keys
LD_RESP_PUBLIC_KEY  = 0x01   # COSE_Key map (own public key)


class CTAPError(Exception):
    """Raise in command handlers to return a CTAP2 error status.

    Usage: raise CTAPError(CTAP2_ERR_PIN_REQUIRED)

    The dispatch loop catches this and sends the code as the response.
    """
    def __init__(self, code):
        self.code = code
        super().__init__("CTAP 0x{:02X}".format(code))
