//! CTAP1 / CTAP2 status codes defined by the FIDO Alliance CTAP specification.

/// Standard CTAP2 response status codes (Table in CTAP 2.1 Section 8.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum CtapStatus {
    /// Indicates successful response.
    Ok = 0x00,
    /// The command is not a valid CTAP command or is not supported.
    InvalidCommand = 0x01,
    /// The command included an invalid parameter.
    InvalidParameter = 0x02,
    /// Invalid message or item length.
    InvalidLength = 0x03,
    /// Invalid message sequencing.
    InvalidSeq = 0x04,
    /// Message timed out.
    Timeout = 0x05,
    /// Channel busy.
    ChannelBusy = 0x06,
    /// Command requires channel lock.
    LockRequired = 0x0A,
    /// Command not allowed on this CID.
    InvalidChannel = 0x0B,
    /// Invalid/unexpected CBOR error.
    CborUnexpectedType = 0x11,
    /// Error when parsing CBOR.
    InvalidCbor = 0x12,
    /// Missing non-optional parameter.
    MissingParameter = 0x14,
    /// Limit for number of items exceeded.
    LimitExceeded = 0x15,
    /// Unsupported extension.
    UnsupportedExtension = 0x16,
    /// Valid credential found in the exclude list.
    CredentialExcluded = 0x19,
    /// Lengthy operation is in progress.
    Processing = 0x21,
    /// Credential not valid for the authenticator.
    InvalidCredential = 0x22,
    /// Authentication is waiting for user interaction.
    UserActionPending = 0x23,
    /// Processing, lengthy operation is in progress.
    OperationPending = 0x24,
    /// No request is pending.
    NoOperations = 0x25,
    /// Authenticator does not support requested algorithm.
    UnsupportedAlgorithm = 0x26,
    /// Not authorized for requested operation.
    OperationDenied = 0x27,
    /// Internal key storage is full.
    KeyStoreFull = 0x28,
    /// Unsupported option.
    UnsupportedOption = 0x2B,
    /// Not a valid option for current operation.
    InvalidOption = 0x2C,
    /// Pending keep alive was cancelled.
    KeepAliveCancel = 0x2D,
    /// No valid credentials provided.
    NoCredentials = 0x2E,
    /// A user action timeout occurred.
    UserActionTimeout = 0x2F,
    /// Continuation command, such as `authenticatorGetNextAssertion`, not allowed.
    NotAllowed = 0x30,
    /// PIN Invalid.
    PinInvalid = 0x31,
    /// PIN Blocked.
    PinBlocked = 0x32,
    /// PIN authentication, `pinUvAuthParam`, verification failed.
    PinAuthInvalid = 0x33,
    /// PIN authentication using `pinUvAuthToken` blocked; power cycle required.
    PinAuthBlocked = 0x34,
    /// No PIN has been set.
    PinNotSet = 0x35,
    /// A `pinUvAuthToken` is required for the selected operation.
    PinRequired = 0x36,
    /// PIN policy violation.
    PinPolicyViolation = 0x37,
    /// `pinUvAuthToken` expired on authenticator.
    PinTokenExpired = 0x38,
    /// Authenticator cannot handle this request due to memory constraints.
    RequestTooLarge = 0x39,
    /// The current operation has timed out.
    ActionTimeout = 0x3A,
    /// User presence is required for the requested operation.
    UpRequired = 0x3B,
    /// Other unspecified error.
    Other = 0x7F,
}

impl CtapStatus {
    /// Return the wire status byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}
