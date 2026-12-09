//! Error types for industrial field-bus codecs and clients.

use thiserror::Error;

/// Result alias using [`FieldError`].
pub type FieldResult<T> = Result<T, FieldError>;

/// Error returned by wire codecs, address parsers, coalescers, and clients.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum FieldError {
    /// Address string or numeric offset is invalid.
    #[error("invalid address '{address}': {reason}")]
    InvalidAddress {
        /// Raw address input.
        address: String,
        /// Explanation of why parsing or validation failed.
        reason: String,
    },

    /// Wire frame failed structural validation.
    #[error("invalid frame: {0}")]
    InvalidFrame(String),

    /// Wire buffer length does not match header or minimum frame size.
    #[error("invalid frame length: expected {expected}, got {actual}")]
    InvalidLength {
        /// Expected byte count or minimum bound.
        expected: usize,
        /// Actual byte count received.
        actual: usize,
    },

    /// Frame checksum or CRC mismatch.
    #[error("invalid checksum: expected 0x{expected:04x}, got 0x{actual:04x}")]
    InvalidChecksum {
        /// Expected checksum value.
        expected: u16,
        /// Actual checksum value on the wire.
        actual: u16,
    },

    /// Remote device returned a protocol-level exception code.
    #[error("protocol exception on function 0x{function:02x}: code 0x{code:02x}")]
    ProtocolException {
        /// Function or service code.
        function: u8,
        /// Protocol exception or return code.
        code: u8,
    },

    /// Value cannot be represented in the target wire type without loss.
    #[error("invalid value: {0}")]
    InvalidValue(String),

    /// Function code or command is not supported by this codec.
    #[error("unsupported function code 0x{0:02x}")]
    UnsupportedFunction(u8),

    /// Register coalescing or PDU packing exceeded protocol bounds.
    #[error("coalesce limit exceeded: {0}")]
    CoalesceLimit(String),

    /// Client transport is not connected.
    #[error("client disconnected")]
    Disconnected,

    /// Operation exceeded its deadline.
    #[error("operation timed out")]
    Timeout,

    /// Underlying transport I/O error message.
    #[error("transport I/O error: {0}")]
    Io(String),
}
