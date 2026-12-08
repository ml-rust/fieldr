//! Protocol client abstraction and protocol-level SBO wire frames.

use serde::{Deserialize, Serialize};

use crate::coalesce::RegisterBlock;
use crate::error::FieldResult;

/// Protocol-level phase of a Select-Before-Operate (SBO) wire frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum SboPhase {
    /// Select phase arming a target point on the wire.
    Select,
    /// Operate phase executing the previously selected wire command.
    Operate,
    /// Cancel phase clearing a pending wire selection.
    Cancel,
}

/// Protocol-level Select-Before-Operate (SBO) wire frame.
///
/// Represents only the wire payload for a single SBO phase. Supervisory TTL,
/// operator identity, and RBAC authorization are out of scope for `fieldr`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SboWireFrame {
    /// Target point or coil address on the field device.
    pub address: u32,
    /// Protocol SBO phase.
    pub phase: SboPhase,
    /// Raw protocol-specific payload bytes.
    pub payload: Vec<u8>,
}

impl SboWireFrame {
    /// Create a new [`SboWireFrame`].
    #[must_use]
    pub fn new(address: u32, phase: SboPhase, payload: Vec<u8>) -> Self {
        Self {
            address,
            phase,
            payload,
        }
    }
}

/// Synchronous I/O abstraction implemented by protocol clients.
pub trait ProtocolClient {
    /// Establish the underlying transport session.
    ///
    /// # Errors
    ///
    /// Returns [`crate::FieldError`] if the connection cannot be established.
    fn connect(&mut self) -> FieldResult<()>;

    /// Close the underlying transport session.
    ///
    /// # Errors
    ///
    /// Returns [`crate::FieldError`] if closing the transport fails.
    fn disconnect(&mut self) -> FieldResult<()>;

    /// Return `true` when the client session is currently connected.
    fn is_connected(&self) -> bool;

    /// Read raw bytes for a coalesced [`RegisterBlock`].
    ///
    /// # Errors
    ///
    /// Returns [`crate::FieldError`] on disconnect, timeout, or protocol error.
    fn read_block(&mut self, block: &RegisterBlock) -> FieldResult<Vec<u8>>;

    /// Send a protocol-level SBO wire frame and return raw device response bytes.
    ///
    /// # Errors
    ///
    /// Returns [`crate::FieldError`] on disconnect, timeout, or protocol error.
    fn send_sbo_frame(&mut self, frame: &SboWireFrame) -> FieldResult<Vec<u8>>;
}
