//! Pure-Rust industrial OT wire codecs, client I/O abstractions, and PDU coalescing.

pub use fieldr_core as core;
pub use fieldr_core::{
    CoalesceConfig, FieldError, FieldResult, ProtocolClient, Quality, RegisterBlock, RegisterItem,
    Sample, SboPhase, SboWireFrame, TimestampOrigin, Value, coalesce_register_blocks,
};
pub use fieldr_iec104 as iec104;
pub use fieldr_modbus as modbus;
pub use fieldr_s7 as s7;
