//! Core types, errors, register-block coalescing, and client traits for `fieldr`.

pub mod client;
pub mod coalesce;
pub mod error;
pub mod vtq;

pub use client::{ProtocolClient, SboPhase, SboWireFrame};
pub use coalesce::{CoalesceConfig, RegisterBlock, RegisterItem, coalesce_register_blocks};
pub use error::{FieldError, FieldResult};
pub use vtq::{Quality, Sample, TimestampOrigin, Value};
