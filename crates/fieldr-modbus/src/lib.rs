//! Pure-Rust Modbus TCP/RTU PDU codecs and register-block coalescing.

pub mod coalesce;
pub mod crc;
pub mod frame;

pub use coalesce::{
    MODBUS_MAX_COILS, MODBUS_MAX_HOLDING_REGISTERS, coalesce_coils, coalesce_holding_registers,
};
pub use crc::crc16_modbus;
pub use frame::{
    ExceptionCode, FunctionCode, MBAP_HEADER_LEN, MODBUS_TCP_PROTOCOL_ID, MbapHeader, ModbusPdu,
    ModbusRtuFrame, ModbusTcpFrame,
};
