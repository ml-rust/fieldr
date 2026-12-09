//! Pure-Rust Modbus TCP/RTU PDU codecs and register-block coalescing.

pub mod bank;
pub mod coalesce;
pub mod crc;
pub mod frame;
pub mod value;

pub use bank::ModbusRegisterBank;
pub use coalesce::{
    MODBUS_MAX_COILS, MODBUS_MAX_HOLDING_REGISTERS, coalesce_coils, coalesce_holding_registers,
};
pub use crc::crc16_modbus;
pub use fieldr_core::{FieldError, FieldResult, RegisterBlock, RegisterItem};
pub use frame::{
    ExceptionCode, FunctionCode, MBAP_HEADER_LEN, MODBUS_MAX_PDU_LEN, MODBUS_MAX_WRITE_COILS,
    MODBUS_MAX_WRITE_REGISTERS, MODBUS_TCP_PROTOCOL_ID, MbapHeader, ModbusPdu, ModbusRtuFrame,
    ModbusTcpFrame,
};
pub use value::{RegisterType, RegisterValue, WordOrder, decode_registers, encode_registers};
