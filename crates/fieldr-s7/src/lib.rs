//! Pure-Rust TPKT/COTP/S7comm read-only PDU codec and address parser.

pub mod address;
pub mod pdu;

pub use address::{S7Address, S7Area, S7DataType};
pub use pdu::{
    DEFAULT_S7_PDU_SIZE, S7ReadItem, S7ReadItemResult, S7ReadRequest, S7ReadResponse, S7ReturnCode,
    decode_tpkt_read_response, encode_tpkt_read_request, pack_read_items,
};
