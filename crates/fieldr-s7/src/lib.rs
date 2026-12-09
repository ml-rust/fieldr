//! Pure-Rust TPKT/COTP/S7comm handshake, read-only PDU codec, and address parser.

pub mod address;
pub mod handshake;
pub mod pdu;

pub use address::{S7Address, S7Area, S7DataType};
pub use handshake::{
    CotpConnection, DEFAULT_COTP_TPDU_SIZE, DEFAULT_S7_SRC_TSAP, S7SetupCommunication,
    decode_tpkt_cotp_cc, decode_tpkt_cotp_cr, decode_tpkt_setup_communication_request,
    decode_tpkt_setup_communication_response, encode_tpkt_cotp_cc, encode_tpkt_cotp_cr,
    encode_tpkt_setup_communication_request, encode_tpkt_setup_communication_response,
};
pub use pdu::{
    DEFAULT_S7_PDU_SIZE, S7ReadItem, S7ReadItemResult, S7ReadRequest, S7ReadResponse, S7ReturnCode,
    S7ValueType, decode_tpkt_read_response, decode_tpkt_read_values, encode_tpkt_read_request,
    encode_tpkt_read_response, pack_read_items,
};
