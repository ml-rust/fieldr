//! Pure-Rust IEC 60870-5-104 APCI, ASDU, and `CP56Time2a` wire codecs.

pub mod apci;
pub mod asdu;
pub mod time;

pub use apci::{
    APCI_CTRL_LEN, APCI_HEADER_LEN, APCI_MAX_LEN, APCI_MIN_LEN, APCI_START_BYTE, ApciFrame,
    MAX_ASDU_LEN, MAX_SEQ_NUM, UFunction,
};
pub use asdu::{
    ASDU_HEADER_LEN, Asdu, AsduHeader, COT_ACTIVATION, COT_ACTIVATION_CON, COT_ACTIVATION_TERM,
    COT_BACKGROUND_SCAN, COT_DEACTIVATION, COT_DEACTIVATION_CON, COT_INITIALIZED,
    COT_INTERROGATED_BY_STATION, COT_PERIODIC, COT_REQUEST, COT_SPONTANEOUS, ClockSync, IOA_LEN,
    Interrogation, MAX_IOA, MeasuredFloat, MeasuredFloatItem, QOI_STATION, Qds, SingleCommand,
    SinglePointTime, SinglePointTimeItem, Siq, TypeId, decode_ioa, encode_ioa,
};
pub use time::{CP56TIME2A_LEN, Cp56Time2a};
