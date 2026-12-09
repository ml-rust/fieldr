//! TPKT + COTP (`CR`/`CC`) and S7comm `SetupCommunication` (`0xF0`) handshake codecs.

use fieldr_core::{FieldError, FieldResult};

use crate::pdu::DEFAULT_S7_PDU_SIZE;

/// Default COTP TPDU size code (`0x0A` = 1024 bytes).
pub const DEFAULT_COTP_TPDU_SIZE: u8 = 0x0A;

/// Default S7 PG client calling TSAP (`0x0100`).
pub const DEFAULT_S7_SRC_TSAP: u16 = 0x0100;

const TPKT_VERSION: u8 = 0x03;
const TPKT_HEADER_LEN: usize = 4;
const COTP_PDU_CR: u8 = 0xE0;
const COTP_PDU_CC: u8 = 0xD0;
const COTP_DT_HEADER: [u8; 3] = [0x02, 0xF0, 0x80];
const COTP_FIXED_LEN: usize = 7;
const COTP_PARAM_TPDU_SIZE: u8 = 0xC0;
const COTP_PARAM_SRC_TSAP: u8 = 0xC1;
const COTP_PARAM_DST_TSAP: u8 = 0xC2;

const S7_PROTOCOL_ID: u8 = 0x32;
const S7_ROSCTR_JOB: u8 = 0x01;
const S7_ROSCTR_ACK_DATA: u8 = 0x03;
const S7_FUNC_SETUP_COMMUNICATION: u8 = 0xF0;
const S7_REQ_HEADER_LEN: usize = 10;
const S7_ACK_HEADER_LEN: usize = 12;
const S7_SETUP_PARAM_LEN: usize = 8;

/// ISO 8073 COTP Connection Request (`CR`) or Connection Confirm (`CC`) parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CotpConnection {
    /// Destination reference (`0x0000` in client `CR`, assigned by PLC in `CC`).
    pub dst_ref: u16,
    /// Source reference chosen by the sender.
    pub src_ref: u16,
    /// COTP transport class and option flags (`0x00` for S7 Class 0).
    pub class_option: u8,
    /// Encoded TPDU size exponent (`0x0A` = 1024 bytes, `0x09` = 512 bytes).
    pub tpdu_size: u8,
    /// Calling (source) TSAP identifier (parameter `0xC1`).
    pub src_tsap: u16,
    /// Called (destination) TSAP identifier (parameter `0xC2`).
    pub dst_tsap: u16,
}

impl CotpConnection {
    /// Build a standard S7 PG (`0x01`) COTP connection request for the given PLC `rack` and `slot`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidAddress`] when `rack > 7` or `slot > 31`.
    pub fn for_rack_slot(rack: u8, slot: u8) -> FieldResult<Self> {
        if rack > 7 {
            return Err(FieldError::InvalidAddress {
                address: format!("rack={rack},slot={slot}"),
                reason: format!("S7 rack {rack} out of 0..=7 range"),
            });
        }
        if slot > 31 {
            return Err(FieldError::InvalidAddress {
                address: format!("rack={rack},slot={slot}"),
                reason: format!("S7 slot {slot} out of 0..=31 range"),
            });
        }
        let dst_tsap = 0x0100 | (u16::from(rack) << 5) | u16::from(slot);
        Ok(Self {
            dst_ref: 0x0000,
            src_ref: 0x0001,
            class_option: 0x00,
            tpdu_size: DEFAULT_COTP_TPDU_SIZE,
            src_tsap: DEFAULT_S7_SRC_TSAP,
            dst_tsap,
        })
    }
}

/// Encode a TPKT + COTP Connection Request (`CR`, `0xE0`) packet.
///
/// # Errors
///
/// Returns [`FieldError::InvalidFrame`] if the encoded frame length exceeds `u16`.
pub fn encode_tpkt_cotp_cr(conn: &CotpConnection) -> FieldResult<Vec<u8>> {
    encode_tpkt_cotp(COTP_PDU_CR, conn)
}

/// Decode a TPKT + COTP Connection Request (`CR`, `0xE0`) packet.
///
/// # Errors
///
/// Returns [`FieldError`] on invalid TPKT/COTP headers, wrong PDU type, or truncated TLVs.
pub fn decode_tpkt_cotp_cr(bytes: &[u8]) -> FieldResult<CotpConnection> {
    decode_tpkt_cotp(COTP_PDU_CR, bytes)
}

/// Encode a TPKT + COTP Connection Confirm (`CC`, `0xD0`) packet.
///
/// # Errors
///
/// Returns [`FieldError::InvalidFrame`] if the encoded frame length exceeds `u16`.
pub fn encode_tpkt_cotp_cc(conn: &CotpConnection) -> FieldResult<Vec<u8>> {
    encode_tpkt_cotp(COTP_PDU_CC, conn)
}

/// Decode a TPKT + COTP Connection Confirm (`CC`, `0xD0`) packet.
///
/// # Errors
///
/// Returns [`FieldError`] on invalid TPKT/COTP headers, wrong PDU type, or truncated TLVs.
pub fn decode_tpkt_cotp_cc(bytes: &[u8]) -> FieldResult<CotpConnection> {
    decode_tpkt_cotp(COTP_PDU_CC, bytes)
}

fn encode_tpkt_cotp(pdu_type: u8, conn: &CotpConnection) -> FieldResult<Vec<u8>> {
    // Fixed COTP part after LI (6 bytes) + TPDU size (3) + SRC TSAP (4) + DST TSAP (4) = 17 bytes.
    let li: u8 = 17;
    let total_len = TPKT_HEADER_LEN + 1 + usize::from(li);
    let total_len_u16 = u16::try_from(total_len)
        .map_err(|_| FieldError::InvalidFrame("TPKT COTP frame length exceeds u16".to_owned()))?;

    let mut out = Vec::with_capacity(total_len);
    // TPKT header
    out.push(TPKT_VERSION);
    out.push(0x00);
    out.extend_from_slice(&total_len_u16.to_be_bytes());
    // COTP fixed header
    out.push(li);
    out.push(pdu_type);
    out.extend_from_slice(&conn.dst_ref.to_be_bytes());
    out.extend_from_slice(&conn.src_ref.to_be_bytes());
    out.push(conn.class_option);
    // TLV parameters: TPDU size (0xC0), calling TSAP (0xC1), called TSAP (0xC2)
    out.extend_from_slice(&[COTP_PARAM_TPDU_SIZE, 0x01, conn.tpdu_size]);
    out.push(COTP_PARAM_SRC_TSAP);
    out.push(0x02);
    out.extend_from_slice(&conn.src_tsap.to_be_bytes());
    out.push(COTP_PARAM_DST_TSAP);
    out.push(0x02);
    out.extend_from_slice(&conn.dst_tsap.to_be_bytes());
    Ok(out)
}

fn decode_tpkt_cotp(expected_pdu_type: u8, bytes: &[u8]) -> FieldResult<CotpConnection> {
    let min_len = TPKT_HEADER_LEN + COTP_FIXED_LEN;
    if bytes.len() < min_len {
        return Err(FieldError::InvalidLength {
            expected: min_len,
            actual: bytes.len(),
        });
    }
    validate_tpkt_header(bytes)?;

    let cotp = &bytes[TPKT_HEADER_LEN..];
    let li = usize::from(cotp[0]);
    if li < COTP_FIXED_LEN - 1 || 1 + li > cotp.len() {
        return Err(FieldError::InvalidLength {
            expected: 1 + li,
            actual: cotp.len(),
        });
    }
    let pdu_type = cotp[1];
    if pdu_type != expected_pdu_type {
        return Err(FieldError::InvalidFrame(format!(
            "expected COTP PDU type 0x{expected_pdu_type:02x}, got 0x{pdu_type:02x}"
        )));
    }
    let dst_ref = u16::from_be_bytes([cotp[2], cotp[3]]);
    let src_ref = u16::from_be_bytes([cotp[4], cotp[5]]);
    let class_option = cotp[6];

    let mut tpdu_size = DEFAULT_COTP_TPDU_SIZE;
    let mut src_tsap = 0u16;
    let mut dst_tsap = 0u16;

    let params = &cotp[COTP_FIXED_LEN..1 + li];
    let mut cursor = 0usize;
    while cursor < params.len() {
        if cursor + 2 > params.len() {
            return Err(FieldError::InvalidLength {
                expected: cursor + 2,
                actual: params.len(),
            });
        }
        let code = params[cursor];
        let len = usize::from(params[cursor + 1]);
        cursor += 2;
        if cursor + len > params.len() {
            return Err(FieldError::InvalidLength {
                expected: cursor + len,
                actual: params.len(),
            });
        }
        let val = &params[cursor..cursor + len];
        cursor += len;

        match (code, val) {
            (COTP_PARAM_TPDU_SIZE, [size]) => tpdu_size = *size,
            (COTP_PARAM_SRC_TSAP, [hi, lo]) => src_tsap = u16::from_be_bytes([*hi, *lo]),
            (COTP_PARAM_DST_TSAP, [hi, lo]) => dst_tsap = u16::from_be_bytes([*hi, *lo]),
            (COTP_PARAM_TPDU_SIZE | COTP_PARAM_SRC_TSAP | COTP_PARAM_DST_TSAP, _) => {
                return Err(FieldError::InvalidFrame(format!(
                    "invalid COTP parameter 0x{code:02x} length {len}"
                )));
            }
            _ => {}
        }
    }

    Ok(CotpConnection {
        dst_ref,
        src_ref,
        class_option,
        tpdu_size,
        src_tsap,
        dst_tsap,
    })
}

/// S7comm `SetupCommunication` (`0xF0`) PDU negotiation parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S7SetupCommunication {
    /// Client-assigned PDU reference echoed in the PLC response.
    pub pdu_ref: u16,
    /// Maximum number of parallel jobs initiated by the caller (AmQ calling).
    pub max_amq_calling: u16,
    /// Maximum number of parallel jobs accepted by the callee (AmQ called).
    pub max_amq_called: u16,
    /// Proposed or negotiated S7 PDU length in bytes.
    pub pdu_length: u16,
}

impl Default for S7SetupCommunication {
    fn default() -> Self {
        Self {
            pdu_ref: 0x0001,
            max_amq_calling: 1,
            max_amq_called: 1,
            pdu_length: DEFAULT_S7_PDU_SIZE,
        }
    }
}

/// Encode a TPKT + COTP DT + S7comm `SetupCommunication` (`0xF0`) Job request.
///
/// # Errors
///
/// Returns [`FieldError::InvalidFrame`] if `max_amq_calling`, `max_amq_called`, or `pdu_length` is zero.
pub fn encode_tpkt_setup_communication_request(
    setup: &S7SetupCommunication,
) -> FieldResult<Vec<u8>> {
    validate_setup_params(setup)?;
    let total_len = TPKT_HEADER_LEN + COTP_DT_HEADER.len() + S7_REQ_HEADER_LEN + S7_SETUP_PARAM_LEN;
    let total_len_u16 = u16::try_from(total_len)
        .map_err(|_| FieldError::InvalidFrame("TPKT frame length exceeds u16".to_owned()))?;

    let mut out = Vec::with_capacity(total_len);
    out.push(TPKT_VERSION);
    out.push(0x00);
    out.extend_from_slice(&total_len_u16.to_be_bytes());
    out.extend_from_slice(&COTP_DT_HEADER);
    // S7 Job header (10 bytes)
    out.push(S7_PROTOCOL_ID);
    out.push(S7_ROSCTR_JOB);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&setup.pdu_ref.to_be_bytes());
    out.extend_from_slice(&(S7_SETUP_PARAM_LEN as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    // SetupCommunication parameter block (8 bytes)
    out.push(S7_FUNC_SETUP_COMMUNICATION);
    out.push(0x00);
    out.extend_from_slice(&setup.max_amq_calling.to_be_bytes());
    out.extend_from_slice(&setup.max_amq_called.to_be_bytes());
    out.extend_from_slice(&setup.pdu_length.to_be_bytes());
    Ok(out)
}

/// Decode a TPKT + COTP DT + S7comm `SetupCommunication` (`0xF0`) Job request.
///
/// # Errors
///
/// Returns [`FieldError`] on invalid headers, function code, or zero negotiation parameters.
pub fn decode_tpkt_setup_communication_request(bytes: &[u8]) -> FieldResult<S7SetupCommunication> {
    let expected = TPKT_HEADER_LEN + COTP_DT_HEADER.len() + S7_REQ_HEADER_LEN + S7_SETUP_PARAM_LEN;
    if bytes.len() != expected {
        return Err(FieldError::InvalidLength {
            expected,
            actual: bytes.len(),
        });
    }
    validate_tpkt_header(bytes)?;
    if bytes[4..7] != COTP_DT_HEADER {
        return Err(FieldError::InvalidFrame(
            "expected COTP DT Data header [02, F0, 80]".to_owned(),
        ));
    }

    let s7 = &bytes[7..];
    if s7[0] != S7_PROTOCOL_ID {
        return Err(FieldError::InvalidFrame(format!(
            "invalid S7 protocol id 0x{:02x}",
            s7[0]
        )));
    }
    if s7[1] != S7_ROSCTR_JOB {
        return Err(FieldError::InvalidFrame(format!(
            "expected S7 Job (0x01), got 0x{:02x}",
            s7[1]
        )));
    }
    let pdu_ref = u16::from_be_bytes([s7[4], s7[5]]);
    let param_len = usize::from(u16::from_be_bytes([s7[6], s7[7]]));
    if param_len != S7_SETUP_PARAM_LEN {
        return Err(FieldError::InvalidLength {
            expected: S7_SETUP_PARAM_LEN,
            actual: param_len,
        });
    }
    parse_setup_param_block(
        pdu_ref,
        &s7[S7_REQ_HEADER_LEN..S7_REQ_HEADER_LEN + param_len],
    )
}

/// Encode a TPKT + COTP DT + S7comm `SetupCommunication` (`0xF0`) Ack-Data response.
///
/// # Errors
///
/// Returns [`FieldError::InvalidFrame`] if `max_amq_calling`, `max_amq_called`, or `pdu_length` is zero.
pub fn encode_tpkt_setup_communication_response(
    setup: &S7SetupCommunication,
) -> FieldResult<Vec<u8>> {
    validate_setup_params(setup)?;
    let total_len = TPKT_HEADER_LEN + COTP_DT_HEADER.len() + S7_ACK_HEADER_LEN + S7_SETUP_PARAM_LEN;
    let total_len_u16 = u16::try_from(total_len)
        .map_err(|_| FieldError::InvalidFrame("TPKT frame length exceeds u16".to_owned()))?;

    let mut out = Vec::with_capacity(total_len);
    out.push(TPKT_VERSION);
    out.push(0x00);
    out.extend_from_slice(&total_len_u16.to_be_bytes());
    out.extend_from_slice(&COTP_DT_HEADER);
    // S7 Ack-Data header (12 bytes)
    out.push(S7_PROTOCOL_ID);
    out.push(S7_ROSCTR_ACK_DATA);
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&setup.pdu_ref.to_be_bytes());
    out.extend_from_slice(&(S7_SETUP_PARAM_LEN as u16).to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.push(0x00); // err_class = 0
    out.push(0x00); // err_code = 0
    // SetupCommunication parameter block (8 bytes)
    out.push(S7_FUNC_SETUP_COMMUNICATION);
    out.push(0x00);
    out.extend_from_slice(&setup.max_amq_calling.to_be_bytes());
    out.extend_from_slice(&setup.max_amq_called.to_be_bytes());
    out.extend_from_slice(&setup.pdu_length.to_be_bytes());
    Ok(out)
}

/// Decode a TPKT + COTP DT + S7comm `SetupCommunication` (`0xF0`) Ack-Data response.
///
/// # Errors
///
/// Returns [`FieldError`] on invalid headers, non-zero S7 error class/code, or malformed parameters.
pub fn decode_tpkt_setup_communication_response(bytes: &[u8]) -> FieldResult<S7SetupCommunication> {
    let min_len = TPKT_HEADER_LEN + COTP_DT_HEADER.len() + S7_ACK_HEADER_LEN;
    if bytes.len() < min_len {
        return Err(FieldError::InvalidLength {
            expected: min_len,
            actual: bytes.len(),
        });
    }
    validate_tpkt_header(bytes)?;
    if bytes[4..7] != COTP_DT_HEADER {
        return Err(FieldError::InvalidFrame(
            "expected COTP DT Data header [02, F0, 80]".to_owned(),
        ));
    }

    let s7 = &bytes[7..];
    if s7[0] != S7_PROTOCOL_ID {
        return Err(FieldError::InvalidFrame(format!(
            "invalid S7 protocol id 0x{:02x}",
            s7[0]
        )));
    }
    if s7[1] != S7_ROSCTR_ACK_DATA {
        return Err(FieldError::InvalidFrame(format!(
            "expected S7 Ack-Data (0x03), got 0x{:02x}",
            s7[1]
        )));
    }
    let pdu_ref = u16::from_be_bytes([s7[4], s7[5]]);
    let param_len = usize::from(u16::from_be_bytes([s7[6], s7[7]]));
    let err_class = s7[10];
    let err_code = s7[11];
    if err_class != 0 || err_code != 0 {
        return Err(FieldError::ProtocolException {
            function: err_class,
            code: err_code,
        });
    }
    if param_len != S7_SETUP_PARAM_LEN || s7.len() < S7_ACK_HEADER_LEN + param_len {
        return Err(FieldError::InvalidLength {
            expected: S7_ACK_HEADER_LEN + S7_SETUP_PARAM_LEN,
            actual: s7.len(),
        });
    }
    parse_setup_param_block(
        pdu_ref,
        &s7[S7_ACK_HEADER_LEN..S7_ACK_HEADER_LEN + param_len],
    )
}

fn validate_tpkt_header(bytes: &[u8]) -> FieldResult<()> {
    if bytes[0] != TPKT_VERSION || bytes[1] != 0x00 {
        return Err(FieldError::InvalidFrame(format!(
            "invalid TPKT header prefix [{:02x}, {:02x}]",
            bytes[0], bytes[1]
        )));
    }
    let tpkt_len = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if tpkt_len != bytes.len() {
        return Err(FieldError::InvalidLength {
            expected: tpkt_len,
            actual: bytes.len(),
        });
    }
    Ok(())
}

fn validate_setup_params(setup: &S7SetupCommunication) -> FieldResult<()> {
    if setup.max_amq_calling == 0 || setup.max_amq_called == 0 || setup.pdu_length == 0 {
        return Err(FieldError::InvalidFrame(
            "S7 SetupCommunication parameters must be non-zero".to_owned(),
        ));
    }
    Ok(())
}

fn parse_setup_param_block(pdu_ref: u16, params: &[u8]) -> FieldResult<S7SetupCommunication> {
    if params.len() != S7_SETUP_PARAM_LEN {
        return Err(FieldError::InvalidLength {
            expected: S7_SETUP_PARAM_LEN,
            actual: params.len(),
        });
    }
    if params[0] != S7_FUNC_SETUP_COMMUNICATION {
        return Err(FieldError::InvalidFrame(format!(
            "expected S7 SetupCommunication function 0xF0, got 0x{:02x}",
            params[0]
        )));
    }
    let setup = S7SetupCommunication {
        pdu_ref,
        max_amq_calling: u16::from_be_bytes([params[2], params[3]]),
        max_amq_called: u16::from_be_bytes([params[4], params[5]]),
        pdu_length: u16::from_be_bytes([params[6], params[7]]),
    };
    validate_setup_params(&setup)?;
    Ok(setup)
}

#[cfg(test)]
mod tests {
    use fieldr_core::{FieldError, FieldResult};

    use super::{
        CotpConnection, S7SetupCommunication, decode_tpkt_cotp_cc, decode_tpkt_cotp_cr,
        decode_tpkt_setup_communication_request, decode_tpkt_setup_communication_response,
        encode_tpkt_cotp_cc, encode_tpkt_cotp_cr, encode_tpkt_setup_communication_request,
        encode_tpkt_setup_communication_response,
    };

    #[test]
    fn cotp_cr_and_cc_roundtrip() -> FieldResult<()> {
        let cr = CotpConnection::for_rack_slot(0, 2)?;
        let cr_wire = encode_tpkt_cotp_cr(&cr)?;
        assert_eq!(cr_wire.len(), 22);
        assert_eq!(&cr_wire[0..4], &[0x03, 0x00, 0x00, 0x16]);
        assert_eq!(cr_wire[4], 0x11);
        assert_eq!(cr_wire[5], 0xE0);
        let decoded_cr = decode_tpkt_cotp_cr(&cr_wire)?;
        assert_eq!(decoded_cr, cr);

        let cc = CotpConnection {
            dst_ref: cr.src_ref,
            src_ref: 0x0042,
            ..cr
        };
        let cc_wire = encode_tpkt_cotp_cc(&cc)?;
        assert_eq!(cc_wire.len(), 22);
        assert_eq!(cc_wire[5], 0xD0);
        let decoded_cc = decode_tpkt_cotp_cc(&cc_wire)?;
        assert_eq!(decoded_cc, cc);

        // Wrong PDU type rejected
        assert!(matches!(
            decode_tpkt_cotp_cc(&cr_wire),
            Err(FieldError::InvalidFrame(_))
        ));
        Ok(())
    }

    #[test]
    fn setup_communication_request_and_response_roundtrip() -> FieldResult<()> {
        let req = S7SetupCommunication {
            pdu_ref: 0x0007,
            max_amq_calling: 2,
            max_amq_called: 2,
            pdu_length: 480,
        };
        let req_wire = encode_tpkt_setup_communication_request(&req)?;
        assert_eq!(req_wire.len(), 25);
        assert_eq!(decode_tpkt_setup_communication_request(&req_wire)?, req);

        let resp = S7SetupCommunication {
            pdu_ref: 0x0007,
            max_amq_calling: 1,
            max_amq_called: 1,
            pdu_length: 240,
        };
        let resp_wire = encode_tpkt_setup_communication_response(&resp)?;
        assert_eq!(resp_wire.len(), 27);
        assert_eq!(decode_tpkt_setup_communication_response(&resp_wire)?, resp);
        Ok(())
    }

    #[test]
    fn setup_communication_reports_s7_error_class() {
        let err_wire = [
            0x03, 0x00, 0x00, 0x13, // TPKT (19 bytes)
            0x02, 0xF0, 0x80, // COTP DT
            0x32, 0x03, 0x00, 0x00, // S7 Ack-Data
            0x00, 0x01, // pdu_ref
            0x00, 0x00, // param_len = 0
            0x00, 0x00, // data_len = 0
            0x81, 0x04, // err_class = 0x81, err_code = 0x04
        ];
        assert_eq!(
            decode_tpkt_setup_communication_response(&err_wire),
            Err(FieldError::ProtocolException {
                function: 0x81,
                code: 0x04,
            })
        );
    }
}
