//! Pure-Rust TPKT / COTP / S7comm read-only PDU codec and PDU item packer.

use fieldr_core::{FieldError, FieldResult};

use crate::address::{S7Address, S7DataType};

/// Default negotiated S7comm PDU size in bytes (S7-300/400/1200 baseline).
pub const DEFAULT_S7_PDU_SIZE: u16 = 240;

const TPKT_VERSION: u8 = 0x03;
const TPKT_HEADER_LEN: usize = 4;
const COTP_DT_HEADER: [u8; 3] = [0x02, 0xF0, 0x80];
const S7_PROTOCOL_ID: u8 = 0x32;
const S7_ROSCTR_JOB: u8 = 0x01;
const S7_ROSCTR_ACK_DATA: u8 = 0x03;
const S7_FUNC_READ_VAR: u8 = 0x04;
const S7_REQ_HEADER_LEN: usize = 10;
const S7_ACK_HEADER_LEN: usize = 12;
const S7_READ_PARAM_HEADER_LEN: usize = 2;
const S7_ITEM_SPEC_LEN: usize = 12;
const S7_RESP_ITEM_HEADER_LEN: usize = 4;

/// Single read specification in an S7comm Read Variable (`0x04`) request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct S7ReadItem {
    /// Target S7 memory address.
    pub address: S7Address,
    /// Number of bytes (or 1 for a bit) to read.
    pub length: u16,
}

impl S7ReadItem {
    /// Create a read item using the natural byte width of `address`.
    #[must_use]
    pub const fn from_address(address: S7Address) -> Self {
        Self {
            address,
            length: address.byte_len(),
        }
    }

    /// Create a contiguous byte-block read item starting at `address`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] when `length == 0`.
    pub fn byte_block(address: S7Address, length: u16) -> FieldResult<Self> {
        if length == 0 {
            return Err(FieldError::InvalidFrame(
                "S7 read item length must be greater than zero".to_owned(),
            ));
        }
        Ok(Self { address, length })
    }

    fn encode_spec(&self) -> [u8; S7_ITEM_SPEC_LEN] {
        let len_bytes = self.length.to_be_bytes();
        let db_bytes = self.address.area().db_number().to_be_bytes();
        let bit_addr = self.address.wire_bit_address();
        [
            0x12, // Variable specification
            0x0A, // Length of following address specification (10 bytes)
            0x10, // Syntax ID: S7ANY
            self.address.data_type().transport_size(),
            len_bytes[0],
            len_bytes[1],
            db_bytes[0],
            db_bytes[1],
            self.address.area().area_code(),
            bit_addr[0],
            bit_addr[1],
            bit_addr[2],
        ]
    }
}

/// S7comm Read Variable (`0x04`) request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S7ReadRequest {
    /// Client-assigned PDU reference echoed in the response.
    pub pdu_ref: u16,
    /// Items to read in this PDU.
    pub items: Vec<S7ReadItem>,
}

/// Per-item return code in an S7comm Ack-Data response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum S7ReturnCode {
    /// `0xFF`: Success.
    Success,
    /// `0x05`: Address out of range.
    AddressOutOfRange,
    /// `0x06`: Data type not supported.
    TypeNotSupported,
    /// `0x0A`: Object does not exist.
    ObjectDoesNotExist,
    /// Any other wire return code byte.
    Other(u8),
}

impl S7ReturnCode {
    /// Convert a wire return code byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        match byte {
            0xFF => Self::Success,
            0x05 => Self::AddressOutOfRange,
            0x06 => Self::TypeNotSupported,
            0x0A => Self::ObjectDoesNotExist,
            other => Self::Other(other),
        }
    }
}

/// Single item payload in a decoded S7comm Read Variable response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S7ReadItemResult {
    /// Item return code.
    pub return_code: S7ReturnCode,
    /// Transport size byte from the response item header.
    pub transport_size: u8,
    /// Payload bytes (empty on non-success return codes).
    pub data: Vec<u8>,
}

/// Decoded S7comm Read Variable (`0x04`) Ack-Data response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct S7ReadResponse {
    /// Echoed PDU reference.
    pub pdu_ref: u16,
    /// Decoded per-item results.
    pub items: Vec<S7ReadItemResult>,
}

/// Pack [`S7ReadItem`]s into batches that fit within both request and response PDU budgets.
///
/// Accounts for the 10-byte S7 job header, 2-byte read parameter header, 12-byte item
/// specs on the request side, and the 12-byte Ack-Data header, 2-byte parameter header,
/// and 4-byte item header + even-padded payload on the response side.
///
/// # Errors
///
/// Returns [`FieldError::CoalesceLimit`] if `max_pdu_size` is too small for a single item
/// or if any item alone exceeds `max_pdu_size`.
pub fn pack_read_items(
    items: &[S7ReadItem],
    max_pdu_size: u16,
) -> FieldResult<Vec<Vec<S7ReadItem>>> {
    let budget = usize::from(max_pdu_size);
    let base_req = S7_REQ_HEADER_LEN + S7_READ_PARAM_HEADER_LEN;
    let base_resp = S7_ACK_HEADER_LEN + S7_READ_PARAM_HEADER_LEN;
    if budget < base_resp + S7_RESP_ITEM_HEADER_LEN + 1 {
        return Err(FieldError::CoalesceLimit(format!(
            "S7 max_pdu_size {max_pdu_size} is too small for read responses"
        )));
    }

    let mut batches: Vec<Vec<S7ReadItem>> = Vec::new();
    let mut current: Vec<S7ReadItem> = Vec::new();
    let mut req_len = base_req;
    let mut resp_len = base_resp;

    for &item in items {
        let item_data_len = usize::from(item.length);
        let padded_data_len = if item_data_len % 2 == 1 {
            item_data_len + 1
        } else {
            item_data_len
        };
        let item_resp_cost = S7_RESP_ITEM_HEADER_LEN + padded_data_len;

        if base_req + S7_ITEM_SPEC_LEN > budget || base_resp + item_resp_cost > budget {
            return Err(FieldError::CoalesceLimit(format!(
                "single S7 read item of {} bytes exceeds max_pdu_size {max_pdu_size}",
                item.length
            )));
        }

        if !current.is_empty()
            && (req_len + S7_ITEM_SPEC_LEN > budget
                || resp_len + item_resp_cost > budget
                || current.len() >= usize::from(u8::MAX))
        {
            batches.push(current);
            current = Vec::new();
            req_len = base_req;
            resp_len = base_resp;
        }

        current.push(item);
        req_len += S7_ITEM_SPEC_LEN;
        resp_len += item_resp_cost;
    }

    if !current.is_empty() {
        batches.push(current);
    }
    Ok(batches)
}

/// Encode an [`S7ReadRequest`] wrapped in TPKT (RFC 1006) + COTP DT (ISO 8073) headers.
///
/// # Errors
///
/// Returns [`FieldError::InvalidFrame`] if `request.items` is empty or exceeds 255 items.
pub fn encode_tpkt_read_request(request: &S7ReadRequest) -> FieldResult<Vec<u8>> {
    if request.items.is_empty() {
        return Err(FieldError::InvalidFrame(
            "S7 read request must contain at least one item".to_owned(),
        ));
    }
    let item_count = u8::try_from(request.items.len())
        .map_err(|_| FieldError::InvalidFrame("S7 read request exceeds 255 items".to_owned()))?;

    let param_len = S7_READ_PARAM_HEADER_LEN + request.items.len() * S7_ITEM_SPEC_LEN;
    let param_len_u16 = u16::try_from(param_len)
        .map_err(|_| FieldError::InvalidFrame("S7 parameter length exceeds u16".to_owned()))?;
    let total_len = TPKT_HEADER_LEN + COTP_DT_HEADER.len() + S7_REQ_HEADER_LEN + param_len;
    let total_len_u16 = u16::try_from(total_len)
        .map_err(|_| FieldError::InvalidFrame("TPKT frame length exceeds u16".to_owned()))?;

    let mut out = Vec::with_capacity(total_len);
    // TPKT header
    out.push(TPKT_VERSION);
    out.push(0x00);
    out.extend_from_slice(&total_len_u16.to_be_bytes());
    // COTP DT Data header
    out.extend_from_slice(&COTP_DT_HEADER);
    // S7 Job header (10 bytes)
    out.push(S7_PROTOCOL_ID);
    out.push(S7_ROSCTR_JOB);
    out.extend_from_slice(&0u16.to_be_bytes()); // reserved
    out.extend_from_slice(&request.pdu_ref.to_be_bytes());
    out.extend_from_slice(&param_len_u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes()); // data length = 0 for read request
    // Read Variable parameter block
    out.push(S7_FUNC_READ_VAR);
    out.push(item_count);
    for item in &request.items {
        out.extend_from_slice(&item.encode_spec());
    }

    Ok(out)
}

/// Decode a TPKT + COTP DT + S7comm Read Variable (`0x04`) Ack-Data response.
///
/// # Errors
///
/// Returns [`FieldError`] on TPKT/COTP/S7 header errors, protocol error classes, or
/// truncated item payloads.
pub fn decode_tpkt_read_response(bytes: &[u8]) -> FieldResult<S7ReadResponse> {
    let min_len = TPKT_HEADER_LEN + COTP_DT_HEADER.len() + S7_ACK_HEADER_LEN;
    if bytes.len() < min_len {
        return Err(FieldError::InvalidLength {
            expected: min_len,
            actual: bytes.len(),
        });
    }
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
    let data_len = usize::from(u16::from_be_bytes([s7[8], s7[9]]));
    let err_class = s7[10];
    let err_code = s7[11];
    if err_class != 0 || err_code != 0 {
        return Err(FieldError::ProtocolException {
            function: err_class,
            code: err_code,
        });
    }

    let expected_s7_len = S7_ACK_HEADER_LEN + param_len + data_len;
    if s7.len() < expected_s7_len {
        return Err(FieldError::InvalidLength {
            expected: expected_s7_len,
            actual: s7.len(),
        });
    }
    let params = &s7[S7_ACK_HEADER_LEN..S7_ACK_HEADER_LEN + param_len];
    if params.len() < 2 || params[0] != S7_FUNC_READ_VAR {
        return Err(FieldError::InvalidFrame(
            "S7 Ack-Data response is not a Read Variable (0x04) reply".to_owned(),
        ));
    }
    let item_count = usize::from(params[1]);
    let data = &s7[S7_ACK_HEADER_LEN + param_len..expected_s7_len];

    let mut items = Vec::with_capacity(item_count);
    let mut cursor = 0usize;
    for idx in 0..item_count {
        if cursor + S7_RESP_ITEM_HEADER_LEN > data.len() {
            return Err(FieldError::InvalidLength {
                expected: cursor + S7_RESP_ITEM_HEADER_LEN,
                actual: data.len(),
            });
        }
        let return_code = S7ReturnCode::from_byte(data[cursor]);
        let transport_size = data[cursor + 1];
        let raw_len = usize::from(u16::from_be_bytes([data[cursor + 2], data[cursor + 3]]));
        cursor += S7_RESP_ITEM_HEADER_LEN;

        let byte_len = match transport_size {
            // Bit (0x03), Byte/Word/DWord (0x04), Integer (0x05) report length in bits.
            0x03..=0x05 => raw_len.div_ceil(8),
            // Octet string (0x09) and Real/others report length in bytes.
            _ => raw_len,
        };
        if cursor + byte_len > data.len() {
            return Err(FieldError::InvalidLength {
                expected: cursor + byte_len,
                actual: data.len(),
            });
        }
        let payload = data[cursor..cursor + byte_len].to_vec();
        cursor += byte_len;

        // S7 pads odd-length items with one fill byte unless it is the last item.
        if byte_len % 2 == 1 && idx + 1 < item_count && cursor < data.len() {
            cursor += 1;
        }

        items.push(S7ReadItemResult {
            return_code,
            transport_size,
            data: payload,
        });
    }

    Ok(S7ReadResponse { pdu_ref, items })
}

/// Helper to check whether an [`S7Address`] uses bit transport sizing.
#[must_use]
pub const fn is_bit_address(address: S7Address) -> bool {
    matches!(address.data_type(), S7DataType::Bit)
}

#[cfg(test)]
mod tests {
    use fieldr_core::FieldResult;

    use crate::address::S7Address;

    use super::{
        DEFAULT_S7_PDU_SIZE, S7ReadItem, S7ReadRequest, S7ReturnCode, decode_tpkt_read_response,
        encode_tpkt_read_request, pack_read_items,
    };

    #[test]
    fn encodes_tpkt_cotp_s7_read_request() -> FieldResult<()> {
        let addr = S7Address::parse("DB1.DBW2")?;
        let req = S7ReadRequest {
            pdu_ref: 0x0001,
            items: vec![S7ReadItem::from_address(addr)],
        };
        let wire = encode_tpkt_read_request(&req)?;
        // TPKT(4) + COTP(3) + S7Header(10) + ReadParam(2) + ItemSpec(12) = 31 bytes
        assert_eq!(wire.len(), 31);
        assert_eq!(&wire[0..4], &[0x03, 0x00, 0x00, 0x1F]);
        assert_eq!(&wire[4..7], &[0x02, 0xF0, 0x80]);
        assert_eq!(wire[7], 0x32);
        assert_eq!(wire[8], 0x01);
        assert_eq!(wire[17], 0x04);
        assert_eq!(wire[18], 0x01);
        Ok(())
    }

    #[test]
    fn decodes_tpkt_cotp_s7_read_response() -> FieldResult<()> {
        // TPKT(4) + COTP(3) + S7Ack(12) + Param(2) + Item(4 + 2 bytes) = 27 bytes (0x1B)
        let wire = [
            0x03, 0x00, 0x00, 0x1B, // TPKT
            0x02, 0xF0, 0x80, // COTP DT
            0x32, 0x03, 0x00, 0x00, // S7 Ack-Data
            0x00, 0x05, // pdu_ref = 5
            0x00, 0x02, // param_len = 2
            0x00, 0x06, // data_len = 6
            0x00, 0x00, // err_class = 0, err_code = 0
            0x04, 0x01, // ReadVar, 1 item
            0xFF, 0x04, 0x00, 0x10, // Success, Byte/Word/DWord, 16 bits (2 bytes)
            0x12, 0x34, // payload
        ];
        let resp = decode_tpkt_read_response(&wire)?;
        assert_eq!(resp.pdu_ref, 5);
        assert_eq!(resp.items.len(), 1);
        assert_eq!(resp.items[0].return_code, S7ReturnCode::Success);
        assert_eq!(resp.items[0].data, vec![0x12, 0x34]);
        Ok(())
    }

    #[test]
    fn packs_items_within_negotiated_pdu_size() -> FieldResult<()> {
        let addr = S7Address::parse("DB1.DBD0")?;
        let items = vec![S7ReadItem::from_address(addr); 25];
        let batches = pack_read_items(&items, DEFAULT_S7_PDU_SIZE)?;
        assert_eq!(batches.len(), 2);
        assert_eq!(batches[0].len(), 19);
        assert_eq!(batches[1].len(), 6);
        Ok(())
    }
}
