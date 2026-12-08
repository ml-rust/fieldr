//! Modbus TCP (MBAP) and Modbus RTU PDU frame codecs.

use fieldr_core::{FieldError, FieldResult};

use crate::crc::crc16_modbus;

/// Length in bytes of the Modbus TCP Application Protocol (MBAP) header.
pub const MBAP_HEADER_LEN: usize = 7;

/// Standard Modbus TCP protocol identifier (`0x0000`).
pub const MODBUS_TCP_PROTOCOL_ID: u16 = 0x0000;

/// Maximum Modbus PDU length in bytes (253 bytes per Modbus spec).
pub const MODBUS_MAX_PDU_LEN: usize = 253;

/// Supported Modbus function codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum FunctionCode {
    /// FC01: Read Coils.
    ReadCoils = 0x01,
    /// FC02: Read Discrete Inputs.
    ReadDiscreteInputs = 0x02,
    /// FC03: Read Holding Registers.
    ReadHoldingRegisters = 0x03,
    /// FC04: Read Input Registers.
    ReadInputRegisters = 0x04,
    /// FC05: Write Single Coil.
    WriteSingleCoil = 0x05,
    /// FC06: Write Single Register.
    WriteSingleRegister = 0x06,
    /// FC16 (`0x10`): Write Multiple Registers.
    WriteMultipleRegisters = 0x10,
}

impl FunctionCode {
    /// Parse a wire function code byte.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::UnsupportedFunction`] for unrecognized codes.
    pub const fn from_byte(byte: u8) -> FieldResult<Self> {
        match byte {
            0x01 => Ok(Self::ReadCoils),
            0x02 => Ok(Self::ReadDiscreteInputs),
            0x03 => Ok(Self::ReadHoldingRegisters),
            0x04 => Ok(Self::ReadInputRegisters),
            0x05 => Ok(Self::WriteSingleCoil),
            0x06 => Ok(Self::WriteSingleRegister),
            0x10 => Ok(Self::WriteMultipleRegisters),
            other => Err(FieldError::UnsupportedFunction(other)),
        }
    }

    /// Convert to the wire function code byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Standard Modbus exception codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ExceptionCode {
    /// `0x01`: Illegal function.
    IllegalFunction = 0x01,
    /// `0x02`: Illegal data address.
    IllegalDataAddress = 0x02,
    /// `0x03`: Illegal data value.
    IllegalDataValue = 0x03,
    /// `0x04`: Server device failure.
    ServerDeviceFailure = 0x04,
    /// `0x05`: Acknowledge.
    Acknowledge = 0x05,
    /// `0x06`: Server device busy.
    ServerDeviceBusy = 0x06,
    /// `0x0A`: Gateway path unavailable.
    GatewayPathUnavailable = 0x0A,
    /// `0x0B`: Gateway target device failed to respond.
    GatewayTargetFailed = 0x0B,
}

impl ExceptionCode {
    /// Parse a wire exception code byte.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] for unknown exception bytes.
    pub fn from_byte(byte: u8) -> FieldResult<Self> {
        match byte {
            0x01 => Ok(Self::IllegalFunction),
            0x02 => Ok(Self::IllegalDataAddress),
            0x03 => Ok(Self::IllegalDataValue),
            0x04 => Ok(Self::ServerDeviceFailure),
            0x05 => Ok(Self::Acknowledge),
            0x06 => Ok(Self::ServerDeviceBusy),
            0x0A => Ok(Self::GatewayPathUnavailable),
            0x0B => Ok(Self::GatewayTargetFailed),
            other => Err(FieldError::InvalidFrame(format!(
                "unknown Modbus exception code 0x{other:02x}"
            ))),
        }
    }

    /// Convert to the wire exception code byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// Modbus Protocol Data Unit (PDU), independent of TCP/RTU transport framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ModbusPdu {
    /// Read request for FC01, FC02, FC03, or FC04.
    ReadRequest {
        /// Read function code.
        function: FunctionCode,
        /// Zero-based starting register or coil address.
        start_address: u16,
        /// Number of registers or coils to read.
        quantity: u16,
    },
    /// Read registers response for FC03 or FC04.
    ReadRegistersResponse {
        /// Function code (`ReadHoldingRegisters` or `ReadInputRegisters`).
        function: FunctionCode,
        /// Big-endian 16-bit register values.
        values: Vec<u16>,
    },
    /// Write single register request or echo response (FC06).
    WriteSingleRegister {
        /// Register address.
        address: u16,
        /// 16-bit register value.
        value: u16,
    },
    /// Write multiple registers request (FC16 / `0x10`).
    WriteMultipleRegistersRequest {
        /// Starting register address.
        start_address: u16,
        /// Register values to write.
        values: Vec<u16>,
    },
    /// Write multiple registers response (FC16 / `0x10`).
    WriteMultipleRegistersResponse {
        /// Starting register address.
        start_address: u16,
        /// Number of registers written.
        quantity: u16,
    },
    /// Protocol exception response (`function | 0x80`).
    Exception {
        /// Original function code without the `0x80` error bit.
        function: u8,
        /// Exception code returned by the server.
        code: ExceptionCode,
    },
}

impl ModbusPdu {
    /// Encode this PDU into wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] when the payload violates Modbus PDU limits.
    pub fn encode(&self) -> FieldResult<Vec<u8>> {
        let mut out = Vec::new();
        match self {
            Self::ReadRequest {
                function,
                start_address,
                quantity,
            } => {
                if !matches!(
                    function,
                    FunctionCode::ReadCoils
                        | FunctionCode::ReadDiscreteInputs
                        | FunctionCode::ReadHoldingRegisters
                        | FunctionCode::ReadInputRegisters
                ) {
                    return Err(FieldError::InvalidFrame(format!(
                        "function 0x{:02x} is not a read request",
                        function.as_byte()
                    )));
                }
                if *quantity == 0 {
                    return Err(FieldError::InvalidFrame(
                        "read quantity must be greater than zero".to_owned(),
                    ));
                }
                out.push(function.as_byte());
                out.extend_from_slice(&start_address.to_be_bytes());
                out.extend_from_slice(&quantity.to_be_bytes());
            }
            Self::ReadRegistersResponse { function, values } => {
                if !matches!(
                    function,
                    FunctionCode::ReadHoldingRegisters | FunctionCode::ReadInputRegisters
                ) {
                    return Err(FieldError::InvalidFrame(format!(
                        "function 0x{:02x} is not a register read response",
                        function.as_byte()
                    )));
                }
                let byte_count = values.len().saturating_mul(2);
                let byte_count_u8 = u8::try_from(byte_count).map_err(|_| {
                    FieldError::InvalidFrame("register response exceeds 255 bytes".to_owned())
                })?;
                out.push(function.as_byte());
                out.push(byte_count_u8);
                for &val in values {
                    out.extend_from_slice(&val.to_be_bytes());
                }
            }
            Self::WriteSingleRegister { address, value } => {
                out.push(FunctionCode::WriteSingleRegister.as_byte());
                out.extend_from_slice(&address.to_be_bytes());
                out.extend_from_slice(&value.to_be_bytes());
            }
            Self::WriteMultipleRegistersRequest {
                start_address,
                values,
            } => {
                if values.is_empty() || values.len() > 123 {
                    return Err(FieldError::InvalidFrame(format!(
                        "write multiple registers count {} out of 1..=123 range",
                        values.len()
                    )));
                }
                let quantity = u16::try_from(values.len()).map_err(|_| {
                    FieldError::InvalidFrame("register count exceeds u16".to_owned())
                })?;
                let byte_count = u8::try_from(values.len() * 2).map_err(|_| {
                    FieldError::InvalidFrame("register byte count exceeds u8".to_owned())
                })?;
                out.push(FunctionCode::WriteMultipleRegisters.as_byte());
                out.extend_from_slice(&start_address.to_be_bytes());
                out.extend_from_slice(&quantity.to_be_bytes());
                out.push(byte_count);
                for &val in values {
                    out.extend_from_slice(&val.to_be_bytes());
                }
            }
            Self::WriteMultipleRegistersResponse {
                start_address,
                quantity,
            } => {
                out.push(FunctionCode::WriteMultipleRegisters.as_byte());
                out.extend_from_slice(&start_address.to_be_bytes());
                out.extend_from_slice(&quantity.to_be_bytes());
            }
            Self::Exception { function, code } => {
                out.push(function | 0x80);
                out.push(code.as_byte());
            }
        }
        if out.len() > MODBUS_MAX_PDU_LEN {
            return Err(FieldError::InvalidLength {
                expected: MODBUS_MAX_PDU_LEN,
                actual: out.len(),
            });
        }
        Ok(out)
    }

    /// Decode a request PDU from wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] on truncated, malformed, or unsupported frames.
    pub fn decode_request(bytes: &[u8]) -> FieldResult<Self> {
        let Some(&fc_byte) = bytes.first() else {
            return Err(FieldError::InvalidLength {
                expected: 1,
                actual: 0,
            });
        };
        let function = FunctionCode::from_byte(fc_byte)?;
        match function {
            FunctionCode::ReadCoils
            | FunctionCode::ReadDiscreteInputs
            | FunctionCode::ReadHoldingRegisters
            | FunctionCode::ReadInputRegisters => {
                if bytes.len() != 5 {
                    return Err(FieldError::InvalidLength {
                        expected: 5,
                        actual: bytes.len(),
                    });
                }
                let start_address = u16::from_be_bytes([bytes[1], bytes[2]]);
                let quantity = u16::from_be_bytes([bytes[3], bytes[4]]);
                if quantity == 0 {
                    return Err(FieldError::InvalidFrame(
                        "read quantity must be greater than zero".to_owned(),
                    ));
                }
                Ok(Self::ReadRequest {
                    function,
                    start_address,
                    quantity,
                })
            }
            FunctionCode::WriteSingleRegister => {
                if bytes.len() != 5 {
                    return Err(FieldError::InvalidLength {
                        expected: 5,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::WriteSingleRegister {
                    address: u16::from_be_bytes([bytes[1], bytes[2]]),
                    value: u16::from_be_bytes([bytes[3], bytes[4]]),
                })
            }
            FunctionCode::WriteMultipleRegisters => {
                if bytes.len() < 6 {
                    return Err(FieldError::InvalidLength {
                        expected: 6,
                        actual: bytes.len(),
                    });
                }
                let start_address = u16::from_be_bytes([bytes[1], bytes[2]]);
                let quantity = u16::from_be_bytes([bytes[3], bytes[4]]);
                let byte_count = usize::from(bytes[5]);
                if byte_count != usize::from(quantity) * 2 {
                    return Err(FieldError::InvalidFrame(format!(
                        "byte count {byte_count} does not match quantity {quantity}"
                    )));
                }
                if bytes.len() != 6 + byte_count {
                    return Err(FieldError::InvalidLength {
                        expected: 6 + byte_count,
                        actual: bytes.len(),
                    });
                }
                let mut values = Vec::with_capacity(usize::from(quantity));
                for &chunk in bytes[6..].as_chunks::<2>().0 {
                    values.push(u16::from_be_bytes(chunk));
                }
                Ok(Self::WriteMultipleRegistersRequest {
                    start_address,
                    values,
                })
            }
            FunctionCode::WriteSingleCoil => Err(FieldError::UnsupportedFunction(fc_byte)),
        }
    }

    /// Decode a response PDU from wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] on truncated, malformed, or unsupported frames.
    pub fn decode_response(bytes: &[u8]) -> FieldResult<Self> {
        let Some(&fc_byte) = bytes.first() else {
            return Err(FieldError::InvalidLength {
                expected: 1,
                actual: 0,
            });
        };
        if (fc_byte & 0x80) != 0 {
            if bytes.len() != 2 {
                return Err(FieldError::InvalidLength {
                    expected: 2,
                    actual: bytes.len(),
                });
            }
            let code = ExceptionCode::from_byte(bytes[1])?;
            return Ok(Self::Exception {
                function: fc_byte & 0x7F,
                code,
            });
        }
        let function = FunctionCode::from_byte(fc_byte)?;
        match function {
            FunctionCode::ReadHoldingRegisters | FunctionCode::ReadInputRegisters => {
                if bytes.len() < 2 {
                    return Err(FieldError::InvalidLength {
                        expected: 2,
                        actual: bytes.len(),
                    });
                }
                let byte_count = usize::from(bytes[1]);
                if byte_count % 2 != 0 {
                    return Err(FieldError::InvalidFrame(format!(
                        "odd register byte count {byte_count}"
                    )));
                }
                if bytes.len() != 2 + byte_count {
                    return Err(FieldError::InvalidLength {
                        expected: 2 + byte_count,
                        actual: bytes.len(),
                    });
                }
                let mut values = Vec::with_capacity(byte_count / 2);
                for &chunk in bytes[2..].as_chunks::<2>().0 {
                    values.push(u16::from_be_bytes(chunk));
                }
                Ok(Self::ReadRegistersResponse { function, values })
            }
            FunctionCode::WriteSingleRegister => {
                if bytes.len() != 5 {
                    return Err(FieldError::InvalidLength {
                        expected: 5,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::WriteSingleRegister {
                    address: u16::from_be_bytes([bytes[1], bytes[2]]),
                    value: u16::from_be_bytes([bytes[3], bytes[4]]),
                })
            }
            FunctionCode::WriteMultipleRegisters => {
                if bytes.len() != 5 {
                    return Err(FieldError::InvalidLength {
                        expected: 5,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::WriteMultipleRegistersResponse {
                    start_address: u16::from_be_bytes([bytes[1], bytes[2]]),
                    quantity: u16::from_be_bytes([bytes[3], bytes[4]]),
                })
            }
            FunctionCode::ReadCoils
            | FunctionCode::ReadDiscreteInputs
            | FunctionCode::WriteSingleCoil => Err(FieldError::UnsupportedFunction(fc_byte)),
        }
    }
}

/// 7-byte Modbus TCP Application Protocol (MBAP) header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MbapHeader {
    /// Client-assigned transaction identifier.
    pub transaction_id: u16,
    /// Protocol identifier (must be `0x0000` for Modbus TCP).
    pub protocol_id: u16,
    /// Number of following bytes (unit ID + PDU length).
    pub length: u16,
    /// Unit / slave identifier.
    pub unit_id: u8,
}

impl MbapHeader {
    /// Encode the 7-byte MBAP header in network (big-endian) byte order.
    #[must_use]
    pub fn encode(&self) -> [u8; MBAP_HEADER_LEN] {
        let tx = self.transaction_id.to_be_bytes();
        let proto = self.protocol_id.to_be_bytes();
        let len = self.length.to_be_bytes();
        [
            tx[0],
            tx[1],
            proto[0],
            proto[1],
            len[0],
            len[1],
            self.unit_id,
        ]
    }

    /// Decode a 7-byte MBAP header from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidLength`] if fewer than 7 bytes are available,
    /// or [`FieldError::InvalidFrame`] if `protocol_id != 0` or `length < 2`.
    pub fn decode(bytes: &[u8]) -> FieldResult<Self> {
        if bytes.len() < MBAP_HEADER_LEN {
            return Err(FieldError::InvalidLength {
                expected: MBAP_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let transaction_id = u16::from_be_bytes([bytes[0], bytes[1]]);
        let protocol_id = u16::from_be_bytes([bytes[2], bytes[3]]);
        let length = u16::from_be_bytes([bytes[4], bytes[5]]);
        let unit_id = bytes[6];

        if protocol_id != MODBUS_TCP_PROTOCOL_ID {
            return Err(FieldError::InvalidFrame(format!(
                "invalid MBAP protocol id 0x{protocol_id:04x}"
            )));
        }
        if length < 2 {
            return Err(FieldError::InvalidFrame(format!(
                "invalid MBAP length {length} (must be at least 2)"
            )));
        }
        Ok(Self {
            transaction_id,
            protocol_id,
            length,
            unit_id,
        })
    }
}

/// Complete Modbus TCP frame (MBAP header + PDU).
///
/// # Examples
///
/// ```
/// use fieldr_modbus::{FunctionCode, ModbusPdu, ModbusTcpFrame};
///
/// let req = ModbusTcpFrame::new(
///     7,
///     1,
///     ModbusPdu::ReadRequest {
///         function: FunctionCode::ReadHoldingRegisters,
///         start_address: 100,
///         quantity: 4,
///     },
/// );
/// let wire = req.encode()?;
/// let decoded = ModbusTcpFrame::decode_request(&wire)?;
/// assert_eq!(decoded, req);
/// # Ok::<(), fieldr_core::FieldError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModbusTcpFrame {
    /// Transaction identifier echoed by the server.
    pub transaction_id: u16,
    /// Unit / slave identifier.
    pub unit_id: u8,
    /// Modbus PDU payload.
    pub pdu: ModbusPdu,
}

impl ModbusTcpFrame {
    /// Create a new [`ModbusTcpFrame`].
    #[must_use]
    pub const fn new(transaction_id: u16, unit_id: u8, pdu: ModbusPdu) -> Self {
        Self {
            transaction_id,
            unit_id,
            pdu,
        }
    }

    /// Encode this frame into MBAP + PDU bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] if the PDU fails validation.
    pub fn encode(&self) -> FieldResult<Vec<u8>> {
        let pdu_bytes = self.pdu.encode()?;
        let length = u16::try_from(1 + pdu_bytes.len())
            .map_err(|_| FieldError::InvalidFrame("MBAP frame length exceeds u16".to_owned()))?;
        let header = MbapHeader {
            transaction_id: self.transaction_id,
            protocol_id: MODBUS_TCP_PROTOCOL_ID,
            length,
            unit_id: self.unit_id,
        };
        let mut out = Vec::with_capacity(MBAP_HEADER_LEN + pdu_bytes.len());
        out.extend_from_slice(&header.encode());
        out.extend_from_slice(&pdu_bytes);
        Ok(out)
    }

    /// Decode a Modbus TCP request frame from wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] on header, length, or PDU validation failure.
    pub fn decode_request(bytes: &[u8]) -> FieldResult<Self> {
        let (header, pdu_bytes) = Self::split_header(bytes)?;
        let pdu = ModbusPdu::decode_request(pdu_bytes)?;
        Ok(Self {
            transaction_id: header.transaction_id,
            unit_id: header.unit_id,
            pdu,
        })
    }

    /// Decode a Modbus TCP response frame from wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] on header, length, or PDU validation failure.
    pub fn decode_response(bytes: &[u8]) -> FieldResult<Self> {
        let (header, pdu_bytes) = Self::split_header(bytes)?;
        let pdu = ModbusPdu::decode_response(pdu_bytes)?;
        Ok(Self {
            transaction_id: header.transaction_id,
            unit_id: header.unit_id,
            pdu,
        })
    }

    fn split_header(bytes: &[u8]) -> FieldResult<(MbapHeader, &[u8])> {
        let header = MbapHeader::decode(bytes)?;
        let expected_total = 6 + usize::from(header.length);
        if bytes.len() != expected_total {
            return Err(FieldError::InvalidLength {
                expected: expected_total,
                actual: bytes.len(),
            });
        }
        Ok((header, &bytes[MBAP_HEADER_LEN..]))
    }
}

/// Complete Modbus RTU frame (unit ID + PDU + little-endian CRC-16).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModbusRtuFrame {
    /// Slave / unit address.
    pub unit_id: u8,
    /// Modbus PDU payload.
    pub pdu: ModbusPdu,
}

impl ModbusRtuFrame {
    /// Create a new [`ModbusRtuFrame`].
    #[must_use]
    pub const fn new(unit_id: u8, pdu: ModbusPdu) -> Self {
        Self { unit_id, pdu }
    }

    /// Encode this frame with trailing little-endian CRC-16.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] if the PDU fails validation.
    pub fn encode(&self) -> FieldResult<Vec<u8>> {
        let pdu_bytes = self.pdu.encode()?;
        let mut out = Vec::with_capacity(1 + pdu_bytes.len() + 2);
        out.push(self.unit_id);
        out.extend_from_slice(&pdu_bytes);
        let crc = crc16_modbus(&out);
        out.extend_from_slice(&crc.to_le_bytes());
        Ok(out)
    }

    /// Decode a Modbus RTU response frame and verify its CRC-16.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidLength`] if too short or [`FieldError::InvalidChecksum`]
    /// on CRC mismatch.
    pub fn decode_response(bytes: &[u8]) -> FieldResult<Self> {
        let (unit_id, pdu_bytes) = Self::verify_crc(bytes)?;
        let pdu = ModbusPdu::decode_response(pdu_bytes)?;
        Ok(Self { unit_id, pdu })
    }

    fn verify_crc(bytes: &[u8]) -> FieldResult<(u8, &[u8])> {
        if bytes.len() < 4 {
            return Err(FieldError::InvalidLength {
                expected: 4,
                actual: bytes.len(),
            });
        }
        let body_len = bytes.len() - 2;
        let expected = crc16_modbus(&bytes[..body_len]);
        let actual = u16::from_le_bytes([bytes[body_len], bytes[body_len + 1]]);
        if expected != actual {
            return Err(FieldError::InvalidChecksum { expected, actual });
        }
        Ok((bytes[0], &bytes[1..body_len]))
    }
}

#[cfg(test)]
mod tests {
    use fieldr_core::{FieldError, FieldResult};

    use super::{ExceptionCode, FunctionCode, ModbusPdu, ModbusRtuFrame, ModbusTcpFrame};

    #[test]
    fn modbus_tcp_fc03_request_roundtrip() -> FieldResult<()> {
        let frame = ModbusTcpFrame::new(
            0x0042,
            0x01,
            ModbusPdu::ReadRequest {
                function: FunctionCode::ReadHoldingRegisters,
                start_address: 0x0100,
                quantity: 10,
            },
        );
        let wire = frame.encode()?;
        assert_eq!(
            wire,
            vec![
                0x00, 0x42, // transaction id
                0x00, 0x00, // protocol id
                0x00, 0x06, // length (unit id + 5-byte PDU)
                0x01, // unit id
                0x03, // FC03
                0x01, 0x00, // start address
                0x00, 0x0A, // quantity
            ]
        );
        let decoded = ModbusTcpFrame::decode_request(&wire)?;
        assert_eq!(decoded, frame);
        Ok(())
    }

    #[test]
    fn modbus_tcp_fc03_response_roundtrip() -> FieldResult<()> {
        let frame = ModbusTcpFrame::new(
            0x0042,
            0x01,
            ModbusPdu::ReadRegistersResponse {
                function: FunctionCode::ReadHoldingRegisters,
                values: vec![0x1234, 0xABCD],
            },
        );
        let wire = frame.encode()?;
        let decoded = ModbusTcpFrame::decode_response(&wire)?;
        assert_eq!(decoded, frame);
        Ok(())
    }

    #[test]
    fn modbus_tcp_exception_decode() -> FieldResult<()> {
        let wire = [0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x01, 0x83, 0x02];
        let decoded = ModbusTcpFrame::decode_response(&wire)?;
        assert_eq!(
            decoded.pdu,
            ModbusPdu::Exception {
                function: 0x03,
                code: ExceptionCode::IllegalDataAddress,
            }
        );
        Ok(())
    }

    #[test]
    fn modbus_rtu_detects_corrupted_crc() -> FieldResult<()> {
        let frame = ModbusRtuFrame::new(
            1,
            ModbusPdu::ReadRegistersResponse {
                function: FunctionCode::ReadHoldingRegisters,
                values: vec![0x0001],
            },
        );
        let mut wire = frame.encode()?;
        if let Some(last) = wire.last_mut() {
            *last ^= 0xFF;
        }
        let err = ModbusRtuFrame::decode_response(&wire);
        assert!(matches!(err, Err(FieldError::InvalidChecksum { .. })));
        Ok(())
    }
}
