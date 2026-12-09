//! Modbus TCP (MBAP) and Modbus RTU PDU frame codecs.

use fieldr_core::{FieldError, FieldResult};

use crate::crc::crc16_modbus;

/// Length in bytes of the Modbus TCP Application Protocol (MBAP) header.
pub const MBAP_HEADER_LEN: usize = 7;

/// Standard Modbus TCP protocol identifier (`0x0000`).
pub const MODBUS_TCP_PROTOCOL_ID: u16 = 0x0000;

/// Maximum Modbus PDU length in bytes (253 bytes per Modbus spec).
pub const MODBUS_MAX_PDU_LEN: usize = 253;

/// Maximum number of coils writable in a single FC15 request (Modbus spec).
pub const MODBUS_MAX_WRITE_COILS: usize = 1968;

/// Maximum number of holding registers writable in a single FC16 request (Modbus spec).
pub const MODBUS_MAX_WRITE_REGISTERS: usize = 123;

const MODBUS_COIL_ON: u16 = 0xFF00;
const MODBUS_COIL_OFF: u16 = 0x0000;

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
    /// FC15 (`0x0F`): Write Multiple Coils.
    WriteMultipleCoils = 0x0F,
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
            0x0F => Ok(Self::WriteMultipleCoils),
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

/// Modbus exception codes.
///
/// Named variants cover the codes defined by the Modbus application protocol
/// specification. [`ExceptionCode::Other`] carries any other non-zero code byte, so
/// vendor-specific exceptions decode instead of failing the frame.
///
/// [`ExceptionCode::from_byte`] always maps a defined code to its named variant;
/// `Other` holding a defined code (e.g. `Other(0x02)`) encodes to the same wire byte
/// but does not compare equal to the named variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ExceptionCode {
    /// `0x01`: Illegal function.
    IllegalFunction,
    /// `0x02`: Illegal data address.
    IllegalDataAddress,
    /// `0x03`: Illegal data value.
    IllegalDataValue,
    /// `0x04`: Server device failure.
    ServerDeviceFailure,
    /// `0x05`: Acknowledge.
    Acknowledge,
    /// `0x06`: Server device busy.
    ServerDeviceBusy,
    /// `0x08`: Memory parity error.
    MemoryParityError,
    /// `0x0A`: Gateway path unavailable.
    GatewayPathUnavailable,
    /// `0x0B`: Gateway target device failed to respond.
    GatewayTargetFailed,
    /// Any other non-zero exception code byte.
    Other(u8),
}

impl ExceptionCode {
    /// Parse a wire exception code byte.
    ///
    /// Defined codes map to their named variant; any other non-zero byte maps to
    /// [`ExceptionCode::Other`].
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] for `0x00`, which is not a valid exception code.
    pub fn from_byte(byte: u8) -> FieldResult<Self> {
        match byte {
            0x00 => Err(FieldError::InvalidFrame(
                "Modbus exception code 0x00 is invalid".to_owned(),
            )),
            0x01 => Ok(Self::IllegalFunction),
            0x02 => Ok(Self::IllegalDataAddress),
            0x03 => Ok(Self::IllegalDataValue),
            0x04 => Ok(Self::ServerDeviceFailure),
            0x05 => Ok(Self::Acknowledge),
            0x06 => Ok(Self::ServerDeviceBusy),
            0x08 => Ok(Self::MemoryParityError),
            0x0A => Ok(Self::GatewayPathUnavailable),
            0x0B => Ok(Self::GatewayTargetFailed),
            other => Ok(Self::Other(other)),
        }
    }

    /// Convert to the wire exception code byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        match self {
            Self::IllegalFunction => 0x01,
            Self::IllegalDataAddress => 0x02,
            Self::IllegalDataValue => 0x03,
            Self::ServerDeviceFailure => 0x04,
            Self::Acknowledge => 0x05,
            Self::ServerDeviceBusy => 0x06,
            Self::MemoryParityError => 0x08,
            Self::GatewayPathUnavailable => 0x0A,
            Self::GatewayTargetFailed => 0x0B,
            Self::Other(byte) => byte,
        }
    }

    /// Return `true` when this is one of the named, specification-defined codes.
    #[must_use]
    pub const fn is_standard(self) -> bool {
        !matches!(self, Self::Other(_))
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
    /// Read coils or discrete inputs response for FC01 or FC02.
    ///
    /// Bits are packed LSB-first per Modbus specification. When decoded from the wire,
    /// `values` contains `byte_count * 8` bits (trailing pad bits are `false`).
    ReadBitsResponse {
        /// Function code (`ReadCoils` or `ReadDiscreteInputs`).
        function: FunctionCode,
        /// Bit values starting from the requested address.
        values: Vec<bool>,
    },
    /// Read registers response for FC03 or FC04.
    ReadRegistersResponse {
        /// Function code (`ReadHoldingRegisters` or `ReadInputRegisters`).
        function: FunctionCode,
        /// Big-endian 16-bit register values.
        values: Vec<u16>,
    },
    /// Write single coil request or echo response (FC05).
    WriteSingleCoil {
        /// Coil address.
        address: u16,
        /// Coil state (`true` = `0xFF00`, `false` = `0x0000`).
        value: bool,
    },
    /// Write single register request or echo response (FC06).
    WriteSingleRegister {
        /// Register address.
        address: u16,
        /// 16-bit register value.
        value: u16,
    },
    /// Write multiple coils request (FC15 / `0x0F`).
    WriteMultipleCoilsRequest {
        /// Starting coil address.
        start_address: u16,
        /// Coil states to write (1..=1968).
        values: Vec<bool>,
    },
    /// Write multiple coils response (FC15 / `0x0F`).
    WriteMultipleCoilsResponse {
        /// Starting coil address.
        start_address: u16,
        /// Number of coils written.
        quantity: u16,
    },
    /// Write multiple registers request (FC16 / `0x10`).
    WriteMultipleRegistersRequest {
        /// Starting register address.
        start_address: u16,
        /// Register values to write (1..=123).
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
    /// Return `true` when this PDU variant is valid as a client request.
    #[must_use]
    pub const fn is_request(&self) -> bool {
        matches!(
            self,
            Self::ReadRequest { .. }
                | Self::WriteSingleCoil { .. }
                | Self::WriteSingleRegister { .. }
                | Self::WriteMultipleCoilsRequest { .. }
                | Self::WriteMultipleRegistersRequest { .. }
        )
    }

    /// Return `true` when this PDU variant is valid as a server response.
    #[must_use]
    pub const fn is_response(&self) -> bool {
        matches!(
            self,
            Self::ReadBitsResponse { .. }
                | Self::ReadRegistersResponse { .. }
                | Self::WriteSingleCoil { .. }
                | Self::WriteSingleRegister { .. }
                | Self::WriteMultipleCoilsResponse { .. }
                | Self::WriteMultipleRegistersResponse { .. }
                | Self::Exception { .. }
        )
    }

    /// Return the base function code byte (without the `0x80` exception bit).
    #[must_use]
    pub const fn function_byte(&self) -> u8 {
        match self {
            Self::ReadRequest { function, .. }
            | Self::ReadBitsResponse { function, .. }
            | Self::ReadRegistersResponse { function, .. } => function.as_byte(),
            Self::WriteSingleCoil { .. } => FunctionCode::WriteSingleCoil.as_byte(),
            Self::WriteSingleRegister { .. } => FunctionCode::WriteSingleRegister.as_byte(),
            Self::WriteMultipleCoilsRequest { .. } | Self::WriteMultipleCoilsResponse { .. } => {
                FunctionCode::WriteMultipleCoils.as_byte()
            }
            Self::WriteMultipleRegistersRequest { .. }
            | Self::WriteMultipleRegistersResponse { .. } => {
                FunctionCode::WriteMultipleRegisters.as_byte()
            }
            Self::Exception { function, .. } => *function,
        }
    }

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
            Self::ReadBitsResponse { function, values } => {
                if !matches!(
                    function,
                    FunctionCode::ReadCoils | FunctionCode::ReadDiscreteInputs
                ) {
                    return Err(FieldError::InvalidFrame(format!(
                        "function 0x{:02x} is not a bit read response",
                        function.as_byte()
                    )));
                }
                if values.is_empty() {
                    return Err(FieldError::InvalidFrame(
                        "bit read response must contain at least one bit".to_owned(),
                    ));
                }
                let packed = pack_bits(values);
                let byte_count_u8 = u8::try_from(packed.len()).map_err(|_| {
                    FieldError::InvalidFrame("bit response exceeds 255 bytes".to_owned())
                })?;
                out.push(function.as_byte());
                out.push(byte_count_u8);
                out.extend_from_slice(&packed);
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
            Self::WriteSingleCoil { address, value } => {
                let raw = if *value {
                    MODBUS_COIL_ON
                } else {
                    MODBUS_COIL_OFF
                };
                out.push(FunctionCode::WriteSingleCoil.as_byte());
                out.extend_from_slice(&address.to_be_bytes());
                out.extend_from_slice(&raw.to_be_bytes());
            }
            Self::WriteSingleRegister { address, value } => {
                out.push(FunctionCode::WriteSingleRegister.as_byte());
                out.extend_from_slice(&address.to_be_bytes());
                out.extend_from_slice(&value.to_be_bytes());
            }
            Self::WriteMultipleCoilsRequest {
                start_address,
                values,
            } => {
                if values.is_empty() || values.len() > MODBUS_MAX_WRITE_COILS {
                    return Err(FieldError::InvalidFrame(format!(
                        "write multiple coils count {} out of 1..={MODBUS_MAX_WRITE_COILS} range",
                        values.len()
                    )));
                }
                let quantity = u16::try_from(values.len())
                    .map_err(|_| FieldError::InvalidFrame("coil count exceeds u16".to_owned()))?;
                let packed = pack_bits(values);
                let byte_count = u8::try_from(packed.len()).map_err(|_| {
                    FieldError::InvalidFrame("coil byte count exceeds u8".to_owned())
                })?;
                out.push(FunctionCode::WriteMultipleCoils.as_byte());
                out.extend_from_slice(&start_address.to_be_bytes());
                out.extend_from_slice(&quantity.to_be_bytes());
                out.push(byte_count);
                out.extend_from_slice(&packed);
            }
            Self::WriteMultipleCoilsResponse {
                start_address,
                quantity,
            } => {
                out.push(FunctionCode::WriteMultipleCoils.as_byte());
                out.extend_from_slice(&start_address.to_be_bytes());
                out.extend_from_slice(&quantity.to_be_bytes());
            }
            Self::WriteMultipleRegistersRequest {
                start_address,
                values,
            } => {
                if values.is_empty() || values.len() > MODBUS_MAX_WRITE_REGISTERS {
                    return Err(FieldError::InvalidFrame(format!(
                        "write multiple registers count {} out of 1..={MODBUS_MAX_WRITE_REGISTERS} range",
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
                if code.as_byte() == 0 {
                    return Err(FieldError::InvalidFrame(
                        "Modbus exception code 0x00 is invalid".to_owned(),
                    ));
                }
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
            FunctionCode::WriteSingleCoil => decode_write_single_coil(bytes),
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
            FunctionCode::WriteMultipleCoils => {
                if bytes.len() < 6 {
                    return Err(FieldError::InvalidLength {
                        expected: 6,
                        actual: bytes.len(),
                    });
                }
                let start_address = u16::from_be_bytes([bytes[1], bytes[2]]);
                let quantity = usize::from(u16::from_be_bytes([bytes[3], bytes[4]]));
                if quantity == 0 || quantity > MODBUS_MAX_WRITE_COILS {
                    return Err(FieldError::InvalidFrame(format!(
                        "write multiple coils quantity {quantity} out of 1..={MODBUS_MAX_WRITE_COILS} range"
                    )));
                }
                let byte_count = usize::from(bytes[5]);
                let expected_bytes = quantity.div_ceil(8);
                if byte_count != expected_bytes {
                    return Err(FieldError::InvalidFrame(format!(
                        "byte count {byte_count} does not match coil quantity {quantity}"
                    )));
                }
                if bytes.len() != 6 + byte_count {
                    return Err(FieldError::InvalidLength {
                        expected: 6 + byte_count,
                        actual: bytes.len(),
                    });
                }
                let values = unpack_bits(&bytes[6..], quantity);
                Ok(Self::WriteMultipleCoilsRequest {
                    start_address,
                    values,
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
                if quantity == 0 || usize::from(quantity) > MODBUS_MAX_WRITE_REGISTERS {
                    return Err(FieldError::InvalidFrame(format!(
                        "write multiple registers quantity {quantity} out of 1..={MODBUS_MAX_WRITE_REGISTERS} range"
                    )));
                }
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
            FunctionCode::ReadCoils | FunctionCode::ReadDiscreteInputs => {
                if bytes.len() < 2 {
                    return Err(FieldError::InvalidLength {
                        expected: 2,
                        actual: bytes.len(),
                    });
                }
                let byte_count = usize::from(bytes[1]);
                if byte_count == 0 {
                    return Err(FieldError::InvalidFrame(
                        "bit response byte count must be greater than zero".to_owned(),
                    ));
                }
                if bytes.len() != 2 + byte_count {
                    return Err(FieldError::InvalidLength {
                        expected: 2 + byte_count,
                        actual: bytes.len(),
                    });
                }
                let values = unpack_bits(&bytes[2..], byte_count * 8);
                Ok(Self::ReadBitsResponse { function, values })
            }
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
            FunctionCode::WriteSingleCoil => decode_write_single_coil(bytes),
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
            FunctionCode::WriteMultipleCoils => {
                if bytes.len() != 5 {
                    return Err(FieldError::InvalidLength {
                        expected: 5,
                        actual: bytes.len(),
                    });
                }
                Ok(Self::WriteMultipleCoilsResponse {
                    start_address: u16::from_be_bytes([bytes[1], bytes[2]]),
                    quantity: u16::from_be_bytes([bytes[3], bytes[4]]),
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
        }
    }
}

fn decode_write_single_coil(bytes: &[u8]) -> FieldResult<ModbusPdu> {
    if bytes.len() != 5 {
        return Err(FieldError::InvalidLength {
            expected: 5,
            actual: bytes.len(),
        });
    }
    let address = u16::from_be_bytes([bytes[1], bytes[2]]);
    let raw_val = u16::from_be_bytes([bytes[3], bytes[4]]);
    let value = match raw_val {
        MODBUS_COIL_ON => true,
        MODBUS_COIL_OFF => false,
        other => {
            return Err(FieldError::InvalidFrame(format!(
                "invalid write single coil value 0x{other:04x} (expected 0x0000 or 0xFF00)"
            )));
        }
    };
    Ok(ModbusPdu::WriteSingleCoil { address, value })
}

fn pack_bits(bits: &[bool]) -> Vec<u8> {
    let mut out = vec![0u8; bits.len().div_ceil(8)];
    for (idx, &bit) in bits.iter().enumerate() {
        if bit && let Some(slot) = out.get_mut(idx / 8) {
            *slot |= 1u8 << (idx % 8);
        }
    }
    out
}

fn unpack_bits(bytes: &[u8], count: usize) -> Vec<bool> {
    let mut out = Vec::with_capacity(count);
    for idx in 0..count {
        let byte = bytes.get(idx / 8).copied().unwrap_or(0);
        out.push(((byte >> (idx % 8)) & 1) != 0);
    }
    out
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

    /// Encode this frame as a Modbus TCP client request.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if the inner PDU is not a request variant
    /// or fails wire validation.
    pub fn encode_request(&self) -> FieldResult<Vec<u8>> {
        if !self.pdu.is_request() {
            return Err(FieldError::InvalidFrame(format!(
                "PDU function 0x{:02x} is not a Modbus request",
                self.pdu.function_byte()
            )));
        }
        self.encode()
    }

    /// Encode this frame as a Modbus TCP server response.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if the inner PDU is not a response variant
    /// or fails wire validation.
    pub fn encode_response(&self) -> FieldResult<Vec<u8>> {
        if !self.pdu.is_response() {
            return Err(FieldError::InvalidFrame(format!(
                "PDU function 0x{:02x} is not a Modbus response",
                self.pdu.function_byte()
            )));
        }
        self.encode()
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

    /// Encode this frame as a Modbus RTU client request with trailing CRC-16.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if the inner PDU is not a request variant
    /// or fails wire validation.
    pub fn encode_request(&self) -> FieldResult<Vec<u8>> {
        if !self.pdu.is_request() {
            return Err(FieldError::InvalidFrame(format!(
                "PDU function 0x{:02x} is not a Modbus request",
                self.pdu.function_byte()
            )));
        }
        self.encode()
    }

    /// Encode this frame as a Modbus RTU server response with trailing CRC-16.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if the inner PDU is not a response variant
    /// or fails wire validation.
    pub fn encode_response(&self) -> FieldResult<Vec<u8>> {
        if !self.pdu.is_response() {
            return Err(FieldError::InvalidFrame(format!(
                "PDU function 0x{:02x} is not a Modbus response",
                self.pdu.function_byte()
            )));
        }
        self.encode()
    }

    /// Decode a Modbus RTU request frame and verify its CRC-16.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidLength`] if too short, [`FieldError::InvalidChecksum`]
    /// on CRC mismatch, or [`FieldError`] on PDU validation failure.
    pub fn decode_request(bytes: &[u8]) -> FieldResult<Self> {
        let (unit_id, pdu_bytes) = Self::verify_crc(bytes)?;
        let pdu = ModbusPdu::decode_request(pdu_bytes)?;
        Ok(Self { unit_id, pdu })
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

    #[test]
    fn modbus_fc05_and_fc15_roundtrip() -> FieldResult<()> {
        let fc05 = ModbusTcpFrame::new(
            10,
            1,
            ModbusPdu::WriteSingleCoil {
                address: 0x00AC,
                value: true,
            },
        );
        let wire = fc05.encode_request()?;
        assert_eq!(&wire[7..], &[0x05, 0x00, 0xAC, 0xFF, 0x00]);
        assert_eq!(ModbusTcpFrame::decode_request(&wire)?, fc05);
        assert_eq!(ModbusTcpFrame::decode_response(&wire)?, fc05);

        let fc15 = ModbusTcpFrame::new(
            11,
            1,
            ModbusPdu::WriteMultipleCoilsRequest {
                start_address: 0x0013,
                values: vec![
                    true, false, true, true, false, false, true, true, true, false,
                ],
            },
        );
        let wire15 = fc15.encode_request()?;
        assert_eq!(
            &wire15[7..],
            &[0x0F, 0x00, 0x13, 0x00, 0x0A, 0x02, 0xCD, 0x01]
        );
        assert_eq!(ModbusTcpFrame::decode_request(&wire15)?, fc15);

        let resp15 = ModbusTcpFrame::new(
            11,
            1,
            ModbusPdu::WriteMultipleCoilsResponse {
                start_address: 0x0013,
                quantity: 10,
            },
        );
        let resp_wire = resp15.encode_response()?;
        assert_eq!(ModbusTcpFrame::decode_response(&resp_wire)?, resp15);
        Ok(())
    }

    #[test]
    fn encode_response_rejects_request_only_pdu() {
        let req = ModbusTcpFrame::new(
            1,
            1,
            ModbusPdu::ReadRequest {
                function: FunctionCode::ReadHoldingRegisters,
                start_address: 0,
                quantity: 4,
            },
        );
        assert!(matches!(
            req.encode_response(),
            Err(FieldError::InvalidFrame(_))
        ));

        let rtu_req = ModbusRtuFrame::new(1, req.pdu);
        assert!(matches!(
            rtu_req.encode_response(),
            Err(FieldError::InvalidFrame(_))
        ));
    }

    #[test]
    fn exception_code_roundtrips_every_nonzero_byte() -> FieldResult<()> {
        for byte in 1..=u8::MAX {
            let code = ExceptionCode::from_byte(byte)?;
            assert_eq!(code.as_byte(), byte);
            let named = matches!(byte, 0x01..=0x06 | 0x08 | 0x0A | 0x0B);
            assert_eq!(code.is_standard(), named, "byte 0x{byte:02x}");
            if !named {
                assert_eq!(code, ExceptionCode::Other(byte));
            }
        }
        assert_eq!(
            ExceptionCode::from_byte(0x08)?,
            ExceptionCode::MemoryParityError
        );
        Ok(())
    }

    #[test]
    fn exception_code_zero_is_rejected() {
        assert!(matches!(
            ExceptionCode::from_byte(0x00),
            Err(FieldError::InvalidFrame(_))
        ));
        let pdu = ModbusPdu::Exception {
            function: 0x03,
            code: ExceptionCode::Other(0x00),
        };
        assert!(matches!(pdu.encode(), Err(FieldError::InvalidFrame(_))));
    }

    #[test]
    fn modbus_exception_with_vendor_code_roundtrips() -> FieldResult<()> {
        let frame = ModbusTcpFrame::new(
            7,
            1,
            ModbusPdu::Exception {
                function: 0x03,
                code: ExceptionCode::Other(0x80),
            },
        );
        let wire = frame.encode_response()?;
        assert_eq!(&wire[7..], &[0x83, 0x80]);
        assert_eq!(ModbusTcpFrame::decode_response(&wire)?, frame);
        Ok(())
    }
}
