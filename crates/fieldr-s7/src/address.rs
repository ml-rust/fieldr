//! Siemens S7 PLC address parser (`DB`, `I`, `Q`, `M` areas).

use fieldr_core::{FieldError, FieldResult};

/// Memory area in an S7 PLC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum S7Area {
    /// Process input image (`I`, area code `0x81`).
    Inputs,
    /// Process output image (`Q`, area code `0x82`).
    Outputs,
    /// Bit memory / flags (`M`, area code `0x83`).
    Flags,
    /// Data block (`DB<n>`, area code `0x84`).
    DataBlock(u16),
}

impl S7Area {
    /// Wire area code byte used in S7comm Any-pointer item specifications.
    #[must_use]
    pub const fn area_code(self) -> u8 {
        match self {
            Self::Inputs => 0x81,
            Self::Outputs => 0x82,
            Self::Flags => 0x83,
            Self::DataBlock(_) => 0x84,
        }
    }

    /// Data block number (`0` for non-DB areas).
    #[must_use]
    pub const fn db_number(self) -> u16 {
        match self {
            Self::DataBlock(n) => n,
            Self::Inputs | Self::Outputs | Self::Flags => 0,
        }
    }
}

/// Width and interpretation of an S7 addressed element.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum S7DataType {
    /// Single bit (`X` / `DBX`).
    Bit,
    /// Unsigned 8-bit byte (`B` / `DBB`).
    Byte,
    /// 16-bit word (`W` / `DBW`).
    Word,
    /// 32-bit double word (`D` / `DBD`).
    DWord,
    /// 32-bit IEEE-754 float (`R` / `DBR`).
    Real,
}

impl S7DataType {
    /// Number of bytes occupied on the wire (1 for bit-addressed items).
    #[must_use]
    pub const fn byte_len(self) -> u16 {
        match self {
            Self::Bit | Self::Byte => 1,
            Self::Word => 2,
            Self::DWord | Self::Real => 4,
        }
    }

    /// Transport size byte for S7comm Any-pointer addressing.
    #[must_use]
    pub const fn transport_size(self) -> u8 {
        match self {
            Self::Bit => 0x01,
            Self::Byte | Self::Word | Self::DWord | Self::Real => 0x02,
        }
    }
}

/// Parsed Siemens S7 memory address.
///
/// # Examples
///
/// ```
/// use fieldr_s7::{S7Address, S7Area, S7DataType};
///
/// let addr = S7Address::parse("DB12.DBX4.5")?;
/// assert_eq!(addr.area(), S7Area::DataBlock(12));
/// assert_eq!(addr.data_type(), S7DataType::Bit);
/// assert_eq!(addr.byte_offset(), 4);
/// assert_eq!(addr.bit_offset(), 5);
/// # Ok::<(), fieldr_core::FieldError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct S7Address {
    area: S7Area,
    data_type: S7DataType,
    byte_offset: u32,
    bit_offset: u8,
}

impl S7Address {
    /// Construct an [`S7Address`] after checking bit offset bounds (`0..=7`).
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidAddress`] if `bit_offset > 7` or if `byte_offset`
    /// exceeds the 24-bit S7 bit-address range (`(byte_offset << 3) | bit_offset`).
    pub fn new(
        area: S7Area,
        data_type: S7DataType,
        byte_offset: u32,
        bit_offset: u8,
    ) -> FieldResult<Self> {
        if bit_offset > 7 {
            return Err(FieldError::InvalidAddress {
                address: format!("{area:?}:{byte_offset}.{bit_offset}"),
                reason: format!("bit offset {bit_offset} out of 0..=7 range"),
            });
        }
        if byte_offset > 0x001F_FFFF {
            return Err(FieldError::InvalidAddress {
                address: format!("{area:?}:{byte_offset}.{bit_offset}"),
                reason: format!("byte offset {byte_offset} exceeds 24-bit S7 address space"),
            });
        }
        Ok(Self {
            area,
            data_type,
            byte_offset,
            bit_offset,
        })
    }

    /// Parse standard S7 notation such as `DB1.DBX0.0`, `DB10.DBW4`, `DB10.DBD8`,
    /// `DB10.DBR12`, `I0.1`, `IB2`, `QW4`, or `MD16`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidAddress`] if the syntax, area, or bit offset is invalid.
    pub fn parse(input: &str) -> FieldResult<Self> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(FieldError::InvalidAddress {
                address: input.to_owned(),
                reason: "address is empty".to_owned(),
            });
        }
        let upper = trimmed.to_ascii_uppercase();
        if let Some(rest) = upper.strip_prefix("DB") {
            Self::parse_db(input, rest)
        } else {
            Self::parse_direct(input, &upper)
        }
    }

    fn parse_db(raw: &str, rest: &str) -> FieldResult<Self> {
        let Some((db_str, elem)) = rest.split_once('.') else {
            return Err(FieldError::InvalidAddress {
                address: raw.to_owned(),
                reason: "expected '.' between DB number and element (e.g. DB1.DBW0)".to_owned(),
            });
        };
        let db_num: u16 = db_str.parse().map_err(|_| FieldError::InvalidAddress {
            address: raw.to_owned(),
            reason: format!("invalid DB number '{db_str}'"),
        })?;
        if db_num == 0 {
            return Err(FieldError::InvalidAddress {
                address: raw.to_owned(),
                reason: "DB number must be >= 1".to_owned(),
            });
        }
        let area = S7Area::DataBlock(db_num);
        if let Some(addr) = elem.strip_prefix("DBX") {
            let (byte_offset, bit_offset) = parse_byte_bit(raw, addr)?;
            Self::new(area, S7DataType::Bit, byte_offset, bit_offset)
        } else if let Some(addr) = elem.strip_prefix("DBB") {
            let byte_offset = parse_byte_only(raw, addr)?;
            Self::new(area, S7DataType::Byte, byte_offset, 0)
        } else if let Some(addr) = elem.strip_prefix("DBW") {
            let byte_offset = parse_byte_only(raw, addr)?;
            Self::new(area, S7DataType::Word, byte_offset, 0)
        } else if let Some(addr) = elem.strip_prefix("DBD") {
            let byte_offset = parse_byte_only(raw, addr)?;
            Self::new(area, S7DataType::DWord, byte_offset, 0)
        } else if let Some(addr) = elem.strip_prefix("DBR") {
            let byte_offset = parse_byte_only(raw, addr)?;
            Self::new(area, S7DataType::Real, byte_offset, 0)
        } else {
            Err(FieldError::InvalidAddress {
                address: raw.to_owned(),
                reason: format!("unsupported DB element '{elem}'"),
            })
        }
    }

    fn parse_direct(raw: &str, upper: &str) -> FieldResult<Self> {
        let mut chars = upper.chars();
        let Some(area_ch) = chars.next() else {
            return Err(FieldError::InvalidAddress {
                address: raw.to_owned(),
                reason: "address is empty".to_owned(),
            });
        };
        let area = match area_ch {
            'I' => S7Area::Inputs,
            'Q' => S7Area::Outputs,
            'M' => S7Area::Flags,
            _ => {
                return Err(FieldError::InvalidAddress {
                    address: raw.to_owned(),
                    reason: format!("unsupported area prefix '{area_ch}'"),
                });
            }
        };
        let tail = chars.as_str();
        if let Some(rest) = tail.strip_prefix('B') {
            Self::new(area, S7DataType::Byte, parse_byte_only(raw, rest)?, 0)
        } else if let Some(rest) = tail.strip_prefix('W') {
            Self::new(area, S7DataType::Word, parse_byte_only(raw, rest)?, 0)
        } else if let Some(rest) = tail.strip_prefix('D') {
            Self::new(area, S7DataType::DWord, parse_byte_only(raw, rest)?, 0)
        } else if let Some(rest) = tail.strip_prefix('R') {
            Self::new(area, S7DataType::Real, parse_byte_only(raw, rest)?, 0)
        } else {
            let (byte_offset, bit_offset) = parse_byte_bit(raw, tail)?;
            Self::new(area, S7DataType::Bit, byte_offset, bit_offset)
        }
    }

    /// Memory area.
    #[must_use]
    pub const fn area(&self) -> S7Area {
        self.area
    }

    /// Element data type.
    #[must_use]
    pub const fn data_type(&self) -> S7DataType {
        self.data_type
    }

    /// Byte offset inside the memory area.
    #[must_use]
    pub const fn byte_offset(&self) -> u32 {
        self.byte_offset
    }

    /// Bit offset (`0..=7`) inside the byte (`0` for non-bit types).
    #[must_use]
    pub const fn bit_offset(&self) -> u8 {
        self.bit_offset
    }

    /// Byte length on the wire.
    #[must_use]
    pub const fn byte_len(&self) -> u16 {
        self.data_type.byte_len()
    }

    /// 3-byte big-endian S7 bit address `(byte_offset << 3) | bit_offset`.
    #[must_use]
    pub const fn wire_bit_address(&self) -> [u8; 3] {
        let addr = (self.byte_offset << 3) | (self.bit_offset as u32);
        [
            ((addr >> 16) & 0xFF) as u8,
            ((addr >> 8) & 0xFF) as u8,
            (addr & 0xFF) as u8,
        ]
    }
}

fn parse_byte_only(raw: &str, s: &str) -> FieldResult<u32> {
    s.parse::<u32>().map_err(|_| FieldError::InvalidAddress {
        address: raw.to_owned(),
        reason: format!("invalid byte offset '{s}'"),
    })
}

fn parse_byte_bit(raw: &str, s: &str) -> FieldResult<(u32, u8)> {
    let Some((byte_s, bit_s)) = s.split_once('.') else {
        return Err(FieldError::InvalidAddress {
            address: raw.to_owned(),
            reason: format!("expected '<byte>.<bit>' in '{s}'"),
        });
    };
    let byte_offset = parse_byte_only(raw, byte_s)?;
    let bit_offset: u8 = bit_s.parse().map_err(|_| FieldError::InvalidAddress {
        address: raw.to_owned(),
        reason: format!("invalid bit offset '{bit_s}'"),
    })?;
    Ok((byte_offset, bit_offset))
}

#[cfg(test)]
mod tests {
    use fieldr_core::FieldResult;

    use super::{S7Address, S7Area, S7DataType};

    #[test]
    fn parses_db_addresses() -> FieldResult<()> {
        let bit = S7Address::parse("DB1.DBX0.7")?;
        assert_eq!(bit.area(), S7Area::DataBlock(1));
        assert_eq!(bit.data_type(), S7DataType::Bit);
        assert_eq!(bit.byte_offset(), 0);
        assert_eq!(bit.bit_offset(), 7);
        assert_eq!(bit.wire_bit_address(), [0x00, 0x00, 0x07]);

        let word = S7Address::parse("db42.dbw16")?;
        assert_eq!(word.area(), S7Area::DataBlock(42));
        assert_eq!(word.data_type(), S7DataType::Word);
        assert_eq!(word.byte_offset(), 16);
        assert_eq!(word.byte_len(), 2);

        let dword = S7Address::parse("DB100.DBD24")?;
        assert_eq!(dword.area(), S7Area::DataBlock(100));
        assert_eq!(dword.data_type(), S7DataType::DWord);
        assert_eq!(dword.byte_offset(), 24);
        assert_eq!(dword.byte_len(), 4);
        Ok(())
    }

    #[test]
    fn parses_direct_io_and_flags() -> FieldResult<()> {
        let input = S7Address::parse("I2.3")?;
        assert_eq!(input.area(), S7Area::Inputs);
        assert_eq!(input.data_type(), S7DataType::Bit);
        assert_eq!(input.byte_offset(), 2);
        assert_eq!(input.bit_offset(), 3);

        let flag = S7Address::parse("MD12")?;
        assert_eq!(flag.area(), S7Area::Flags);
        assert_eq!(flag.data_type(), S7DataType::DWord);
        assert_eq!(flag.byte_offset(), 12);
        Ok(())
    }

    #[test]
    fn rejects_invalid_addresses() {
        assert!(S7Address::parse("").is_err());
        assert!(S7Address::parse("DB0.DBW0").is_err());
        assert!(S7Address::parse("DB1.DBX0.8").is_err());
        assert!(S7Address::parse("DB1.DBZ0").is_err());
        assert!(S7Address::parse("X0.0").is_err());
    }
}
