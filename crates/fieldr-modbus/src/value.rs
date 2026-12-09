//! Typed value conversion for multi-register Modbus data.
//!
//! Modbus transfers 16-bit registers. Each register is big-endian on the wire (high byte
//! first) per the Modbus application protocol specification; that byte order is fixed.
//! Values wider than one register span consecutive registers, and devices disagree on
//! which register holds the most significant word, so [`WordOrder`] selects it.

use fieldr_core::{FieldError, FieldResult};

/// Order of 16-bit words for values spanning more than one register.
///
/// Byte order inside each register is always big-endian.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum WordOrder {
    /// Most significant word first (`ABCD`), the Modbus convention.
    #[default]
    BigEndian,
    /// Least significant word first (`CDAB`), common on some PLCs and meters.
    LittleEndian,
}

/// Numeric type stored in one or more consecutive registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegisterType {
    /// Unsigned 16-bit integer, one register.
    U16,
    /// Signed 16-bit integer (two's complement), one register.
    I16,
    /// Unsigned 32-bit integer, two registers.
    U32,
    /// Signed 32-bit integer (two's complement), two registers.
    I32,
    /// IEEE 754 single-precision float, two registers.
    F32,
    /// Unsigned 64-bit integer, four registers.
    U64,
    /// Signed 64-bit integer (two's complement), four registers.
    I64,
    /// IEEE 754 double-precision float, four registers.
    F64,
}

impl RegisterType {
    /// Number of 16-bit registers this type occupies.
    #[must_use]
    pub const fn width(self) -> usize {
        match self {
            Self::U16 | Self::I16 => 1,
            Self::U32 | Self::I32 | Self::F32 => 2,
            Self::U64 | Self::I64 | Self::F64 => 4,
        }
    }
}

/// Typed value decoded from, or to be encoded into, Modbus registers.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RegisterValue {
    /// Unsigned 16-bit integer.
    U16(u16),
    /// Signed 16-bit integer.
    I16(i16),
    /// Unsigned 32-bit integer.
    U32(u32),
    /// Signed 32-bit integer.
    I32(i32),
    /// Single-precision float.
    F32(f32),
    /// Unsigned 64-bit integer.
    U64(u64),
    /// Signed 64-bit integer.
    I64(i64),
    /// Double-precision float.
    F64(f64),
}

/// 2^15, the magnitude bound of `i16`.
const TWO_POW_15: f64 = 32_768.0;
/// 2^16, the exclusive upper bound of `u16`.
const TWO_POW_16: f64 = 65_536.0;
/// 2^31, the magnitude bound of `i32`.
const TWO_POW_31: f64 = 2_147_483_648.0;
/// 2^32, the exclusive upper bound of `u32`.
const TWO_POW_32: f64 = 4_294_967_296.0;
/// 2^63, the magnitude bound of `i64`.
const TWO_POW_63: f64 = 9_223_372_036_854_775_808.0;
/// 2^64, the exclusive upper bound of `u64`.
const TWO_POW_64: f64 = 18_446_744_073_709_551_616.0;

impl RegisterValue {
    /// Register type of this value.
    #[must_use]
    pub const fn register_type(self) -> RegisterType {
        match self {
            Self::U16(_) => RegisterType::U16,
            Self::I16(_) => RegisterType::I16,
            Self::U32(_) => RegisterType::U32,
            Self::I32(_) => RegisterType::I32,
            Self::F32(_) => RegisterType::F32,
            Self::U64(_) => RegisterType::U64,
            Self::I64(_) => RegisterType::I64,
            Self::F64(_) => RegisterType::F64,
        }
    }

    /// Convert to `f64`.
    ///
    /// Exact for every variant except `U64` and `I64` magnitudes above 2^53, which round
    /// to the nearest representable `f64`.
    #[must_use]
    pub fn to_f64(self) -> f64 {
        match self {
            Self::U16(v) => f64::from(v),
            Self::I16(v) => f64::from(v),
            Self::U32(v) => f64::from(v),
            Self::I32(v) => f64::from(v),
            Self::F32(v) => f64::from(v),
            // Nearest-representable rounding above 2^53 is the documented behaviour.
            Self::U64(v) => v as f64,
            Self::I64(v) => v as f64,
            Self::F64(v) => v,
        }
    }

    /// Convert an `f64` into a value of type `ty` without silent truncation.
    ///
    /// - Integer types accept only finite, integral values inside the type's range.
    /// - `F32` accepts finite values whose nearest `f32` is finite; the value is rounded
    ///   to the nearest `f32`.
    /// - `F64` accepts finite values unchanged.
    ///
    /// Construct a variant directly to encode a non-finite float.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidValue`] when `v` is NaN or infinite, has a fractional
    /// part for an integer type, or lies outside the target type's range.
    pub fn from_f64(ty: RegisterType, v: f64) -> FieldResult<Self> {
        if !v.is_finite() {
            return Err(invalid(ty, v, "value is not finite"));
        }
        match ty {
            RegisterType::U16 => integral(ty, v, 0.0, TWO_POW_16).map(|v| Self::U16(v as u16)),
            RegisterType::I16 => {
                integral(ty, v, -TWO_POW_15, TWO_POW_15).map(|v| Self::I16(v as i16))
            }
            RegisterType::U32 => integral(ty, v, 0.0, TWO_POW_32).map(|v| Self::U32(v as u32)),
            RegisterType::I32 => {
                integral(ty, v, -TWO_POW_31, TWO_POW_31).map(|v| Self::I32(v as i32))
            }
            RegisterType::U64 => integral(ty, v, 0.0, TWO_POW_64).map(|v| Self::U64(v as u64)),
            RegisterType::I64 => {
                integral(ty, v, -TWO_POW_63, TWO_POW_63).map(|v| Self::I64(v as i64))
            }
            RegisterType::F32 => {
                // Rounds to nearest; overflow past `f32::MAX` yields infinity and is rejected.
                let f = v as f32;
                if f.is_finite() {
                    Ok(Self::F32(f))
                } else {
                    Err(invalid(ty, v, "value is outside the f32 range"))
                }
            }
            RegisterType::F64 => Ok(Self::F64(v)),
        }
    }
}

/// Validate that finite `v` is integral and within `[min, max_exclusive)`.
///
/// The bounds are powers of two, exact in `f64`, so a passing value converts to the
/// target integer type exactly.
fn integral(ty: RegisterType, v: f64, min: f64, max_exclusive: f64) -> FieldResult<f64> {
    if v.fract() != 0.0 {
        return Err(invalid(ty, v, "value has a fractional part"));
    }
    if v < min || v >= max_exclusive {
        return Err(invalid(ty, v, "value is out of range"));
    }
    Ok(v)
}

fn invalid(ty: RegisterType, v: f64, reason: &str) -> FieldError {
    FieldError::InvalidValue(format!("{v} cannot be stored as {ty:?}: {reason}"))
}

/// Decode registers into a typed value.
///
/// `words` must hold exactly `ty.width()` registers, in wire order.
///
/// # Errors
///
/// Returns [`FieldError::InvalidLength`] (counted in registers) when `words.len()` differs
/// from `ty.width()`.
pub fn decode_registers(
    words: &[u16],
    ty: RegisterType,
    order: WordOrder,
) -> FieldResult<RegisterValue> {
    if words.len() != ty.width() {
        return Err(FieldError::InvalidLength {
            expected: ty.width(),
            actual: words.len(),
        });
    }
    let mut bytes = [0_u8; 8];
    match order {
        WordOrder::BigEndian => fill_bytes(&mut bytes, words.iter()),
        WordOrder::LittleEndian => fill_bytes(&mut bytes, words.iter().rev()),
    }
    let [b0, b1, b2, b3, ..] = bytes;
    let b16 = [b0, b1];
    let b32 = [b0, b1, b2, b3];
    Ok(match ty {
        RegisterType::U16 => RegisterValue::U16(u16::from_be_bytes(b16)),
        RegisterType::I16 => RegisterValue::I16(i16::from_be_bytes(b16)),
        RegisterType::U32 => RegisterValue::U32(u32::from_be_bytes(b32)),
        RegisterType::I32 => RegisterValue::I32(i32::from_be_bytes(b32)),
        RegisterType::F32 => RegisterValue::F32(f32::from_be_bytes(b32)),
        RegisterType::U64 => RegisterValue::U64(u64::from_be_bytes(bytes)),
        RegisterType::I64 => RegisterValue::I64(i64::from_be_bytes(bytes)),
        RegisterType::F64 => RegisterValue::F64(f64::from_be_bytes(bytes)),
    })
}

/// Encode a typed value into `value.register_type().width()` registers, in wire order.
#[must_use]
pub fn encode_registers(value: RegisterValue, order: WordOrder) -> Vec<u16> {
    let mut bytes = [0_u8; 8];
    match value {
        RegisterValue::U16(v) => put(&mut bytes, &v.to_be_bytes()),
        RegisterValue::I16(v) => put(&mut bytes, &v.to_be_bytes()),
        RegisterValue::U32(v) => put(&mut bytes, &v.to_be_bytes()),
        RegisterValue::I32(v) => put(&mut bytes, &v.to_be_bytes()),
        RegisterValue::F32(v) => put(&mut bytes, &v.to_be_bytes()),
        RegisterValue::U64(v) => bytes = v.to_be_bytes(),
        RegisterValue::I64(v) => bytes = v.to_be_bytes(),
        RegisterValue::F64(v) => bytes = v.to_be_bytes(),
    }
    let mut words: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .take(value.register_type().width())
        .map(|pair| u16::from_be_bytes(*pair))
        .collect();
    if order == WordOrder::LittleEndian {
        words.reverse();
    }
    words
}

/// Write `words` most-significant first into `bytes`, two big-endian bytes per word.
fn fill_bytes<'a>(bytes: &mut [u8; 8], words: impl Iterator<Item = &'a u16>) {
    for (slot, word) in bytes.as_chunks_mut::<2>().0.iter_mut().zip(words) {
        *slot = word.to_be_bytes();
    }
}

/// Copy `src` into the front of `bytes`.
fn put(bytes: &mut [u8; 8], src: &[u8]) {
    for (dst, byte) in bytes.iter_mut().zip(src) {
        *dst = *byte;
    }
}
