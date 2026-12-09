//! Register value conversion tests.

use fieldr_modbus::{
    FieldError, FieldResult, RegisterType, RegisterValue, WordOrder, decode_registers,
    encode_registers,
};

const ORDERS: [WordOrder; 2] = [WordOrder::BigEndian, WordOrder::LittleEndian];

const ALL_TYPES: [RegisterType; 8] = [
    RegisterType::U16,
    RegisterType::I16,
    RegisterType::U32,
    RegisterType::I32,
    RegisterType::F32,
    RegisterType::U64,
    RegisterType::I64,
    RegisterType::F64,
];

fn samples() -> Vec<RegisterValue> {
    vec![
        RegisterValue::U16(0),
        RegisterValue::U16(0x1234),
        RegisterValue::U16(u16::MAX),
        RegisterValue::I16(i16::MIN),
        RegisterValue::I16(-2),
        RegisterValue::I16(i16::MAX),
        RegisterValue::U32(0),
        RegisterValue::U32(0x1234_5678),
        RegisterValue::U32(u32::MAX),
        RegisterValue::I32(i32::MIN),
        RegisterValue::I32(-2),
        RegisterValue::I32(i32::MAX),
        RegisterValue::F32(0.0),
        RegisterValue::F32(-1.5),
        RegisterValue::F32(123.456),
        RegisterValue::F32(f32::MAX),
        RegisterValue::F32(f32::MIN_POSITIVE),
        RegisterValue::U64(0),
        RegisterValue::U64(0x0123_4567_89AB_CDEF),
        RegisterValue::U64(u64::MAX),
        RegisterValue::I64(i64::MIN),
        RegisterValue::I64(-2),
        RegisterValue::I64(i64::MAX),
        RegisterValue::F64(0.0),
        RegisterValue::F64(-1.5),
        RegisterValue::F64(123.456),
        RegisterValue::F64(f64::MAX),
        RegisterValue::F64(f64::MIN_POSITIVE),
    ]
}

#[test]
fn width_matches_type_size() {
    let widths: Vec<usize> = ALL_TYPES.iter().map(|ty| ty.width()).collect();
    assert_eq!(widths, vec![1, 1, 2, 2, 2, 4, 4, 4]);
}

#[test]
fn default_word_order_is_big_endian() {
    assert_eq!(WordOrder::default(), WordOrder::BigEndian);
}

#[test]
fn every_type_roundtrips_in_both_word_orders() -> FieldResult<()> {
    let values = samples();
    for ty in ALL_TYPES {
        assert!(values.iter().any(|v| v.register_type() == ty), "{ty:?}");
    }
    for value in values {
        for order in ORDERS {
            let words = encode_registers(value, order);
            assert_eq!(words.len(), value.register_type().width());
            let decoded = decode_registers(&words, value.register_type(), order)?;
            assert_eq!(decoded, value, "{value:?} {order:?}");
        }
    }
    Ok(())
}

#[test]
fn nan_payload_roundtrips_bit_exact() -> FieldResult<()> {
    for order in ORDERS {
        let words = encode_registers(RegisterValue::F32(f32::NAN), order);
        match decode_registers(&words, RegisterType::F32, order)? {
            RegisterValue::F32(v) => assert_eq!(v.to_bits(), f32::NAN.to_bits()),
            other => return Err(FieldError::InvalidValue(format!("{other:?}"))),
        }
        let words = encode_registers(RegisterValue::F64(f64::NAN), order);
        match decode_registers(&words, RegisterType::F64, order)? {
            RegisterValue::F64(v) => assert_eq!(v.to_bits(), f64::NAN.to_bits()),
            other => return Err(FieldError::InvalidValue(format!("{other:?}"))),
        }
    }
    Ok(())
}

#[test]
fn known_vectors() -> FieldResult<()> {
    let cases: [(RegisterValue, &[u16], &[u16]); 7] = [
        (RegisterValue::U16(0xBEEF), &[0xBEEF], &[0xBEEF]),
        (RegisterValue::I16(-2), &[0xFFFE], &[0xFFFE]),
        (
            RegisterValue::U32(0x1234_5678),
            &[0x1234, 0x5678],
            &[0x5678, 0x1234],
        ),
        (RegisterValue::I32(-2), &[0xFFFF, 0xFFFE], &[0xFFFE, 0xFFFF]),
        (
            RegisterValue::F32(123.456),
            &[0x42F6, 0xE979],
            &[0xE979, 0x42F6],
        ),
        (
            RegisterValue::U64(0x0123_4567_89AB_CDEF),
            &[0x0123, 0x4567, 0x89AB, 0xCDEF],
            &[0xCDEF, 0x89AB, 0x4567, 0x0123],
        ),
        (
            RegisterValue::F64(1.0),
            &[0x3FF0, 0x0000, 0x0000, 0x0000],
            &[0x0000, 0x0000, 0x0000, 0x3FF0],
        ),
    ];
    for (value, big, little) in cases {
        assert_eq!(encode_registers(value, WordOrder::BigEndian), big);
        assert_eq!(encode_registers(value, WordOrder::LittleEndian), little);
        let ty = value.register_type();
        assert_eq!(decode_registers(big, ty, WordOrder::BigEndian)?, value);
        assert_eq!(
            decode_registers(little, ty, WordOrder::LittleEndian)?,
            value
        );
    }
    assert_eq!(
        decode_registers(
            &[0xFFFF, 0xFFFF, 0xFFFF, 0xFFFE],
            RegisterType::I64,
            WordOrder::BigEndian
        )?,
        RegisterValue::I64(-2)
    );
    Ok(())
}

#[test]
fn wrong_length_is_rejected() {
    let cases: [(&[u16], RegisterType); 5] = [
        (&[], RegisterType::U16),
        (&[1, 2], RegisterType::I16),
        (&[1], RegisterType::U32),
        (&[1, 2, 3], RegisterType::F32),
        (&[1, 2, 3, 4, 5], RegisterType::F64),
    ];
    for (words, ty) in cases {
        for order in ORDERS {
            assert_eq!(
                decode_registers(words, ty, order),
                Err(FieldError::InvalidLength {
                    expected: ty.width(),
                    actual: words.len(),
                })
            );
        }
    }
}

#[test]
fn from_f64_accepts_in_range_values() -> FieldResult<()> {
    let largest_below_two_pow_64 = 18_446_744_073_709_549_568.0;
    let cases = [
        (RegisterType::U16, 65_535.0, RegisterValue::U16(u16::MAX)),
        (RegisterType::U16, -0.0, RegisterValue::U16(0)),
        (RegisterType::I16, -32_768.0, RegisterValue::I16(i16::MIN)),
        (
            RegisterType::U32,
            4_294_967_295.0,
            RegisterValue::U32(u32::MAX),
        ),
        (
            RegisterType::I32,
            -2_147_483_648.0,
            RegisterValue::I32(i32::MIN),
        ),
        (
            RegisterType::U64,
            largest_below_two_pow_64,
            RegisterValue::U64(0xFFFF_FFFF_FFFF_F800),
        ),
        (
            RegisterType::I64,
            -9_223_372_036_854_775_808.0,
            RegisterValue::I64(i64::MIN),
        ),
        (RegisterType::F32, 1.5, RegisterValue::F32(1.5)),
        (
            RegisterType::F32,
            f64::from(f32::MAX),
            RegisterValue::F32(f32::MAX),
        ),
        (RegisterType::F64, 0.1, RegisterValue::F64(0.1)),
    ];
    for (ty, input, expected) in cases {
        assert_eq!(
            RegisterValue::from_f64(ty, input)?,
            expected,
            "{ty:?} {input}"
        );
    }
    match RegisterValue::from_f64(RegisterType::F32, 123.456)? {
        RegisterValue::F32(v) => assert_eq!(v.to_bits(), 123.456_f32.to_bits()),
        other => return Err(FieldError::InvalidValue(format!("{other:?}"))),
    }
    Ok(())
}

#[test]
fn from_f64_rejects_non_finite_for_every_type() {
    for ty in ALL_TYPES {
        for v in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert!(
                matches!(
                    RegisterValue::from_f64(ty, v),
                    Err(FieldError::InvalidValue(_))
                ),
                "{ty:?} {v}"
            );
        }
    }
}

#[test]
fn from_f64_rejects_fractional_and_out_of_range_integers() {
    let cases = [
        (RegisterType::U16, 1.5),
        (RegisterType::I16, -0.25),
        (RegisterType::U32, 0.5),
        (RegisterType::I32, 1e-9),
        (RegisterType::U64, 2.5),
        (RegisterType::I64, -7.5),
        (RegisterType::U16, -1.0),
        (RegisterType::U16, 65_536.0),
        (RegisterType::I16, 32_768.0),
        (RegisterType::I16, -32_769.0),
        (RegisterType::U32, -1.0),
        (RegisterType::U32, 4_294_967_296.0),
        (RegisterType::I32, 2_147_483_648.0),
        (RegisterType::I32, -2_147_483_649.0),
        (RegisterType::U64, -1.0),
        (RegisterType::U64, 18_446_744_073_709_551_616.0),
        (RegisterType::I64, 9_223_372_036_854_775_808.0),
        (RegisterType::I64, -1e19),
        (RegisterType::F32, 1e39),
        (RegisterType::F32, -1e39),
    ];
    for (ty, v) in cases {
        assert!(
            matches!(
                RegisterValue::from_f64(ty, v),
                Err(FieldError::InvalidValue(_))
            ),
            "{ty:?} {v}"
        );
    }
}

#[test]
fn to_f64_is_exact_below_two_pow_53() {
    let cases = [
        (RegisterValue::U16(u16::MAX), 65_535.0),
        (RegisterValue::I16(i16::MIN), -32_768.0),
        (RegisterValue::U32(u32::MAX), 4_294_967_295.0),
        (RegisterValue::I32(i32::MIN), -2_147_483_648.0),
        (RegisterValue::F32(1.5), 1.5),
        (RegisterValue::U64(1 << 53), 9_007_199_254_740_992.0),
        (RegisterValue::I64(-(1 << 53)), -9_007_199_254_740_992.0),
        (RegisterValue::F64(0.1), 0.1),
        // Above 2^53 the conversion rounds to the nearest f64.
        (RegisterValue::U64(u64::MAX), 18_446_744_073_709_551_616.0),
    ];
    for (value, expected) in cases {
        assert_eq!(
            value.to_f64().to_bits(),
            f64::to_bits(expected),
            "{value:?}"
        );
    }
}
