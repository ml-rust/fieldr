//! Modbus RTU CRC-16 calculation (polynomial `0xA001`, init `0xFFFF`).

/// Compute the 16-bit Modbus RTU CRC over `bytes`.
///
/// Transmitted on the wire in little-endian byte order (`[low, high]`).
#[must_use]
pub fn crc16_modbus(bytes: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in bytes {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    crc
}

#[cfg(test)]
mod tests {
    use super::crc16_modbus;

    #[test]
    fn matches_standard_modbus_rtu_fc03_vector() {
        // Unit 1, FC03, Start 0x0000, Quantity 0x000A -> CRC 0xCDC5 (wire bytes: C5 CD)
        let frame = [0x01, 0x03, 0x00, 0x00, 0x00, 0x0A];
        assert_eq!(crc16_modbus(&frame), 0xCDC5);
    }
}
