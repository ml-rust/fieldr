//! IEC 60870-5-104 Application Protocol Control Information (APCI) frame codec.

use fieldr_core::{FieldError, FieldResult};
use serde::{Deserialize, Serialize};

/// Start byte (`0x68`) of every IEC 60870-5-104 APCI frame.
pub const APCI_START_BYTE: u8 = 0x68;

/// Length in bytes of the APCI prefix (`0x68` start byte + 1-byte APDU length).
pub const APCI_HEADER_LEN: usize = 2;

/// Length in bytes of the APCI control field.
pub const APCI_CTRL_LEN: usize = 4;

/// Minimum APDU length value (`4`, for U-format and S-format frames with no ASDU).
pub const APCI_MIN_LEN: usize = APCI_CTRL_LEN;

/// Maximum APDU length value (`253` = 4-byte control field + 249-byte ASDU).
pub const APCI_MAX_LEN: usize = 253;

/// Maximum ASDU payload length in bytes (`249` = `APCI_MAX_LEN - APCI_CTRL_LEN`).
pub const MAX_ASDU_LEN: usize = APCI_MAX_LEN - APCI_CTRL_LEN;

/// Maximum 15-bit APCI send/receive sequence number (`0x7FFF` = 32767).
pub const MAX_SEQ_NUM: u16 = 0x7FFF;

const MIN_WIRE_FRAME_LEN: usize = APCI_HEADER_LEN + APCI_CTRL_LEN;

/// Unnumbered (U-format) control function codes in IEC 60870-5-104.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum UFunction {
    /// Start Data Transfer Activation (`STARTDT act`, `0x07`).
    StartDtAct = 0x07,
    /// Start Data Transfer Confirmation (`STARTDT con`, `0x0B`).
    StartDtCon = 0x0B,
    /// Stop Data Transfer Activation (`STOPDT act`, `0x13`).
    StopDtAct = 0x13,
    /// Stop Data Transfer Confirmation (`STOPDT con`, `0x23`).
    StopDtCon = 0x23,
    /// Test Frame Activation (`TESTFR act`, `0x43`).
    TestFrAct = 0x43,
    /// Test Frame Confirmation (`TESTFR con`, `0x83`).
    TestFrCon = 0x83,
}

impl UFunction {
    /// Parse a U-format control byte (`ctrl[0]`).
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if `byte` does not represent exactly one valid
    /// U-format function with bits `0..=1` equal to `0b11`.
    pub fn from_byte(byte: u8) -> FieldResult<Self> {
        match byte {
            0x07 => Ok(Self::StartDtAct),
            0x0B => Ok(Self::StartDtCon),
            0x13 => Ok(Self::StopDtAct),
            0x23 => Ok(Self::StopDtCon),
            0x43 => Ok(Self::TestFrAct),
            0x83 => Ok(Self::TestFrCon),
            other => Err(FieldError::InvalidFrame(format!(
                "invalid IEC 104 U-frame control byte 0x{other:02x}"
            ))),
        }
    }

    /// Return the wire control byte (`ctrl[0]`) for this U-format function.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// IEC 60870-5-104 Application Protocol Control Information (APCI) frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApciFrame {
    /// Unnumbered control frame (6 wire bytes, no ASDU).
    U(UFunction),
    /// Numbered supervisory frame acknowledging received I-frames up to `receive_seq - 1`.
    S {
        /// Next expected send sequence number `N(R)` (`0..=MAX_SEQ_NUM`).
        receive_seq: u16,
    },
    /// Numbered information transfer frame carrying an ASDU payload.
    I {
        /// Send sequence number `N(S)` (`0..=MAX_SEQ_NUM`).
        send_seq: u16,
        /// Receive sequence number `N(R)` (`0..=MAX_SEQ_NUM`).
        receive_seq: u16,
        /// Raw ASDU payload bytes (`1..=MAX_ASDU_LEN`).
        asdu: Vec<u8>,
    },
}

impl ApciFrame {
    /// Encode this APCI frame into wire bytes (`0x68 || len || ctrl[4] || asdu`).
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if a sequence number exceeds [`MAX_SEQ_NUM`] or an
    /// I-frame has an empty ASDU, or [`FieldError::InvalidLength`] if the ASDU exceeds
    /// [`MAX_ASDU_LEN`].
    pub fn encode(&self) -> FieldResult<Vec<u8>> {
        match self {
            Self::U(func) => Ok(vec![APCI_START_BYTE, 4, func.as_byte(), 0, 0, 0]),
            Self::S { receive_seq } => {
                validate_seq("receive_seq", *receive_seq)?;
                let nr = (*receive_seq << 1).to_le_bytes();
                Ok(vec![APCI_START_BYTE, 4, 0x01, 0x00, nr[0], nr[1]])
            }
            Self::I {
                send_seq,
                receive_seq,
                asdu,
            } => {
                validate_seq("send_seq", *send_seq)?;
                validate_seq("receive_seq", *receive_seq)?;
                if asdu.is_empty() {
                    return Err(FieldError::InvalidFrame(
                        "IEC 104 I-frame requires a non-empty ASDU".to_owned(),
                    ));
                }
                if asdu.len() > MAX_ASDU_LEN {
                    return Err(FieldError::InvalidLength {
                        expected: MAX_ASDU_LEN,
                        actual: asdu.len(),
                    });
                }
                let apdu_len = u8::try_from(APCI_CTRL_LEN + asdu.len()).map_err(|_| {
                    FieldError::InvalidFrame("APCI frame length exceeds u8".to_owned())
                })?;
                let ns = (*send_seq << 1).to_le_bytes();
                let nr = (*receive_seq << 1).to_le_bytes();
                let mut out = Vec::with_capacity(APCI_HEADER_LEN + APCI_CTRL_LEN + asdu.len());
                out.push(APCI_START_BYTE);
                out.push(apdu_len);
                out.push(ns[0]);
                out.push(ns[1]);
                out.push(nr[0]);
                out.push(nr[1]);
                out.extend_from_slice(asdu);
                Ok(out)
            }
        }
    }

    /// Decode a single exact APCI frame from `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidLength`] on truncated buffers or trailing bytes after the
    /// frame, or [`FieldError::InvalidFrame`] on invalid start byte, APDU length, or flags.
    pub fn decode(bytes: &[u8]) -> FieldResult<Self> {
        let (frame, consumed) = Self::decode_prefix(bytes)?;
        if consumed != bytes.len() {
            return Err(FieldError::InvalidLength {
                expected: consumed,
                actual: bytes.len(),
            });
        }
        Ok(frame)
    }

    /// Decode one APCI frame from the start of `bytes`, returning `(frame, bytes_consumed)`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidLength`] if `bytes` does not hold the full frame declared by
    /// the APCI length octet, or [`FieldError::InvalidFrame`] on invalid start byte, APDU length
    /// outside `4..=253`, or malformed control-field flags.
    pub fn decode_prefix(bytes: &[u8]) -> FieldResult<(Self, usize)> {
        if bytes.len() < MIN_WIRE_FRAME_LEN {
            return Err(FieldError::InvalidLength {
                expected: MIN_WIRE_FRAME_LEN,
                actual: bytes.len(),
            });
        }
        if bytes[0] != APCI_START_BYTE {
            return Err(FieldError::InvalidFrame(format!(
                "expected APCI start byte 0x68, got 0x{:02x}",
                bytes[0]
            )));
        }
        let apdu_len = usize::from(bytes[1]);
        if !(APCI_MIN_LEN..=APCI_MAX_LEN).contains(&apdu_len) {
            return Err(FieldError::InvalidFrame(format!(
                "APCI length {apdu_len} out of {APCI_MIN_LEN}..={APCI_MAX_LEN} range"
            )));
        }
        let total_len = APCI_HEADER_LEN + apdu_len;
        if bytes.len() < total_len {
            return Err(FieldError::InvalidLength {
                expected: total_len,
                actual: bytes.len(),
            });
        }

        let ctrl = [bytes[2], bytes[3], bytes[4], bytes[5]];
        let frame = if (ctrl[0] & 0x01) == 0 {
            if (ctrl[2] & 0x01) != 0 {
                return Err(FieldError::InvalidFrame(format!(
                    "invalid IEC 104 I-frame control byte 3: 0x{:02x} (bit 0 must be 0)",
                    ctrl[2]
                )));
            }
            if apdu_len == APCI_CTRL_LEN {
                return Err(FieldError::InvalidFrame(
                    "IEC 104 I-frame requires a non-empty ASDU".to_owned(),
                ));
            }
            let send_seq = u16::from_le_bytes([ctrl[0], ctrl[1]]) >> 1;
            let receive_seq = u16::from_le_bytes([ctrl[2], ctrl[3]]) >> 1;
            let asdu = bytes[MIN_WIRE_FRAME_LEN..total_len].to_vec();
            Self::I {
                send_seq,
                receive_seq,
                asdu,
            }
        } else if (ctrl[0] & 0x03) == 0x01 {
            if apdu_len != APCI_CTRL_LEN {
                return Err(FieldError::InvalidFrame(format!(
                    "IEC 104 S-frame length must be {APCI_CTRL_LEN}, got {apdu_len}"
                )));
            }
            if ctrl[0] != 0x01 || ctrl[1] != 0x00 {
                return Err(FieldError::InvalidFrame(format!(
                    "invalid IEC 104 S-frame control prefix [0x{:02x}, 0x{:02x}]",
                    ctrl[0], ctrl[1]
                )));
            }
            if (ctrl[2] & 0x01) != 0 {
                return Err(FieldError::InvalidFrame(format!(
                    "invalid IEC 104 S-frame control byte 3: 0x{:02x} (bit 0 must be 0)",
                    ctrl[2]
                )));
            }
            let receive_seq = u16::from_le_bytes([ctrl[2], ctrl[3]]) >> 1;
            Self::S { receive_seq }
        } else {
            if apdu_len != APCI_CTRL_LEN {
                return Err(FieldError::InvalidFrame(format!(
                    "IEC 104 U-frame length must be {APCI_CTRL_LEN}, got {apdu_len}"
                )));
            }
            if ctrl[1] != 0x00 || ctrl[2] != 0x00 || ctrl[3] != 0x00 {
                return Err(FieldError::InvalidFrame(
                    "IEC 104 U-frame control bytes 2..4 must be zero".to_owned(),
                ));
            }
            let func = UFunction::from_byte(ctrl[0])?;
            Self::U(func)
        };

        Ok((frame, total_len))
    }
}

fn validate_seq(label: &str, seq: u16) -> FieldResult<()> {
    if seq > MAX_SEQ_NUM {
        return Err(FieldError::InvalidFrame(format!(
            "IEC 104 {label} {seq} exceeds 15-bit maximum {MAX_SEQ_NUM}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use fieldr_core::{FieldError, FieldResult};

    use super::{APCI_START_BYTE, ApciFrame, MAX_ASDU_LEN, MAX_SEQ_NUM, UFunction};

    #[test]
    fn u_frames_roundtrip() -> FieldResult<()> {
        let funcs = [
            (UFunction::StartDtAct, 0x07),
            (UFunction::StartDtCon, 0x0B),
            (UFunction::StopDtAct, 0x13),
            (UFunction::StopDtCon, 0x23),
            (UFunction::TestFrAct, 0x43),
            (UFunction::TestFrCon, 0x83),
        ];
        for (func, byte) in funcs {
            let frame = ApciFrame::U(func);
            let wire = frame.encode()?;
            assert_eq!(wire, vec![APCI_START_BYTE, 0x04, byte, 0x00, 0x00, 0x00]);
            assert_eq!(ApciFrame::decode(&wire)?, frame);
        }
        Ok(())
    }

    #[test]
    fn s_frame_roundtrip_including_max_seq() -> FieldResult<()> {
        for seq in [0u16, 1, 0x1234, MAX_SEQ_NUM] {
            let frame = ApciFrame::S { receive_seq: seq };
            let wire = frame.encode()?;
            assert_eq!(wire.len(), 6);
            assert_eq!(wire[0], APCI_START_BYTE);
            assert_eq!(wire[1], 4);
            assert_eq!(wire[2], 0x01);
            assert_eq!(wire[3], 0x00);
            assert_eq!(ApciFrame::decode(&wire)?, frame);
        }
        Ok(())
    }

    #[test]
    fn i_frame_roundtrip_and_stream_prefix() -> FieldResult<()> {
        let max_payload = vec![0xAA; MAX_ASDU_LEN];
        let frame1 = ApciFrame::I {
            send_seq: 17,
            receive_seq: 42,
            asdu: vec![0x1E, 0x01, 0x03, 0x00, 0x01, 0x00],
        };
        let frame2 = ApciFrame::I {
            send_seq: MAX_SEQ_NUM,
            receive_seq: MAX_SEQ_NUM - 1,
            asdu: max_payload,
        };

        let mut stream = frame1.encode()?;
        let len1 = stream.len();
        let wire2 = frame2.encode()?;
        assert_eq!(wire2.len(), 255);
        assert_eq!(wire2[1], 253);
        stream.extend_from_slice(&wire2);

        let (decoded1, used1) = ApciFrame::decode_prefix(&stream)?;
        assert_eq!(used1, len1);
        assert_eq!(decoded1, frame1);

        let (decoded2, used2) = ApciFrame::decode_prefix(&stream[used1..])?;
        assert_eq!(used2, wire2.len());
        assert_eq!(decoded2, frame2);

        assert!(matches!(
            ApciFrame::decode(&stream),
            Err(FieldError::InvalidLength { .. })
        ));
        Ok(())
    }

    #[test]
    fn rejects_invalid_lengths_and_flags() {
        // Short buffer
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x07, 0x00, 0x00]),
            Err(FieldError::InvalidLength {
                expected: 6,
                actual: 5,
            })
        ));
        // Wrong start byte
        assert!(matches!(
            ApciFrame::decode(&[0x69, 0x04, 0x07, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        // Length below APCI_MIN_LEN (4)
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x03, 0x07, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        // Length above APCI_MAX_LEN (253)
        let mut oversized = vec![0x68, 254, 0x00, 0x00, 0x00, 0x00];
        oversized.resize(256, 0);
        assert!(matches!(
            ApciFrame::decode(&oversized),
            Err(FieldError::InvalidFrame(_))
        ));
        // U-frame with non-zero trailing control octets
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x07, 0x00, 0x01, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        // U-frame with zero function bits (0x03) or multiple bits (0x0F)
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x03, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x0F, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        // U-frame with non-4 length
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x05, 0x07, 0x00, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        // S-frame with invalid prefix byte or N(R) bit 0 set or non-4 length
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x05, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x01, 0x01, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x01, 0x00, 0x01, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        // I-frame with empty ASDU or N(R) bit 0 set
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x04, 0x00, 0x00, 0x00, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            ApciFrame::decode(&[0x68, 0x05, 0x00, 0x00, 0x01, 0x00, 0xAA]),
            Err(FieldError::InvalidFrame(_))
        ));
        // Encode bounds
        assert!(matches!(
            ApciFrame::S {
                receive_seq: MAX_SEQ_NUM + 1,
            }
            .encode(),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            ApciFrame::I {
                send_seq: 0,
                receive_seq: 0,
                asdu: Vec::new(),
            }
            .encode(),
            Err(FieldError::InvalidFrame(_))
        ));
        assert!(matches!(
            ApciFrame::I {
                send_seq: 0,
                receive_seq: 0,
                asdu: vec![0; MAX_ASDU_LEN + 1],
            }
            .encode(),
            Err(FieldError::InvalidLength {
                expected: MAX_ASDU_LEN,
                actual: 250,
            })
        ));
    }
}
