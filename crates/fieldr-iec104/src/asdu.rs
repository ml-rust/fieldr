//! IEC 60870-5-104 Application Service Data Unit (ASDU) codecs and VTQ/SBO mappings.

use fieldr_core::{
    FieldError, FieldResult, Quality, Sample, SboPhase, SboWireFrame, TimestampOrigin, Value,
};
use serde::{Deserialize, Serialize};

use crate::apci::MAX_ASDU_LEN;
use crate::time::{CP56TIME2A_LEN, Cp56Time2a};

/// Length in bytes of the fixed IEC 60870-5-104 ASDU header.
pub const ASDU_HEADER_LEN: usize = 6;

/// Length in bytes of a 24-bit Information Object Address (IOA).
pub const IOA_LEN: usize = 3;

/// Maximum 24-bit Information Object Address (`0x00FF_FFFF` = 16,777,215).
pub const MAX_IOA: u32 = 0x00FF_FFFF;

/// Station interrogation qualifier (`QOI = 20`, global station interrogation).
pub const QOI_STATION: u8 = 20;

/// Cause of transmission: periodic / cyclic (`1`).
pub const COT_PERIODIC: u8 = 1;
/// Cause of transmission: background scan (`2`).
pub const COT_BACKGROUND_SCAN: u8 = 2;
/// Cause of transmission: spontaneous (`3`).
pub const COT_SPONTANEOUS: u8 = 3;
/// Cause of transmission: initialized (`4`).
pub const COT_INITIALIZED: u8 = 4;
/// Cause of transmission: request or requested (`5`).
pub const COT_REQUEST: u8 = 5;
/// Cause of transmission: activation (`6`).
pub const COT_ACTIVATION: u8 = 6;
/// Cause of transmission: activation confirmation (`7`).
pub const COT_ACTIVATION_CON: u8 = 7;
/// Cause of transmission: deactivation (`8`).
pub const COT_DEACTIVATION: u8 = 8;
/// Cause of transmission: deactivation confirmation (`9`).
pub const COT_DEACTIVATION_CON: u8 = 9;
/// Cause of transmission: activation termination (`10`).
pub const COT_ACTIVATION_TERM: u8 = 10;
/// Cause of transmission: interrogated by station interrogation (`20`).
pub const COT_INTERROGATED_BY_STATION: u8 = 20;

const MAX_VSQ_COUNT: u8 = 0x7F;
const MAX_COT: u8 = 0x3F;
const MAX_COMMAND_QUALIFIER: u8 = 0x1F;

/// Encode a 24-bit Information Object Address (`0..=MAX_IOA`) into 3 little-endian bytes.
///
/// # Errors
///
/// Returns [`FieldError::InvalidAddress`] if `ioa > MAX_IOA`.
pub fn encode_ioa(ioa: u32) -> FieldResult<[u8; IOA_LEN]> {
    if ioa > MAX_IOA {
        return Err(FieldError::InvalidAddress {
            address: format!("IOA:{ioa}"),
            reason: format!("IOA {ioa} exceeds 24-bit maximum {MAX_IOA}"),
        });
    }
    let bytes = ioa.to_le_bytes();
    Ok([bytes[0], bytes[1], bytes[2]])
}

/// Decode a 3-byte little-endian Information Object Address.
///
/// # Errors
///
/// Returns [`FieldError::InvalidLength`] if `bytes.len() != 3`.
pub fn decode_ioa(bytes: &[u8]) -> FieldResult<u32> {
    if bytes.len() != IOA_LEN {
        return Err(FieldError::InvalidLength {
            expected: IOA_LEN,
            actual: bytes.len(),
        });
    }
    Ok(u32::from(bytes[0]) | (u32::from(bytes[1]) << 8) | (u32::from(bytes[2]) << 16))
}

/// Supported IEC 60870-5-104 ASDU type identifications.
#[allow(non_camel_case_types)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum TypeId {
    /// `M_ME_NC_1` (13): Measured value, short floating point number.
    M_ME_NC_1 = 13,
    /// `M_SP_TB_1` (30): Single-point information with time tag `CP56Time2a`.
    M_SP_TB_1 = 30,
    /// `C_SC_NA_1` (45): Single command.
    C_SC_NA_1 = 45,
    /// `C_IC_NA_1` (100): Interrogation command.
    C_IC_NA_1 = 100,
    /// `C_CS_NA_1` (103): Clock synchronization command.
    C_CS_NA_1 = 103,
}

impl TypeId {
    /// Parse a wire `TypeId` octet.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::UnsupportedFunction`] for unrecognized type IDs.
    pub const fn from_byte(byte: u8) -> FieldResult<Self> {
        match byte {
            13 => Ok(Self::M_ME_NC_1),
            30 => Ok(Self::M_SP_TB_1),
            45 => Ok(Self::C_SC_NA_1),
            100 => Ok(Self::C_IC_NA_1),
            103 => Ok(Self::C_CS_NA_1),
            other => Err(FieldError::UnsupportedFunction(other)),
        }
    }

    /// Return the wire `TypeId` byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self as u8
    }
}

/// 6-byte IEC 60870-5-104 ASDU Data Unit Identifier header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct AsduHeader {
    /// ASDU type identification.
    pub type_id: TypeId,
    /// Sequence flag (`true` = contiguous IOAs from one base IOA; `false` = per-item IOAs).
    pub sq: bool,
    /// Number of information objects (`0..=127`).
    pub count: u8,
    /// Cause of transmission (`0..=63`).
    pub cot: u8,
    /// Negative confirmation flag (`P/N`).
    pub negative: bool,
    /// Test flag (`T`).
    pub test: bool,
    /// Originator address (`OA`).
    pub originator: u8,
    /// Common address of ASDU (`CA`).
    pub common_address: u16,
}

impl AsduHeader {
    /// Encode this 6-byte ASDU header to little-endian wire octets.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if `count > 127` or `cot > 63`.
    pub fn encode(&self) -> FieldResult<[u8; ASDU_HEADER_LEN]> {
        if self.count > MAX_VSQ_COUNT {
            return Err(FieldError::InvalidFrame(format!(
                "ASDU VSQ count {} exceeds 7-bit maximum {MAX_VSQ_COUNT}",
                self.count
            )));
        }
        if self.cot > MAX_COT {
            return Err(FieldError::InvalidFrame(format!(
                "ASDU COT {} exceeds 6-bit maximum {MAX_COT}",
                self.cot
            )));
        }
        let vsq = (u8::from(self.sq) << 7) | self.count;
        let cot_byte = (u8::from(self.test) << 7) | (u8::from(self.negative) << 6) | self.cot;
        let ca = self.common_address.to_le_bytes();
        Ok([
            self.type_id.as_byte(),
            vsq,
            cot_byte,
            self.originator,
            ca[0],
            ca[1],
        ])
    }

    /// Decode a 6-byte ASDU header from the start of `bytes`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidLength`] if fewer than 6 bytes are present, or
    /// [`FieldError::UnsupportedFunction`] if the `type_id` byte is unknown.
    pub fn decode(bytes: &[u8]) -> FieldResult<Self> {
        if bytes.len() < ASDU_HEADER_LEN {
            return Err(FieldError::InvalidLength {
                expected: ASDU_HEADER_LEN,
                actual: bytes.len(),
            });
        }
        let type_id = TypeId::from_byte(bytes[0])?;
        Ok(Self {
            type_id,
            sq: (bytes[1] & 0x80) != 0,
            count: bytes[1] & MAX_VSQ_COUNT,
            test: (bytes[2] & 0x80) != 0,
            negative: (bytes[2] & 0x40) != 0,
            cot: bytes[2] & MAX_COT,
            originator: bytes[3],
            common_address: u16::from_le_bytes([bytes[4], bytes[5]]),
        })
    }
}

/// Single-Point Information with Quality Descriptor (`SIQ`, 1 byte).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Siq(u8);

impl Siq {
    /// Construct an [`Siq`] from its raw wire byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// Return the raw wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.0
    }

    /// Construct an [`Siq`] from individual value and quality flags.
    #[must_use]
    pub const fn new(
        value: bool,
        blocked: bool,
        substituted: bool,
        not_topical: bool,
        invalid: bool,
    ) -> Self {
        let flags = [value, blocked, substituted, not_topical, invalid];
        Self(pack_descriptor(flags))
    }

    /// Single-point state (`SPI`: `true` = ON, `false` = OFF).
    #[must_use]
    pub const fn value(self) -> bool {
        (self.0 & 0x01) != 0
    }

    /// Blocked flag (`BL`, bit 4).
    #[must_use]
    pub const fn blocked(self) -> bool {
        (self.0 & 0x10) != 0
    }

    /// Substituted flag (`SB`, bit 5).
    #[must_use]
    pub const fn substituted(self) -> bool {
        (self.0 & 0x20) != 0
    }

    /// Not topical flag (`NT`, bit 6).
    #[must_use]
    pub const fn not_topical(self) -> bool {
        (self.0 & 0x40) != 0
    }

    /// Invalid flag (`IV`, bit 7).
    #[must_use]
    pub const fn invalid(self) -> bool {
        (self.0 & 0x80) != 0
    }

    /// Map `SIQ` quality flags into [`Quality`].
    #[must_use]
    pub const fn to_quality(self) -> Quality {
        quality_from_descriptor(self.0, false)
    }
}

/// Quality Descriptor (`QDS`, 1 byte) for measured analog values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub struct Qds(u8);

impl Qds {
    /// Construct a [`Qds`] from its raw wire byte.
    #[must_use]
    pub const fn from_byte(byte: u8) -> Self {
        Self(byte)
    }

    /// Return the raw wire byte.
    #[must_use]
    pub const fn as_byte(self) -> u8 {
        self.0
    }

    /// Construct a [`Qds`] from individual overflow and quality flags.
    #[must_use]
    pub const fn new(
        overflow: bool,
        blocked: bool,
        substituted: bool,
        not_topical: bool,
        invalid: bool,
    ) -> Self {
        let flags = [overflow, blocked, substituted, not_topical, invalid];
        Self(pack_descriptor(flags))
    }

    /// Overflow flag (`OV`, bit 0).
    #[must_use]
    pub const fn overflow(self) -> bool {
        (self.0 & 0x01) != 0
    }

    /// Blocked flag (`BL`, bit 4).
    #[must_use]
    pub const fn blocked(self) -> bool {
        (self.0 & 0x10) != 0
    }

    /// Substituted flag (`SB`, bit 5).
    #[must_use]
    pub const fn substituted(self) -> bool {
        (self.0 & 0x20) != 0
    }

    /// Not topical flag (`NT`, bit 6).
    #[must_use]
    pub const fn not_topical(self) -> bool {
        (self.0 & 0x40) != 0
    }

    /// Invalid flag (`IV`, bit 7).
    #[must_use]
    pub const fn invalid(self) -> bool {
        (self.0 & 0x80) != 0
    }

    /// Map `QDS` quality flags into [`Quality`].
    #[must_use]
    pub const fn to_quality(self) -> Quality {
        quality_from_descriptor(self.0, self.overflow())
    }
}

const fn pack_descriptor(flags: [bool; 5]) -> u8 {
    let mut byte = 0u8;
    if flags[0] {
        byte |= 0x01;
    }
    if flags[1] {
        byte |= 0x10;
    }
    if flags[2] {
        byte |= 0x20;
    }
    if flags[3] {
        byte |= 0x40;
    }
    if flags[4] {
        byte |= 0x80;
    }
    byte
}

const fn quality_from_descriptor(byte: u8, overflow: bool) -> Quality {
    if (byte & 0x80) != 0 {
        Quality::Bad
    } else if (byte & 0x40) != 0 {
        Quality::Stale
    } else if (byte & 0x20) != 0 {
        Quality::Substituted
    } else if (byte & 0x10) != 0 || overflow {
        Quality::Uncertain
    } else {
        Quality::Good
    }
}

/// Single information element inside an `M_SP_TB_1` (`TypeId 30`) ASDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SinglePointTimeItem {
    /// Information object address (`0..=MAX_IOA`).
    pub ioa: u32,
    /// Single-point status and quality descriptor (`SIQ`).
    pub siq: Siq,
    /// 7-byte hardware Sequence-of-Events timestamp (`CP56Time2a`).
    pub timestamp: Cp56Time2a,
}

/// `M_SP_TB_1` (TypeID 30): Single-point information with `CP56Time2a` time tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SinglePointTime {
    /// Common address of ASDU (`CA`).
    pub common_address: u16,
    /// Cause of transmission (`0..=63`).
    pub cot: u8,
    /// Negative confirmation flag (`P/N`).
    pub negative: bool,
    /// Test flag (`T`).
    pub test: bool,
    /// Originator address (`OA`).
    pub originator: u8,
    /// Sequence-of-Events items (`1..=22` per IEC 104 APCI frame).
    pub items: Vec<SinglePointTimeItem>,
}

impl SinglePointTime {
    /// Convert all items to VTQ [`Sample`] records with [`TimestampOrigin::HardwareSoe`].
    ///
    /// Tags are formatted as `"<common_address>:<ioa>"`. Items with either `siq.invalid()` or
    /// `timestamp.invalid` set are emitted with [`Quality::Bad`].
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if any item carries an invalid calendar timestamp.
    pub fn to_samples(&self) -> FieldResult<Vec<Sample>> {
        let mut samples = Vec::with_capacity(self.items.len());
        for item in &self.items {
            let quality = if item.siq.invalid() || item.timestamp.invalid {
                Quality::Bad
            } else {
                item.siq.to_quality()
            };
            let timestamp_ns = item.timestamp.to_timestamp_ns()?;
            samples.push(Sample::new(
                format!("{}:{}", self.common_address, item.ioa),
                Value::Bool(item.siq.value()),
                quality,
                timestamp_ns,
                TimestampOrigin::HardwareSoe,
            ));
        }
        Ok(samples)
    }
}

/// Single information element inside an `M_ME_NC_1` (`TypeId 13`) ASDU.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct MeasuredFloatItem {
    /// Information object address (`0..=MAX_IOA`).
    pub ioa: u32,
    /// Short floating-point measured value (IEEE-754 `f32`).
    pub value: f32,
    /// Quality descriptor (`QDS`).
    pub qds: Qds,
}

/// `M_ME_NC_1` (TypeID 13): Measured value, short floating point number.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MeasuredFloat {
    /// Common address of ASDU (`CA`).
    pub common_address: u16,
    /// Cause of transmission (`0..=63`).
    pub cot: u8,
    /// Negative confirmation flag (`P/N`).
    pub negative: bool,
    /// Test flag (`T`).
    pub test: bool,
    /// Originator address (`OA`).
    pub originator: u8,
    /// Sequence flag (`true` = contiguous IOAs encoded with one base IOA; `false` = per-item IOAs).
    pub sq: bool,
    /// Measured float items.
    pub items: Vec<MeasuredFloatItem>,
}

impl MeasuredFloat {
    /// Construct a sequential (`SQ = true`) `M_ME_NC_1` ASDU starting at `base_ioa`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidAddress`] if `base_ioa + points.len() - 1` exceeds
    /// [`MAX_IOA`], or [`FieldError::InvalidFrame`] if `points` is empty.
    pub fn sequential(
        common_address: u16,
        cot: u8,
        base_ioa: u32,
        points: &[(f32, Qds)],
    ) -> FieldResult<Self> {
        if points.is_empty() {
            return Err(FieldError::InvalidFrame(
                "M_ME_NC_1 requires at least one measured item".to_owned(),
            ));
        }
        let mut items = Vec::with_capacity(points.len());
        for (idx, &(value, qds)) in points.iter().enumerate() {
            let ioa = sequential_ioa(base_ioa, idx)?;
            items.push(MeasuredFloatItem { ioa, value, qds });
        }
        Ok(Self {
            common_address,
            cot,
            negative: false,
            test: false,
            originator: 0,
            sq: true,
            items,
        })
    }

    /// Convert all items to VTQ [`Sample`] records using the caller-supplied timestamp and origin.
    ///
    /// Tags are formatted as `"<common_address>:<ioa>"`.
    #[must_use]
    pub fn to_samples(&self, timestamp_ns: i64, origin: TimestampOrigin) -> Vec<Sample> {
        self.items
            .iter()
            .map(|item| {
                Sample::new(
                    format!("{}:{}", self.common_address, item.ioa),
                    Value::F32(item.value),
                    item.qds.to_quality(),
                    timestamp_ns,
                    origin,
                )
            })
            .collect()
    }
}

/// `C_SC_NA_1` (TypeID 45): Single command with Select-Before-Operate (`S/E`) flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SingleCommand {
    /// Common address of ASDU (`CA`).
    pub common_address: u16,
    /// Cause of transmission (`0..=63`, e.g. `COT_ACTIVATION` = `6` or `COT_DEACTIVATION` = `8`).
    pub cot: u8,
    /// Negative confirmation flag (`P/N`).
    pub negative: bool,
    /// Test flag (`T`).
    pub test: bool,
    /// Originator address (`OA`).
    pub originator: u8,
    /// Information object address (`0..=MAX_IOA`).
    pub ioa: u32,
    /// SBO select/execute bit (`SCO` bit 7: `true` = Select, `false` = Execute/Operate).
    pub select: bool,
    /// Qualifier of command (`QU`, bits `2..=6`, `0..=31`).
    pub qualifier: u8,
    /// Target command state (`SCS`, bit 0: `true` = ON, `false` = OFF).
    pub state: bool,
}

impl SingleCommand {
    /// Construct an SBO Select command (`cot = COT_ACTIVATION`, `select = true`, `qualifier = 0`).
    #[must_use]
    pub const fn select(common_address: u16, ioa: u32, state: bool) -> Self {
        Self {
            common_address,
            cot: COT_ACTIVATION,
            negative: false,
            test: false,
            originator: 0,
            ioa,
            select: true,
            qualifier: 0,
            state,
        }
    }

    /// Construct an SBO Execute/Operate command (`cot = 6`, `select = false`, `qualifier = 0`).
    #[must_use]
    pub const fn operate(common_address: u16, ioa: u32, state: bool) -> Self {
        Self {
            common_address,
            cot: COT_ACTIVATION,
            negative: false,
            test: false,
            originator: 0,
            ioa,
            select: false,
            qualifier: 0,
            state,
        }
    }

    /// Construct an SBO Cancel command (`cot = 8`, `select = true`, `qualifier = 0`).
    #[must_use]
    pub const fn cancel(common_address: u16, ioa: u32, state: bool) -> Self {
        Self {
            common_address,
            cot: COT_DEACTIVATION,
            negative: false,
            test: false,
            originator: 0,
            ioa,
            select: true,
            qualifier: 0,
            state,
        }
    }

    /// Encode this `C_SC_NA_1` command into a protocol-level [`SboWireFrame`].
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] if the IOA, COT, or command qualifier is out of range.
    pub fn to_sbo_wire_frame(&self) -> FieldResult<SboWireFrame> {
        let payload = Asdu::SingleCommand(*self).encode()?;
        let phase = if self.cot == COT_DEACTIVATION {
            SboPhase::Cancel
        } else if self.select {
            SboPhase::Select
        } else {
            SboPhase::Operate
        };
        Ok(SboWireFrame::new(self.ioa, phase, payload))
    }

    /// Decode and validate a [`SingleCommand`] from an [`SboWireFrame`].
    ///
    /// # Errors
    ///
    /// Returns [`FieldError`] if `frame.payload` is not a valid `C_SC_NA_1` ASDU, if
    /// `frame.address` differs from the decoded IOA, or if `frame.phase` conflicts with the
    /// `select` bit and `cot` fields.
    pub fn from_sbo_wire_frame(frame: &SboWireFrame) -> FieldResult<Self> {
        let asdu = Asdu::decode(&frame.payload)?;
        let Asdu::SingleCommand(cmd) = asdu else {
            return Err(FieldError::InvalidFrame(format!(
                "expected C_SC_NA_1 ASDU in SboWireFrame, got {:?}",
                asdu.type_id()
            )));
        };
        if cmd.ioa != frame.address {
            return Err(FieldError::InvalidAddress {
                address: format!("IOA:{}", frame.address),
                reason: format!(
                    "SboWireFrame address {} does not match C_SC_NA_1 IOA {}",
                    frame.address, cmd.ioa
                ),
            });
        }
        let phase_ok = match frame.phase {
            SboPhase::Select => cmd.select && cmd.cot != COT_DEACTIVATION,
            SboPhase::Operate => !cmd.select && cmd.cot != COT_DEACTIVATION,
            SboPhase::Cancel => cmd.cot == COT_DEACTIVATION,
        };
        if !phase_ok {
            return Err(FieldError::InvalidFrame(format!(
                "SboWireFrame phase {:?} conflicts with C_SC_NA_1 (select={}, cot={})",
                frame.phase, cmd.select, cmd.cot
            )));
        }
        Ok(cmd)
    }

    fn sco_byte(&self) -> FieldResult<u8> {
        if self.qualifier > MAX_COMMAND_QUALIFIER {
            return Err(FieldError::InvalidFrame(format!(
                "C_SC_NA_1 qualifier {} exceeds 5-bit maximum {MAX_COMMAND_QUALIFIER}",
                self.qualifier
            )));
        }
        Ok((u8::from(self.select) << 7) | (self.qualifier << 2) | u8::from(self.state))
    }
}

/// `C_IC_NA_1` (TypeID 100): Interrogation command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Interrogation {
    /// Common address of ASDU (`CA`).
    pub common_address: u16,
    /// Cause of transmission (`0..=63`, typically `COT_ACTIVATION` = `6`).
    pub cot: u8,
    /// Negative confirmation flag (`P/N`).
    pub negative: bool,
    /// Test flag (`T`).
    pub test: bool,
    /// Originator address (`OA`).
    pub originator: u8,
    /// Information object address (`0..=MAX_IOA`, normally `0`).
    pub ioa: u32,
    /// Qualifier of interrogation (`QOI`, e.g., [`QOI_STATION`] = `20`).
    pub qoi: u8,
}

impl Interrogation {
    /// Construct a global station interrogation command (`cot = 6`, `ioa = 0`, `qoi = 20`).
    #[must_use]
    pub const fn station(common_address: u16) -> Self {
        Self {
            common_address,
            cot: COT_ACTIVATION,
            negative: false,
            test: false,
            originator: 0,
            ioa: 0,
            qoi: QOI_STATION,
        }
    }
}

/// `C_CS_NA_1` (TypeID 103): Clock synchronization command.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ClockSync {
    /// Common address of ASDU (`CA`).
    pub common_address: u16,
    /// Cause of transmission (`0..=63`, typically `COT_ACTIVATION` = `6`).
    pub cot: u8,
    /// Negative confirmation flag (`P/N`).
    pub negative: bool,
    /// Test flag (`T`).
    pub test: bool,
    /// Originator address (`OA`).
    pub originator: u8,
    /// Information object address (`0..=MAX_IOA`, normally `0`).
    pub ioa: u32,
    /// Synchronization timestamp (`CP56Time2a`).
    pub timestamp: Cp56Time2a,
}

impl ClockSync {
    /// Construct a clock synchronization activation command (`cot = 6`, `ioa = 0`).
    #[must_use]
    pub const fn new(common_address: u16, timestamp: Cp56Time2a) -> Self {
        Self {
            common_address,
            cot: COT_ACTIVATION,
            negative: false,
            test: false,
            originator: 0,
            ioa: 0,
            timestamp,
        }
    }
}

/// Decoded IEC 60870-5-104 Application Service Data Unit (ASDU).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Asdu {
    /// `M_SP_TB_1` (TypeID 30): Single-point information with `CP56Time2a` time tag.
    SinglePointTime(SinglePointTime),
    /// `M_ME_NC_1` (TypeID 13): Measured value, short floating point number.
    MeasuredFloat(MeasuredFloat),
    /// `C_SC_NA_1` (TypeID 45): Single command.
    SingleCommand(SingleCommand),
    /// `C_IC_NA_1` (TypeID 100): Interrogation command.
    Interrogation(Interrogation),
    /// `C_CS_NA_1` (TypeID 103): Clock synchronization command.
    ClockSync(ClockSync),
}

impl Asdu {
    /// Return the [`TypeId`] corresponding to this ASDU variant.
    #[must_use]
    pub const fn type_id(&self) -> TypeId {
        match self {
            Self::SinglePointTime(_) => TypeId::M_SP_TB_1,
            Self::MeasuredFloat(_) => TypeId::M_ME_NC_1,
            Self::SingleCommand(_) => TypeId::C_SC_NA_1,
            Self::Interrogation(_) => TypeId::C_IC_NA_1,
            Self::ClockSync(_) => TypeId::C_CS_NA_1,
        }
    }

    /// Build the 6-byte [`AsduHeader`] representing this ASDU.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if item count exceeds 127 or `cot > 63`.
    pub fn header(&self) -> FieldResult<AsduHeader> {
        match self {
            Self::SinglePointTime(v) => Ok(AsduHeader {
                type_id: TypeId::M_SP_TB_1,
                sq: false,
                count: count_u8(v.items.len())?,
                cot: v.cot,
                negative: v.negative,
                test: v.test,
                originator: v.originator,
                common_address: v.common_address,
            }),
            Self::MeasuredFloat(v) => Ok(AsduHeader {
                type_id: TypeId::M_ME_NC_1,
                sq: v.sq,
                count: count_u8(v.items.len())?,
                cot: v.cot,
                negative: v.negative,
                test: v.test,
                originator: v.originator,
                common_address: v.common_address,
            }),
            Self::SingleCommand(v) => Ok(AsduHeader {
                type_id: TypeId::C_SC_NA_1,
                sq: false,
                count: 1,
                cot: v.cot,
                negative: v.negative,
                test: v.test,
                originator: v.originator,
                common_address: v.common_address,
            }),
            Self::Interrogation(v) => Ok(AsduHeader {
                type_id: TypeId::C_IC_NA_1,
                sq: false,
                count: 1,
                cot: v.cot,
                negative: v.negative,
                test: v.test,
                originator: v.originator,
                common_address: v.common_address,
            }),
            Self::ClockSync(v) => Ok(AsduHeader {
                type_id: TypeId::C_CS_NA_1,
                sq: false,
                count: 1,
                cot: v.cot,
                negative: v.negative,
                test: v.test,
                originator: v.originator,
                common_address: v.common_address,
            }),
        }
    }

    /// Encode this ASDU into IEC 60870-5-104 wire bytes (`<= MAX_ASDU_LEN`).
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] on empty item lists, invalid timestamps/COT/qualifier,
    /// [`FieldError::InvalidAddress`] on out-of-range or non-contiguous `SQ=1` IOAs, or
    /// [`FieldError::InvalidLength`] if the encoded ASDU exceeds [`MAX_ASDU_LEN`].
    pub fn encode(&self) -> FieldResult<Vec<u8>> {
        let header = self.header()?;
        let header_bytes = header.encode()?;
        let mut out = Vec::with_capacity(ASDU_HEADER_LEN + 16);
        out.extend_from_slice(&header_bytes);

        match self {
            Self::SinglePointTime(v) => {
                if v.items.is_empty() {
                    return Err(FieldError::InvalidFrame(
                        "M_SP_TB_1 requires at least one information object".to_owned(),
                    ));
                }
                for item in &v.items {
                    out.extend_from_slice(&encode_ioa(item.ioa)?);
                    out.push(item.siq.as_byte());
                    out.extend_from_slice(&item.timestamp.encode()?);
                }
            }
            Self::MeasuredFloat(v) => {
                let Some(first) = v.items.first() else {
                    return Err(FieldError::InvalidFrame(
                        "M_ME_NC_1 requires at least one information object".to_owned(),
                    ));
                };
                if v.sq {
                    out.extend_from_slice(&encode_ioa(first.ioa)?);
                    for (idx, item) in v.items.iter().enumerate() {
                        let expected_ioa = sequential_ioa(first.ioa, idx)?;
                        if item.ioa != expected_ioa {
                            return Err(FieldError::InvalidAddress {
                                address: format!("IOA:{}", item.ioa),
                                reason: format!(
                                    "SQ=1 M_ME_NC_1 item {idx} expected IOA {expected_ioa}, got {}",
                                    item.ioa
                                ),
                            });
                        }
                        out.extend_from_slice(&item.value.to_le_bytes());
                        out.push(item.qds.as_byte());
                    }
                } else {
                    for item in &v.items {
                        out.extend_from_slice(&encode_ioa(item.ioa)?);
                        out.extend_from_slice(&item.value.to_le_bytes());
                        out.push(item.qds.as_byte());
                    }
                }
            }
            Self::SingleCommand(v) => {
                out.extend_from_slice(&encode_ioa(v.ioa)?);
                out.push(v.sco_byte()?);
            }
            Self::Interrogation(v) => {
                out.extend_from_slice(&encode_ioa(v.ioa)?);
                out.push(v.qoi);
            }
            Self::ClockSync(v) => {
                out.extend_from_slice(&encode_ioa(v.ioa)?);
                out.extend_from_slice(&v.timestamp.encode()?);
            }
        }

        if out.len() > MAX_ASDU_LEN {
            return Err(FieldError::InvalidLength {
                expected: MAX_ASDU_LEN,
                actual: out.len(),
            });
        }
        Ok(out)
    }

    /// Decode an ASDU from IEC 60870-5-104 wire bytes.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::UnsupportedFunction`] for unknown `type_id` octets,
    /// [`FieldError::InvalidLength`] on truncated or mismatched byte counts, or
    /// [`FieldError::InvalidFrame`] / [`FieldError::InvalidAddress`] on malformed payloads.
    pub fn decode(bytes: &[u8]) -> FieldResult<Self> {
        let header = AsduHeader::decode(bytes)?;
        let body = &bytes[ASDU_HEADER_LEN..];

        match header.type_id {
            TypeId::M_SP_TB_1 => decode_single_point_time(&header, bytes.len(), body),
            TypeId::M_ME_NC_1 => decode_measured_float(&header, bytes.len(), body),
            TypeId::C_SC_NA_1 => decode_single_command(&header, bytes.len(), body),
            TypeId::C_IC_NA_1 => decode_interrogation(&header, bytes.len(), body),
            TypeId::C_CS_NA_1 => decode_clock_sync(&header, bytes.len(), body),
        }
    }

    /// Convert monitoring ASDUs into VTQ [`Sample`] values.
    ///
    /// `SinglePointTime` uses its embedded `CP56Time2a` timestamps with
    /// [`TimestampOrigin::HardwareSoe`]; `MeasuredFloat` uses `fallback_timestamp_ns` and
    /// `fallback_origin`; command ASDUs return an empty `Vec`.
    ///
    /// # Errors
    ///
    /// Returns [`FieldError::InvalidFrame`] if an `M_SP_TB_1` timestamp fails calendar validation.
    pub fn to_samples(
        &self,
        fallback_timestamp_ns: i64,
        fallback_origin: TimestampOrigin,
    ) -> FieldResult<Vec<Sample>> {
        match self {
            Self::SinglePointTime(v) => v.to_samples(),
            Self::MeasuredFloat(v) => Ok(v.to_samples(fallback_timestamp_ns, fallback_origin)),
            Self::SingleCommand(_) | Self::Interrogation(_) | Self::ClockSync(_) => Ok(Vec::new()),
        }
    }
}

fn decode_single_point_time(
    header: &AsduHeader,
    total_len: usize,
    body: &[u8],
) -> FieldResult<Asdu> {
    if header.sq {
        return Err(FieldError::InvalidFrame(
            "M_SP_TB_1 does not support SQ=1 sequence encoding".to_owned(),
        ));
    }
    if header.count == 0 {
        return Err(FieldError::InvalidFrame(
            "M_SP_TB_1 requires at least one information object".to_owned(),
        ));
    }
    let item_len = IOA_LEN + 1 + CP56TIME2A_LEN;
    let count = usize::from(header.count);
    let expected_total = ASDU_HEADER_LEN + count * item_len;
    if total_len != expected_total {
        return Err(FieldError::InvalidLength {
            expected: expected_total,
            actual: total_len,
        });
    }

    let mut items = Vec::with_capacity(count);
    for chunk in body.chunks_exact(item_len) {
        let ioa = decode_ioa(&chunk[0..IOA_LEN])?;
        let siq = Siq::from_byte(chunk[IOA_LEN]);
        let timestamp = Cp56Time2a::decode(&chunk[IOA_LEN + 1..item_len])?;
        items.push(SinglePointTimeItem {
            ioa,
            siq,
            timestamp,
        });
    }
    Ok(Asdu::SinglePointTime(SinglePointTime {
        common_address: header.common_address,
        cot: header.cot,
        negative: header.negative,
        test: header.test,
        originator: header.originator,
        items,
    }))
}

fn decode_measured_float(header: &AsduHeader, total_len: usize, body: &[u8]) -> FieldResult<Asdu> {
    if header.count == 0 {
        return Err(FieldError::InvalidFrame(
            "M_ME_NC_1 requires at least one information object".to_owned(),
        ));
    }
    let count = usize::from(header.count);
    let items = if header.sq {
        let elem_len = 5;
        let expected_total = ASDU_HEADER_LEN + IOA_LEN + count * elem_len;
        if total_len != expected_total {
            return Err(FieldError::InvalidLength {
                expected: expected_total,
                actual: total_len,
            });
        }
        let base_ioa = decode_ioa(&body[0..IOA_LEN])?;
        let mut out = Vec::with_capacity(count);
        for (idx, chunk) in body[IOA_LEN..].chunks_exact(elem_len).enumerate() {
            let ioa = sequential_ioa(base_ioa, idx)?;
            let value = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
            let qds = Qds::from_byte(chunk[4]);
            out.push(MeasuredFloatItem { ioa, value, qds });
        }
        out
    } else {
        let item_len = IOA_LEN + 5;
        let expected_total = ASDU_HEADER_LEN + count * item_len;
        if total_len != expected_total {
            return Err(FieldError::InvalidLength {
                expected: expected_total,
                actual: total_len,
            });
        }
        let mut out = Vec::with_capacity(count);
        for chunk in body.chunks_exact(item_len) {
            let ioa = decode_ioa(&chunk[0..IOA_LEN])?;
            let value = f32::from_le_bytes([chunk[3], chunk[4], chunk[5], chunk[6]]);
            let qds = Qds::from_byte(chunk[7]);
            out.push(MeasuredFloatItem { ioa, value, qds });
        }
        out
    };

    Ok(Asdu::MeasuredFloat(MeasuredFloat {
        common_address: header.common_address,
        cot: header.cot,
        negative: header.negative,
        test: header.test,
        originator: header.originator,
        sq: header.sq,
        items,
    }))
}

fn decode_single_command(header: &AsduHeader, total_len: usize, body: &[u8]) -> FieldResult<Asdu> {
    if header.sq || header.count != 1 {
        return Err(FieldError::InvalidFrame(
            "C_SC_NA_1 requires SQ=0 and count=1".to_owned(),
        ));
    }
    let expected_total = ASDU_HEADER_LEN + IOA_LEN + 1;
    if total_len != expected_total {
        return Err(FieldError::InvalidLength {
            expected: expected_total,
            actual: total_len,
        });
    }
    let ioa = decode_ioa(&body[0..IOA_LEN])?;
    let sco = body[IOA_LEN];
    Ok(Asdu::SingleCommand(SingleCommand {
        common_address: header.common_address,
        cot: header.cot,
        negative: header.negative,
        test: header.test,
        originator: header.originator,
        ioa,
        select: (sco & 0x80) != 0,
        qualifier: (sco >> 2) & MAX_COMMAND_QUALIFIER,
        state: (sco & 0x01) != 0,
    }))
}

fn decode_interrogation(header: &AsduHeader, total_len: usize, body: &[u8]) -> FieldResult<Asdu> {
    if header.sq || header.count != 1 {
        return Err(FieldError::InvalidFrame(
            "C_IC_NA_1 requires SQ=0 and count=1".to_owned(),
        ));
    }
    let expected_total = ASDU_HEADER_LEN + IOA_LEN + 1;
    if total_len != expected_total {
        return Err(FieldError::InvalidLength {
            expected: expected_total,
            actual: total_len,
        });
    }
    let ioa = decode_ioa(&body[0..IOA_LEN])?;
    let qoi = body[IOA_LEN];
    Ok(Asdu::Interrogation(Interrogation {
        common_address: header.common_address,
        cot: header.cot,
        negative: header.negative,
        test: header.test,
        originator: header.originator,
        ioa,
        qoi,
    }))
}

fn decode_clock_sync(header: &AsduHeader, total_len: usize, body: &[u8]) -> FieldResult<Asdu> {
    if header.sq || header.count != 1 {
        return Err(FieldError::InvalidFrame(
            "C_CS_NA_1 requires SQ=0 and count=1".to_owned(),
        ));
    }
    let expected_total = ASDU_HEADER_LEN + IOA_LEN + CP56TIME2A_LEN;
    if total_len != expected_total {
        return Err(FieldError::InvalidLength {
            expected: expected_total,
            actual: total_len,
        });
    }
    let ioa = decode_ioa(&body[0..IOA_LEN])?;
    let timestamp = Cp56Time2a::decode(&body[IOA_LEN..IOA_LEN + CP56TIME2A_LEN])?;
    Ok(Asdu::ClockSync(ClockSync {
        common_address: header.common_address,
        cot: header.cot,
        negative: header.negative,
        test: header.test,
        originator: header.originator,
        ioa,
        timestamp,
    }))
}

fn count_u8(len: usize) -> FieldResult<u8> {
    let count = u8::try_from(len).map_err(|_| {
        FieldError::InvalidFrame(format!(
            "ASDU object count {len} exceeds 7-bit maximum {MAX_VSQ_COUNT}"
        ))
    })?;
    if count > MAX_VSQ_COUNT {
        return Err(FieldError::InvalidFrame(format!(
            "ASDU object count {count} exceeds 7-bit maximum {MAX_VSQ_COUNT}"
        )));
    }
    Ok(count)
}

fn sequential_ioa(base_ioa: u32, offset: usize) -> FieldResult<u32> {
    if base_ioa > MAX_IOA {
        return Err(FieldError::InvalidAddress {
            address: format!("IOA:{base_ioa}"),
            reason: format!("IOA {base_ioa} exceeds 24-bit maximum {MAX_IOA}"),
        });
    }
    let off = u32::try_from(offset).map_err(|_| FieldError::InvalidAddress {
        address: format!("IOA:{base_ioa}"),
        reason: "IOA offset exceeds u32".to_owned(),
    })?;
    let Some(ioa) = base_ioa.checked_add(off).filter(|&v| v <= MAX_IOA) else {
        return Err(FieldError::InvalidAddress {
            address: format!("IOA:{base_ioa}+{offset}"),
            reason: format!("sequential IOA exceeds 24-bit maximum {MAX_IOA}"),
        });
    };
    Ok(ioa)
}

#[cfg(test)]
mod tests {
    use fieldr_core::{
        FieldError, FieldResult, Quality, SboPhase, SboWireFrame, TimestampOrigin, Value,
    };

    use crate::apci::ApciFrame;
    use crate::time::Cp56Time2a;

    use super::{
        Asdu, COT_ACTIVATION, COT_DEACTIVATION, COT_SPONTANEOUS, ClockSync, Interrogation, MAX_IOA,
        MeasuredFloat, MeasuredFloatItem, QOI_STATION, Qds, SingleCommand, SinglePointTime,
        SinglePointTimeItem, Siq, TypeId,
    };

    #[test]
    fn m_sp_tb_1_roundtrip_and_hardware_soe_samples() -> FieldResult<()> {
        let ts_valid = Cp56Time2a::from_utc_millis(1_709_210_096_789)?;
        let mut ts_invalid = ts_valid;
        ts_invalid.invalid = true;

        let asdu = Asdu::SinglePointTime(SinglePointTime {
            common_address: 42,
            cot: COT_SPONTANEOUS,
            negative: false,
            test: false,
            originator: 1,
            items: vec![
                SinglePointTimeItem {
                    ioa: 0x01_02_03,
                    siq: Siq::new(true, false, false, false, false),
                    timestamp: ts_valid,
                },
                SinglePointTimeItem {
                    ioa: 0x01_02_04,
                    siq: Siq::new(false, false, false, false, true),
                    timestamp: ts_valid,
                },
                SinglePointTimeItem {
                    ioa: 0x01_02_05,
                    siq: Siq::new(true, false, false, false, false),
                    timestamp: ts_invalid,
                },
            ],
        });

        let wire = asdu.encode()?;
        // 6-byte header + 3 * (3 IOA + 1 SIQ + 7 CP56Time2a) = 39 bytes
        assert_eq!(wire.len(), 39);
        assert_eq!(wire[0], 30);
        assert_eq!(wire[1], 3);
        assert_eq!(wire[2], COT_SPONTANEOUS);

        // Also wrap in an APCI I-frame and unwrap
        let apci_wire = ApciFrame::I {
            send_seq: 5,
            receive_seq: 2,
            asdu: wire.clone(),
        }
        .encode()?;
        let ApciFrame::I {
            asdu: inner_wire, ..
        } = ApciFrame::decode(&apci_wire)?
        else {
            return Err(FieldError::InvalidFrame("expected I-frame".to_owned()));
        };

        let decoded = Asdu::decode(&inner_wire)?;
        assert_eq!(decoded, asdu);

        let samples = decoded.to_samples(0, TimestampOrigin::Collector)?;
        assert_eq!(samples.len(), 3);
        assert_eq!(samples[0].tag_id, "42:66051");
        assert_eq!(samples[0].value, Value::Bool(true));
        assert_eq!(samples[0].quality, Quality::Good);
        assert_eq!(samples[0].timestamp_ns, 1_709_210_096_789_000_000);
        assert_eq!(samples[0].origin, TimestampOrigin::HardwareSoe);

        assert_eq!(samples[1].value, Value::Bool(false));
        assert_eq!(samples[1].quality, Quality::Bad);
        assert_eq!(samples[1].origin, TimestampOrigin::HardwareSoe);

        assert_eq!(samples[2].value, Value::Bool(true));
        assert_eq!(samples[2].quality, Quality::Bad);
        assert_eq!(samples[2].origin, TimestampOrigin::HardwareSoe);
        Ok(())
    }

    #[test]
    fn m_me_nc_1_supports_both_sq_false_and_sq_true() -> FieldResult<()> {
        let non_seq = MeasuredFloat {
            common_address: 7,
            cot: COT_SPONTANEOUS,
            negative: false,
            test: false,
            originator: 0,
            sq: false,
            items: vec![
                MeasuredFloatItem {
                    ioa: 2001,
                    value: -12.5,
                    qds: Qds::new(false, false, false, false, false),
                },
                MeasuredFloatItem {
                    ioa: 2005,
                    value: 48.25,
                    qds: Qds::new(false, false, true, false, false),
                },
            ],
        };
        let non_seq_asdu = Asdu::MeasuredFloat(non_seq);
        let non_seq_wire = non_seq_asdu.encode()?;
        // 6 + 2 * (3 + 4 + 1) = 22 bytes
        assert_eq!(non_seq_wire.len(), 22);
        assert_eq!(non_seq_wire[0], 13);
        assert_eq!(non_seq_wire[1], 2);
        assert_eq!(Asdu::decode(&non_seq_wire)?, non_seq_asdu);

        let samples =
            non_seq_asdu.to_samples(1_700_000_000_000_000_000, TimestampOrigin::Device)?;
        assert_eq!(samples.len(), 2);
        assert_eq!(samples[0].tag_id, "7:2001");
        assert_eq!(samples[0].value, Value::F32(-12.5));
        assert_eq!(samples[0].quality, Quality::Good);
        assert_eq!(samples[0].origin, TimestampOrigin::Device);
        assert_eq!(samples[1].tag_id, "7:2005");
        assert_eq!(samples[1].quality, Quality::Substituted);

        let seq = MeasuredFloat::sequential(
            7,
            1,
            3000,
            &[
                (1.5, Qds::default()),
                (2.5, Qds::new(true, false, false, false, false)),
                (3.5, Qds::new(false, false, false, true, false)),
            ],
        )?;
        let seq_asdu = Asdu::MeasuredFloat(seq);
        let seq_wire = seq_asdu.encode()?;
        // 6 + 3 + 3 * (4 + 1) = 24 bytes
        assert_eq!(seq_wire.len(), 24);
        assert_eq!(seq_wire[1], 0x83);
        assert_eq!(Asdu::decode(&seq_wire)?, seq_asdu);

        let seq_samples = seq_asdu.to_samples(999, TimestampOrigin::Collector)?;
        assert_eq!(seq_samples[0].tag_id, "7:3000");
        assert_eq!(seq_samples[1].tag_id, "7:3001");
        assert_eq!(seq_samples[1].quality, Quality::Uncertain);
        assert_eq!(seq_samples[2].tag_id, "7:3002");
        assert_eq!(seq_samples[2].quality, Quality::Stale);
        Ok(())
    }

    #[test]
    fn c_sc_na_1_sbo_select_operate_and_cancel_roundtrip() -> FieldResult<()> {
        let mut select_cmd = SingleCommand::select(1, 5001, true);
        select_cmd.qualifier = 2;
        let select_wire = Asdu::SingleCommand(select_cmd).encode()?;
        assert_eq!(select_wire.len(), 10);
        assert_eq!(select_wire[2], COT_ACTIVATION);
        // Bit 7 (S/E=1) | (qualifier=2 << 2) | state=1 = 0x89
        assert_eq!(select_wire[9], 0x89);
        assert_eq!(Asdu::decode(&select_wire)?, Asdu::SingleCommand(select_cmd));

        let select_sbo = select_cmd.to_sbo_wire_frame()?;
        assert_eq!(select_sbo.address, 5001);
        assert_eq!(select_sbo.phase, SboPhase::Select);
        assert_eq!(SingleCommand::from_sbo_wire_frame(&select_sbo)?, select_cmd);

        let operate_cmd = SingleCommand::operate(1, 5001, true);
        let operate_wire = Asdu::SingleCommand(operate_cmd).encode()?;
        assert_eq!(operate_wire[2], COT_ACTIVATION);
        assert_eq!(operate_wire[9], 0x01);
        assert_eq!(
            Asdu::decode(&operate_wire)?,
            Asdu::SingleCommand(operate_cmd)
        );
        let operate_sbo = operate_cmd.to_sbo_wire_frame()?;
        assert_eq!(operate_sbo.phase, SboPhase::Operate);
        assert_eq!(
            SingleCommand::from_sbo_wire_frame(&operate_sbo)?,
            operate_cmd
        );

        let cancel_cmd = SingleCommand::cancel(1, 5001, true);
        assert_eq!(cancel_cmd.cot, COT_DEACTIVATION);
        let cancel_sbo = cancel_cmd.to_sbo_wire_frame()?;
        assert_eq!(cancel_sbo.phase, SboPhase::Cancel);
        assert_eq!(SingleCommand::from_sbo_wire_frame(&cancel_sbo)?, cancel_cmd);

        // Reject SboWireFrame phase/address mismatches
        let wrong_phase = SboWireFrame::new(5001, SboPhase::Operate, select_sbo.payload.clone());
        assert!(matches!(
            SingleCommand::from_sbo_wire_frame(&wrong_phase),
            Err(FieldError::InvalidFrame(_))
        ));
        let wrong_addr = SboWireFrame::new(5002, SboPhase::Select, select_sbo.payload);
        assert!(matches!(
            SingleCommand::from_sbo_wire_frame(&wrong_addr),
            Err(FieldError::InvalidAddress { .. })
        ));
        Ok(())
    }

    #[test]
    fn c_ic_na_1_and_c_cs_na_1_roundtrip() -> FieldResult<()> {
        let ic = Asdu::Interrogation(Interrogation::station(1));
        let ic_wire = ic.encode()?;
        assert_eq!(ic_wire.len(), 10);
        assert_eq!(ic_wire[0], TypeId::C_IC_NA_1.as_byte());
        assert_eq!(ic_wire[9], QOI_STATION);
        assert_eq!(Asdu::decode(&ic_wire)?, ic);

        let ts = Cp56Time2a::from_utc_millis(1_709_210_096_789)?;
        let cs = Asdu::ClockSync(ClockSync::new(1, ts));
        let cs_wire = cs.encode()?;
        assert_eq!(cs_wire.len(), 16);
        assert_eq!(cs_wire[0], TypeId::C_CS_NA_1.as_byte());
        assert_eq!(Asdu::decode(&cs_wire)?, cs);
        Ok(())
    }

    #[test]
    fn rejects_unknown_type_id_and_malformed_asdus() {
        assert_eq!(
            Asdu::decode(&[99, 0x01, 0x03, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00]),
            Err(FieldError::UnsupportedFunction(99))
        );
        assert!(matches!(
            Asdu::decode(&[30, 0x01, 0x03, 0x00, 0x01]),
            Err(FieldError::InvalidLength {
                expected: 6,
                actual: 5,
            })
        ));
        // M_SP_TB_1 with SQ=1 rejected
        assert!(matches!(
            Asdu::decode(&[30, 0x81, 0x03, 0x00, 0x01, 0x00]),
            Err(FieldError::InvalidFrame(_))
        ));
        // IOA > 24-bit max rejected
        assert!(matches!(
            Asdu::Interrogation(Interrogation {
                ioa: MAX_IOA + 1,
                ..Interrogation::station(1)
            })
            .encode(),
            Err(FieldError::InvalidAddress { .. })
        ));
        // Qualifier > 31 rejected
        assert!(matches!(
            Asdu::SingleCommand(SingleCommand {
                qualifier: 32,
                ..SingleCommand::select(1, 10, true)
            })
            .encode(),
            Err(FieldError::InvalidFrame(_))
        ));
        // Non-contiguous IOA with SQ=1 rejected
        assert!(matches!(
            Asdu::MeasuredFloat(MeasuredFloat {
                common_address: 1,
                cot: 1,
                negative: false,
                test: false,
                originator: 0,
                sq: true,
                items: vec![
                    MeasuredFloatItem {
                        ioa: 10,
                        value: 1.0,
                        qds: Qds::default(),
                    },
                    MeasuredFloatItem {
                        ioa: 12,
                        value: 2.0,
                        qds: Qds::default(),
                    },
                ],
            })
            .encode(),
            Err(FieldError::InvalidAddress { .. })
        ));
    }
}
