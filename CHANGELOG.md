# Changelog

All notable changes to `fieldr` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`fieldr` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.0] - 2026-12-09

### Added

- `fieldr-iec104`: add pure-Rust IEC 60870-5-104 APCI (`U`/`S`/`I`), ASDU (`M_SP_TB_1`, `M_ME_NC_1`, `C_SC_NA_1`, `C_IC_NA_1`, `C_CS_NA_1`), and `CP56Time2a` wire codecs, plus `TimestampOrigin::HardwareSoe`, VTQ `Sample`, and `SboWireFrame` mappings.
- `fieldr-modbus`: add `ModbusRegisterBank` for deterministic FC01-FC06 and FC15-FC16 PDU handling, plus symmetric TCP/RTU request and response frame codecs.
- `fieldr-s7`: add TPKT/COTP (`CR`/`CC`) and S7comm `SetupCommunication` handshake codecs, plus big-endian typed `ReadVar` response decoding into `fieldr_core::Value`.

## [0.1.0] - 2026-12-08

### Added

- `fieldr-core`: add typed VTQ (`Sample`, `Value`, `Quality`, `TimestampOrigin`), `RegisterBlock` coalescer, `FieldError`, `ProtocolClient`, and protocol-level `SboWireFrame`.
- `fieldr-modbus`: add pure-Rust Modbus TCP (MBAP) and RTU (CRC-16) PDU frame codecs and 125-register / 2000-coil block coalescing helpers.
- `fieldr-s7`: add pure-Rust TPKT/COTP/S7comm read-only PDU codec, DB/I/Q/M address parser, and negotiated PDU item packer.
- `fieldr`: add workspace facade re-exporting `core`, `modbus`, and `s7`.

[Unreleased]: https://github.com/ml-rust/fieldr/compare/v0.2.0...HEAD
[0.2.0]: https://github.com/ml-rust/fieldr/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ml-rust/fieldr/releases/tag/v0.1.0
