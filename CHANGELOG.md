# Changelog

All notable changes to `fieldr` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`fieldr` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-08

### Added

- `fieldr-core`: add typed VTQ (`Sample`, `Value`, `Quality`, `TimestampOrigin`), `RegisterBlock` coalescer, `FieldError`, `ProtocolClient`, and protocol-level `SboWireFrame`.
- `fieldr-modbus`: add pure-Rust Modbus TCP (MBAP) and RTU (CRC-16) PDU frame codecs and 125-register / 2000-coil block coalescing helpers.
- `fieldr-s7`: add pure-Rust TPKT/COTP/S7comm read-only PDU codec, DB/I/Q/M address parser, and negotiated PDU item packer.
- `fieldr`: add workspace facade re-exporting `core`, `modbus`, and `s7`.

[Unreleased]: https://github.com/ml-rust/fieldr/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/ml-rust/fieldr/releases/tag/v0.1.0
