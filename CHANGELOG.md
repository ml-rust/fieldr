# Changelog

All notable changes to `fieldr` are documented in this file.

Format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
`fieldr` uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-09

### Added

- `Modbus`: read and write 16, 32, and 64-bit integers and 32 and 64-bit floats across registers, in either word order. Use it instead of packing registers by hand.
- `Modbus`: setpoints are checked before encoding, so a value that does not fit the register type is refused instead of truncated. No action needed.
- `Modbus`: device exception codes outside the standard list are now decoded and reported. No action needed.

### Changed

- `Modbus`: the common error and register types are available from `fieldr-modbus` directly. Rust users: read exception codes with `as_byte()` and add an `Other` arm to exhaustive matches on exception codes and errors.

## [0.2.0] - 2026-12-09

### Added

- `IEC 104`: IEC 60870-5-104 frames for single points, measured floats, single commands, interrogation, and clock sync, with device timestamps. Use it to talk to IEC 104 outstations.
- `Modbus`: an in-memory register bank that answers read and write requests, for simulators and tests. No action needed.
- `S7`: the Siemens S7 connection handshake and typed read replies. Use it to read S7 data blocks.

## [0.1.0] - 2026-12-08

### Added

- `core`: shared value, time, and quality types for field data, and request batching. No action needed.
- `Modbus`: Modbus TCP and RTU frames, with reads batched up to the protocol limits. Use it to poll Modbus devices.
- `S7`: read-only Siemens S7 frames and address parsing. Use it to read S7 PLCs.
- `fieldr`: one crate that re-exports the core, Modbus, and S7 parts. Depend on `fieldr` to get all of them.

[Unreleased]: https://github.com/ml-rust/fieldr/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/ml-rust/fieldr/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/ml-rust/fieldr/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/ml-rust/fieldr/releases/tag/v0.1.0
