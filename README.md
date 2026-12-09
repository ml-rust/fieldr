<div align="center">

# fieldr

<h3>Industrial OT wire codecs in Rust. Pure std. Zero unsafe. Deterministic.</h3>

<p>
Typed VTQ samples, PDU register-block coalescing, Modbus TCP/RTU framing,
TPKT/COTP/S7comm read-only PDU codecs, and protocol-level SBO wire frames.
</p>

<p>
  <a href="https://docs.rs/fieldr"><strong>Docs</strong></a>
  ·
  <a href="https://crates.io/crates/fieldr"><strong>Crate</strong></a>
  ·
  <a href="#crates"><strong>Crates</strong></a>
  ·
  <a href="#quick-start"><strong>Quick Start</strong></a>
  ·
  <a href="#building-from-source"><strong>Build</strong></a>
</p>

<p>
  <a href="https://discord.gg/jBhFk9kHPg">
    <img src="https://img.shields.io/discord/1453357769720594543?label=Discord&logo=discord&logoColor=white&color=5865F2" alt="Join the Discord">
  </a>
</p>

<p>
  <a href="https://github.com/ml-rust/fieldr/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/ml-rust/fieldr/ci.yml?branch=main&label=ci" alt="CI status">
  </a>
  <a href="https://crates.io/crates/fieldr">
    <img src="https://img.shields.io/crates/v/fieldr" alt="crates.io">
  </a>
  <a href="https://docs.rs/fieldr">
    <img src="https://img.shields.io/docsrs/fieldr" alt="docs.rs">
  </a>
  <a href="LICENSE">
    <img src="https://img.shields.io/crates/l/fieldr" alt="License">
  </a>
  <a href="https://github.com/ml-rust/fieldr/stargazers">
    <img src="https://img.shields.io/github/stars/ml-rust/fieldr?style=social" alt="GitHub stars">
  </a>
</p>

</div>

`fieldr` is a pure-Rust (`#![forbid(unsafe_code)]`), async-runtime-agnostic library for industrial automation and IIoT field-bus protocols — Modbus TCP/RTU, Siemens S7 (`S7-300`/`S7-400` S7comm), PLC/RTU PDU register coalescing, and typed Value-Timestamp-Quality (VTQ) telemetry models.

- **Strict wire-protocol scope**: Owns wire framing, address parsing, register-block coalescing, and client I/O traits without coupling to brokers, storage engines, or supervisory control layers.
- **No unsafe or panicking paths**: Enforces `#![forbid(unsafe_code)]` and denies `unwrap_used`, `expect_used`, and `panic` across the workspace.
- **Deterministic PDU planning**: Packs scattered Modbus registers (125-register PDU cap) and S7 read items (negotiated PDU cap) into minimal contiguous wire requests.

## Crates

| Crate | Purpose |
| --- | --- |
| `fieldr` | Facade crate re-exporting `core`, `modbus`, and `s7` |
| `fieldr-core` | Typed VTQ (`Sample`, `Value`, `Quality`, `TimestampOrigin`), `RegisterBlock` coalescer, `FieldError`, `ProtocolClient`, and `SboWireFrame` |
| `fieldr-modbus` | Pure-Rust Modbus TCP (MBAP) and Modbus RTU (CRC-16) client/server PDU codecs (FC01–FC06, FC15–FC16), `ModbusRegisterBank` with atomic writes & exceptions, and 125-register / 2000-coil coalescing |
| `fieldr-s7` | Pure-Rust TPKT/COTP/SetupCommunication handshake codecs, S7comm read-only PDU & typed `DB` response decoder (`Bool`, `Int16`, `UInt16`, `Int32`, `Real32`, `Real64`), and address parser |

## Quick Start

Requires Rust 1.95 or newer. Add `fieldr` to your `Cargo.toml`:

```bash
cargo add fieldr
```

Coalesce holding registers, encode a Modbus TCP FC03 request, and parse an S7 DB address:

```rust
use fieldr::core::RegisterItem;
use fieldr::modbus::{
    FunctionCode, ModbusPdu, ModbusTcpFrame, coalesce_holding_registers,
};
use fieldr::s7::S7Address;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let items = [
        RegisterItem::new(100, 2),
        RegisterItem::new(104, 2),
    ];
    let blocks = coalesce_holding_registers(&items, 4)?;
    assert_eq!(blocks.len(), 1);
    assert_eq!(blocks[0].start(), 100);
    assert_eq!(blocks[0].count(), 6);

    let frame = ModbusTcpFrame::new(
        1,
        1,
        ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address: blocks[0].start() as u16,
            quantity: blocks[0].count(),
        },
    );
    let wire = frame.encode()?;
    let decoded = ModbusTcpFrame::decode_request(&wire)?;
    assert_eq!(decoded, frame);

    let addr = S7Address::parse("DB10.DBD4")?;
    assert_eq!(addr.byte_offset(), 4);
    assert_eq!(addr.byte_len(), 4);
    Ok(())
}
```

## Building from Source

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace --all-targets
cargo test --workspace --doc
```

## License

Apache-2.0. See [LICENSE](LICENSE).
