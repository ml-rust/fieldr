<div align="center">

# fieldr

<h3>Industrial PLC protocols in pure Rust. Zero unsafe. Runtime-agnostic.</h3>

<p>
Encode and decode Modbus TCP/RTU, Siemens S7, and IEC 60870-5-104 messages without locking into Tokio, brokers, or a SCADA runtime.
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

`fieldr` encodes, decodes, and batches industrial PLC wire messages in pure Rust for any sync or async app.

- **Runtime-agnostic**: Depends only on `std`, `serde`, and `thiserror`. Pair it with `std::net`, Tokio, or custom transports.
- **No unsafe or panics**: Enforces `#![forbid(unsafe_code)]` and denies `unwrap_used`, `expect_used`, and `panic`.
- **Fewer PLC round-trips**: Packs scattered Modbus registers (125-register cap) and Siemens S7 reads into contiguous blocks.

## Crates

| Crate | Purpose |
| --- | --- |
| `fieldr` | Facade crate re-exporting `core`, `modbus`, `s7`, and `iec104` |
| `fieldr-core` | Typed sensor samples (`Sample`, `Value`, `Quality`, `TimestampOrigin::HardwareSoe`), register-block coalescer, and client traits |
| `fieldr-modbus` | Modbus TCP (MBAP) and RTU (CRC-16) client/server codecs (`FC01`–`FC06`, `FC15`–`FC16`), `ModbusRegisterBank`, and 16/32/64-bit integer and float register value conversion with configurable word order |
| `fieldr-s7` | Siemens S7 handshake (`TPKT`/`COTP`/`SetupCommunication`), `DB` address parser, and typed response decoder |
| `fieldr-iec104` | IEC 60870-5-104 `APCI` (`U`/`S`/`I`), 1-ms `CP56Time2a` hardware SOE (`M_SP_TB_1`), `M_ME_NC_1`, `C_IC_NA_1`, `C_CS_NA_1`, and SBO `C_SC_NA_1` |

## Quick Start

Requires Rust 1.95 or newer. Add `fieldr`:

```bash
cargo add fieldr
```

Pack two holding registers, build a Modbus TCP read frame, and parse a Siemens S7 address:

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
