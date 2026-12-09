//! Deterministic in-memory Modbus register and coil bank for server/simulator handling.

use std::collections::BTreeMap;

use crate::coalesce::{MODBUS_MAX_COILS, MODBUS_MAX_HOLDING_REGISTERS};
use crate::frame::{
    ExceptionCode, FunctionCode, MODBUS_MAX_WRITE_COILS, MODBUS_MAX_WRITE_REGISTERS, ModbusPdu,
    ModbusRtuFrame, ModbusTcpFrame,
};

/// Deterministic `BTreeMap`-backed Modbus data model supporting FC01–FC06 and FC15–FC16.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ModbusRegisterBank {
    coils: BTreeMap<u16, bool>,
    discrete_inputs: BTreeMap<u16, bool>,
    holding_registers: BTreeMap<u16, u16>,
    input_registers: BTreeMap<u16, u16>,
}

impl ModbusRegisterBank {
    /// Create an empty [`ModbusRegisterBank`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            coils: BTreeMap::new(),
            discrete_inputs: BTreeMap::new(),
            holding_registers: BTreeMap::new(),
            input_registers: BTreeMap::new(),
        }
    }

    /// Insert or update a single coil (`0x` table).
    pub fn set_coil(&mut self, address: u16, value: bool) {
        self.coils.insert(address, value);
    }

    /// Read a single coil value if defined.
    #[must_use]
    pub fn get_coil(&self, address: u16) -> Option<bool> {
        self.coils.get(&address).copied()
    }

    /// Insert a contiguous range of coils starting at `start_address`.
    ///
    /// Stops silently if `start_address` + offset would overflow `u16`.
    pub fn insert_coils(&mut self, start_address: u16, values: &[bool]) {
        for (offset, &val) in values.iter().enumerate() {
            let Ok(off_u16) = u16::try_from(offset) else {
                break;
            };
            let Some(addr) = start_address.checked_add(off_u16) else {
                break;
            };
            self.coils.insert(addr, val);
        }
    }

    /// Insert or update a single discrete input (`1x` table).
    pub fn set_discrete_input(&mut self, address: u16, value: bool) {
        self.discrete_inputs.insert(address, value);
    }

    /// Read a single discrete input value if defined.
    #[must_use]
    pub fn get_discrete_input(&self, address: u16) -> Option<bool> {
        self.discrete_inputs.get(&address).copied()
    }

    /// Insert a contiguous range of discrete inputs starting at `start_address`.
    ///
    /// Stops silently if `start_address` + offset would overflow `u16`.
    pub fn insert_discrete_inputs(&mut self, start_address: u16, values: &[bool]) {
        for (offset, &val) in values.iter().enumerate() {
            let Ok(off_u16) = u16::try_from(offset) else {
                break;
            };
            let Some(addr) = start_address.checked_add(off_u16) else {
                break;
            };
            self.discrete_inputs.insert(addr, val);
        }
    }

    /// Insert or update a single holding register (`4x` table).
    pub fn set_holding_register(&mut self, address: u16, value: u16) {
        self.holding_registers.insert(address, value);
    }

    /// Read a single holding register value if defined.
    #[must_use]
    pub fn get_holding_register(&self, address: u16) -> Option<u16> {
        self.holding_registers.get(&address).copied()
    }

    /// Insert a contiguous range of holding registers starting at `start_address`.
    ///
    /// Stops silently if `start_address` + offset would overflow `u16`.
    pub fn insert_holding_registers(&mut self, start_address: u16, values: &[u16]) {
        for (offset, &val) in values.iter().enumerate() {
            let Ok(off_u16) = u16::try_from(offset) else {
                break;
            };
            let Some(addr) = start_address.checked_add(off_u16) else {
                break;
            };
            self.holding_registers.insert(addr, val);
        }
    }

    /// Insert or update a single input register (`3x` table).
    pub fn set_input_register(&mut self, address: u16, value: u16) {
        self.input_registers.insert(address, value);
    }

    /// Read a single input register value if defined.
    #[must_use]
    pub fn get_input_register(&self, address: u16) -> Option<u16> {
        self.input_registers.get(&address).copied()
    }

    /// Insert a contiguous range of input registers starting at `start_address`.
    ///
    /// Stops silently if `start_address` + offset would overflow `u16`.
    pub fn insert_input_registers(&mut self, start_address: u16, values: &[u16]) {
        for (offset, &val) in values.iter().enumerate() {
            let Ok(off_u16) = u16::try_from(offset) else {
                break;
            };
            let Some(addr) = start_address.checked_add(off_u16) else {
                break;
            };
            self.input_registers.insert(addr, val);
        }
    }

    /// Immutable view of the coils table.
    #[must_use]
    pub const fn coils(&self) -> &BTreeMap<u16, bool> {
        &self.coils
    }

    /// Immutable view of the discrete inputs table.
    #[must_use]
    pub const fn discrete_inputs(&self) -> &BTreeMap<u16, bool> {
        &self.discrete_inputs
    }

    /// Immutable view of the holding registers table.
    #[must_use]
    pub const fn holding_registers(&self) -> &BTreeMap<u16, u16> {
        &self.holding_registers
    }

    /// Immutable view of the input registers table.
    #[must_use]
    pub const fn input_registers(&self) -> &BTreeMap<u16, u16> {
        &self.input_registers
    }

    /// Process a Modbus request [`ModbusPdu`] and return the corresponding response or exception PDU.
    ///
    /// Supports FC01 (Read Coils), FC02 (Read Discrete Inputs), FC03 (Read Holding Registers),
    /// FC04 (Read Input Registers), FC05 (Write Single Coil), FC06 (Write Single Register),
    /// FC15 (Write Multiple Coils), and FC16 (Write Multiple Registers). Multi-item writes are
    /// validated atomically before mutating state.
    #[must_use]
    pub fn handle_pdu(&mut self, pdu: &ModbusPdu) -> ModbusPdu {
        match pdu {
            ModbusPdu::ReadRequest {
                function,
                start_address,
                quantity,
            } => self.handle_read(*function, *start_address, *quantity),
            ModbusPdu::WriteSingleCoil { address, value } => {
                if let Some(slot) = self.coils.get_mut(address) {
                    *slot = *value;
                    ModbusPdu::WriteSingleCoil {
                        address: *address,
                        value: *value,
                    }
                } else {
                    ModbusPdu::Exception {
                        function: FunctionCode::WriteSingleCoil.as_byte(),
                        code: ExceptionCode::IllegalDataAddress,
                    }
                }
            }
            ModbusPdu::WriteSingleRegister { address, value } => {
                if let Some(slot) = self.holding_registers.get_mut(address) {
                    *slot = *value;
                    ModbusPdu::WriteSingleRegister {
                        address: *address,
                        value: *value,
                    }
                } else {
                    ModbusPdu::Exception {
                        function: FunctionCode::WriteSingleRegister.as_byte(),
                        code: ExceptionCode::IllegalDataAddress,
                    }
                }
            }
            ModbusPdu::WriteMultipleCoilsRequest {
                start_address,
                values,
            } => self.handle_write_multiple_coils(*start_address, values),
            ModbusPdu::WriteMultipleRegistersRequest {
                start_address,
                values,
            } => self.handle_write_multiple_registers(*start_address, values),
            ModbusPdu::ReadBitsResponse { .. }
            | ModbusPdu::ReadRegistersResponse { .. }
            | ModbusPdu::WriteMultipleCoilsResponse { .. }
            | ModbusPdu::WriteMultipleRegistersResponse { .. }
            | ModbusPdu::Exception { .. } => ModbusPdu::Exception {
                function: pdu.function_byte(),
                code: ExceptionCode::IllegalFunction,
            },
        }
    }

    /// Process a [`ModbusTcpFrame`] request and return a response frame with echoed header fields.
    #[must_use]
    pub fn handle_tcp_frame(&mut self, request: &ModbusTcpFrame) -> ModbusTcpFrame {
        ModbusTcpFrame::new(
            request.transaction_id,
            request.unit_id,
            self.handle_pdu(&request.pdu),
        )
    }

    /// Process a [`ModbusRtuFrame`] request and return a response frame with echoed unit ID.
    #[must_use]
    pub fn handle_rtu_frame(&mut self, request: &ModbusRtuFrame) -> ModbusRtuFrame {
        ModbusRtuFrame::new(request.unit_id, self.handle_pdu(&request.pdu))
    }

    fn handle_read(&self, function: FunctionCode, start_address: u16, quantity: u16) -> ModbusPdu {
        match function {
            FunctionCode::ReadCoils => {
                Self::read_bits(&self.coils, function, start_address, quantity)
            }
            FunctionCode::ReadDiscreteInputs => {
                Self::read_bits(&self.discrete_inputs, function, start_address, quantity)
            }
            FunctionCode::ReadHoldingRegisters => {
                Self::read_registers(&self.holding_registers, function, start_address, quantity)
            }
            FunctionCode::ReadInputRegisters => {
                Self::read_registers(&self.input_registers, function, start_address, quantity)
            }
            FunctionCode::WriteSingleCoil
            | FunctionCode::WriteSingleRegister
            | FunctionCode::WriteMultipleCoils
            | FunctionCode::WriteMultipleRegisters => ModbusPdu::Exception {
                function: function.as_byte(),
                code: ExceptionCode::IllegalFunction,
            },
        }
    }

    fn read_bits(
        table: &BTreeMap<u16, bool>,
        function: FunctionCode,
        start_address: u16,
        quantity: u16,
    ) -> ModbusPdu {
        if quantity == 0 || quantity > MODBUS_MAX_COILS {
            return ModbusPdu::Exception {
                function: function.as_byte(),
                code: ExceptionCode::IllegalDataValue,
            };
        }
        let Some(end_address) = start_address.checked_add(quantity - 1) else {
            return ModbusPdu::Exception {
                function: function.as_byte(),
                code: ExceptionCode::IllegalDataAddress,
            };
        };
        let mut values = Vec::with_capacity(usize::from(quantity));
        for addr in start_address..=end_address {
            let Some(&bit) = table.get(&addr) else {
                return ModbusPdu::Exception {
                    function: function.as_byte(),
                    code: ExceptionCode::IllegalDataAddress,
                };
            };
            values.push(bit);
        }
        ModbusPdu::ReadBitsResponse { function, values }
    }

    fn read_registers(
        table: &BTreeMap<u16, u16>,
        function: FunctionCode,
        start_address: u16,
        quantity: u16,
    ) -> ModbusPdu {
        if quantity == 0 || quantity > MODBUS_MAX_HOLDING_REGISTERS {
            return ModbusPdu::Exception {
                function: function.as_byte(),
                code: ExceptionCode::IllegalDataValue,
            };
        }
        let Some(end_address) = start_address.checked_add(quantity - 1) else {
            return ModbusPdu::Exception {
                function: function.as_byte(),
                code: ExceptionCode::IllegalDataAddress,
            };
        };
        let mut values = Vec::with_capacity(usize::from(quantity));
        for addr in start_address..=end_address {
            let Some(&reg) = table.get(&addr) else {
                return ModbusPdu::Exception {
                    function: function.as_byte(),
                    code: ExceptionCode::IllegalDataAddress,
                };
            };
            values.push(reg);
        }
        ModbusPdu::ReadRegistersResponse { function, values }
    }

    fn handle_write_multiple_coils(&mut self, start_address: u16, values: &[bool]) -> ModbusPdu {
        let fc = FunctionCode::WriteMultipleCoils.as_byte();
        if values.is_empty() || values.len() > MODBUS_MAX_WRITE_COILS {
            return ModbusPdu::Exception {
                function: fc,
                code: ExceptionCode::IllegalDataValue,
            };
        }
        let Ok(quantity) = u16::try_from(values.len()) else {
            return ModbusPdu::Exception {
                function: fc,
                code: ExceptionCode::IllegalDataValue,
            };
        };
        let Some(end_address) = start_address.checked_add(quantity - 1) else {
            return ModbusPdu::Exception {
                function: fc,
                code: ExceptionCode::IllegalDataAddress,
            };
        };
        for addr in start_address..=end_address {
            if !self.coils.contains_key(&addr) {
                return ModbusPdu::Exception {
                    function: fc,
                    code: ExceptionCode::IllegalDataAddress,
                };
            }
        }
        for (addr, &val) in (start_address..=end_address).zip(values.iter()) {
            self.coils.insert(addr, val);
        }
        ModbusPdu::WriteMultipleCoilsResponse {
            start_address,
            quantity,
        }
    }

    fn handle_write_multiple_registers(&mut self, start_address: u16, values: &[u16]) -> ModbusPdu {
        let fc = FunctionCode::WriteMultipleRegisters.as_byte();
        if values.is_empty() || values.len() > MODBUS_MAX_WRITE_REGISTERS {
            return ModbusPdu::Exception {
                function: fc,
                code: ExceptionCode::IllegalDataValue,
            };
        }
        let Ok(quantity) = u16::try_from(values.len()) else {
            return ModbusPdu::Exception {
                function: fc,
                code: ExceptionCode::IllegalDataValue,
            };
        };
        let Some(end_address) = start_address.checked_add(quantity - 1) else {
            return ModbusPdu::Exception {
                function: fc,
                code: ExceptionCode::IllegalDataAddress,
            };
        };
        for addr in start_address..=end_address {
            if !self.holding_registers.contains_key(&addr) {
                return ModbusPdu::Exception {
                    function: fc,
                    code: ExceptionCode::IllegalDataAddress,
                };
            }
        }
        for (addr, &val) in (start_address..=end_address).zip(values.iter()) {
            self.holding_registers.insert(addr, val);
        }
        ModbusPdu::WriteMultipleRegistersResponse {
            start_address,
            quantity,
        }
    }
}

#[cfg(test)]
mod tests {
    use fieldr_core::FieldResult;

    use super::ModbusRegisterBank;
    use crate::frame::{ExceptionCode, FunctionCode, ModbusPdu, ModbusRtuFrame, ModbusTcpFrame};

    fn seeded_bank() -> ModbusRegisterBank {
        let mut bank = ModbusRegisterBank::new();
        bank.insert_coils(
            0,
            &[true, false, true, true, false, false, true, false, true],
        );
        bank.insert_discrete_inputs(10, &[false, true, true, false]);
        bank.insert_holding_registers(100, &[0x1111, 0x2222, 0x3333, 0x4444]);
        bank.insert_input_registers(200, &[0xAAAA, 0xBBBB, 0xCCCC]);
        bank
    }

    #[test]
    fn handles_fc01_read_coils_and_fc02_read_discrete_inputs() {
        let mut bank = seeded_bank();
        let fc01 = bank.handle_pdu(&ModbusPdu::ReadRequest {
            function: FunctionCode::ReadCoils,
            start_address: 0,
            quantity: 9,
        });
        assert_eq!(
            fc01,
            ModbusPdu::ReadBitsResponse {
                function: FunctionCode::ReadCoils,
                values: vec![true, false, true, true, false, false, true, false, true],
            }
        );

        let fc02 = bank.handle_pdu(&ModbusPdu::ReadRequest {
            function: FunctionCode::ReadDiscreteInputs,
            start_address: 10,
            quantity: 4,
        });
        assert_eq!(
            fc02,
            ModbusPdu::ReadBitsResponse {
                function: FunctionCode::ReadDiscreteInputs,
                values: vec![false, true, true, false],
            }
        );
    }

    #[test]
    fn handles_fc03_read_holding_and_fc04_read_input_registers() {
        let mut bank = seeded_bank();
        let fc03 = bank.handle_pdu(&ModbusPdu::ReadRequest {
            function: FunctionCode::ReadHoldingRegisters,
            start_address: 101,
            quantity: 2,
        });
        assert_eq!(
            fc03,
            ModbusPdu::ReadRegistersResponse {
                function: FunctionCode::ReadHoldingRegisters,
                values: vec![0x2222, 0x3333],
            }
        );

        let fc04 = bank.handle_pdu(&ModbusPdu::ReadRequest {
            function: FunctionCode::ReadInputRegisters,
            start_address: 200,
            quantity: 3,
        });
        assert_eq!(
            fc04,
            ModbusPdu::ReadRegistersResponse {
                function: FunctionCode::ReadInputRegisters,
                values: vec![0xAAAA, 0xBBBB, 0xCCCC],
            }
        );
    }

    #[test]
    fn handles_fc05_write_single_coil_and_fc06_write_single_register() {
        let mut bank = seeded_bank();
        let fc05 = bank.handle_pdu(&ModbusPdu::WriteSingleCoil {
            address: 1,
            value: true,
        });
        assert_eq!(
            fc05,
            ModbusPdu::WriteSingleCoil {
                address: 1,
                value: true,
            }
        );
        assert_eq!(bank.get_coil(1), Some(true));

        let fc06 = bank.handle_pdu(&ModbusPdu::WriteSingleRegister {
            address: 102,
            value: 0x9999,
        });
        assert_eq!(
            fc06,
            ModbusPdu::WriteSingleRegister {
                address: 102,
                value: 0x9999,
            }
        );
        assert_eq!(bank.get_holding_register(102), Some(0x9999));
    }

    #[test]
    fn handles_fc15_write_multiple_coils_and_fc16_write_multiple_registers() {
        let mut bank = seeded_bank();
        let fc15 = bank.handle_pdu(&ModbusPdu::WriteMultipleCoilsRequest {
            start_address: 2,
            values: vec![false, false, true, true],
        });
        assert_eq!(
            fc15,
            ModbusPdu::WriteMultipleCoilsResponse {
                start_address: 2,
                quantity: 4,
            }
        );
        assert_eq!(bank.get_coil(2), Some(false));
        assert_eq!(bank.get_coil(3), Some(false));
        assert_eq!(bank.get_coil(4), Some(true));
        assert_eq!(bank.get_coil(5), Some(true));

        let fc16 = bank.handle_pdu(&ModbusPdu::WriteMultipleRegistersRequest {
            start_address: 100,
            values: vec![0xDEAD, 0xBEEF],
        });
        assert_eq!(
            fc16,
            ModbusPdu::WriteMultipleRegistersResponse {
                start_address: 100,
                quantity: 2,
            }
        );
        assert_eq!(bank.get_holding_register(100), Some(0xDEAD));
        assert_eq!(bank.get_holding_register(101), Some(0xBEEF));
    }

    #[test]
    fn returns_exceptions_for_out_of_range_invalid_value_and_illegal_function() {
        let mut bank = seeded_bank();

        // Out-of-range read
        assert_eq!(
            bank.handle_pdu(&ModbusPdu::ReadRequest {
                function: FunctionCode::ReadHoldingRegisters,
                start_address: 100,
                quantity: 5,
            }),
            ModbusPdu::Exception {
                function: 0x03,
                code: ExceptionCode::IllegalDataAddress,
            }
        );

        // Out-of-range single write
        assert_eq!(
            bank.handle_pdu(&ModbusPdu::WriteSingleCoil {
                address: 50,
                value: true,
            }),
            ModbusPdu::Exception {
                function: 0x05,
                code: ExceptionCode::IllegalDataAddress,
            }
        );

        // Atomic multi-write rejection (no partial writes)
        assert_eq!(
            bank.handle_pdu(&ModbusPdu::WriteMultipleRegistersRequest {
                start_address: 103,
                values: vec![0x0001, 0x0002],
            }),
            ModbusPdu::Exception {
                function: 0x10,
                code: ExceptionCode::IllegalDataAddress,
            }
        );
        assert_eq!(bank.get_holding_register(103), Some(0x4444));

        // Illegal data value (quantity 0 or > spec cap)
        assert_eq!(
            bank.handle_pdu(&ModbusPdu::ReadRequest {
                function: FunctionCode::ReadHoldingRegisters,
                start_address: 100,
                quantity: 126,
            }),
            ModbusPdu::Exception {
                function: 0x03,
                code: ExceptionCode::IllegalDataValue,
            }
        );
        assert_eq!(
            bank.handle_pdu(&ModbusPdu::WriteMultipleCoilsRequest {
                start_address: 0,
                values: Vec::new(),
            }),
            ModbusPdu::Exception {
                function: 0x0F,
                code: ExceptionCode::IllegalDataValue,
            }
        );

        // Illegal function (response PDU passed to server)
        assert_eq!(
            bank.handle_pdu(&ModbusPdu::ReadRegistersResponse {
                function: FunctionCode::ReadHoldingRegisters,
                values: vec![1],
            }),
            ModbusPdu::Exception {
                function: 0x03,
                code: ExceptionCode::IllegalFunction,
            }
        );
    }

    #[test]
    fn full_tcp_client_server_roundtrip() -> FieldResult<()> {
        let mut bank = seeded_bank();

        // 1. Client encodes FC16 write request
        let write_req = ModbusTcpFrame::new(
            1,
            7,
            ModbusPdu::WriteMultipleRegistersRequest {
                start_address: 100,
                values: vec![0xCAFE, 0xBABE],
            },
        );
        let req_wire = write_req.encode_request()?;

        // 2. Server decodes request, executes against bank, encodes response
        let server_req = ModbusTcpFrame::decode_request(&req_wire)?;
        let server_resp = bank.handle_tcp_frame(&server_req);
        let resp_wire = server_resp.encode_response()?;

        // 3. Client decodes response
        let client_resp = ModbusTcpFrame::decode_response(&resp_wire)?;
        assert_eq!(client_resp.transaction_id, 1);
        assert_eq!(client_resp.unit_id, 7);
        assert_eq!(
            client_resp.pdu,
            ModbusPdu::WriteMultipleRegistersResponse {
                start_address: 100,
                quantity: 2,
            }
        );

        // 4. Client reads back via FC03
        let read_req = ModbusTcpFrame::new(
            2,
            7,
            ModbusPdu::ReadRequest {
                function: FunctionCode::ReadHoldingRegisters,
                start_address: 100,
                quantity: 2,
            },
        );
        let read_req_wire = read_req.encode_request()?;
        let server_read_req = ModbusTcpFrame::decode_request(&read_req_wire)?;
        let read_resp_wire = bank.handle_tcp_frame(&server_read_req).encode_response()?;
        let client_read_resp = ModbusTcpFrame::decode_response(&read_resp_wire)?;
        assert_eq!(
            client_read_resp.pdu,
            ModbusPdu::ReadRegistersResponse {
                function: FunctionCode::ReadHoldingRegisters,
                values: vec![0xCAFE, 0xBABE],
            }
        );
        Ok(())
    }

    #[test]
    fn full_rtu_client_server_roundtrip_coils_and_exception() -> FieldResult<()> {
        let mut bank = seeded_bank();

        // FC15 write multiple coils over RTU
        let req = ModbusRtuFrame::new(
            3,
            ModbusPdu::WriteMultipleCoilsRequest {
                start_address: 0,
                values: vec![false, true, false, true, true, false, false, true, false],
            },
        );
        let req_wire = req.encode_request()?;
        let server_req = ModbusRtuFrame::decode_request(&req_wire)?;
        let resp_wire = bank.handle_rtu_frame(&server_req).encode_response()?;
        let client_resp = ModbusRtuFrame::decode_response(&resp_wire)?;
        assert_eq!(client_resp.unit_id, 3);
        assert_eq!(
            client_resp.pdu,
            ModbusPdu::WriteMultipleCoilsResponse {
                start_address: 0,
                quantity: 9,
            }
        );

        // FC01 read back 9 coils over RTU (wire pads to 16 bits)
        let read_req = ModbusRtuFrame::new(
            3,
            ModbusPdu::ReadRequest {
                function: FunctionCode::ReadCoils,
                start_address: 0,
                quantity: 9,
            },
        );
        let read_req_wire = read_req.encode_request()?;
        let server_read = ModbusRtuFrame::decode_request(&read_req_wire)?;
        let read_resp_wire = bank.handle_rtu_frame(&server_read).encode_response()?;
        let client_read = ModbusRtuFrame::decode_response(&read_resp_wire)?;
        match client_read.pdu {
            ModbusPdu::ReadBitsResponse { function, values } => {
                assert_eq!(function, FunctionCode::ReadCoils);
                assert_eq!(
                    &values[..9],
                    &[false, true, false, true, true, false, false, true, false]
                );
            }
            other => panic_free_fail(format!("expected ReadBitsResponse, got {other:?}"))?,
        }

        // Out-of-range RTU request produces exception frame with valid CRC
        let bad_req = ModbusRtuFrame::new(
            3,
            ModbusPdu::ReadRequest {
                function: FunctionCode::ReadInputRegisters,
                start_address: 999,
                quantity: 1,
            },
        );
        let bad_wire = bad_req.encode_request()?;
        let bad_server_req = ModbusRtuFrame::decode_request(&bad_wire)?;
        let exc_wire = bank.handle_rtu_frame(&bad_server_req).encode_response()?;
        let client_exc = ModbusRtuFrame::decode_response(&exc_wire)?;
        assert_eq!(
            client_exc.pdu,
            ModbusPdu::Exception {
                function: 0x04,
                code: ExceptionCode::IllegalDataAddress,
            }
        );
        Ok(())
    }

    fn panic_free_fail(msg: String) -> FieldResult<()> {
        Err(fieldr_core::FieldError::InvalidFrame(msg))
    }
}
