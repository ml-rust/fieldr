//! Modbus PDU register-block coalescing helpers.

use fieldr_core::{
    CoalesceConfig, FieldResult, RegisterBlock, RegisterItem, coalesce_register_blocks,
};

/// Maximum contiguous 16-bit registers allowed in one Modbus FC03/FC04 PDU.
pub const MODBUS_MAX_HOLDING_REGISTERS: u16 = 125;

/// Maximum contiguous coils/discrete inputs allowed in one Modbus FC01/FC02 PDU.
pub const MODBUS_MAX_COILS: u16 = 2000;

/// Coalesce holding or input register items respecting the 125-register Modbus PDU limit.
///
/// # Errors
///
/// Returns [`fieldr_core::FieldError::CoalesceLimit`] if any item is zero-length or
/// exceeds [`MODBUS_MAX_HOLDING_REGISTERS`].
pub fn coalesce_holding_registers(
    items: &[RegisterItem],
    max_gap: u32,
) -> FieldResult<Vec<RegisterBlock>> {
    coalesce_register_blocks(
        items,
        CoalesceConfig::new(MODBUS_MAX_HOLDING_REGISTERS, max_gap),
    )
}

/// Coalesce coil or discrete input items respecting the 2000-coil Modbus PDU limit.
///
/// # Errors
///
/// Returns [`fieldr_core::FieldError::CoalesceLimit`] if any item is zero-length or
/// exceeds [`MODBUS_MAX_COILS`].
pub fn coalesce_coils(items: &[RegisterItem], max_gap: u32) -> FieldResult<Vec<RegisterBlock>> {
    coalesce_register_blocks(items, CoalesceConfig::new(MODBUS_MAX_COILS, max_gap))
}

#[cfg(test)]
mod tests {
    use fieldr_core::{FieldResult, RegisterItem};

    use super::{MODBUS_MAX_HOLDING_REGISTERS, coalesce_holding_registers};

    #[test]
    fn enforces_125_register_modbus_limit() -> FieldResult<()> {
        let items = [
            RegisterItem::new(0, 60),
            RegisterItem::new(65, 60),
            RegisterItem::new(130, 10),
        ];
        let blocks = coalesce_holding_registers(&items, 5)?;
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].start(), 0);
        assert_eq!(blocks[0].count(), MODBUS_MAX_HOLDING_REGISTERS);
        assert_eq!(blocks[1].start(), 130);
        assert_eq!(blocks[1].count(), 10);
        Ok(())
    }
}
