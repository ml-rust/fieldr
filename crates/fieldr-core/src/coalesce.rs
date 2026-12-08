//! Register-block coalescing for protocol PDU planning.

use crate::error::{FieldError, FieldResult};

/// Single contiguous register or bit range to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegisterItem {
    start: u32,
    count: u16,
}

impl RegisterItem {
    /// Create a new register item starting at `start` covering `count` units.
    #[must_use]
    pub const fn new(start: u32, count: u16) -> Self {
        Self { start, count }
    }

    /// Starting register or bit address.
    #[must_use]
    pub const fn start(&self) -> u32 {
        self.start
    }

    /// Number of contiguous registers or bits.
    #[must_use]
    pub const fn count(&self) -> u16 {
        self.count
    }

    /// Exclusive end address (`start + count`), returning `None` on overflow.
    #[must_use]
    pub const fn end(&self) -> Option<u32> {
        self.start.checked_add(self.count as u32)
    }
}

/// Coalesced contiguous block of registers covered by one wire request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisterBlock {
    start: u32,
    count: u16,
    items: Vec<RegisterItem>,
}

impl RegisterBlock {
    /// Starting address of the coalesced block.
    #[must_use]
    pub const fn start(&self) -> u32 {
        self.start
    }

    /// Total register count spanned by the block.
    #[must_use]
    pub const fn count(&self) -> u16 {
        self.count
    }

    /// Original items covered by this block, sorted by start address.
    #[must_use]
    pub fn items(&self) -> &[RegisterItem] {
        &self.items
    }
}

/// Limits controlling register-block coalescing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoalesceConfig {
    /// Maximum register count in a single coalesced block (e.g. 125 for Modbus FC03/FC04).
    pub max_registers: u16,
    /// Maximum unused gap between adjacent items that can still be merged.
    pub max_gap: u32,
}

impl CoalesceConfig {
    /// Create a new coalescing configuration.
    #[must_use]
    pub const fn new(max_registers: u16, max_gap: u32) -> Self {
        Self {
            max_registers,
            max_gap,
        }
    }
}

/// Coalesce scattered [`RegisterItem`] ranges into minimal contiguous [`RegisterBlock`]s.
///
/// Items are sorted by `(start, count)` and merged greedily when the inter-item gap does
/// not exceed `config.max_gap` and the combined block span does not exceed
/// `config.max_registers`.
///
/// # Examples
///
/// ```
/// use fieldr_core::{CoalesceConfig, RegisterItem, coalesce_register_blocks};
///
/// let items = [RegisterItem::new(10, 2), RegisterItem::new(14, 3)];
/// let blocks = coalesce_register_blocks(&items, CoalesceConfig::new(125, 4))?;
/// assert_eq!(blocks.len(), 1);
/// assert_eq!(blocks[0].start(), 10);
/// assert_eq!(blocks[0].count(), 7);
/// # Ok::<(), fieldr_core::FieldError>(())
/// ```
///
/// # Errors
///
/// Returns [`FieldError::CoalesceLimit`] when `config.max_registers` is zero, any item has
/// zero count, any single item exceeds `config.max_registers`, or an item address overflows
/// `u32`.
pub fn coalesce_register_blocks(
    items: &[RegisterItem],
    config: CoalesceConfig,
) -> FieldResult<Vec<RegisterBlock>> {
    if config.max_registers == 0 {
        return Err(FieldError::CoalesceLimit(
            "max_registers must be greater than zero".to_owned(),
        ));
    }
    if items.is_empty() {
        return Ok(Vec::new());
    }

    let mut sorted = items.to_vec();
    for item in &sorted {
        if item.count == 0 {
            return Err(FieldError::CoalesceLimit(format!(
                "register item at {} has zero count",
                item.start
            )));
        }
        if item.count > config.max_registers {
            return Err(FieldError::CoalesceLimit(format!(
                "register item at {} has count {} exceeding max_registers {}",
                item.start, item.count, config.max_registers
            )));
        }
        if item.end().is_none() {
            return Err(FieldError::CoalesceLimit(format!(
                "register item at {} with count {} overflows u32",
                item.start, item.count
            )));
        }
    }

    sorted.sort_unstable();

    let mut blocks: Vec<RegisterBlock> = Vec::new();
    let max_span = u32::from(config.max_registers);

    let mut current_start = sorted[0].start;
    let mut current_end = sorted[0].start + u32::from(sorted[0].count);
    let mut current_items = vec![sorted[0]];

    for &item in sorted.iter().skip(1) {
        let item_end = item.start + u32::from(item.count);
        let gap = item.start.saturating_sub(current_end);
        let merged_end = current_end.max(item_end);
        let merged_span = merged_end - current_start;

        if gap <= config.max_gap && merged_span <= max_span {
            current_end = merged_end;
            current_items.push(item);
        } else {
            let count = u16::try_from(current_end - current_start).map_err(|_| {
                FieldError::CoalesceLimit("coalesced block span exceeds u16".to_owned())
            })?;
            blocks.push(RegisterBlock {
                start: current_start,
                count,
                items: current_items,
            });
            current_start = item.start;
            current_end = item_end;
            current_items = vec![item];
        }
    }

    let count = u16::try_from(current_end - current_start)
        .map_err(|_| FieldError::CoalesceLimit("coalesced block span exceeds u16".to_owned()))?;
    blocks.push(RegisterBlock {
        start: current_start,
        count,
        items: current_items,
    });

    Ok(blocks)
}

#[cfg(test)]
mod tests {
    use super::{CoalesceConfig, RegisterItem, coalesce_register_blocks};
    use crate::error::FieldResult;

    #[test]
    fn merges_unsorted_items_within_gap_and_span() -> FieldResult<()> {
        let items = [
            RegisterItem::new(20, 4),
            RegisterItem::new(10, 2),
            RegisterItem::new(14, 3),
        ];
        let blocks = coalesce_register_blocks(&items, CoalesceConfig::new(125, 4))?;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].start(), 10);
        assert_eq!(blocks[0].count(), 14);
        assert_eq!(blocks[0].items().len(), 3);
        Ok(())
    }

    #[test]
    fn splits_when_gap_exceeds_max_gap() -> FieldResult<()> {
        let items = [RegisterItem::new(0, 2), RegisterItem::new(10, 2)];
        let blocks = coalesce_register_blocks(&items, CoalesceConfig::new(125, 4))?;
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].start(), 0);
        assert_eq!(blocks[0].count(), 2);
        assert_eq!(blocks[1].start(), 10);
        assert_eq!(blocks[1].count(), 2);
        Ok(())
    }

    #[test]
    fn splits_at_max_registers_cap() -> FieldResult<()> {
        let items = [
            RegisterItem::new(0, 80),
            RegisterItem::new(80, 45),
            RegisterItem::new(125, 10),
        ];
        let blocks = coalesce_register_blocks(&items, CoalesceConfig::new(125, 0))?;
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].start(), 0);
        assert_eq!(blocks[0].count(), 125);
        assert_eq!(blocks[1].start(), 125);
        assert_eq!(blocks[1].count(), 10);
        Ok(())
    }

    #[test]
    fn handles_overlapping_items() -> FieldResult<()> {
        let items = [RegisterItem::new(10, 10), RegisterItem::new(12, 4)];
        let blocks = coalesce_register_blocks(&items, CoalesceConfig::new(125, 0))?;
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].start(), 10);
        assert_eq!(blocks[0].count(), 10);
        Ok(())
    }

    #[test]
    fn rejects_oversized_item() {
        let items = [RegisterItem::new(0, 126)];
        let err = coalesce_register_blocks(&items, CoalesceConfig::new(125, 0));
        assert!(err.is_err());
    }
}
