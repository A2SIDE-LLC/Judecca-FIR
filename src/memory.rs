use std::marker::PhantomData;

use crate::JudeccaError;

pub const DEFAULT_MAX_OBJECTS: usize = 65_536;
pub const MAX_ELEMENTS_PER_OBJECT: usize = 1 << 30;
pub const DEFAULT_MAX_ELEMENTS: usize = usize::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RegionId(pub u32);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LogicalHandle {
    pub region: RegionId,
    pub generation: u32,
    pub object: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionSlotSnapshot {
    pub generation: u32,
    pub value: Option<Vec<u8>>,
    pub retired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionSnapshot {
    pub region: RegionId,
    pub slots: Vec<RegionSlotSnapshot>,
}

impl RegionSnapshot {
    pub fn empty(region: RegionId) -> Self {
        Self {
            region,
            slots: Vec::new(),
        }
    }

    pub fn active_objects(&self) -> usize {
        self.slots
            .iter()
            .filter(|slot| slot.value.is_some() && !slot.retired)
            .count()
    }

    pub fn active_elements(&self) -> usize {
        self.slots
            .iter()
            .filter_map(|slot| slot.value.as_ref().map(Vec::len))
            .sum()
    }
}

impl LogicalHandle {
    pub const fn new(region: RegionId, generation: u32, object: u32) -> Self {
        Self {
            region,
            generation,
            object,
        }
    }
}

#[derive(Debug)]
pub struct TypedHandle<T> {
    raw: LogicalHandle,
    marker: PhantomData<fn() -> T>,
}

impl<T> Copy for TypedHandle<T> {}

impl<T> Clone for TypedHandle<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for TypedHandle<T> {
    fn eq(&self, other: &Self) -> bool {
        self.raw == other.raw
    }
}

impl<T> Eq for TypedHandle<T> {}

impl<T> std::hash::Hash for TypedHandle<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.raw.hash(state);
    }
}

impl<T> TypedHandle<T> {
    pub const fn from_raw(raw: LogicalHandle) -> Self {
        Self {
            raw,
            marker: PhantomData,
        }
    }

    pub const fn raw(self) -> LogicalHandle {
        self.raw
    }
}

struct Slot<T> {
    generation: u32,
    value: Option<Vec<T>>,
    retired: bool,
}

impl<T> Slot<T> {
    fn live(generation: u32, value: Vec<T>) -> Self {
        Self {
            generation,
            value: Some(value),
            retired: false,
        }
    }
}

pub struct RegionStore<T> {
    region: RegionId,
    slots: Vec<Slot<T>>,
    max_objects: usize,
    max_elements: usize,
    active_objects: usize,
    active_elements: usize,
}

impl<T> RegionStore<T> {
    pub fn new(region: RegionId) -> Self {
        Self::with_object_limit(region, DEFAULT_MAX_OBJECTS)
    }

    pub fn with_object_limit(region: RegionId, max_objects: usize) -> Self {
        Self::with_limits(region, max_objects, DEFAULT_MAX_ELEMENTS)
    }

    pub fn with_limits(region: RegionId, max_objects: usize, max_elements: usize) -> Self {
        Self {
            region,
            slots: Vec::new(),
            max_objects,
            max_elements,
            active_objects: 0,
            active_elements: 0,
        }
    }

    pub const fn region(&self) -> RegionId {
        self.region
    }

    pub const fn active_objects(&self) -> usize {
        self.active_objects
    }

    pub const fn active_elements(&self) -> usize {
        self.active_elements
    }

    pub fn alloc(&mut self, value: Vec<T>) -> Result<TypedHandle<T>, JudeccaError> {
        if value.len() > MAX_ELEMENTS_PER_OBJECT {
            return Err(resource_error("object element count exceeds limit"));
        }
        let new_element_total = self
            .active_elements
            .checked_add(value.len())
            .ok_or_else(|| resource_error("region element accounting overflow"))?;
        if new_element_total > self.max_elements {
            return Err(resource_error("region element limit exceeded"));
        }
        let slot_index = if let Some(index) = self
            .slots
            .iter()
            .position(|slot| slot.value.is_none() && !slot.retired)
        {
            index
        } else {
            if self.slots.len() >= self.max_objects || self.slots.len() >= u32::MAX as usize {
                return Err(JudeccaError::new(
                    "E6001",
                    "region object count limit exceeded",
                    None,
                ));
            }
            let index = self.slots.len();
            self.slots.push(Slot::live(1, value));
            self.active_objects += 1;
            self.active_elements = new_element_total;
            return Ok(TypedHandle::from_raw(LogicalHandle::new(
                self.region,
                1,
                index as u32,
            )));
        };

        let generation = self.slots[slot_index].generation;
        self.slots[slot_index].value = Some(value);
        self.active_objects += 1;
        self.active_elements = new_element_total;
        Ok(TypedHandle::from_raw(LogicalHandle::new(
            self.region,
            generation,
            slot_index as u32,
        )))
    }

    pub fn validate(&self, handle: TypedHandle<T>) -> Result<usize, JudeccaError> {
        if handle.raw.region != self.region {
            return Err(memory_error("handle belongs to a different region"));
        }
        let index = handle.raw.object as usize;
        let slot = self
            .slots
            .get(index)
            .ok_or_else(|| memory_error("object handle does not exist"))?;
        if slot.retired || slot.value.is_none() || slot.generation != handle.raw.generation {
            return Err(memory_error("stale or freed handle"));
        }
        Ok(index)
    }

    pub fn len(&self, handle: TypedHandle<T>) -> Result<usize, JudeccaError> {
        let index = self.validate(handle)?;
        Ok(self.slots[index].value.as_ref().map_or(0, Vec::len))
    }

    pub fn get(&self, handle: TypedHandle<T>, index: usize) -> Result<&T, JudeccaError> {
        let slot_index = self.validate(handle)?;
        self.slots[slot_index]
            .value
            .as_ref()
            .and_then(|values| values.get(index))
            .ok_or_else(|| memory_error("handle index out of bounds"))
    }

    pub fn get_mut(
        &mut self,
        handle: TypedHandle<T>,
        index: usize,
    ) -> Result<&mut T, JudeccaError> {
        let slot_index = self.validate(handle)?;
        self.slots[slot_index]
            .value
            .as_mut()
            .and_then(|values| values.get_mut(index))
            .ok_or_else(|| memory_error("handle index out of bounds"))
    }

    pub fn as_slice(&self, handle: TypedHandle<T>) -> Result<&[T], JudeccaError> {
        let slot_index = self.validate(handle)?;
        self.slots[slot_index]
            .value
            .as_deref()
            .ok_or_else(|| memory_error("stale or freed handle"))
    }

    pub fn as_mut_slice(&mut self, handle: TypedHandle<T>) -> Result<&mut [T], JudeccaError> {
        let slot_index = self.validate(handle)?;
        self.slots[slot_index]
            .value
            .as_deref_mut()
            .ok_or_else(|| memory_error("stale or freed handle"))
    }

    pub fn free(&mut self, handle: TypedHandle<T>) -> Result<(), JudeccaError> {
        let index = self.validate(handle)?;
        let slot = &mut self.slots[index];
        let values = slot
            .value
            .take()
            .ok_or_else(|| memory_error("handle has already been freed"))?;
        self.active_objects -= 1;
        self.active_elements -= values.len();
        if slot.generation == u32::MAX {
            slot.retired = true;
        } else {
            slot.generation += 1;
        }
        Ok(())
    }
}

impl RegionStore<u8> {
    pub fn slot_count(&self) -> usize {
        self.slots.len()
    }

    pub fn raw_slot_parts_mut(&mut self, index: usize) -> Option<(*mut u8, usize, u32)> {
        let slot = self.slots.get_mut(index)?;
        if slot.retired {
            return None;
        }
        let values = slot.value.as_mut()?;
        Some((values.as_mut_ptr(), values.len(), slot.generation))
    }

    pub fn reset_from_snapshot(&mut self, snapshot: &RegionSnapshot) -> Result<(), JudeccaError> {
        if snapshot.slots.is_empty() {
            self.region = snapshot.region;
            if !self.slots.is_empty() {
                self.slots.clear();
            }
            self.active_objects = 0;
            self.active_elements = 0;
            return Ok(());
        }
        if snapshot.slots.len() > self.max_objects || snapshot.slots.len() >= u32::MAX as usize {
            return Err(resource_error("restored region object count exceeds limit"));
        }
        let mut active_objects = 0usize;
        let mut active_elements = 0usize;
        for slot in &snapshot.slots {
            if slot.generation == 0 {
                return Err(format_error("cannot restore slot with generation 0"));
            }
            if slot.retired && slot.value.is_some() {
                return Err(format_error("retired slot contains payload"));
            }
            if let Some(value) = &slot.value {
                if value.len() > MAX_ELEMENTS_PER_OBJECT {
                    return Err(resource_error("restored payload element count exceeds limit"));
                }
                active_elements = active_elements
                    .checked_add(value.len())
                    .ok_or_else(|| resource_error("restored region element accounting overflow"))?;
                if active_elements > self.max_elements {
                    return Err(resource_error("restored region element limit exceeded"));
                }
                if !slot.retired {
                    active_objects += 1;
                }
            }
        }
        self.region = snapshot.region;
        self.slots.clear();
        self.slots.reserve(snapshot.slots.len());
        for slot in &snapshot.slots {
            self.slots.push(Slot {
                generation: slot.generation,
                value: slot.value.clone(),
                retired: slot.retired,
            });
        }
        self.active_objects = active_objects;
        self.active_elements = active_elements;
        Ok(())
    }

    pub fn snapshot(&self) -> RegionSnapshot {
        RegionSnapshot {
            region: self.region,
            slots: self
                .slots
                .iter()
                .map(|slot| RegionSlotSnapshot {
                    generation: slot.generation,
                    value: slot.value.clone(),
                    retired: slot.retired,
                })
                .collect(),
        }
    }

    pub fn from_snapshot(
        snapshot: RegionSnapshot,
        max_objects: usize,
        max_elements: usize,
    ) -> Result<Self, JudeccaError> {
        if snapshot.slots.len() > max_objects || snapshot.slots.len() >= u32::MAX as usize {
            return Err(resource_error("restored region object count exceeds limit"));
        }

        let mut store = Self::with_limits(snapshot.region, max_objects, max_elements);
        let mut active_objects = 0usize;
        let mut active_elements = 0usize;
        let mut slots = Vec::with_capacity(snapshot.slots.len());
        for slot in snapshot.slots {
            if slot.generation == 0 {
                return Err(format_error("cannot restore slot with generation 0"));
            }
            if slot.retired && slot.value.is_some() {
                return Err(format_error("retired slot contains payload"));
            }
            if let Some(value) = &slot.value {
                if value.len() > MAX_ELEMENTS_PER_OBJECT {
                    return Err(resource_error("restored payload element count exceeds limit"));
                }
                active_elements = active_elements
                    .checked_add(value.len())
                    .ok_or_else(|| resource_error("restored region element accounting overflow"))?;
                if active_elements > max_elements {
                    return Err(resource_error("restored region element limit exceeded"));
                }
                if !slot.retired {
                    active_objects += 1;
                }
            }
            slots.push(Slot {
                generation: slot.generation,
                value: slot.value,
                retired: slot.retired,
            });
        }
        store.slots = slots;
        store.active_objects = active_objects;
        store.active_elements = active_elements;
        Ok(store)
    }
}

pub fn serialize_snapshot(snapshot: &RegionSnapshot) -> Result<Vec<u8>, JudeccaError> {
    if snapshot.slots.len() >= u32::MAX as usize {
        return Err(resource_error("too many region slots to serialize"));
    }
    let mut bytes = Vec::new();
    bytes.extend_from_slice(b"JMEM");
    bytes.push(1);
    bytes.extend_from_slice(&snapshot.region.0.to_le_bytes());
    bytes.extend_from_slice(&(snapshot.slots.len() as u32).to_le_bytes());
    let mut total = 0usize;
    for slot in &snapshot.slots {
        if slot.generation == 0 || (slot.retired && slot.value.is_some()) {
            return Err(format_error("invalid region snapshot slot"));
        }
        bytes.extend_from_slice(&slot.generation.to_le_bytes());
        let flags = u8::from(slot.retired) | (u8::from(slot.value.is_some()) << 1);
        bytes.push(flags);
        if let Some(value) = &slot.value {
            if value.len() > u32::MAX as usize || value.len() > MAX_ELEMENTS_PER_OBJECT {
                return Err(resource_error("serialized payload size exceeds limit"));
            }
            total = total
                .checked_add(value.len())
                .ok_or_else(|| resource_error("serialized region element accounting overflow"))?;
            bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
            bytes.extend_from_slice(value);
        }
    }
    if total > DEFAULT_MAX_ELEMENTS {
        return Err(resource_error("serialized region element limit exceeded"));
    }
    Ok(bytes)
}

pub fn deserialize_snapshot(bytes: &[u8]) -> Result<RegionSnapshot, JudeccaError> {
    if bytes.len() > 64 << 20 {
        return Err(resource_error("memory snapshot is too large"));
    }
    let mut reader = SnapshotReader { bytes, pos: 0 };
    if reader.take(4)? != b"JMEM" || reader.u8()? != 1 {
        return Err(format_error("invalid memory snapshot magic/version"));
    }
    let region = RegionId(reader.u32()?);
    let slot_count = reader.u32()? as usize;
    if slot_count > DEFAULT_MAX_OBJECTS || slot_count >= u32::MAX as usize {
        return Err(resource_error(
            "memory snapshot slot count exceeds limit",
        ));
    }
    let mut slots = Vec::with_capacity(slot_count);
    let mut total = 0usize;
    for _ in 0..slot_count {
        let generation = reader.u32()?;
        let flags = reader.u8()?;
        if flags & !0b11 != 0 {
            return Err(format_error("corrupted memory snapshot slot flags"));
        }
        let retired = flags & 1 != 0;
        let has_value = flags & 2 != 0;
        let value = if has_value {
            let length = reader.u32()? as usize;
            if length > MAX_ELEMENTS_PER_OBJECT {
                return Err(resource_error(
                    "memory snapshot payload exceeds limit",
                ));
            }
            total = total
                .checked_add(length)
                .ok_or_else(|| resource_error("memory snapshot element accounting overflow"))?;
            if total > 64 << 20 {
                return Err(resource_error(
                    "memory snapshot total payload exceeds limit",
                ));
            }
            Some(reader.take(length)?.to_vec())
        } else {
            None
        };
        if generation == 0 || (retired && value.is_some()) {
            return Err(format_error(
                "corrupted memory snapshot slot lifetime metadata",
            ));
        }
        slots.push(RegionSlotSnapshot {
            generation,
            value,
            retired,
        });
    }
    if reader.pos != bytes.len() {
        return Err(format_error(
            "trailing unknown data after memory snapshot",
        ));
    }
    Ok(RegionSnapshot { region, slots })
}

struct SnapshotReader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> SnapshotReader<'a> {
    fn take(&mut self, count: usize) -> Result<&'a [u8], JudeccaError> {
        let end = self
            .pos
            .checked_add(count)
            .filter(|end| *end <= self.bytes.len())
            .ok_or_else(|| format_error("truncated memory snapshot"))?;
        let start = self.pos;
        self.pos = end;
        Ok(&self.bytes[start..end])
    }

    fn u8(&mut self) -> Result<u8, JudeccaError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, JudeccaError> {
        let mut value = [0u8; 4];
        value.copy_from_slice(self.take(4)?);
        Ok(u32::from_le_bytes(value))
    }
}

fn memory_error(message: impl Into<String>) -> JudeccaError {
    JudeccaError::new("E3101", message, None)
}

fn resource_error(message: impl Into<String>) -> JudeccaError {
    JudeccaError::new("E6001", message, None)
}

fn format_error(message: impl Into<String>) -> JudeccaError {
    JudeccaError::new("E5001", message, None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_handle_reads_writes_and_bounds() {
        let mut store = RegionStore::new(RegionId(7));
        let handle = store.alloc(vec![10u8, 20, 30]).unwrap();
        assert_eq!(store.len(handle).unwrap(), 3);
        assert_eq!(*store.get(handle, 1).unwrap(), 20);
        *store.get_mut(handle, 1).unwrap() = 99;
        assert_eq!(store.as_slice(handle).unwrap(), &[10, 99, 30]);
        assert_eq!(store.active_objects(), 1);
        assert_eq!(store.active_elements(), 3);
        assert_eq!(store.get(handle, 3).unwrap_err().code, "E3101");
    }

    #[test]
    fn stale_handles_cannot_be_reused_after_free() {
        let mut store = RegionStore::with_object_limit(RegionId(2), 2);
        let old = store.alloc(vec![1u8]).unwrap();
        let old_raw = old.raw();
        store.free(old).unwrap();
        assert_eq!(store.get(old, 0).unwrap_err().code, "E3101");
        let fresh = store.alloc(vec![2u8]).unwrap();
        assert_eq!(fresh.raw().region, old_raw.region);
        assert_eq!(fresh.raw().object, old_raw.object);
        assert_ne!(fresh.raw().generation, old_raw.generation);
        assert_eq!(store.get(old, 0).unwrap_err().code, "E3101");
        assert_eq!(*store.get(fresh, 0).unwrap(), 2);
    }

    #[test]
    fn region_mismatch_and_generation_overflow_are_rejected() {
        let mut first = RegionStore::new(RegionId(1));
        let handle = first.alloc(vec![7u8]).unwrap();
        let second = RegionStore::new(RegionId(2));
        assert_eq!(second.get(handle, 0).unwrap_err().code, "E3101");

        first.slots[0].generation = u32::MAX;
        let max_handle = TypedHandle::<u8>::from_raw(LogicalHandle::new(RegionId(1), u32::MAX, 0));
        first.free(max_handle).unwrap();
        assert!(first.slots[0].retired);
        let replacement = first.alloc(vec![8u8]).unwrap();
        assert_ne!(replacement.raw().object, 0);
    }

    #[test]
    fn configured_element_budget_is_enforced_without_partial_allocation() {
        let mut store = RegionStore::with_limits(RegionId(3), 2, 2);
        let handle = store.alloc(vec![1u8, 2]).unwrap();
        let error = store.alloc(vec![3u8]).unwrap_err();
        assert_eq!(error.code, "E6001");
        assert_eq!(store.active_objects(), 1);
        assert_eq!(store.active_elements(), 2);
        store.free(handle).unwrap();
        assert_eq!(store.active_objects(), 0);
        assert_eq!(store.active_elements(), 0);
    }

    #[test]
    fn snapshot_round_trip_preserves_live_and_stale_slot_identity() {
        let mut store = RegionStore::with_limits(RegionId(4), 4, 16);
        let stale = store.alloc(vec![9u8]).unwrap();
        store.free(stale).unwrap();
        let live = store.alloc(vec![1u8, 2, 3]).unwrap();
        let snapshot = store.snapshot();
        let bytes = serialize_snapshot(&snapshot).unwrap();
        let decoded = deserialize_snapshot(&bytes).unwrap();
        let restored = RegionStore::from_snapshot(decoded, 4, 16).unwrap();
        assert_eq!(restored.active_objects(), 1);
        assert_eq!(restored.active_elements(), 3);
        assert_eq!(restored.as_slice(live).unwrap(), &[1, 2, 3]);
        assert_eq!(restored.get(stale, 0).unwrap_err().code, "E3101");
    }

    #[test]
    fn malformed_snapshot_is_rejected_before_store_creation() {
        let mut bytes = serialize_snapshot(&RegionSnapshot {
            region: RegionId(0),
            slots: vec![RegionSlotSnapshot {
                generation: 1,
                value: Some(vec![7]),
                retired: false,
            }],
        })
        .unwrap();
        bytes[9] = 0;
        assert_eq!(deserialize_snapshot(&bytes).unwrap_err().code, "E5001");
    }
}
