//! Runtime ABI used by the in-process native memory path.
//!
//! Native code never receives Rust references or raw object pointers as logical
//! values. Handles are packed as `(generation << 32) | object`; the language's
//! current runtime has one logical region (region 0), so the region component is
//! implicit in this ABI. Every operation validates the generation and bounds
//! through the same `RegionStore<u8>` rules used by the VM.

use crate::{
    memory::{
        LogicalHandle, RegionId, RegionSnapshot, RegionStore, TypedHandle, DEFAULT_MAX_OBJECTS,
    },
    JudeccaError, MAX_LOGICAL_HEAP, MAX_OUTPUT,
};

/// Sentinel returned by a native memory helper when the operation traps.
pub const NATIVE_MEMORY_ERROR: u64 = u64::MAX;
/// Native memory errors map to the language's typed handle/bounds error class.
pub const NATIVE_MEMORY_ERROR_CODE: u64 = 0x3101;
/// Native fixed-width conversion errors map to the language's arithmetic error class.
pub const NATIVE_ARITHMETIC_ERROR_CODE: u64 = 0x3001;
/// Native allocation/size errors map to the language's resource error class.
pub const NATIVE_RESOURCE_ERROR_CODE: u64 = 0x6001;
/// Native poll exhaustion is kept distinct internally and maps to E6001.
pub const NATIVE_POLL_ERROR_CODE: u64 = 0x6002;

/// Fixed 32-byte fast-path slot descriptor shared with native x86-64 inline
/// memory accesses (`[r12 + 0]` = pointer, `[r12 + 8]` = slot count,
/// `[r12 + 16]` = `last_error`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NativeFastSlot {
    pub data: *mut u8,
    pub len: u64,
    pub live_gen: u32,
    pub _flags: u32,
    pub _pad: u64,
}

impl Default for NativeFastSlot {
    fn default() -> Self {
        Self {
            data: std::ptr::null_mut(),
            len: 0,
            live_gen: 0,
            _flags: 0,
            _pad: 0,
        }
    }
}

/// Context passed in R12 by the native in-process ABI.
///
/// The first three `u64`-sized fields form a stable `#[repr(C)]` fast-path
/// header identical to `runtime/selfhost_driver.c`:
/// - `+0`: `fast_slots_ptr` (`*mut NativeFastSlot`, stride 32 bytes)
/// - `+8`: `fast_slots_len` (`u64`)
/// - `+16`: `last_error` (`u64`)
///
/// Native inline loads/stores still validate non-null context, non-zero
/// generation, slot index bounds, matching live generation, and element bounds.
#[repr(C)]
pub struct NativeMemoryContext {
    fast_slots_ptr: *mut NativeFastSlot,
    fast_slots_len: u64,
    last_error: u64,
    fast_slots: Vec<NativeFastSlot>,
    store: RegionStore<u8>,
    output: Vec<u8>,
    poll_remaining: Option<u64>,
}

const _: () = {
    assert!(std::mem::size_of::<NativeFastSlot>() == 32);
    assert!(std::mem::offset_of!(NativeFastSlot, data) == 0);
    assert!(std::mem::offset_of!(NativeFastSlot, len) == 8);
    assert!(std::mem::offset_of!(NativeFastSlot, live_gen) == 16);
    assert!(std::mem::offset_of!(NativeMemoryContext, fast_slots_ptr) == 0);
    assert!(std::mem::offset_of!(NativeMemoryContext, fast_slots_len) == 8);
    assert!(std::mem::offset_of!(NativeMemoryContext, last_error) == 16);
};

impl NativeMemoryContext {
    pub fn new() -> Self {
        Self {
            fast_slots_ptr: std::ptr::null_mut(),
            fast_slots_len: 0,
            last_error: 0,
            fast_slots: Vec::new(),
            store: RegionStore::with_limits(RegionId(0), DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP),
            output: Vec::new(),
            poll_remaining: None,
        }
    }

    pub fn from_snapshot(snapshot: RegionSnapshot) -> Result<Self, JudeccaError> {
        Self::from_snapshot_with_poll(snapshot, None)
    }

    pub fn from_snapshot_with_poll(
        snapshot: RegionSnapshot,
        poll_limit: Option<u64>,
    ) -> Result<Self, JudeccaError> {
        let mut ctx = Self {
            fast_slots_ptr: std::ptr::null_mut(),
            fast_slots_len: 0,
            last_error: 0,
            fast_slots: Vec::new(),
            store: RegionStore::from_snapshot(snapshot, DEFAULT_MAX_OBJECTS, MAX_LOGICAL_HEAP)?,
            output: Vec::new(),
            poll_remaining: poll_limit,
        };
        ctx.sync_all_fast_slots();
        Ok(ctx)
    }

    fn sync_all_fast_slots(&mut self) {
        let count = self.store.slot_count();
        self.fast_slots.clear();
        if count == 0 {
            self.fast_slots_ptr = std::ptr::null_mut();
            self.fast_slots_len = 0;
            return;
        }
        self.fast_slots.reserve(count);
        for idx in 0..count {
            let entry = match self.store.raw_slot_parts_mut(idx) {
                Some((data, len, live_gen)) => NativeFastSlot {
                    data,
                    len: len as u64,
                    live_gen,
                    _flags: 0,
                    _pad: 0,
                },
                None => NativeFastSlot::default(),
            };
            self.fast_slots.push(entry);
        }
        self.fast_slots_ptr = self.fast_slots.as_mut_ptr();
        self.fast_slots_len = self.fast_slots.len() as u64;
    }

    fn sync_fast_slot(&mut self, obj_idx: usize) {
        let entry = match self.store.raw_slot_parts_mut(obj_idx) {
            Some((data, len, live_gen)) => NativeFastSlot {
                data,
                len: len as u64,
                live_gen,
                _flags: 0,
                _pad: 0,
            },
            None => NativeFastSlot::default(),
        };
        if obj_idx >= self.fast_slots.len() {
            self.fast_slots
                .resize(obj_idx + 1, NativeFastSlot::default());
        }
        self.fast_slots[obj_idx] = entry;
        self.fast_slots_ptr = self.fast_slots.as_mut_ptr();
        self.fast_slots_len = self.fast_slots.len() as u64;
    }

    fn alloc_payload(&mut self, payload: Vec<u8>) -> u64 {
        match self.store.alloc(payload) {
            Ok(handle) => {
                let raw = handle.raw();
                self.sync_fast_slot(raw.object as usize);
                encode_handle(raw).unwrap_or_else(|| self.fail())
            }
            Err(error) => self.fail_result(&error),
        }
    }

    fn free_handle(&mut self, handle: TypedHandle<u8>) -> u64 {
        let obj_idx = handle.raw().object as usize;
        match self.store.free(handle) {
            Ok(()) => {
                if let Some(slot) = self.fast_slots.get_mut(obj_idx) {
                    *slot = NativeFastSlot::default();
                }
                0
            }
            Err(_) => self.fail(),
        }
    }

    pub fn reset_from_snapshot_with_poll(
        &mut self,
        snapshot: &RegionSnapshot,
        poll_limit: Option<u64>,
    ) -> Result<(), JudeccaError> {
        self.last_error = 0;
        self.poll_remaining = poll_limit;
        if !self.output.is_empty() {
            self.output.clear();
        }
        if snapshot.slots.is_empty() {
            if self.store.slot_count() != 0 {
                self.store.reset_from_snapshot(snapshot)?;
            }
            if !self.fast_slots.is_empty() {
                self.fast_slots.clear();
            }
            self.fast_slots_len = 0;
            return Ok(());
        }
        self.store.reset_from_snapshot(snapshot)?;
        self.sync_all_fast_slots();
        Ok(())
    }

    pub fn snapshot(&self) -> RegionSnapshot {
        if self.store.slot_count() == 0 {
            RegionSnapshot::empty(self.store.region())
        } else {
            self.store.snapshot()
        }
    }

    pub fn slot_count(&self) -> usize {
        self.store.slot_count()
    }

    pub fn live_slot_count(&self) -> usize {
        self.store.active_objects()
    }

    pub fn output_slice(&self) -> &[u8] {
        &self.output
    }

    pub fn last_error(&self) -> u64 {
        self.last_error
    }

    pub fn output_snapshot(&self) -> Vec<u8> {
        if self.output.is_empty() {
            Vec::new()
        } else {
            self.output.clone()
        }
    }

    pub fn clear_error(&mut self) {
        self.last_error = 0;
    }

    fn fail_with(&mut self, code: u64) -> u64 {
        self.last_error = code;
        NATIVE_MEMORY_ERROR
    }

    fn fail(&mut self) -> u64 {
        self.fail_with(NATIVE_MEMORY_ERROR_CODE)
    }

    fn fail_resource(&mut self) -> u64 {
        self.fail_with(NATIVE_RESOURCE_ERROR_CODE)
    }

    fn fail_result(&mut self, error: &JudeccaError) -> u64 {
        if error.code == "E6001" {
            self.fail_resource()
        } else {
            self.fail()
        }
    }

    fn handle(&mut self, raw: u64) -> Option<TypedHandle<u8>> {
        let handle = decode_handle(raw)?;
        Some(TypedHandle::from_raw(handle))
    }
}

impl Default for NativeMemoryContext {
    fn default() -> Self {
        Self::new()
    }
}

/// Pack the current one-region logical handle into the native word ABI.
pub fn encode_handle(handle: LogicalHandle) -> Option<u64> {
    if handle.region != RegionId(0) || handle.generation == 0 {
        return None;
    }
    Some((u64::from(handle.generation) << 32) | u64::from(handle.object))
}

/// Decode a native handle and restore the implicit region 0 component.
pub fn decode_handle(raw: u64) -> Option<LogicalHandle> {
    if raw == NATIVE_MEMORY_ERROR {
        return None;
    }
    let generation = (raw >> 32) as u32;
    if generation == 0 {
        return None;
    }
    Some(LogicalHandle::new(RegionId(0), generation, raw as u32))
}

unsafe fn context<'a>(raw: *mut NativeMemoryContext) -> Option<&'a mut NativeMemoryContext> {
    raw.as_mut()
}

fn checked_length(length: u64) -> Option<usize> {
    usize::try_from(length)
        .ok()
        .filter(|length| *length <= MAX_LOGICAL_HEAP)
}

fn checked_index(index: u64) -> Option<usize> {
    usize::try_from(index).ok()
}

#[no_mangle]
pub extern "C" fn judecca_native_bytes_new(raw: *mut NativeMemoryContext, length: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(length) = checked_length(length) else {
        return context.fail_resource();
    };
    context.alloc_payload(vec![0; length])
}

#[no_mangle]
pub extern "C" fn judecca_native_output(raw: *mut NativeMemoryContext, value: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    if context.output.len() >= MAX_OUTPUT {
        return context.fail_resource();
    }
    let Ok(value) = u8::try_from(value) else {
        return context.fail();
    };
    context.output.push(value);
    0
}

#[no_mangle]
pub extern "C" fn judecca_native_poll(raw: *mut NativeMemoryContext) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(remaining) = context.poll_remaining.as_mut() else {
        return 0;
    };
    if *remaining == 0 {
        return context.fail_with(NATIVE_POLL_ERROR_CODE);
    }
    *remaining -= 1;
    0
}

#[no_mangle]
pub extern "C" fn judecca_native_last_error(raw: *mut NativeMemoryContext) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR_CODE;
    };
    context.last_error
}

#[no_mangle]
pub extern "C" fn judecca_native_bytes_len(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(handle) = context.handle(handle) else {
        return context.fail();
    };
    match context.store.len(handle) {
        Ok(length) => length as u64,
        Err(_) => context.fail(),
    }
}

#[no_mangle]
pub extern "C" fn judecca_native_bytes_len_u16(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(handle) = context.handle(handle) else {
        return context.fail();
    };
    match context.store.len(handle) {
        Ok(length) => match u16::try_from(length) {
            Ok(length) => u64::from(length),
            Err(_) => context.fail_resource(),
        },
        Err(_) => context.fail(),
    }
}

#[no_mangle]
pub extern "C" fn judecca_native_bytes_get(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(handle) = context.handle(handle) else {
        return context.fail();
    };
    let Some(index) = checked_index(index) else {
        return context.fail();
    };
    match context.store.get(handle, index) {
        Ok(value) => u64::from(*value),
        Err(_) => context.fail(),
    }
}

#[no_mangle]
pub extern "C" fn judecca_native_bytes_set(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
    value: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(handle) = context.handle(handle) else {
        return context.fail();
    };
    let Some(index) = checked_index(index) else {
        return context.fail();
    };
    let Ok(value) = u8::try_from(value) else {
        return context.fail();
    };
    match context.store.get_mut(handle, index) {
        Ok(slot) => {
            *slot = value;
            0
        }
        Err(_) => context.fail(),
    }
}

#[no_mangle]
pub extern "C" fn judecca_native_bytes_free(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(handle) = context.handle(handle) else {
        return context.fail();
    };
    context.free_handle(handle)
}

#[no_mangle]
pub extern "C" fn judecca_native_utf8_valid(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let Some(handle) = context.handle(handle) else {
        return context.fail();
    };
    match context.store.as_slice(handle) {
        Ok(payload) => u64::from(std::str::from_utf8(payload).is_ok()),
        Err(_) => context.fail(),
    }
}

#[no_mangle]
pub extern "C" fn judecca_native_utf8_from_bytes(
    raw: *mut NativeMemoryContext,
    handle: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let payload = {
        let Some(handle) = context.handle(handle) else {
            return context.fail();
        };
        let Ok(payload) = context.store.as_slice(handle) else {
            return context.fail();
        };
        if std::str::from_utf8(payload).is_err() {
            return context.fail_with(NATIVE_ARITHMETIC_ERROR_CODE);
        }
        payload.to_vec()
    };
    context.alloc_payload(payload)
}

#[no_mangle]
pub extern "C" fn judecca_native_utf8_len(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let count = {
        let Some(handle) = context.handle(handle) else {
            return context.fail();
        };
        let Ok(payload) = context.store.as_slice(handle) else {
            return context.fail();
        };
        let Ok(text) = std::str::from_utf8(payload) else {
            return context.fail_with(NATIVE_ARITHMETIC_ERROR_CODE);
        };
        text.chars().count()
    };
    match u64::try_from(count) {
        Ok(count) if count <= u64::from(u8::MAX) => count,
        _ => context.fail_resource(),
    }
}

#[no_mangle]
pub extern "C" fn judecca_native_utf8_byte_len(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let length = {
        let Some(handle) = context.handle(handle) else {
            return context.fail();
        };
        let Ok(payload) = context.store.as_slice(handle) else {
            return context.fail();
        };
        if std::str::from_utf8(payload).is_err() {
            return context.fail_with(NATIVE_ARITHMETIC_ERROR_CODE);
        }
        payload.len()
    };
    match u64::try_from(length) {
        Ok(length) if length <= u64::from(u8::MAX) => length,
        _ => context.fail_resource(),
    }
}

#[no_mangle]
pub extern "C" fn judecca_native_utf8_to_bytes(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    let payload = {
        let Some(handle) = context.handle(handle) else {
            return context.fail();
        };
        let Ok(payload) = context.store.as_slice(handle) else {
            return context.fail();
        };
        if std::str::from_utf8(payload).is_err() {
            return context.fail_with(NATIVE_ARITHMETIC_ERROR_CODE);
        }
        payload.to_vec()
    };
    context.alloc_payload(payload)
}

#[no_mangle]
pub extern "C" fn judecca_native_utf8_free(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    judecca_native_bytes_free(raw, handle)
}

fn native_fixed_from_bytes(context: &mut NativeMemoryContext, raw: u64, width: usize) -> u64 {
    let Some(handle) = context.handle(raw) else {
        return context.fail();
    };
    let Ok(length) = context.store.len(handle) else {
        return context.fail();
    };
    if length != width {
        return context.fail_with(NATIVE_ARITHMETIC_ERROR_CODE);
    }
    let mut value = 0u64;
    for offset in 0..width {
        let byte = match context.store.get(handle, offset) {
            Ok(byte) => *byte,
            Err(_) => return context.fail(),
        };
        value |= u64::from(byte) << (offset * 8);
    }
    value
}

fn native_fixed_to_bytes(context: &mut NativeMemoryContext, value: u64, width: usize) -> u64 {
    let max_value = if width == 8 {
        u64::MAX
    } else {
        (1u64 << (width * 8)) - 1
    };
    if value > max_value {
        return context.fail_with(NATIVE_ARITHMETIC_ERROR_CODE);
    }
    let mut bytes = Vec::with_capacity(width);
    for offset in 0..width {
        bytes.push(((value >> (offset * 8)) & 0xff) as u8);
    }
    context.alloc_payload(bytes)
}

#[no_mangle]
pub extern "C" fn judecca_native_u16_from_bytes(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_fixed_from_bytes(context, handle, 2)
}

#[no_mangle]
pub extern "C" fn judecca_native_u16_to_bytes(raw: *mut NativeMemoryContext, value: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_fixed_to_bytes(context, value, 2)
}

#[no_mangle]
pub extern "C" fn judecca_native_u32_from_bytes(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_fixed_from_bytes(context, handle, 4)
}

#[no_mangle]
pub extern "C" fn judecca_native_u32_to_bytes(raw: *mut NativeMemoryContext, value: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_fixed_to_bytes(context, value, 4)
}

#[no_mangle]
pub extern "C" fn judecca_native_u64_from_bytes(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_fixed_from_bytes(context, handle, 8)
}

#[no_mangle]
pub extern "C" fn judecca_native_u64_to_bytes(raw: *mut NativeMemoryContext, value: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_fixed_to_bytes(context, value, 8)
}

fn checked_typed_array_bytes(length: u64, width: usize) -> Option<usize> {
    let length = usize::try_from(length).ok()?;
    let byte_len = length.checked_mul(width)?;
    (byte_len <= MAX_LOGICAL_HEAP).then_some(byte_len)
}

fn native_typed_array_new(context: &mut NativeMemoryContext, length: u64, width: usize) -> u64 {
    let Some(byte_len) = checked_typed_array_bytes(length, width) else {
        return context.fail_resource();
    };
    context.alloc_payload(vec![0; byte_len])
}

fn native_typed_array_len(context: &mut NativeMemoryContext, raw: u64, width: usize) -> u64 {
    let Some(handle) = context.handle(raw) else {
        return context.fail();
    };
    let Ok(byte_len) = context.store.len(handle) else {
        return context.fail();
    };
    if byte_len % width != 0 {
        return context.fail();
    }
    match u64::try_from(byte_len / width) {
        Ok(length) => length,
        Err(_) => context.fail_resource(),
    }
}

fn native_typed_array_get(
    context: &mut NativeMemoryContext,
    raw: u64,
    index: u64,
    width: usize,
) -> u64 {
    let Some(handle) = context.handle(raw) else {
        return context.fail();
    };
    let Some(index) = checked_index(index) else {
        return context.fail();
    };
    let Some(start) = index.checked_mul(width) else {
        return context.fail();
    };
    let Some(end) = start.checked_add(width) else {
        return context.fail();
    };
    let Ok(byte_len) = context.store.len(handle) else {
        return context.fail();
    };
    if end > byte_len {
        return context.fail();
    }
    let mut value = 0u64;
    for offset in 0..width {
        let byte = match context.store.get(handle, start + offset) {
            Ok(byte) => *byte,
            Err(_) => return context.fail(),
        };
        value |= u64::from(byte) << (offset * 8);
    }
    value
}

fn native_typed_array_set(
    context: &mut NativeMemoryContext,
    raw: u64,
    index: u64,
    value: u64,
    width: usize,
) -> u64 {
    let max_value = if width == 8 {
        u64::MAX
    } else {
        (1u64 << (width * 8)) - 1
    };
    if value > max_value {
        return context.fail();
    }
    let Some(handle) = context.handle(raw) else {
        return context.fail();
    };
    let Some(index) = checked_index(index) else {
        return context.fail();
    };
    let Some(start) = index.checked_mul(width) else {
        return context.fail();
    };
    let Some(end) = start.checked_add(width) else {
        return context.fail();
    };
    let Ok(byte_len) = context.store.len(handle) else {
        return context.fail();
    };
    if end > byte_len {
        return context.fail();
    }
    for offset in 0..width {
        let byte = ((value >> (offset * 8)) & 0xff) as u8;
        match context.store.get_mut(handle, start + offset) {
            Ok(slot) => *slot = byte,
            Err(_) => return context.fail(),
        }
    }
    0
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u16_new(raw: *mut NativeMemoryContext, length: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_new(context, length, 2)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u16_len(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_len(context, handle, 2)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u16_get(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_get(context, handle, index, 2)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u16_set(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
    value: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_set(context, handle, index, value, 2)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u16_free(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    judecca_native_bytes_free(raw, handle)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u32_new(raw: *mut NativeMemoryContext, length: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_new(context, length, 4)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u32_len(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_len(context, handle, 4)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u32_get(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_get(context, handle, index, 4)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u32_set(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
    value: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_set(context, handle, index, value, 4)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u32_free(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    judecca_native_bytes_free(raw, handle)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u64_new(raw: *mut NativeMemoryContext, length: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_new(context, length, 8)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u64_len(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_len(context, handle, 8)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u64_get(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_get(context, handle, index, 8)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u64_set(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
    value: u64,
) -> u64 {
    let Some(context) = (unsafe { context(raw) }) else {
        return NATIVE_MEMORY_ERROR;
    };
    native_typed_array_set(context, handle, index, value, 8)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_u64_free(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    judecca_native_bytes_free(raw, handle)
}

// The VM stores word arrays in the same byte region. The static type is still
// checked by the front-end; the native ABI therefore shares the byte helpers.
#[no_mangle]
pub extern "C" fn judecca_native_array_new(raw: *mut NativeMemoryContext, length: u64) -> u64 {
    judecca_native_bytes_new(raw, length)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_len(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    judecca_native_bytes_len(raw, handle)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_get(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
) -> u64 {
    judecca_native_bytes_get(raw, handle, index)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_set(
    raw: *mut NativeMemoryContext,
    handle: u64,
    index: u64,
    value: u64,
) -> u64 {
    judecca_native_bytes_set(raw, handle, index, value)
}

#[no_mangle]
pub extern "C" fn judecca_native_array_free(raw: *mut NativeMemoryContext, handle: u64) -> u64 {
    judecca_native_bytes_free(raw, handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_handle_round_trip_preserves_generation_and_object() {
        let handle = LogicalHandle::new(RegionId(0), 7, 11);
        let packed = encode_handle(handle).unwrap();
        assert_eq!(decode_handle(packed), Some(handle));
        assert_eq!(decode_handle(0), None);
        assert_eq!(decode_handle(NATIVE_MEMORY_ERROR), None);
        assert!(encode_handle(LogicalHandle::new(RegionId(1), 7, 11)).is_none());
    }

    #[test]
    fn native_allocation_limit_reports_resource_error() {
        let mut context = NativeMemoryContext::new();
        assert_eq!(
            judecca_native_bytes_new(&mut context, (MAX_LOGICAL_HEAP as u64) + 1),
            NATIVE_MEMORY_ERROR
        );
        assert_eq!(
            judecca_native_last_error(&mut context),
            NATIVE_RESOURCE_ERROR_CODE
        );
    }

    #[test]
    fn native_poll_is_deterministic_and_exhausts_without_changing_memory() {
        let mut context = NativeMemoryContext::from_snapshot_with_poll(
            RegionSnapshot::empty(RegionId(0)),
            Some(2),
        )
        .unwrap();
        assert_eq!(judecca_native_poll(&mut context), 0);
        assert_eq!(judecca_native_poll(&mut context), 0);
        assert_eq!(judecca_native_poll(&mut context), NATIVE_MEMORY_ERROR);
        assert_eq!(context.last_error(), NATIVE_POLL_ERROR_CODE);
        assert_eq!(context.snapshot().active_objects(), 0);
    }

    #[test]
    fn native_output_preserves_order_and_limit() {
        let mut context = NativeMemoryContext::new();
        assert_eq!(judecca_native_output(&mut context, 4), 0);
        assert_eq!(judecca_native_output(&mut context, 5), 0);
        assert_eq!(context.output_snapshot(), vec![4, 5]);
    }

    #[test]
    fn native_utf8_helpers_validate_copy_and_measure_payloads() {
        let mut context = NativeMemoryContext::new();
        let raw = judecca_native_bytes_new(&mut context, 3);
        assert_eq!(judecca_native_bytes_set(&mut context, raw, 0, 0xe3), 0);
        assert_eq!(judecca_native_bytes_set(&mut context, raw, 1, 0x81), 0);
        assert_eq!(judecca_native_bytes_set(&mut context, raw, 2, 0x82), 0);
        assert_eq!(judecca_native_utf8_valid(&mut context, raw), 1);
        let text = judecca_native_utf8_from_bytes(&mut context, raw);
        assert_eq!(judecca_native_utf8_len(&mut context, text), 1);
        assert_eq!(judecca_native_utf8_byte_len(&mut context, text), 3);
        let copy = judecca_native_utf8_to_bytes(&mut context, text);
        assert_eq!(judecca_native_bytes_get(&mut context, copy, 0), 0xe3);
        assert_eq!(judecca_native_bytes_get(&mut context, copy, 1), 0x81);
        assert_eq!(judecca_native_bytes_get(&mut context, copy, 2), 0x82);
        assert_eq!(judecca_native_bytes_free(&mut context, copy), 0);
        assert_eq!(judecca_native_utf8_free(&mut context, text), 0);

        let invalid = judecca_native_bytes_new(&mut context, 1);
        assert_eq!(judecca_native_bytes_set(&mut context, invalid, 0, 0xff), 0);
        assert_eq!(judecca_native_utf8_valid(&mut context, invalid), 0);
        assert_eq!(
            judecca_native_utf8_from_bytes(&mut context, invalid),
            NATIVE_MEMORY_ERROR
        );
        assert_eq!(context.last_error(), NATIVE_ARITHMETIC_ERROR_CODE);
        assert_eq!(judecca_native_bytes_free(&mut context, raw), 0);
        assert_eq!(judecca_native_bytes_free(&mut context, invalid), 0);
    }

    #[test]
    fn native_wide_bytes_preserve_u16_length_and_index() {
        let mut context = NativeMemoryContext::new();
        let raw = judecca_native_bytes_new(&mut context, 300);
        assert_ne!(raw, NATIVE_MEMORY_ERROR);
        assert_eq!(judecca_native_bytes_len_u16(&mut context, raw), 300);
        assert_eq!(judecca_native_bytes_set(&mut context, raw, 299, 0xab), 0);
        assert_eq!(judecca_native_bytes_get(&mut context, raw, 299), 0xab);

        let too_large = judecca_native_bytes_new(&mut context, 65_536);
        assert_ne!(too_large, NATIVE_MEMORY_ERROR);
        assert_eq!(
            judecca_native_bytes_len_u16(&mut context, too_large),
            NATIVE_MEMORY_ERROR
        );
        assert_eq!(context.last_error(), NATIVE_RESOURCE_ERROR_CODE);
        assert_eq!(judecca_native_bytes_free(&mut context, raw), 0);
        assert_eq!(judecca_native_bytes_free(&mut context, too_large), 0);
    }

    #[test]
    fn native_fixed_width_bytes_preserve_exact_length_and_endianness() {
        let mut context = NativeMemoryContext::new();
        let raw16 = judecca_native_bytes_new(&mut context, 2);
        assert_eq!(judecca_native_bytes_set(&mut context, raw16, 0, 0x34), 0);
        assert_eq!(judecca_native_bytes_set(&mut context, raw16, 1, 0x12), 0);
        assert_eq!(judecca_native_u16_from_bytes(&mut context, raw16), 0x1234);
        let encoded = judecca_native_u16_to_bytes(&mut context, 0x1234);
        assert_eq!(judecca_native_bytes_get(&mut context, encoded, 0), 0x34);
        assert_eq!(judecca_native_bytes_get(&mut context, encoded, 1), 0x12);
        assert_eq!(judecca_native_bytes_free(&mut context, encoded), 0);

        let wrong = judecca_native_bytes_new(&mut context, 1);
        assert_eq!(
            judecca_native_u16_from_bytes(&mut context, wrong),
            NATIVE_MEMORY_ERROR
        );
        assert_eq!(context.last_error(), NATIVE_ARITHMETIC_ERROR_CODE);
        assert_eq!(judecca_native_bytes_free(&mut context, raw16), 0);
        assert_eq!(judecca_native_bytes_free(&mut context, wrong), 0);
    }

    #[test]
    fn native_typed_arrays_preserve_width_endianness_and_bounds() {
        let mut context = NativeMemoryContext::new();
        let u16s = judecca_native_array_u16_new(&mut context, 2);
        assert_ne!(u16s, NATIVE_MEMORY_ERROR);
        assert_eq!(judecca_native_array_u16_len(&mut context, u16s), 2);
        assert_eq!(
            judecca_native_array_u16_set(&mut context, u16s, 1, 0x1234),
            0
        );
        assert_eq!(judecca_native_array_u16_get(&mut context, u16s, 1), 0x1234);
        assert_eq!(
            judecca_native_array_u16_get(&mut context, u16s, 2),
            NATIVE_MEMORY_ERROR
        );
        assert_eq!(context.last_error(), NATIVE_MEMORY_ERROR_CODE);
        assert_eq!(
            judecca_native_array_u16_set(&mut context, u16s, 0, 0x1_0000),
            NATIVE_MEMORY_ERROR
        );
        assert_eq!(context.last_error(), NATIVE_MEMORY_ERROR_CODE);

        let u32s = judecca_native_array_u32_new(&mut context, 1);
        assert_eq!(
            judecca_native_array_u32_set(&mut context, u32s, 0, 0x1234_5678),
            0
        );
        assert_eq!(
            judecca_native_array_u32_get(&mut context, u32s, 0),
            0x1234_5678
        );
        let u64s = judecca_native_array_u64_new(&mut context, 1);
        assert_eq!(
            judecca_native_array_u64_set(&mut context, u64s, 0, 0x1122_3344_5566_7788),
            0
        );
        assert_eq!(
            judecca_native_array_u64_get(&mut context, u64s, 0),
            0x1122_3344_5566_7788
        );
        assert_eq!(judecca_native_array_u16_free(&mut context, u16s), 0);
        assert_eq!(judecca_native_array_u32_free(&mut context, u32s), 0);
        assert_eq!(judecca_native_array_u64_free(&mut context, u64s), 0);
    }

    #[test]
    fn native_helpers_preserve_bounds_and_stale_handle_rules() {
        let mut context = NativeMemoryContext::new();
        let raw = judecca_native_bytes_new(&mut context, 2);
        assert_ne!(raw, NATIVE_MEMORY_ERROR);
        assert_eq!(judecca_native_bytes_set(&mut context, raw, 1, 42), 0);
        assert_eq!(judecca_native_bytes_get(&mut context, raw, 1), 42);
        assert_eq!(
            judecca_native_bytes_get(&mut context, raw, 2),
            NATIVE_MEMORY_ERROR
        );
        assert_eq!(context.last_error(), NATIVE_MEMORY_ERROR_CODE);
        assert_eq!(judecca_native_bytes_free(&mut context, raw), 0);
        assert_eq!(
            judecca_native_bytes_len(&mut context, raw),
            NATIVE_MEMORY_ERROR
        );
    }
}
