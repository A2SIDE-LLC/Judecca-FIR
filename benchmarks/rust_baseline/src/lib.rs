//! Same-algorithm, same-safety-policy Rust baseline for JUDECCA B01-B12.
//!
//! Uses only Rust `std`. Mirrors JUDECCA's u8 wrapping arithmetic, checked
//! state/epoch transitions, snapshot single-commit semantics, generation-checked
//! region handles with bounds checks, and both `release-poll` (cooperative poll
//! checks) and `release-fuel` (instruction-level fuel metering) profiles.

use std::hint::black_box;

pub const DEFAULT_FUEL: u64 = 1_000_000;
pub const DEFAULT_POLL: u64 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    ReleasePoll,
    ReleaseFuel,
}

impl Profile {
    pub fn as_str(self) -> &'static str {
        match self {
            Profile::ReleasePoll => "release-poll",
            Profile::ReleaseFuel => "release-fuel",
        }
    }

    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "release-poll" => Ok(Profile::ReleasePoll),
            "release-fuel" => Ok(Profile::ReleaseFuel),
            _ => Err(format!("unknown profile: {s} (expected release-poll or release-fuel)")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaselineError {
    pub code: &'static str,
    pub message: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Handle {
    pub index: u32,
    pub generation: u32,
}

#[derive(Debug, Clone)]
enum SlotKind {
    Bytes(Vec<u8>),
    Array(Vec<u8>),
    Utf8(String),
}

#[derive(Debug, Clone)]
struct RegionSlot {
    generation: u32,
    value: Option<SlotKind>,
}

#[derive(Debug, Clone, Default)]
pub struct Region {
    slots: Vec<RegionSlot>,
    pub allocation_count: u64,
    pub free_count: u64,
}

impl Region {
    pub fn live_slots(&self) -> usize {
        self.slots.iter().filter(|s| s.value.is_some()).count()
    }

    fn alloc(&mut self, value: SlotKind) -> Handle {
        self.allocation_count += 1;
        for (idx, slot) in self.slots.iter_mut().enumerate() {
            if slot.value.is_none() {
                slot.value = Some(value);
                return Handle {
                    index: idx as u32,
                    generation: slot.generation,
                };
            }
        }
        let idx = self.slots.len() as u32;
        self.slots.push(RegionSlot {
            generation: 1,
            value: Some(value),
        });
        Handle {
            index: idx,
            generation: 1,
        }
    }

    fn resolve(&self, h: Handle) -> Result<&SlotKind, BaselineError> {
        let slot = self.slots.get(h.index as usize).ok_or(BaselineError {
            code: "E3101",
            message: "invalid handle index",
        })?;
        if slot.generation != h.generation {
            return Err(BaselineError {
                code: "E3101",
                message: "stale handle generation",
            });
        }
        slot.value.as_ref().ok_or(BaselineError {
            code: "E3101",
            message: "freed handle",
        })
    }

    fn resolve_mut(&mut self, h: Handle) -> Result<&mut SlotKind, BaselineError> {
        let slot = self.slots.get_mut(h.index as usize).ok_or(BaselineError {
            code: "E3101",
            message: "invalid handle index",
        })?;
        if slot.generation != h.generation {
            return Err(BaselineError {
                code: "E3101",
                message: "stale handle generation",
            });
        }
        slot.value.as_mut().ok_or(BaselineError {
            code: "E3101",
            message: "freed handle",
        })
    }

    fn free_expected(&mut self, h: Handle, kind_tag: u8) -> Result<(), BaselineError> {
        let slot = self.slots.get_mut(h.index as usize).ok_or(BaselineError {
            code: "E3101",
            message: "invalid handle index",
        })?;
        if slot.generation != h.generation {
            return Err(BaselineError {
                code: "E3101",
                message: "stale handle generation",
            });
        }
        let matches = match slot.value.as_ref() {
            Some(SlotKind::Bytes(_)) => kind_tag == 0,
            Some(SlotKind::Array(_)) => kind_tag == 1,
            Some(SlotKind::Utf8(_)) => kind_tag == 2,
            None => false,
        };
        if !matches {
            return Err(BaselineError {
                code: "E3101",
                message: "handle kind mismatch or already freed",
            });
        }
        slot.value = None;
        slot.generation = slot.generation.wrapping_add(1);
        self.free_count += 1;
        Ok(())
    }

    pub fn array_new(&mut self, len: u8) -> Handle {
        self.alloc(SlotKind::Array(vec![0u8; len as usize]))
    }

    pub fn array_set(&mut self, h: Handle, idx: u8, val: u8) -> Result<(), BaselineError> {
        match self.resolve_mut(h)? {
            SlotKind::Array(v) => {
                let slot = v.get_mut(idx as usize).ok_or(BaselineError {
                    code: "E3101",
                    message: "array index out of bounds",
                })?;
                *slot = val;
                Ok(())
            }
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected array handle",
            }),
        }
    }

    pub fn array_get(&self, h: Handle, idx: u8) -> Result<u8, BaselineError> {
        match self.resolve(h)? {
            SlotKind::Array(v) => v.get(idx as usize).copied().ok_or(BaselineError {
                code: "E3101",
                message: "array index out of bounds",
            }),
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected array handle",
            }),
        }
    }

    pub fn array_len(&self, h: Handle) -> Result<u8, BaselineError> {
        match self.resolve(h)? {
            SlotKind::Array(v) => Ok(v.len() as u8),
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected array handle",
            }),
        }
    }

    pub fn array_free(&mut self, h: Handle) -> Result<(), BaselineError> {
        self.free_expected(h, 1)
    }

    pub fn bytes_new(&mut self, len: u8) -> Handle {
        self.alloc(SlotKind::Bytes(vec![0u8; len as usize]))
    }

    pub fn bytes_set(&mut self, h: Handle, idx: u8, val: u8) -> Result<(), BaselineError> {
        match self.resolve_mut(h)? {
            SlotKind::Bytes(v) => {
                let slot = v.get_mut(idx as usize).ok_or(BaselineError {
                    code: "E3101",
                    message: "bytes index out of bounds",
                })?;
                *slot = val;
                Ok(())
            }
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected bytes handle",
            }),
        }
    }

    pub fn bytes_get(&self, h: Handle, idx: u8) -> Result<u8, BaselineError> {
        match self.resolve(h)? {
            SlotKind::Bytes(v) => v.get(idx as usize).copied().ok_or(BaselineError {
                code: "E3101",
                message: "bytes index out of bounds",
            }),
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected bytes handle",
            }),
        }
    }

    pub fn bytes_len(&self, h: Handle) -> Result<u8, BaselineError> {
        match self.resolve(h)? {
            SlotKind::Bytes(v) => Ok(v.len() as u8),
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected bytes handle",
            }),
        }
    }

    pub fn bytes_free(&mut self, h: Handle) -> Result<(), BaselineError> {
        self.free_expected(h, 0)
    }

    pub fn utf8_valid(&self, h: Handle) -> Result<bool, BaselineError> {
        match self.resolve(h)? {
            SlotKind::Bytes(v) => Ok(std::str::from_utf8(v).is_ok()),
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected bytes handle",
            }),
        }
    }

    pub fn utf8_from_bytes(&mut self, h: Handle) -> Result<Handle, BaselineError> {
        let s = match self.resolve(h)? {
            SlotKind::Bytes(v) => std::str::from_utf8(v)
                .map_err(|_| BaselineError {
                    code: "E3001",
                    message: "invalid utf-8",
                })?
                .to_owned(),
            _ => {
                return Err(BaselineError {
                    code: "E3101",
                    message: "expected bytes handle",
                })
            }
        };
        Ok(self.alloc(SlotKind::Utf8(s)))
    }

    pub fn utf8_len(&self, h: Handle) -> Result<u8, BaselineError> {
        match self.resolve(h)? {
            SlotKind::Utf8(s) => Ok(s.chars().count() as u8),
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected utf8 handle",
            }),
        }
    }

    pub fn utf8_byte_len(&self, h: Handle) -> Result<u8, BaselineError> {
        match self.resolve(h)? {
            SlotKind::Utf8(s) => Ok(s.len() as u8),
            _ => Err(BaselineError {
                code: "E3101",
                message: "expected utf8 handle",
            }),
        }
    }

    pub fn utf8_to_bytes(&mut self, h: Handle) -> Result<Handle, BaselineError> {
        let bytes = match self.resolve(h)? {
            SlotKind::Utf8(s) => s.as_bytes().to_vec(),
            _ => {
                return Err(BaselineError {
                    code: "E3101",
                    message: "expected utf8 handle",
                })
            }
        };
        Ok(self.alloc(SlotKind::Bytes(bytes)))
    }

    pub fn utf8_free(&mut self, h: Handle) -> Result<(), BaselineError> {
        self.free_expected(h, 2)
    }
}

pub struct ExecCtx {
    pub profile: Profile,
    pub state: u8,
    pub epoch: u64,
    pub snapshot: Option<u8>,
    pub budget: u64,
    pub output: Vec<u8>,
    pub region: Region,
}

impl ExecCtx {
    pub fn new(profile: Profile, initial_state: u8, budget: u64) -> Self {
        Self {
            profile,
            state: initial_state,
            epoch: 0,
            snapshot: None,
            budget,
            output: Vec::new(),
            region: Region::default(),
        }
    }

    #[inline(always)]
    pub fn charge_fuel(&mut self, cost: u64) -> Result<(), BaselineError> {
        if self.profile == Profile::ReleaseFuel {
            if self.budget < cost {
                return Err(BaselineError {
                    code: "E3001",
                    message: "fuel exhausted",
                });
            }
            self.budget -= cost;
        }
        Ok(())
    }

    #[inline(always)]
    pub fn poll_check(&mut self) -> Result<(), BaselineError> {
        if self.profile == Profile::ReleasePoll {
            if self.budget == 0 {
                return Err(BaselineError {
                    code: "E3001",
                    message: "poll limit exhausted",
                });
            }
            self.budget -= 1;
        }
        Ok(())
    }

    #[inline(always)]
    fn advance(&mut self) -> Result<(), BaselineError> {
        let next_epoch = self.epoch.checked_add(1).ok_or(BaselineError {
            code: "E3001",
            message: "epoch overflow",
        })?;
        self.state = self.state.wrapping_mul(5).wrapping_add(1);
        self.epoch = next_epoch;
        Ok(())
    }

    #[inline(always)]
    pub fn state_op(&mut self, variant: u8, lhs: u8, rhs: u8) -> Result<u8, BaselineError> {
        self.charge_fuel(1)?;
        let s = self.snapshot.unwrap_or(self.state);
        let res = state_op_value(variant, lhs, rhs, s);
        if self.snapshot.is_none() {
            self.advance()?;
        }
        Ok(res)
    }

    #[inline(always)]
    pub fn snapshot_begin(&mut self) -> Result<(), BaselineError> {
        self.charge_fuel(1)?;
        if self.snapshot.is_some() {
            return Err(BaselineError {
                code: "E2101",
                message: "nested snapshot",
            });
        }
        self.snapshot = Some(self.state);
        Ok(())
    }

    #[inline(always)]
    pub fn snapshot_end(&mut self, commit: bool) -> Result<(), BaselineError> {
        self.charge_fuel(1)?;
        self.snapshot = None;
        if commit {
            self.advance()?;
        }
        Ok(())
    }

    #[inline(always)]
    pub fn emit(&mut self, val: u8) -> Result<(), BaselineError> {
        self.charge_fuel(1)?;
        self.output.push(val);
        Ok(())
    }
}

#[inline(always)]
fn state_op_value(variant: u8, lhs: u8, rhs: u8, s: u8) -> u8 {
    let shift = (s & 7) as u32;
    match variant {
        0 => lhs.wrapping_add(rhs).wrapping_add(s),
        1 => lhs ^ (rhs ^ s).rotate_left(shift),
        2 => lhs
            .wrapping_add(rhs)
            .wrapping_mul(s.wrapping_mul(2).wrapping_add(1)),
        3 => match s & 3 {
            0 => lhs.wrapping_add(rhs).wrapping_add(s),
            1 => lhs ^ (rhs ^ s).rotate_left(shift),
            2 => lhs
                .wrapping_add(rhs)
                .wrapping_mul(s.wrapping_mul(2).wrapping_add(1)),
            _ => lhs.wrapping_add(rhs).rotate_left(shift) ^ s,
        },
        _ => unreachable!(),
    }
}

/// Same-slot Rust dynamic dispatcher for B12 (warm live dynamic call).
pub struct DynamicDispatcher {
    pub revision: u64,
    pub active_fn: fn(&mut ExecCtx, u8) -> Result<u8, BaselineError>,
    pub revalidation_count: u64,
    pub recompile_count: u64,
    pub ir_hashing_count: u64,
    pub warm_heap_allocations: u64,
}

fn b12_step_impl(ctx: &mut ExecCtx, x: u8) -> Result<u8, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(3)?;
    Ok(x.wrapping_add(1))
}

impl Default for DynamicDispatcher {
    fn default() -> Self {
        Self {
            revision: 1,
            active_fn: b12_step_impl,
            revalidation_count: 0,
            recompile_count: 0,
            ir_hashing_count: 0,
            warm_heap_allocations: 0,
        }
    }
}

impl DynamicDispatcher {
    #[inline(never)]
    pub fn call_warm(&self, ctx: &mut ExecCtx, arg: u8) -> Result<u8, BaselineError> {
        let f = black_box(self.active_fn);
        f(ctx, arg)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunObservation {
    pub output: Vec<u8>,
    pub return_value: Option<u8>,
    pub state: u8,
    pub epoch: u64,
    pub live_slots: usize,
    pub allocation_count: u64,
}

// =========================================================================
// B01–B12 Workload Implementations
// =========================================================================

pub fn run_b01(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(2)?;
    let v = ctx.state_op(0, 19, 23)?;
    ctx.emit(v)?;
    Ok(None)
}

#[inline(never)]
pub fn run_b02(ctx: &mut ExecCtx, x: u8) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(4)?;
    let r = if x > 0 { 1 } else { 2 };
    Ok(Some(r))
}

#[inline(never)]
fn b03_add_one(ctx: &mut ExecCtx, x: u8) -> Result<u8, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(3)?;
    Ok(x.wrapping_add(1))
}

#[inline(never)]
pub fn run_b03(ctx: &mut ExecCtx, x: u8) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(2)?;
    let r = b03_add_one(ctx, x)?;
    Ok(Some(r))
}

pub fn run_b04(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(4)?;
    let values = ctx.region.array_new(4);
    ctx.charge_fuel(4)?;
    ctx.region.array_set(values, 0, 19)?;
    ctx.charge_fuel(4)?;
    ctx.region.array_set(values, 1, 23)?;
    ctx.charge_fuel(3)?;
    let v0 = ctx.region.array_get(values, 0)?;
    ctx.emit(v0)?;
    ctx.charge_fuel(3)?;
    let v1 = ctx.region.array_get(values, 1)?;
    ctx.emit(v1)?;
    ctx.charge_fuel(2)?;
    let len = ctx.region.array_len(values)?;
    ctx.emit(len)?;
    ctx.charge_fuel(2)?;
    ctx.region.array_free(values)?;
    Ok(None)
}

pub fn run_b05(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(4)?;
    let arr = ctx.region.array_new(16);
    const INIT: [u8; 16] = [
        143, 27, 211, 5, 89, 174, 42, 238, 13, 199, 71, 120, 3, 165, 98, 54,
    ];
    for (i, &val) in INIT.iter().enumerate() {
        ctx.charge_fuel(4)?;
        ctx.region.array_set(arr, i as u8, val)?;
    }

    let mut j: u8 = 0;
    for _ in 0..225 {
        ctx.poll_check()?;
        ctx.charge_fuel(12)?;
        let a = ctx.region.array_get(arr, j)?;
        let b = ctx.region.array_get(arr, j.wrapping_add(1))?;
        if a > b {
            ctx.charge_fuel(8)?;
            ctx.region.array_set(arr, j, b)?;
            ctx.region.array_set(arr, j.wrapping_add(1), a)?;
        }
        j = j.wrapping_add(1);
        if j == 15 {
            j = 0;
        }
    }

    let mut ok: u8 = 1;
    let mut k: u8 = 0;
    let mut checksum: u8 = 0;
    for _ in 0..15 {
        ctx.poll_check()?;
        ctx.charge_fuel(14)?;
        let cur = ctx.region.array_get(arr, k)?;
        let nxt = ctx.region.array_get(arr, k.wrapping_add(1))?;
        if cur > nxt {
            ok = 0;
        }
        checksum = checksum.wrapping_add(cur.wrapping_mul(k.wrapping_add(1)));
        k = k.wrapping_add(1);
    }
    ctx.charge_fuel(6)?;
    let last = ctx.region.array_get(arr, 15)?;
    checksum = checksum.wrapping_add(last.wrapping_mul(16));

    let v0 = ctx.region.array_get(arr, 0)?;
    let v7 = ctx.region.array_get(arr, 7)?;
    let v15 = ctx.region.array_get(arr, 15)?;
    ctx.emit(v0)?;
    ctx.emit(v7)?;
    ctx.emit(v15)?;
    ctx.emit(ok)?;
    ctx.emit(checksum)?;
    ctx.region.array_free(arr)?;
    Ok(None)
}

pub fn run_b06(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(4)?;
    let buf = ctx.region.bytes_new(4);
    ctx.charge_fuel(4)?;
    ctx.region.bytes_set(buf, 0, 65)?;
    ctx.charge_fuel(4)?;
    ctx.region.bytes_set(buf, 1, 66)?;
    ctx.charge_fuel(3)?;
    let b0 = ctx.region.bytes_get(buf, 0)?;
    ctx.emit(b0)?;
    ctx.charge_fuel(3)?;
    let b1 = ctx.region.bytes_get(buf, 1)?;
    ctx.emit(b1)?;
    ctx.charge_fuel(2)?;
    let len = ctx.region.bytes_len(buf)?;
    ctx.emit(len)?;
    ctx.charge_fuel(2)?;
    ctx.region.bytes_free(buf)?;
    Ok(None)
}

pub fn run_b07(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(4)?;
    let raw = ctx.region.bytes_new(3);
    ctx.charge_fuel(12)?;
    ctx.region.bytes_set(raw, 0, 0xe3)?;
    ctx.region.bytes_set(raw, 1, 0x81)?;
    ctx.region.bytes_set(raw, 2, 0x82)?;
    ctx.charge_fuel(3)?;
    let valid = ctx.region.utf8_valid(raw)?;
    ctx.emit(if valid { 1 } else { 0 })?;
    ctx.charge_fuel(3)?;
    let text = ctx.region.utf8_from_bytes(raw)?;
    ctx.charge_fuel(2)?;
    let ulen = ctx.region.utf8_len(text)?;
    ctx.emit(ulen)?;
    ctx.charge_fuel(2)?;
    let blen = ctx.region.utf8_byte_len(text)?;
    ctx.emit(blen)?;
    ctx.charge_fuel(3)?;
    let copy = ctx.region.utf8_to_bytes(text)?;
    ctx.charge_fuel(2)?;
    let clen = ctx.region.bytes_len(copy)?;
    ctx.emit(clen)?;
    ctx.charge_fuel(2)?;
    ctx.region.bytes_free(copy)?;
    ctx.charge_fuel(4)?;
    let tmp = ctx.region.utf8_to_bytes(text)?;
    ctx.region.bytes_free(tmp)?;
    ctx.charge_fuel(4)?;
    ctx.region.utf8_free(text)?;
    ctx.region.bytes_free(raw)?;
    Ok(None)
}

pub fn run_b08(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(12)?;
    let val = ctx.region.array_new(16);
    let left = ctx.region.array_new(16);
    let right = ctx.region.array_new(16);
    let stk = ctx.region.array_new(16);

    let mut idx: u8 = 1;
    for _ in 0..15 {
        ctx.poll_check()?;
        ctx.charge_fuel(16)?;
        let node_val = idx.wrapping_mul(13).wrapping_add(7);
        ctx.region.array_set(val, idx, node_val)?;
        if idx <= 7 {
            ctx.region.array_set(left, idx, idx.wrapping_mul(2))?;
            ctx.region
                .array_set(right, idx, idx.wrapping_mul(2).wrapping_add(1))?;
        } else {
            ctx.region.array_set(left, idx, 0)?;
            ctx.region.array_set(right, idx, 0)?;
        }
        idx = idx.wrapping_add(1);
    }

    ctx.region.array_set(stk, 0, 1)?;
    let mut sp: u8 = 1;
    let mut visited: u8 = 0;
    let mut sum: u8 = 0;
    let mut acc: u8 = 0;

    for _ in 0..15 {
        ctx.poll_check()?;
        ctx.charge_fuel(20)?;
        sp = sp.wrapping_sub(1);
        let node = ctx.region.array_get(stk, sp)?;
        let v = ctx.region.array_get(val, node)?;
        visited = visited.wrapping_add(1);
        sum = sum.wrapping_add(v);
        acc = acc.wrapping_mul(3).wrapping_add(v);

        let r = ctx.region.array_get(right, node)?;
        if r > 0 {
            ctx.region.array_set(stk, sp, r)?;
            sp = sp.wrapping_add(1);
        }
        let l = ctx.region.array_get(left, node)?;
        if l > 0 {
            ctx.region.array_set(stk, sp, l)?;
            sp = sp.wrapping_add(1);
        }
    }

    ctx.emit(visited)?;
    ctx.emit(sum)?;
    ctx.emit(acc)?;
    ctx.emit(sp)?;

    ctx.region.array_free(stk)?;
    ctx.region.array_free(right)?;
    ctx.region.array_free(left)?;
    ctx.region.array_free(val)?;
    Ok(None)
}

pub fn run_b09(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(6)?;
    let v1 = ctx.state_op(1, 1, 2)?;
    ctx.emit(v1)?;
    let v2 = ctx.state_op(2, 3, 4)?;
    ctx.emit(v2)?;
    let v3 = ctx.state_op(3, 5, 6)?;
    ctx.emit(v3)?;
    ctx.snapshot_begin()?;
    let s1 = ctx.state_op(3, 1, 2)?;
    let s2 = ctx.state_op(1, 3, 4)?;
    ctx.snapshot_end(true)?;
    ctx.emit(s2)?;
    ctx.emit(s1)?;
    Ok(None)
}

pub fn run_b10(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(6)?;
    ctx.snapshot_begin()?;
    let a = ctx.state_op(0, 19, 23)?;
    let b = ctx.state_op(0, 0, 0)?;
    let diff = a.wrapping_sub(b);
    ctx.snapshot_end(true)?;
    ctx.emit(diff)?;
    Ok(None)
}

pub fn run_b11(ctx: &mut ExecCtx) -> Result<Option<u8>, BaselineError> {
    ctx.poll_check()?;
    ctx.charge_fuel(4)?;
    let buf = ctx.region.bytes_new(3);
    ctx.charge_fuel(4)?;
    ctx.region.bytes_set(buf, 0, 77)?;
    ctx.charge_fuel(3)?;
    let v = ctx.region.bytes_get(buf, 0)?;
    ctx.emit(v)?;
    Ok(None)
}

pub fn run_b12(
    ctx: &mut ExecCtx,
    dispatcher: &DynamicDispatcher,
    arg: u8,
) -> Result<Option<u8>, BaselineError> {
    let r = dispatcher.call_warm(ctx, arg)?;
    Ok(Some(r))
}

pub fn execute_workload(
    id: &str,
    profile: Profile,
    initial_state: u8,
    dispatcher: &DynamicDispatcher,
) -> Result<RunObservation, BaselineError> {
    let budget = match profile {
        Profile::ReleaseFuel => DEFAULT_FUEL,
        Profile::ReleasePoll => DEFAULT_POLL,
    };
    let mut ctx = ExecCtx::new(profile, initial_state, budget);
    let ret = match id {
        "B01" => run_b01(&mut ctx)?,
        "B02" => run_b02(&mut ctx, black_box(5))?,
        "B03" => run_b03(&mut ctx, black_box(41))?,
        "B04" => run_b04(&mut ctx)?,
        "B05" => run_b05(&mut ctx)?,
        "B06" => run_b06(&mut ctx)?,
        "B07" => run_b07(&mut ctx)?,
        "B08" => run_b08(&mut ctx)?,
        "B09" => run_b09(&mut ctx)?,
        "B10" => run_b10(&mut ctx)?,
        "B11" => run_b11(&mut ctx)?,
        "B12" => run_b12(&mut ctx, dispatcher, black_box(4))?,
        _ => {
            return Err(BaselineError {
                code: "E4001",
                message: "unknown workload id",
            })
        }
    };
    Ok(RunObservation {
        output: ctx.output,
        return_value: ret,
        state: ctx.state,
        epoch: ctx.epoch,
        live_slots: ctx.region.live_slots(),
        allocation_count: ctx.region.allocation_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_b01_to_b12_workloads_succeed_in_both_profiles() {
        let disp = DynamicDispatcher::default();
        let ids = [
            "B01", "B02", "B03", "B04", "B05", "B06", "B07", "B08", "B09", "B10", "B11", "B12",
        ];
        for id in ids {
            let poll = execute_workload(id, Profile::ReleasePoll, 0, &disp)
                .unwrap_or_else(|e| panic!("{id} poll failed: {e:?}"));
            let fuel = execute_workload(id, Profile::ReleaseFuel, 0, &disp)
                .unwrap_or_else(|e| panic!("{id} fuel failed: {e:?}"));
            assert_eq!(poll, fuel, "{id} poll vs fuel mismatch");
        }
    }
}
