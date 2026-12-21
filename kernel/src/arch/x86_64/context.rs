//! Cooperative kernel context switching for `x86_64` (System V callee-saved registers).

use core::arch::global_asm;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use super::cpu;

/// Saved callee-saved register state for cooperative context switches.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Context {
    pub rsp: u64,
    pub rbx: u64,
    pub rbp: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rflags: u64,
}

impl Context {
    /// Returns a zeroed [`Context`].
    pub const fn empty() -> Self {
        Self {
            rsp: 0,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rflags: 0,
        }
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::empty()
    }
}

global_asm!(
    r#"
.section .text
.global x86_64_context_switch
x86_64_context_switch:
    // Save callee-saved registers, rsp, and rflags into *prev (rdi).
    mov [rdi + 0], rsp
    mov [rdi + 8], rbx
    mov [rdi + 16], rbp
    mov [rdi + 24], r12
    mov [rdi + 32], r13
    mov [rdi + 40], r14
    mov [rdi + 48], r15
    pushfq
    pop rax
    mov [rdi + 56], rax

    // Restore callee-saved registers, rsp, and rflags from *next (rsi).
    mov rsp, [rsi + 0]
    mov rbx, [rsi + 8]
    mov rbp, [rsi + 16]
    mov r12, [rsi + 24]
    mov r13, [rsi + 32]
    mov r14, [rsi + 40]
    mov r15, [rsi + 48]
    mov rax, [rsi + 56]
    push rax
    popfq

    // Resume at the return address on the target stack.
    ret
"#,
);

unsafe extern "C" {
    fn x86_64_context_switch(prev: *mut Context, next: *const Context);
}

/// Switches execution from `prev` to `next`.
///
/// # Safety
/// - `prev` must be valid for writes and exclusively accessed by the current CPU.
/// - `next` must point to a valid, initialized [`Context`] whose stack is live, properly
///   aligned, and not simultaneously in use by another CPU.
/// - Callers must ensure the target context returns to a valid instruction pointer with
///   matching privilege level and interrupt-flag invariants.
#[inline(never)]
pub unsafe fn switch(prev: *mut Context, next: *const Context) {
    // SAFETY: caller upholds exclusive context/stack validity invariants.
    unsafe { x86_64_context_switch(prev, next) };
}

const TEST_STACK_SIZE: usize = 16 * 1024;

#[repr(C, align(16))]
struct SyncCell<T>(UnsafeCell<T>);

// SAFETY: access inside `self_test()` is serialized by `TEST_BUSY` atomic guard; the two
// contexts execute strictly sequentially on a single CPU during boot self-test.
unsafe impl<T> Sync for SyncCell<T> {}

static TEST_BUSY: AtomicBool = AtomicBool::new(false);
static TEST_RAN: AtomicBool = AtomicBool::new(false);
static TEST_STACK: SyncCell<[u8; TEST_STACK_SIZE]> = SyncCell(UnsafeCell::new([0; TEST_STACK_SIZE]));
static MAIN_CTX: SyncCell<Context> = SyncCell(UnsafeCell::new(Context::empty()));
static TEST_CTX: SyncCell<Context> = SyncCell(UnsafeCell::new(Context::empty()));

extern "C" fn test_trampoline() -> ! {
    TEST_RAN.store(true, Ordering::Release);
    // SAFETY: `self_test()` holds `TEST_BUSY` and saved a valid return context in `MAIN_CTX`.
    // `TEST_CTX` is no longer needed once we switch back.
    unsafe {
        switch(TEST_CTX.0.get(), MAIN_CTX.0.get());
    }
    cpu::hlt_forever()
}

/// Performs a cooperative round-trip context switch onto a 16 KiB secondary stack and back.
pub fn self_test() -> Result<(), &'static str> {
    if TEST_BUSY
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("context::self_test already running");
    }

    TEST_RAN.store(false, Ordering::Release);

    let stack_base = TEST_STACK.0.get() as usize;
    let stack_top = (stack_base + TEST_STACK_SIZE) & !15usize;
    let entry_slot = stack_top - 16;

    // SAFETY: `TEST_BUSY` guarantees exclusive ownership of `TEST_STACK`, `MAIN_CTX`, and
    // `TEST_CTX`. Placing `test_trampoline` at `stack_top - 16` ensures that after `ret` pops
    // 8 bytes, `rsp == stack_top - 8` (`rsp % 16 == 8`), matching System V AMD64 entry ABI.
    unsafe {
        *(stack_top.wrapping_sub(8) as *mut u64) = 0;
        *(entry_slot as *mut u64) = test_trampoline as *const () as usize as u64;
        *MAIN_CTX.0.get() = Context::empty();
        *TEST_CTX.0.get() = Context {
            rsp: entry_slot as u64,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
            rflags: cpu::read_rflags() & !cpu::RFLAGS_IF,
        };

        switch(MAIN_CTX.0.get(), TEST_CTX.0.get());
    }

    let ok = TEST_RAN.load(Ordering::Acquire);
    TEST_BUSY.store(false, Ordering::Release);

    if ok {
        Ok(())
    } else {
        Err("context::self_test trampoline did not run")
    }
}
