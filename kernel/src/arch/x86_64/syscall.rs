//! x86_64 `SYSCALL`/`SYSRET` MSR setup, `SWAPGS` entry/exit trampoline, and Ring-3 self-test.
//!
//! ABI mapping (identical numbers/errnos to `vibe_abi`):
//! - Syscall number: `rax` (`x8` on `aarch64`)
//! - Args 0..5: `rdi, rsi, rdx, r10, r8, r9` (`x0..x5` on `aarch64`)
//! - Return value: `rax` (negative = `-errno`)
//! - Hardware clobbers: `rcx` (saved user RIP), `r11` (saved user RFLAGS)
//! - All other GPRs (including `rdi, rsi, rdx, r10, r8, r9`) are preserved across `syscall`.
//!
//! `IA32_STAR` selector math (matches `gdt.rs`):
//! - `STAR[47:32] = 0x08` (`KERNEL_CS = 0x08`, `KERNEL_DS = 0x10`)
//! - `STAR[63:48] = 0x10` (`USER_DS_RPL = (0x10+8)|3 = 0x1B`, `USER_CS_RPL = (0x10+16)|3 = 0x23`)

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::mem::{offset_of, size_of};
use core::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};

use crate::mm::layout::USER_END;
use vibe_abi::{err, limits, sys};

use super::{cpu, gdt, mmu, percpu, uart16550};

const IA32_EFER: u32 = 0xC000_0080;
const IA32_STAR: u32 = 0xC000_0081;
const IA32_LSTAR: u32 = 0xC000_0082;
const IA32_SFMASK: u32 = 0xC000_0084;

const EFER_SCE: u64 = 1 << 0; // System Call Extensions
const CPUID_EXT_SYSCALL: u32 = 1 << 11;

const RFLAGS_TF: u64 = 1 << 8;
const RFLAGS_IF: u64 = 1 << 9;
const RFLAGS_DF: u64 = 1 << 10;
const RFLAGS_NT: u64 = 1 << 14;
const RFLAGS_AC: u64 = 1 << 18;
/// Mask loaded into `IA32_SFMASK`: clears `TF`, `IF`, `DF`, `NT`, and `AC` (SMAP safety) on entry.
const SFMASK_VALUE: u64 = RFLAGS_TF | RFLAGS_IF | RFLAGS_DF | RFLAGS_NT | RFLAGS_AC;

const CR4_SMAP: u64 = 1 << 21;

/// Saved register frame pushed on the kernel stack by `syscall_entry`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SyscallFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub rbp: u64,
    pub rbx: u64,
    pub r9: u64,
    pub r8: u64,
    pub r10: u64,
    pub rdx: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub rax: u64,
    pub r11: u64,
    pub rcx: u64,
    pub user_rsp: u64,
}

const _: () = {
    assert!(size_of::<SyscallFrame>() == 128);
    assert!(offset_of!(SyscallFrame, rax) == 96);
    assert!(offset_of!(SyscallFrame, r11) == 104);
    assert!(offset_of!(SyscallFrame, rcx) == 112);
    assert!(offset_of!(SyscallFrame, user_rsp) == 120);
};

// Verify `PerCpu` offsets match the hardcoded `gs:` offsets in `syscall_entry`.
const _: () = {
    assert!(percpu::OFF_KERNEL_RSP == 0);
    assert!(percpu::OFF_USER_RSP == 8);
    assert!(percpu::OFF_SYSCALL_COUNT == 24);
};

// Verify `gdt` selector constants match the hardcoded immediates in the asm stubs below.
const _: () = {
    assert!(gdt::KERNEL_DS == 0x10);
    assert!(gdt::USER_DS_RPL == 0x1B);
    assert!(gdt::USER_CS_RPL == 0x23);
};

// Dedicated lower-half addresses in unused PML4 slot 1 (`0x0000_0080_0000_0000+`) so allocating
// intermediate PDPT/PD/PT tables with `PTE_USER` never touches kernel mappings or PML4 slot 0.
const USER_TEST_PML4_INDEX: usize = 1;
const USER_CODE_VA: u64 = 0x0000_0080_0040_0000;
const USER_STACK_VA: u64 = 0x0000_0080_0040_2000; // Guard page at 0x40_1000
const USER_STACK_TOP: u64 = USER_STACK_VA + mmu::PAGE_SIZE;
const USER_DATA_VA: u64 = 0x0000_0080_0040_4000; // Guard page at 0x40_3000

const _: () = {
    assert!((USER_CODE_VA >> 39) as usize == USER_TEST_PML4_INDEX);
    assert!((USER_STACK_VA >> 39) as usize == USER_TEST_PML4_INDEX);
    assert!((USER_DATA_VA >> 39) as usize == USER_TEST_PML4_INDEX);
    assert!(USER_DATA_VA + mmu::PAGE_SIZE <= USER_END as u64);
    assert!(USER_STACK_TOP & 15 == 0);
};

const SYSCALL_STACK_SIZE: usize = 16 * 1024;
const RING3_MSG: &[u8] = b"x86_64: hello from ring3 via syscall\n";
const RING3_EXPECTED_EXIT: i64 = 42;
const SELF_TEST_MAX_WRITE: usize = 256;

#[repr(C, align(16))]
struct SyncStack(UnsafeCell<[u8; SYSCALL_STACK_SIZE]>);

// SAFETY: used exclusively by the BSP during `ring3_self_test()` (guarded by `SELF_TEST_ACTIVE`).
unsafe impl Sync for SyncStack {}

static INITIALIZED: AtomicBool = AtomicBool::new(false);
static DISPATCHER_HOOK: AtomicUsize = AtomicUsize::new(0);

static SYSCALL_STACK: SyncStack = SyncStack(UnsafeCell::new([0; SYSCALL_STACK_SIZE]));
static SELF_TEST_ACTIVE: AtomicBool = AtomicBool::new(false);
static SELF_TEST_WRITE_OK: AtomicBool = AtomicBool::new(false);
static SELF_TEST_EXIT_CODE: AtomicI64 = AtomicI64::new(-1);
static SELF_TEST_SAVED_RSP: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" {
    static syscall_entry: u8;
    static _ring3_selftest_start: u8;
    static _ring3_selftest_end: u8;
    fn ring3_selftest_enter(
        user_rip: u64,
        user_rsp: u64,
        user_rdi: u64,
        user_rsi: u64,
        saved_rsp_slot: *mut u64,
    );
    fn ring3_selftest_exit(saved_rsp: u64) -> !;
}

/// Validated loadable ELF64 segment to map with strict W^X + `PTE_USER` for Ring-3 execution.
#[derive(Clone, Copy, Debug)]
pub struct Ring3Segment<'a> {
    pub vaddr: u64,
    pub memsz: u64,
    pub data: &'a [u8],
    pub writable: bool,
    pub executable: bool,
}

/// Returns true if `EFER.SCE` and `IA32_LSTAR` are configured for `syscall_entry` on this CPU.
pub fn is_ready_on_this_cpu() -> bool {
    let max_ext = cpu::cpuid(0x8000_0000, 0).eax;
    if max_ext < 0x8000_0001 || (cpu::cpuid(0x8000_0001, 0).edx & CPUID_EXT_SYSCALL) == 0 {
        return false;
    }
    let expected_lstar = &raw const syscall_entry as u64;
    // SAFETY: `IA32_EFER` and `IA32_LSTAR` are architectural MSRs when `CPUID_EXT_SYSCALL` is set.
    unsafe {
        (cpu::rdmsr(IA32_EFER) & EFER_SCE) != 0 && cpu::rdmsr(IA32_LSTAR) == expected_lstar
    }
}

/// Optional shared dispatcher hook called for syscalls outside the Ring-3 self-test.
pub fn set_dispatcher(handler: fn(&mut SyscallFrame)) {
    DISPATCHER_HOOK.store(handler as *const () as usize, Ordering::Release);
}

/// Enables `EFER.SCE` and programs `IA32_STAR`, `IA32_LSTAR`, and `IA32_SFMASK`.
pub fn init() {
    let max_ext = cpu::cpuid(0x8000_0000, 0).eax;
    if max_ext < 0x8000_0001 || (cpu::cpuid(0x8000_0001, 0).edx & CPUID_EXT_SYSCALL) == 0 {
        uart16550::write_str("x86_64: WARNING CPUID reports SYSCALL/SYSRET unsupported\n");
        return;
    }

    let star = ((gdt::STAR_USER_BASE as u64) << 48) | ((gdt::KERNEL_CS as u64) << 32);
    let lstar = &raw const syscall_entry as u64;

    // SAFETY: `IA32_EFER`, `IA32_STAR`, `IA32_LSTAR`, and `IA32_SFMASK` are architectural MSRs
    // on x86_64 CPUs reporting `CPUID_EXT_SYSCALL`. `syscall_entry` is a valid `.text` symbol,
    // and `gdt` places `USER_DS` (`0x18`) before `USER_CS` (`0x20`) matching `STAR_USER_BASE`.
    unsafe {
        let efer = cpu::rdmsr(IA32_EFER);
        cpu::wrmsr(IA32_EFER, efer | EFER_SCE);
        cpu::wrmsr(IA32_STAR, star);
        cpu::wrmsr(IA32_LSTAR, lstar);
        cpu::wrmsr(IA32_SFMASK, SFMASK_VALUE);
    }

    INITIALIZED.store(true, Ordering::Release);
}

fn is_valid_user_range(ptr: u64, len: usize) -> bool {
    if len == 0 {
        return true;
    }
    if ptr == 0 {
        return false;
    }
    match ptr.checked_add(len as u64) {
        Some(end) => end <= USER_END as u64,
        None => false,
    }
}

fn handle_self_test_debug_write(ptr: u64, len_u64: u64) -> i64 {
    if len_u64 > limits::DEBUG_WRITE_MAX as u64 || len_u64 > SELF_TEST_MAX_WRITE as u64 {
        return -err::INVALID;
    }
    let len = len_u64 as usize;
    if !is_valid_user_range(ptr, len) {
        return -err::FAULT;
    }
    if len == 0 {
        return 0;
    }

    let mut buf = [0u8; SELF_TEST_MAX_WRITE];
    let smap = (cpu::read_cr4() & CR4_SMAP) != 0;
    // SAFETY: `ptr..ptr+len` is validated within canonical lower half (`<= USER_END`), and in
    // `ring3_self_test` `USER_DATA_VA` is mapped present+readable. When `CR4.SMAP` is set, the
    // copy is bracketed by `stac`/`clac` (without `nomem`/`preserves_flags` so the compiler
    // cannot reorder the copy outside the guard).
    unsafe {
        if smap {
            asm!("stac", options(nostack));
        }
        core::ptr::copy_nonoverlapping(ptr as *const u8, buf.as_mut_ptr(), len);
        if smap {
            asm!("clac", options(nostack));
        }
    }

    for &b in &buf[..len] {
        uart16550::write_byte(b);
    }
    SELF_TEST_WRITE_OK.store(true, Ordering::Release);
    len as i64
}

#[unsafe(no_mangle)]
extern "C" fn x86_64_syscall_dispatch(frame: &mut SyscallFrame) {
    if SELF_TEST_ACTIVE.load(Ordering::Acquire) {
        match frame.rax {
            sys::NOP => {
                frame.rax = 0;
            }
            sys::DEBUG_WRITE => {
                frame.rax = handle_self_test_debug_write(frame.rdi, frame.rsi) as u64;
            }
            sys::PROCESS_EXIT => {
                let code = frame.rdi as i64;
                SELF_TEST_EXIT_CODE.store(code, Ordering::Release);
                let saved_rsp = SELF_TEST_SAVED_RSP.load(Ordering::Acquire);
                if saved_rsp != 0 {
                    // SAFETY: `syscall_entry` already executed `swapgs` back to kernel `GS_BASE`,
                    // no locks or `Drop` guards are held in this frame, and `saved_rsp` was
                    // recorded by `ring3_selftest_enter` on the live caller stack.
                    unsafe { ring3_selftest_exit(saved_rsp) };
                }
                frame.rax = (-err::BAD_STATE) as u64;
            }
            _ => {
                frame.rax = (-err::NOSYS) as u64;
            }
        }
        return;
    }

    let hook = DISPATCHER_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: `set_dispatcher` only stores valid `fn(&mut SyscallFrame)` pointers.
        let handler: fn(&mut SyscallFrame) =
            unsafe { core::mem::transmute::<usize, fn(&mut SyscallFrame)>(hook) };
        handler(frame);
    } else {
        frame.rax = (-err::NOSYS) as u64;
    }
}

#[unsafe(no_mangle)]
extern "C" fn x86_64_syscall_bad_rip(bad_rip: u64) -> ! {
    uart16550::emergency_write_fmt(format_args!(
        "\n*** SYSCALL FATAL: rejected non-canonical/kernel user RIP {bad_rip:#018x} ***\n"
    ));
    cpu::hlt_forever()
}

fn clear_user_test_pml4(cr3: u64) {
    let pml4 = mmu::phys_to_virt(cr3) as *mut u64;
    // SAFETY: `cr3` is the active 4 KiB-aligned kernel PML4 mapped via the direct map; slot 1
    // belongs exclusively to `ring3_self_test()`.
    unsafe {
        pml4.add(USER_TEST_PML4_INDEX).write(0);
    }
    mmu::flush_tlb_all();
}

/// Executes a real Ring-3 machine-code payload that invokes `DEBUG_WRITE`, `NOP`, and
/// `PROCESS_EXIT` through `syscall_entry` / `sysretq`, returning cleanly to ring 0.
pub fn ring3_self_test() -> Result<(), &'static str> {
    if !INITIALIZED.load(Ordering::Acquire) {
        return Err("syscall MSRs not initialized");
    }
    if !percpu::is_initialized() {
        return Err("percpu GS base not initialized");
    }
    let cr3 = mmu::kernel_cr3();
    if cr3 == 0 {
        return Err("kernel CR3 not initialized");
    }
    if SELF_TEST_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("ring3_self_test already active");
    }

    // Ensure PML4 slot 1 is completely unused so intermediate tables receive `PTE_USER` without
    // modifying any existing kernel mapping.
    let pml4 = mmu::phys_to_virt(cr3) as *const u64;
    // SAFETY: `cr3` is the active kernel PML4 mapped via the direct map.
    let slot1 = unsafe { pml4.add(USER_TEST_PML4_INDEX).read() };
    if slot1 != 0 {
        SELF_TEST_ACTIVE.store(false, Ordering::Release);
        return Err("ring3_self_test: PML4 slot 1 already mapped");
    }

    let payload_start = &raw const _ring3_selftest_start as usize;
    let payload_end = &raw const _ring3_selftest_end as usize;
    let payload_len = payload_end.saturating_sub(payload_start);
    if payload_len == 0 || payload_len > mmu::PAGE_SIZE as usize {
        SELF_TEST_ACTIVE.store(false, Ordering::Release);
        return Err("ring3_self_test: invalid payload size");
    }

    let code_phys = match mmu::alloc_frame() {
        Some(f) => f,
        None => {
            SELF_TEST_ACTIVE.store(false, Ordering::Release);
            return Err("ring3_self_test: out of frames for code page");
        }
    };
    let stack_phys = match mmu::alloc_frame() {
        Some(f) => f,
        None => {
            SELF_TEST_ACTIVE.store(false, Ordering::Release);
            return Err("ring3_self_test: out of frames for stack page");
        }
    };
    let data_phys = match mmu::alloc_frame() {
        Some(f) => f,
        None => {
            SELF_TEST_ACTIVE.store(false, Ordering::Release);
            return Err("ring3_self_test: out of frames for data page");
        }
    };

    // Copy payload and message via the RW+NX kernel direct map before mapping into user space.
    // SAFETY: freshly allocated 4 KiB frames mapped via the direct map; lengths checked above.
    unsafe {
        core::ptr::copy_nonoverlapping(
            payload_start as *const u8,
            mmu::phys_to_virt(code_phys) as *mut u8,
            payload_len,
        );
        core::ptr::copy_nonoverlapping(
            RING3_MSG.as_ptr(),
            mmu::phys_to_virt(data_phys) as *mut u8,
            RING3_MSG.len(),
        );
    }

    // Strict W^X user mappings: code R+X+USER, stack/data RW+NX+USER.
    let map_res = mmu::map_4k_in(cr3, USER_CODE_VA, code_phys, mmu::PTE_PRESENT | mmu::PTE_USER)
        .and_then(|()| {
            mmu::map_4k_in(
                cr3,
                USER_STACK_VA,
                stack_phys,
                mmu::PTE_PRESENT | mmu::PTE_WRITABLE | mmu::PTE_USER | mmu::PTE_NX,
            )
        })
        .and_then(|()| {
            mmu::map_4k_in(
                cr3,
                USER_DATA_VA,
                data_phys,
                mmu::PTE_PRESENT | mmu::PTE_WRITABLE | mmu::PTE_USER | mmu::PTE_NX,
            )
        });
    if let Err(e) = map_res {
        clear_user_test_pml4(cr3);
        SELF_TEST_ACTIVE.store(false, Ordering::Release);
        return Err(e);
    }

    mmu::invlpg(USER_CODE_VA);
    mmu::invlpg(USER_STACK_VA);
    mmu::invlpg(USER_DATA_VA);
    cpu::mfence();

    let syscall_stack_top =
        (SYSCALL_STACK.0.get() as u64 + SYSCALL_STACK_SIZE as u64) & !15u64;
    percpu::set_kernel_rsp(syscall_stack_top);
    gdt::set_kernel_rsp0(syscall_stack_top);

    SELF_TEST_WRITE_OK.store(false, Ordering::Release);
    SELF_TEST_EXIT_CODE.store(-1, Ordering::Release);
    SELF_TEST_SAVED_RSP.store(0, Ordering::Release);

    let count_before = percpu::syscall_count();

    // SAFETY: `USER_CODE_VA`, `USER_STACK_VA`, and `USER_DATA_VA` are validly mapped for ring 3
    // with strict W^X permissions; `percpu` and `gdt` kernel stacks are set; `IA32_STAR`,
    // `IA32_LSTAR`, `IA32_SFMASK`, `EFER.SCE`, and `IA32_GS_BASE`/`IA32_KERNEL_GS_BASE` are armed.
    // `SELF_TEST_SAVED_RSP` is an 8-byte aligned `AtomicU64` written before `iretq` and read by
    // `PROCESS_EXIT` on the same CPU.
    unsafe {
        ring3_selftest_enter(
            USER_CODE_VA,
            USER_STACK_TOP,
            USER_DATA_VA,
            RING3_MSG.len() as u64,
            SELF_TEST_SAVED_RSP.as_ptr(),
        );
    }

    // Remove temporary user mappings and reset active test flags.
    clear_user_test_pml4(cr3);
    percpu::set_kernel_rsp(0);
    SELF_TEST_SAVED_RSP.store(0, Ordering::Release);
    SELF_TEST_ACTIVE.store(false, Ordering::Release);

    let count_after = percpu::syscall_count();
    let write_ok = SELF_TEST_WRITE_OK.load(Ordering::Acquire);
    let exit_code = SELF_TEST_EXIT_CODE.load(Ordering::Acquire);

    if !write_ok {
        return Err("ring3_self_test: DEBUG_WRITE syscall did not execute");
    }
    if exit_code != RING3_EXPECTED_EXIT {
        return Err("ring3_self_test: unexpected Ring-3 exit code");
    }
    if count_after.saturating_sub(count_before) != 3 {
        return Err("ring3_self_test: unexpected syscall count delta");
    }
    Ok(())
}

/// Maps validated ELF64 segments (`segs`, strict W^X + `PTE_USER`) and a RW+NX user stack page
/// ending at `stack_top` into unused PML4 slot 1, executes `entry` in Ring-3 via `iretq`, handles
/// `DEBUG_WRITE`/`NOP`/`PROCESS_EXIT` through the real `syscall_entry`/`swapgs`/`sysretq` path,
/// clears PML4 slot 1 + flushes TLB, and verifies the exit code equals `expected_exit`.
pub fn exec_ring3_segments(
    entry: u64,
    segs: &[Ring3Segment<'_>],
    stack_top: u64,
    expected_exit: u64,
) -> Result<u64, &'static str> {
    if !is_ready_on_this_cpu() {
        return Err("exec_ring3_segments: syscall MSRs not initialized on this CPU");
    }
    if !percpu::is_initialized() {
        return Err("exec_ring3_segments: percpu GS base not initialized");
    }
    let cr3 = mmu::kernel_cr3();
    if cr3 == 0 {
        return Err("exec_ring3_segments: kernel CR3 not initialized");
    }
    if segs.is_empty() {
        return Err("exec_ring3_segments: no segments provided");
    }
    if (entry >> 39) as usize != USER_TEST_PML4_INDEX {
        return Err("exec_ring3_segments: entry outside PML4 slot 1");
    }
    if stack_top == 0 || (stack_top & 15) != 0 {
        return Err("exec_ring3_segments: stack_top unaligned or zero");
    }
    let stack_last = stack_top - 1;
    if (stack_last >> 39) as usize != USER_TEST_PML4_INDEX {
        return Err("exec_ring3_segments: stack_top outside PML4 slot 1");
    }
    let stack_page_va = stack_last & !(mmu::PAGE_SIZE - 1);

    if SELF_TEST_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("exec_ring3_segments: Ring-3 test runner already active");
    }

    let pml4 = mmu::phys_to_virt(cr3) as *const u64;
    // SAFETY: `cr3` is the active kernel PML4 mapped via the direct map.
    let slot1 = unsafe { pml4.add(USER_TEST_PML4_INDEX).read() };
    if slot1 != 0 {
        SELF_TEST_ACTIVE.store(false, Ordering::Release);
        return Err("exec_ring3_segments: PML4 slot 1 already mapped");
    }

    let mut mapped_pages = [0u64; 32];
    let mut mapped_count = 0usize;

    let map_all = (|| -> Result<(), &'static str> {
        for seg in segs {
            if seg.writable && seg.executable {
                return Err("exec_ring3_segments: W+X segment rejected");
            }
            if seg.memsz == 0 {
                return Err("exec_ring3_segments: empty segment memsz");
            }
            let filesz = seg.data.len() as u64;
            if filesz > seg.memsz {
                return Err("exec_ring3_segments: data.len() > memsz");
            }
            let seg_end = seg
                .vaddr
                .checked_add(seg.memsz)
                .ok_or("exec_ring3_segments: segment address overflow")?;
            if seg_end > USER_END as u64
                || (seg.vaddr >> 39) as usize != USER_TEST_PML4_INDEX
                || ((seg_end - 1) >> 39) as usize != USER_TEST_PML4_INDEX
            {
                return Err("exec_ring3_segments: segment outside PML4 slot 1");
            }

            let mut flags = mmu::PTE_PRESENT | mmu::PTE_USER;
            if seg.writable {
                flags |= mmu::PTE_WRITABLE;
            }
            if !seg.executable {
                flags |= mmu::PTE_NX;
            }

            let page_start = seg.vaddr & !(mmu::PAGE_SIZE - 1);
            let page_end = (seg_end + (mmu::PAGE_SIZE - 1)) & !(mmu::PAGE_SIZE - 1);
            let data_end = seg.vaddr + filesz;

            let mut va = page_start;
            while va < page_end {
                if va == stack_page_va {
                    return Err("exec_ring3_segments: segment overlaps user stack page");
                }
                if mapped_pages[..mapped_count].contains(&va) {
                    return Err("exec_ring3_segments: overlapping segment pages");
                }
                if mapped_count >= mapped_pages.len() {
                    return Err("exec_ring3_segments: too many pages");
                }
                let frame = mmu::alloc_frame().ok_or("exec_ring3_segments: out of frames")?;
                let va_end = va + mmu::PAGE_SIZE;
                let copy_start = seg.vaddr.max(va);
                let copy_end = data_end.min(va_end);
                if copy_start < copy_end {
                    let src_off = (copy_start - seg.vaddr) as usize;
                    let dst_off = (copy_start - va) as usize;
                    let len = (copy_end - copy_start) as usize;
                    // SAFETY: `frame` is a freshly allocated zeroed 4 KiB frame mapped via the
                    // direct map; `src_off..src_off+len <= seg.data.len()` and `dst_off+len <= 4096`.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            seg.data.as_ptr().add(src_off),
                            (mmu::phys_to_virt(frame) as *mut u8).add(dst_off),
                            len,
                        );
                    }
                }
                mmu::map_4k_in(cr3, va, frame, flags)?;
                mapped_pages[mapped_count] = va;
                mapped_count += 1;
                va += mmu::PAGE_SIZE;
            }
        }

        let stack_phys = mmu::alloc_frame().ok_or("exec_ring3_segments: out of stack frames")?;
        mmu::map_4k_in(
            cr3,
            stack_page_va,
            stack_phys,
            mmu::PTE_PRESENT | mmu::PTE_WRITABLE | mmu::PTE_USER | mmu::PTE_NX,
        )?;
        Ok(())
    })();

    if let Err(e) = map_all {
        clear_user_test_pml4(cr3);
        SELF_TEST_ACTIVE.store(false, Ordering::Release);
        return Err(e);
    }

    for &va in &mapped_pages[..mapped_count] {
        mmu::invlpg(va);
    }
    mmu::invlpg(stack_page_va);
    cpu::mfence();

    let syscall_stack_top =
        (SYSCALL_STACK.0.get() as u64 + SYSCALL_STACK_SIZE as u64) & !15u64;
    percpu::set_kernel_rsp(syscall_stack_top);
    gdt::set_kernel_rsp0(syscall_stack_top);

    SELF_TEST_WRITE_OK.store(false, Ordering::Release);
    SELF_TEST_EXIT_CODE.store(-1, Ordering::Release);
    SELF_TEST_SAVED_RSP.store(0, Ordering::Release);

    let count_before = percpu::syscall_count();

    // SAFETY: all segments and stack page are mapped strictly W^X with `PTE_USER` in unused
    // PML4 slot 1; `percpu`, `gdt`, and `syscall` MSRs are armed on this CPU; and
    // `SELF_TEST_SAVED_RSP` is written before `iretq` and read on `PROCESS_EXIT`.
    unsafe {
        ring3_selftest_enter(entry, stack_top, 0, 0, SELF_TEST_SAVED_RSP.as_ptr());
    }

    clear_user_test_pml4(cr3);
    percpu::set_kernel_rsp(0);
    SELF_TEST_SAVED_RSP.store(0, Ordering::Release);
    SELF_TEST_ACTIVE.store(false, Ordering::Release);

    let count_after = percpu::syscall_count();
    let exit_code = SELF_TEST_EXIT_CODE.load(Ordering::Acquire);
    if count_after <= count_before {
        return Err("exec_ring3_segments: no syscalls observed");
    }
    if exit_code != expected_exit as i64 {
        return Err("exec_ring3_segments: unexpected exit code");
    }
    Ok(exit_code as u64)
}

/// Maps validated ELF64 segments (`segs`, strict W^X + `PTE_USER`) and a 4 KiB RW+NX user stack
/// ending at `stack_top` into a fresh **isolated per-process PML4** (kernel upper half cloned,
/// user lower half private), writes a valid [`vibe_abi::StartupInfo`] + `args` onto the stack,
/// passes `&StartupInfo` in `rdi`, executes `entry` in Ring-3 via `iretq`, handles
/// `NOP`/`DEBUG_WRITE`/`PROCESS_EXIT` through the real `syscall_entry`/`swapgs`/`sysretq` path,
/// restores `kernel_cr3()` before returning, and returns the signed exit code.
pub fn exec_elf_in_pml4(
    entry: u64,
    segs: &[Ring3Segment<'_>],
    stack_top: u64,
    pid: u64,
    args: &[u8],
) -> Result<i64, &'static str> {
    use vibe_abi::{STARTUP_MAGIC, STARTUP_VERSION, StartupInfo};

    if !is_ready_on_this_cpu() {
        return Err("exec_elf_in_pml4: syscall MSRs not initialized on this CPU");
    }
    if !percpu::is_initialized() {
        return Err("exec_elf_in_pml4: percpu GS base not initialized");
    }
    let kcr3 = mmu::kernel_cr3();
    if kcr3 == 0 {
        return Err("exec_elf_in_pml4: kernel CR3 not initialized");
    }
    if segs.is_empty() {
        return Err("exec_elf_in_pml4: no segments provided");
    }
    if entry < 0x1000 || entry >= USER_END as u64 {
        return Err("exec_elf_in_pml4: entry outside canonical lower half");
    }
    if stack_top < mmu::PAGE_SIZE + 0x1000 || stack_top > USER_END as u64 || (stack_top & 15) != 0 {
        return Err("exec_elf_in_pml4: invalid stack_top");
    }
    let stack_base = stack_top - mmu::PAGE_SIZE;

    let info_size = size_of::<StartupInfo>() as u64;
    let args_len = args.len();
    if (args_len as u64) > 512 {
        return Err("exec_elf_in_pml4: args blob too large for 4 KiB stack");
    }
    // Layout at top of stack page (downward from `stack_top`):
    //   [args_va .. args_va + args_len]  argument bytes
    //   [info_va .. info_va + info_size] 16-byte aligned `StartupInfo`
    //   entry `rsp = (info_va - 16) & !15 | 8` (SysV x86_64 call-entry alignment)
    let args_va = (stack_top - (args_len as u64)) & !7u64;
    let info_va = (args_va - info_size) & !15u64;
    let entry_rsp = ((info_va - 16) & !15u64) + 8;
    if entry_rsp < stack_base + 256 {
        return Err("exec_elf_in_pml4: insufficient stack space");
    }

    if SELF_TEST_ACTIVE
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return Err("exec_elf_in_pml4: Ring-3 runner already active");
    }

    let user_pml4 = match mmu::create_user_pml4() {
        Ok(p) => p,
        Err(e) => {
            SELF_TEST_ACTIVE.store(false, Ordering::Release);
            return Err(e);
        }
    };

    let mut mapped_pages = [0u64; 64];
    let mut mapped_count = 0usize;
    let mut stack_phys = 0u64;

    let map_res = (|| -> Result<(), &'static str> {
        for seg in segs {
            if seg.writable && seg.executable {
                return Err("exec_elf_in_pml4: W+X segment rejected");
            }
            if seg.memsz == 0 {
                continue;
            }
            let filesz = seg.data.len() as u64;
            if filesz > seg.memsz {
                return Err("exec_elf_in_pml4: data.len() > memsz");
            }
            let seg_end = seg
                .vaddr
                .checked_add(seg.memsz)
                .ok_or("exec_elf_in_pml4: segment address overflow")?;
            if seg.vaddr < 0x1000 || seg_end > USER_END as u64 {
                return Err("exec_elf_in_pml4: segment outside canonical lower half");
            }

            let mut flags = mmu::PTE_PRESENT | mmu::PTE_USER;
            if seg.writable {
                flags |= mmu::PTE_WRITABLE;
            }
            if !seg.executable {
                flags |= mmu::PTE_NX;
            }

            let page_start = seg.vaddr & !(mmu::PAGE_SIZE - 1);
            let page_end = (seg_end + (mmu::PAGE_SIZE - 1)) & !(mmu::PAGE_SIZE - 1);
            let data_end = seg.vaddr + filesz;

            let mut va = page_start;
            while va < page_end {
                if va == stack_base {
                    return Err("exec_elf_in_pml4: segment overlaps user stack page");
                }
                if mapped_pages[..mapped_count].contains(&va) {
                    return Err("exec_elf_in_pml4: overlapping segment pages");
                }
                if mapped_count >= mapped_pages.len() {
                    return Err("exec_elf_in_pml4: too many segment pages");
                }
                let frame = mmu::alloc_frame().ok_or("exec_elf_in_pml4: out of frames")?;
                let va_end = va + mmu::PAGE_SIZE;
                let copy_start = seg.vaddr.max(va);
                let copy_end = data_end.min(va_end);
                if copy_start < copy_end {
                    let src_off = (copy_start - seg.vaddr) as usize;
                    let dst_off = (copy_start - va) as usize;
                    let len = (copy_end - copy_start) as usize;
                    // SAFETY: `frame` is a freshly zeroed 4 KiB frame mapped via the direct map;
                    // bounds are checked by `copy_start`/`copy_end` intersections above.
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            seg.data.as_ptr().add(src_off),
                            (mmu::phys_to_virt(frame) as *mut u8).add(dst_off),
                            len,
                        );
                    }
                }
                mmu::map_4k_in(user_pml4, va, frame, flags)?;
                mapped_pages[mapped_count] = va;
                mapped_count += 1;
                va += mmu::PAGE_SIZE;
            }
        }

        stack_phys = mmu::alloc_frame().ok_or("exec_elf_in_pml4: out of stack frames")?;
        let stack_virt = mmu::phys_to_virt(stack_phys) as *mut u8;
        let argc = if args.is_empty() {
            0
        } else {
            args.iter().filter(|&&b| b == 0).count().max(1) as u32
        };
        let startup = StartupInfo {
            magic: STARTUP_MAGIC,
            version: STARTUP_VERSION,
            pid,
            args: if args_len == 0 { 0 } else { args_va },
            args_len: args_len as u64,
            argc,
            handle_count: 0,
            handles: 0,
            stack_base,
            stack_size: mmu::PAGE_SIZE,
        };
        // SAFETY: `stack_phys` is a freshly zeroed 4 KiB frame mapped via the direct map;
        // `args_va` and `info_va` are verified to reside within `[stack_base, stack_top)`.
        unsafe {
            if args_len > 0 {
                let off = (args_va - stack_base) as usize;
                core::ptr::copy_nonoverlapping(args.as_ptr(), stack_virt.add(off), args_len);
            }
            let info_off = (info_va - stack_base) as usize;
            core::ptr::write_unaligned(stack_virt.add(info_off).cast::<StartupInfo>(), startup);
        }

        mmu::map_4k_in(
            user_pml4,
            stack_base,
            stack_phys,
            mmu::PTE_PRESENT | mmu::PTE_WRITABLE | mmu::PTE_USER | mmu::PTE_NX,
        )?;
        Ok(())
    })();

    if let Err(e) = map_res {
        mmu::free_user_pml4_lower(user_pml4);
        SELF_TEST_ACTIVE.store(false, Ordering::Release);
        return Err(e);
    }

    let syscall_stack_top =
        (SYSCALL_STACK.0.get() as u64 + SYSCALL_STACK_SIZE as u64) & !15u64;
    percpu::set_kernel_rsp(syscall_stack_top);
    gdt::set_kernel_rsp0(syscall_stack_top);

    SELF_TEST_WRITE_OK.store(false, Ordering::Release);
    SELF_TEST_EXIT_CODE.store(-1, Ordering::Release);
    SELF_TEST_SAVED_RSP.store(0, Ordering::Release);

    let count_before = percpu::syscall_count();

    // SAFETY: `user_pml4` clones all kernel upper-half mappings from `kcr3`, maps all validated
    // user segments strictly W^X with `PTE_USER`, maps `[stack_base, stack_top)` RW+NX with
    // `StartupInfo` at `info_va`, and `PROCESS_EXIT` unwinds cleanly to this stack frame.
    unsafe {
        mmu::switch_cr3(user_pml4);
        ring3_selftest_enter(entry, entry_rsp, info_va, 0, SELF_TEST_SAVED_RSP.as_ptr());
        mmu::switch_cr3(kcr3);
    }

    mmu::free_user_pml4_lower(user_pml4);
    percpu::set_kernel_rsp(0);
    SELF_TEST_SAVED_RSP.store(0, Ordering::Release);
    SELF_TEST_ACTIVE.store(false, Ordering::Release);

    let count_after = percpu::syscall_count();
    let exit_code = SELF_TEST_EXIT_CODE.load(Ordering::Acquire);
    if count_after <= count_before {
        return Err("exec_elf_in_pml4: no syscalls observed");
    }
    Ok(exit_code)
}

global_asm!(
    r#"
.section .text, "ax", @progbits
.code64

// Real SYSCALL entry point pointed to by IA32_LSTAR.
// Hardware guarantees: CPL=0, CS=0x08, SS=0x10, rcx=user RIP, r11=user RFLAGS,
// and TF/IF/DF/NT/AC cleared per IA32_SFMASK.
.global syscall_entry
syscall_entry:
    swapgs
    movq %rsp, %gs:8            // Save user RSP into PerCpu.user_rsp (offset 8)
    movq %gs:0, %rsp            // Switch to kernel RSP from PerCpu.kernel_rsp (offset 0)
    andq $-16, %rsp             // Ensure 16-byte stack alignment
    incq %gs:24                 // Increment PerCpu.syscall_count (offset 24)

    // Allocate 128-byte SyscallFrame (16 qwords; keeps rsp 16-byte aligned for SysV call).
    subq $128, %rsp
    movq %r15,   0(%rsp)
    movq %r14,   8(%rsp)
    movq %r13,  16(%rsp)
    movq %r12,  24(%rsp)
    movq %rbp,  32(%rsp)
    movq %rbx,  40(%rsp)
    movq %r9,   48(%rsp)
    movq %r8,   56(%rsp)
    movq %r10,  64(%rsp)
    movq %rdx,  72(%rsp)
    movq %rsi,  80(%rsp)
    movq %rdi,  88(%rsp)
    movq %rax,  96(%rsp)
    movq %r11, 104(%rsp)
    movq %rcx, 112(%rsp)
    movq %gs:8, %rax            // Safe now: caller rax is already saved at 96(%rsp)
    movq %rax, 120(%rsp)        // SyscallFrame.user_rsp

    movq %rsp, %rdi             // Arg 0: &mut SyscallFrame
    cld
    call {dispatch}

    // Keep interrupts masked across swapgs and sysretq/iretq.
    cli

    // Validate saved user RIP (offset 112) is canonical lower-half (<= 0x0000_7FFF_FFFF_FFFF)
    // BEFORE restoring user registers or user RSP (prevents ring-0 #GP on sysretq).
    movq 112(%rsp), %rcx
    movq %rcx, %rdi
    shrq $47, %rdi
    testq %rdi, %rdi
    jnz .Lsyscall_bad_rip

    // Restore callee-saved and caller-saved registers (preserving rdi/rsi/rdx/r10/r8/r9).
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    popq %r9
    popq %r8
    popq %r10
    popq %rdx
    popq %rsi
    popq %rdi
    popq %rax                   // Syscall return value (or negative errno)

    // Stack now holds: [0]=r11 (RFLAGS), [8]=rcx (RIP), [16]=user_rsp.
    movq 0(%rsp), %r11
    andl $0x00250FD7, %r11d     // Clear reserved bits, IOPL, NT, VM, VIF, VIP (zero-extends u64)
    orl $0x2, %r11d             // Ensure reserved bit 1 is set
    movq 8(%rsp), %rcx

    // Use iretq fallback if TF (bit 8) or RF (bit 16) is set.
    testl $0x10100, %r11d
    jnz .Lsyscall_iret_fallback

    // Normal canonical lower-half return via sysretq.
    movq 16(%rsp), %rsp
    swapgs
    sysretq

.Lsyscall_iret_fallback:
    // Still on kernel stack with kernel GS_BASE and IF=0.
    // Reuse [0..24] plus 16 extra bytes to build the 5-qword iretq frame (RIP, CS, RFLAGS, RSP, SS).
    // Only clobbers rcx (already defined as clobbered by `syscall`).
    subq $16, %rsp
    movq %rcx, 0(%rsp)          // RIP
    movq $0x23, 8(%rsp)         // USER_CS_RPL
    movq %r11, 16(%rsp)         // sanitized RFLAGS
    movq 32(%rsp), %rcx         // load user_rsp
    movq %rcx, 24(%rsp)         // RSP
    movq $0x1B, 32(%rsp)        // USER_DS_RPL
    swapgs
    iretq

.Lsyscall_bad_rip:
    // Still on kernel stack with kernel GS_BASE and IF=0.
    movq %rcx, %rdi
    andq $-16, %rsp
    call {bad_rip_handler}
.Lsyscall_bad_rip_hang:
    cli
    hlt
    jmp .Lsyscall_bad_rip_hang

// Enters Ring-3 for `ring3_self_test()`, saving kernel return context so `ring3_selftest_exit`
// can unwind directly back to the Rust caller.
.global ring3_selftest_enter
ring3_selftest_enter:
    // SysV ABI: rdi=user_rip, rsi=user_rsp, rdx=user_rdi, rcx=user_rsi, r8=saved_rsp_slot
    pushfq
    pushq %rbx
    pushq %rbp
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq %rsp, (%r8)

    cli
    // Load Ring-3 data selector into DS/ES; leave GS selector untouched to preserve GS_BASE MSRs.
    movw $0x1B, %ax
    movw %ax, %ds
    movw %ax, %es

    // Build iretq frame: SS, RSP, RFLAGS (IF=0 for self-test), CS, RIP.
    pushq $0x1B
    pushq %rsi
    pushq $0x02
    pushq $0x23
    pushq %rdi

    // Set Ring-3 entry arguments and clear caller-saved scratch registers.
    movq %rdx, %rdi
    movq %rcx, %rsi
    xorl %eax, %eax
    xorl %edx, %edx
    xorl %ecx, %ecx
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    xorl %r10d, %r10d
    xorl %r11d, %r11d

    swapgs
    iretq

// Unwinds directly back to `ring3_selftest_enter`'s caller in ring 0.
// Caller must already have restored kernel GS_BASE (as `syscall_entry` does).
.global ring3_selftest_exit
ring3_selftest_exit:
    // SysV ABI: rdi=saved_rsp
    cli
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es

    movq %rdi, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbp
    popq %rbx
    popfq
    ret

// Position-independent Ring-3 test payload copied into a R+X+PTE_USER page.
.section .rodata, "a", @progbits
.align 16
.global _ring3_selftest_start
_ring3_selftest_start:
.code64
    // Confirm execution is genuinely at CPL=3.
    movw %cs, %ax
    andw $3, %ax
    cmpw $3, %ax
    jne .Lring3_fail

    // 1. DEBUG_WRITE(ptr=rdi, len=rsi) -> rax = 1
    movl $1, %eax
    syscall
    movq %rax, %r12

    // 2. NOP() -> rax = 0, with sentinel in rdi to verify preservation across sysretq.
    movq $0x12345678, %rdi
    xorl %eax, %eax
    syscall

    testq %rax, %rax
    jnz .Lring3_fail
    cmpq $0x12345678, %rdi
    jne .Lring3_fail
    cmpq %rsi, %r12
    jne .Lring3_fail

    // 3. Exercise the RW+NX+PTE_USER stack page.
    pushq %r12
    popq %r13
    cmpq %rsi, %r13
    jne .Lring3_fail

    // 4. PROCESS_EXIT(42) -> rax = 11, rdi = 42
    movl $11, %eax
    movl $42, %edi
    syscall
    ud2

.Lring3_fail:
    movl $11, %eax
    movl $1, %edi
    syscall
    ud2
.global _ring3_selftest_end
_ring3_selftest_end:
"#,
    dispatch = sym x86_64_syscall_dispatch,
    bad_rip_handler = sym x86_64_syscall_bad_rip,
    options(att_syntax),
);
