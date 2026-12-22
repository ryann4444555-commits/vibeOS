//! 64-bit Interrupt Descriptor Table (IDT), [`TrapFrame`], and early CPU exception handlers.
//!
//! Installs stubs for all 32 architectural exception vectors (0..=31), explicitly covering
//! `#DE` (0), `#UD` (6), `#DF` (8, on IST1), `#GP` (13), and `#PF` (14). Fatal exceptions dump
//! vector name/number, error code, RIP, CR2 (for `#PF`), CS, RFLAGS, RSP, SS, and GPRs to COM1
//! via the lock-free emergency writer, then enter `cli; hlt`.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use super::cpu;
use super::gdt::{self, DescriptorTablePointer};
use super::uart16550;

const IDT_ENTRIES: usize = 256;
const EXCEPTION_STUB_COUNT: usize = 32;
const GATE_INTERRUPT: u8 = 0x8E; // Present=1, DPL=0, 64-bit interrupt gate.

const IRQ_VEC_TIMER: u8 = 0x40;
const IRQ_VEC_RESCHED: u8 = 0x41;
const IRQ_VEC_UART: u8 = 0x44;
const IRQ_VEC_PS2: u8 = 0x45;
const IRQ_VEC_SPURIOUS: u8 = 0xFF;

/// Saved CPU register state passed to exception handlers. Layout matches `isr_common` below.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct TrapFrame {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
    pub vector: u64,
    pub error_code: u64,
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

const _: () = assert!(size_of::<TrapFrame>() == 176);

#[repr(C)]
#[derive(Clone, Copy)]
struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

const _: () = assert!(size_of::<IdtEntry>() == 16);

impl IdtEntry {
    const fn missing() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            reserved: 0,
        }
    }

    fn set_handler(&mut self, handler: u64, ist: u8) {
        self.offset_low = handler as u16;
        self.selector = gdt::KERNEL_CS;
        self.ist = ist & 0x07;
        self.type_attr = GATE_INTERRUPT;
        self.offset_mid = (handler >> 16) as u16;
        self.offset_high = (handler >> 32) as u32;
        self.reserved = 0;
    }
}

#[repr(C, align(16))]
struct AlignedIdt(UnsafeCell<[IdtEntry; IDT_ENTRIES]>);

// SAFETY: written only once during single-threaded `init()` guarded by `INITIALIZED`; read
// subsequently by the CPU hardware only.
unsafe impl Sync for AlignedIdt {}

static IDT: AlignedIdt = AlignedIdt(UnsafeCell::new([IdtEntry::missing(); IDT_ENTRIES]));
static INITIALIZED: AtomicBool = AtomicBool::new(false);
static IRQ_HANDLER_TIMER: AtomicUsize = AtomicUsize::new(0);
static IRQ_HANDLER_RESCHED: AtomicUsize = AtomicUsize::new(0);
static IRQ_HANDLER_SPURIOUS: AtomicUsize = AtomicUsize::new(0);
static EXTRA_IRQ_HANDLERS: [AtomicUsize; IDT_ENTRIES] =
    [const { AtomicUsize::new(0) }; IDT_ENTRIES];

unsafe extern "C" {
    static isr_stub_table: [u64; EXCEPTION_STUB_COUNT];
    static irq_stub_timer: u8;
    static irq_stub_resched: u8;
    static irq_stub_uart: u8;
    static irq_stub_ps2: u8;
    static irq_stub_spurious: u8;
}

/// Initializes and loads the IDT with handlers for exceptions 0..=31 and IRQ vectors
/// `0x40` (timer), `0x41` (resched IPI), `0x44` (COM1 RX), `0x45` (PS/2 kbd), and `0xFF` (spurious).
pub fn init() {
    if INITIALIZED
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        reload();
        return;
    }

    let idt_ptr = IDT.0.get();
    let table_ptr = core::ptr::addr_of!(isr_stub_table).cast::<u64>();
    for vec in 0..EXCEPTION_STUB_COUNT {
        // SAFETY: `isr_stub_table` contains `EXCEPTION_STUB_COUNT` static code addresses.
        let stub_addr = unsafe { table_ptr.add(vec).read() };
        // Double fault (#DF, vector 8) uses IST1 so even a kernel stack overflow can report.
        let ist = if vec == 8 { 1 } else { 0 };
        // SAFETY: `INITIALIZED` CAS grants exclusive access during early single-CPU boot.
        unsafe { (*idt_ptr)[vec].set_handler(stub_addr, ist) };
    }

    // SAFETY: `INITIALIZED` CAS grants exclusive access during early single-CPU boot, and the
    // IRQ stub symbols refer to valid `.text` interrupt entry stubs.
    unsafe {
        (*idt_ptr)[IRQ_VEC_TIMER as usize]
            .set_handler(core::ptr::addr_of!(irq_stub_timer) as u64, 0);
        (*idt_ptr)[IRQ_VEC_RESCHED as usize]
            .set_handler(core::ptr::addr_of!(irq_stub_resched) as u64, 0);
        (*idt_ptr)[IRQ_VEC_UART as usize]
            .set_handler(core::ptr::addr_of!(irq_stub_uart) as u64, 0);
        (*idt_ptr)[IRQ_VEC_PS2 as usize]
            .set_handler(core::ptr::addr_of!(irq_stub_ps2) as u64, 0);
        (*idt_ptr)[IRQ_VEC_SPURIOUS as usize]
            .set_handler(core::ptr::addr_of!(irq_stub_spurious) as u64, 0);
    }

    reload();
}

/// Reloads the shared IDT register (`lidt`) on the calling CPU (used by APs during SMP bring-up).
pub fn reload() {
    if !INITIALIZED.load(Ordering::Acquire) {
        return;
    }
    let idtr = DescriptorTablePointer {
        limit: (size_of::<[IdtEntry; IDT_ENTRIES]>() - 1) as u16,
        base: IDT.0.get() as u64,
    };

    // SAFETY: `IDT` has static lifetime and all installed entries point to valid `.text` stubs.
    unsafe {
        asm!(
            "lidt [{0}]",
            in(reg) &idtr,
            options(readonly, nostack, preserves_flags),
        );
    }
}

/// Registers a callback for IRQ vectors (`0x40`, `0x41`, `0xFF`, or any vector `>= 0x20`).
pub fn register_irq_handler(vector: u8, handler: fn()) {
    let addr = handler as *const () as usize;
    match vector {
        IRQ_VEC_TIMER => IRQ_HANDLER_TIMER.store(addr, Ordering::Release),
        IRQ_VEC_RESCHED => IRQ_HANDLER_RESCHED.store(addr, Ordering::Release),
        IRQ_VEC_SPURIOUS => IRQ_HANDLER_SPURIOUS.store(addr, Ordering::Release),
        v if v >= 0x20 => EXTRA_IRQ_HANDLERS[v as usize].store(addr, Ordering::Release),
        _ => {}
    }
}

#[unsafe(no_mangle)]
extern "C" fn x86_64_irq_handler(vector: u64) {
    let vec = vector as u8;
    let addr = match vec {
        IRQ_VEC_TIMER => IRQ_HANDLER_TIMER.load(Ordering::Acquire),
        IRQ_VEC_RESCHED => IRQ_HANDLER_RESCHED.load(Ordering::Acquire),
        IRQ_VEC_SPURIOUS => IRQ_HANDLER_SPURIOUS.load(Ordering::Acquire),
        v => EXTRA_IRQ_HANDLERS[v as usize].load(Ordering::Acquire),
    };
    if addr != 0 {
        // SAFETY: `register_irq_handler` only stores valid `fn()` pointers.
        let handler: fn() = unsafe { core::mem::transmute::<usize, fn()>(addr) };
        handler();
    } else if vec != IRQ_VEC_SPURIOUS {
        // Acknowledge unhandled non-spurious vectors so LAPIC ISR does not stay wedged.
        super::apic::eoi();
    }
}

fn exception_name(vector: u64) -> &'static str {
    match vector {
        0 => "#DE Divide Error",
        1 => "#DB Debug",
        2 => "NMI Interrupt",
        3 => "#BP Breakpoint",
        4 => "#OF Overflow",
        5 => "#BR BOUND Range Exceeded",
        6 => "#UD Invalid Opcode",
        7 => "#NM Device Not Available",
        8 => "#DF Double Fault",
        9 => "Coprocessor Segment Overrun",
        10 => "#TS Invalid TSS",
        11 => "#NP Segment Not Present",
        12 => "#SS Stack-Segment Fault",
        13 => "#GP General Protection Fault",
        14 => "#PF Page Fault",
        16 => "#MF x87 Floating-Point Error",
        17 => "#AC Alignment Check",
        18 => "#MC Machine Check",
        19 => "#XM SIMD Floating-Point Exception",
        20 => "#VE Virtualization Exception",
        21 => "#CP Control Protection Exception",
        28 => "#HV Hypervisor Injection Exception",
        29 => "#VC VMM Communication Exception",
        30 => "#SX Security Exception",
        _ => "Reserved/Unknown Exception",
    }
}

#[unsafe(no_mangle)]
extern "C" fn x86_64_exception_handler(frame: &mut TrapFrame) {
    // Recover ring-0 usercopy page faults (#PF, vector 14) via the exception fixup table.
    if frame.vector == 14 && (frame.cs & 3) == 0 {
        if let Some(target) = crate::proc::usercopy::fixup_target(frame.rip) {
            frame.rip = target;
            return;
        }
    }

    let name = exception_name(frame.vector);
    let cr2 = if frame.vector == 14 { cpu::read_cr2() } else { 0 };
    if super::fbcon::is_ready() {
        super::fbcon::emergency_panic(
            "CPU EXCEPTION",
            name,
            frame.vector,
            frame.error_code,
            frame.rip,
            frame.rsp,
            cr2,
        );
    }
    uart16550::emergency_write_fmt(format_args!(
        "\n*** EXCEPTION: {} (vector {}) ***\n",
        name, frame.vector
    ));
    uart16550::emergency_write_fmt(format_args!(
        "  err={:#018x}  rip={:#018x}  cs={:#x}\n",
        frame.error_code, frame.rip, frame.cs
    ));
    if frame.vector == 14 {
        uart16550::emergency_write_fmt(format_args!("  cr2={:#018x}\n", cr2));
    }
    uart16550::emergency_write_fmt(format_args!(
        "  rflags={:#018x}  rsp={:#018x}  ss={:#x}\n",
        frame.rflags, frame.rsp, frame.ss
    ));
    uart16550::emergency_write_fmt(format_args!(
        "  rax={:#018x}  rbx={:#018x}  rcx={:#018x}  rdx={:#018x}\n",
        frame.rax, frame.rbx, frame.rcx, frame.rdx
    ));
    uart16550::emergency_write_fmt(format_args!(
        "  rsi={:#018x}  rdi={:#018x}  rbp={:#018x}\n",
        frame.rsi, frame.rdi, frame.rbp
    ));
    uart16550::emergency_write_fmt(format_args!(
        "  r8 ={:#018x}  r9 ={:#018x}  r10={:#018x}  r11={:#018x}\n",
        frame.r8, frame.r9, frame.r10, frame.r11
    ));
    uart16550::emergency_write_fmt(format_args!(
        "  r12={:#018x}  r13={:#018x}  r14={:#018x}  r15={:#018x}\n",
        frame.r12, frame.r13, frame.r14, frame.r15
    ));
    cpu::hlt_forever()
}

global_asm!(
    r#"
.section .text, "ax", @progbits
.code64

// Common entry: expects CPU-pushed (or dummy 0) error code at (%rsp + 8) and vector at (%rsp).
// RSP is 16-byte aligned before pushing the 15 GPRs? Check:
//   CPU pushes 5 qwords (ss, rsp, rflags, cs, rip) -> rsp % 16 == 8
//   error_code pushed (1 qword)                    -> rsp % 16 == 0
//   vector pushed (1 qword)                        -> rsp % 16 == 8
//   15 GPRs pushed (15 qwords)                     -> rsp % 16 == 0 (SysV ABI aligned for call)
isr_common:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15

    movq %rsp, %rdi
    cld
    call {handler}

    // Handler returned: restore TrapFrame in exact reverse push order and resume via iretq
    // (used for recovered ring-0 usercopy #PF fixups).
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $16, %rsp
    iretq

// Vectors without a hardware error code push a dummy 0.
isr_stub_0:  pushq $0; pushq $0;  jmp isr_common
isr_stub_1:  pushq $0; pushq $1;  jmp isr_common
isr_stub_2:  pushq $0; pushq $2;  jmp isr_common
isr_stub_3:  pushq $0; pushq $3;  jmp isr_common
isr_stub_4:  pushq $0; pushq $4;  jmp isr_common
isr_stub_5:  pushq $0; pushq $5;  jmp isr_common
isr_stub_6:  pushq $0; pushq $6;  jmp isr_common
isr_stub_7:  pushq $0; pushq $7;  jmp isr_common
// Vector 8 (#DF) pushes hardware error code.
isr_stub_8:            pushq $8;  jmp isr_common
isr_stub_9:  pushq $0; pushq $9;  jmp isr_common
// Vectors 10..=14 push hardware error code.
isr_stub_10:           pushq $10; jmp isr_common
isr_stub_11:           pushq $11; jmp isr_common
isr_stub_12:           pushq $12; jmp isr_common
isr_stub_13:           pushq $13; jmp isr_common
isr_stub_14:           pushq $14; jmp isr_common
isr_stub_15: pushq $0; pushq $15; jmp isr_common
isr_stub_16: pushq $0; pushq $16; jmp isr_common
// Vector 17 (#AC) pushes hardware error code.
isr_stub_17:           pushq $17; jmp isr_common
isr_stub_18: pushq $0; pushq $18; jmp isr_common
isr_stub_19: pushq $0; pushq $19; jmp isr_common
isr_stub_20: pushq $0; pushq $20; jmp isr_common
// Vector 21 (#CP) pushes hardware error code.
isr_stub_21:           pushq $21; jmp isr_common
isr_stub_22: pushq $0; pushq $22; jmp isr_common
isr_stub_23: pushq $0; pushq $23; jmp isr_common
isr_stub_24: pushq $0; pushq $24; jmp isr_common
isr_stub_25: pushq $0; pushq $25; jmp isr_common
isr_stub_26: pushq $0; pushq $26; jmp isr_common
isr_stub_27: pushq $0; pushq $27; jmp isr_common
isr_stub_28: pushq $0; pushq $28; jmp isr_common
// Vectors 29 (#VC) and 30 (#SX) push hardware error code.
isr_stub_29:           pushq $29; jmp isr_common
isr_stub_30:           pushq $30; jmp isr_common
isr_stub_31: pushq $0; pushq $31; jmp isr_common

.section .rodata, "a", @progbits
.align 8
.global isr_stub_table
isr_stub_table:
    .quad isr_stub_0
    .quad isr_stub_1
    .quad isr_stub_2
    .quad isr_stub_3
    .quad isr_stub_4
    .quad isr_stub_5
    .quad isr_stub_6
    .quad isr_stub_7
    .quad isr_stub_8
    .quad isr_stub_9
    .quad isr_stub_10
    .quad isr_stub_11
    .quad isr_stub_12
    .quad isr_stub_13
    .quad isr_stub_14
    .quad isr_stub_15
    .quad isr_stub_16
    .quad isr_stub_17
    .quad isr_stub_18
    .quad isr_stub_19
    .quad isr_stub_20
    .quad isr_stub_21
    .quad isr_stub_22
    .quad isr_stub_23
    .quad isr_stub_24
    .quad isr_stub_25
    .quad isr_stub_26
    .quad isr_stub_27
    .quad isr_stub_28
    .quad isr_stub_29
    .quad isr_stub_30
    .quad isr_stub_31

.section .text, "ax", @progbits
.code64

// Common IRQ entry for vectors without hardware error codes.
// Saves caller-saved GPRs + callee-saved rbx (used to preserve original rsp across SysV
// 16-byte stack alignment), invokes `x86_64_irq_handler(vector)`, restores state, and `iretq`s.
irq_common:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %rbx

    movq 80(%rsp), %rdi
    movq %rsp, %rbx
    andq $-16, %rsp
    cld
    call {irq_handler}
    movq %rbx, %rsp

    popq %rbx
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    addq $8, %rsp
    iretq

.global irq_stub_timer
irq_stub_timer:    pushq $0x40; jmp irq_common
.global irq_stub_resched
irq_stub_resched:  pushq $0x41; jmp irq_common
.global irq_stub_uart
irq_stub_uart:     pushq $0x44; jmp irq_common
.global irq_stub_ps2
irq_stub_ps2:      pushq $0x45; jmp irq_common
.global irq_stub_spurious
irq_stub_spurious: pushq $0xFF; jmp irq_common
"#,
    handler = sym x86_64_exception_handler,
    irq_handler = sym x86_64_irq_handler,
    options(att_syntax),
);
