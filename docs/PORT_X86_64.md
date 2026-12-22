# vibeOS `x86_64` Porting Plan (QEMU + KVM Target)

Goal: port vibeOS to run natively on **`x86_64` under QEMU + KVM** (keeping all existing `aarch64` support intact and preserving vibeOS's core rules from [`CLAUDE.md`](../CLAUDE.md): zero third-party crates, stable Rust, W^X, tickless SMP, confined `unsafe` with `// SAFETY:` comments, and pure host-testable libraries).

Target host baseline that motivated this port:
- CPU: Intel Celeron 1007U (`x86_64`, 2 cores / 2 threads, VT-x / `/dev/kvm`)
- RAM: 1.8 GiB total (build must work without `fat LTO` and with low parallelism `-j 1`)
- Boot: QEMU `q35` or `pc` with `-accel kvm -cpu host` (Legacy BIOS / PVH / Multiboot2)

---

## 1. Reuse vs Rewrite Surface

Roughly ~85% of the repository is already architecture-independent:

| Layer | Status | Notes |
|---|---|---|
| `libs/*` pure crates (`gfx`, `ui`, `proto`, `wm`, `term`, `fs`, `fdt`, `net`, `http`, `json`, `html`, `agent`, `crypto`, `tls`, `ssh`, `flate`, `archive`, `text`, `abi`, `app`) | **Reusable as-is** | Zero syscalls; keep existing host tests passing. `vibe-crypto` will need x86_64 asm inspection of `ct` paths before release trust. |
| `user/*` apps (42 programs except arch-specific tests) | **Reusable as-is** | Rebuilt for `x86_64-unknown-none`. Only `user/tests/` contains ARM64 inline asm (`cntvct_el0`, `s3_3_c4_c2_5`, `ldxr`/`cas`, `sctlr_el1`, `udf #0`). |
| `libs/rt/src/sys.rs` | **Small port (1 file)** | Replace `svc #0` (`x8`, `x0..x5`) with x86_64 `syscall` (`rax`, `rdi, rsi, rdx, r10, r8, r9`). Replace `udf #0` trap helper with `ud2`. |
| `kernel/src/arch/x86_64/` | **New (~2.5k–3.5k LOC)** | Mirror of `kernel/src/arch/aarch64/` (currently 2,701 LOC). |
| `kernel/src/mm/layout.rs`, `vm.rs`, `proc/usercopy.rs`, `proc/elf.rs` | **Small port** | Canonical 48-bit virtual layout matches arm64 well (`0xFFFF_0000_0000_0000` direct map, `0xFFFF_FFFF_8000_0000` kernel image); swap PTE bits, CR3/INVLPG, SMAP/SMEP, `EM_X86_64`. |
| `kernel/src/console/` | **Add 16550 UART driver** | Keep existing lock/ring TX architecture (`console/mod.rs`), add `uart16550.rs` (COM1 `0x3F8` port I/O) behind a console backend trait/cfg. |
| `kernel/src/drivers/virtio/` | **Mostly reusable** | **VirtIO-PCI** (`virtio/pci.rs`, `transport.rs`) is already implemented; wire PCI ECAM/config port I/O (`0xCF8/0xCFC` or MCFG) and MSI/MSI-X via IOAPIC/LAPIC. |
| `kernel/src/irq/` & `kernel/src/time/timer.rs` | **Backend split** | Replace direct `crate::arch::gic` / `crate::dtb::Fdt` calls with arch-neutral `irq::init()` & `time::timer::init()` hooks backed by GIC+DTB (`aarch64`) or LAPIC+IOAPIC+ACPI/MP (`x86_64`). |
| `kernel/src/dtb/` | **Platform discovery split** | Introduce a tiny `platform::BootInfo` struct (RAM ranges, initrd span, cmdline, framebuffer, ACPI RSDP / DTB pointer, CPU count/APIC IDs) populated by DTB on `aarch64` and by Multiboot2/PVH + minimal ACPI MADT on `x86_64`. |
| `kernel/linker-x86_64.ld` & `kernel/build.rs` | **New linker script** | Select linker script by `CARGO_CFG_TARGET_ARCH`. |
| `xtask/src/qemu.rs`, `xtask/src/userland.rs`, `xtask/src/main.rs` | **Extend for `--arch x86_64`** | Add `Accel::Kvm` for `all(target_os = "linux", target_arch = "x86_64")`, `qemu-system-x86_64 -machine q35 -accel kvm -cpu host`, and `USER_TARGET = x86_64-unknown-none`. |
| `.cargo/config.toml` & `rust-toolchain.toml` | **Extend** | Add `x86_64-unknown-none` target and 4 KiB page alignment flags for zero-copy W^X ELF mapping. |

---

## 2. Virtual Address Layout (`x86_64` 4-level paging, 48-bit)

The existing `aarch64` layout in `kernel/src/mm/layout.rs` already uses canonical `x86_64` addresses:

```text
0x0000_0000_0000_0000 .. 0x0000_7fff_ffff_ffff   user (per-process PML4 lower half, PCID optional)
0xffff_8880_0000_0000 .. +64 TiB                 direct map of RAM (note: 0xffff_0000... is NOT canonical on x86_64!)
0xffff_c900_0000_0000 .. +1 TiB                  ioremap window (device MMIO)
0xffff_ca00_0000_0000 .. +1 TiB                  kernel stacks (64 KiB slots, 32 KiB guard)
0xffff_cb00_0000_0000 .. +1 TiB                  vmap window
0xffff_ffff_8000_0000 .. +1 GiB                  kernel image (W^X per section, -mcmodel=kernel)
```

> **Important architectural catch:** On 48-bit `x86_64`, the upper canonical half starts at **`0xFFFF_8000_0000_0000`** (NOT `0xFFFF_0000_0000_0000` as on `aarch64` TTBR1), and the lower canonical half ends at **`0x0000_7FFF_FFFF_FFFF`** (128 TiB each). `kernel/src/mm/layout.rs` and `DIRECT_MAP_BASE` must be `cfg(target_arch)`-selected!

---

## 3. Boot Protocol Choice

For **Phase 1 (QEMU + KVM)**:
- **Phase 1 boot protocol (implemented):** **Xen PVH (`XEN_ELFNOTE_PHYS32_ENTRY = 18` in `PT_NOTE`, ELF64)**.
  - Chosen because `qemu-system-x86_64 -machine q35 -cpu qemu64 -kernel <elf>` natively boots ELF64 PVH kernels directly without GRUB or a disk image (QEMU `-kernel` does **not** directly boot Multiboot2 ELF64 images).
  - PVH enters flat 32-bit protected mode (`CR0.PE = 1`, `CR0.PG = 0`, flat 4 GiB segments, `%ebx` = physical address of `hvm_start_info`) at `_start32` (`0x0020_0000`).
  - Low-physical `.boot` sections (`boot_rx`, `boot_ro`, `boot_rw`) sit at `0x0020_0000` (VMA = LMA); higher-half kernel sections (`text`, `rodata`, `data`) sit at `0xFFFF_FFFF_8000_0000` (LMA `0x0040_0000`), all 4 KiB page-aligned with explicit W^X `PHDRS`.
- **Future bare-metal option (Phase 5):** Optional Multiboot2 header can be added later if GRUB Legacy BIOS boot on the Celeron 1007U is desired.
- Trampoline flow (`kernel/src/arch/x86_64/boot.rs`):
  1. Save `%ebx` (`hvm_start_info` physical address) and verify CPUID extended leaf `0x8000_0001` long mode (`EDX[29]`) + NX (`EDX[20]`).
  2. Zero and populate 7 static `.boot_pt` 4-level page-table pages (1 GiB identity map RW, 1 GiB direct map at `0xFFFF_8880_0000_0000` RW+NX, 64 MiB kernel map at `0xFFFF_FFFF_8000_0000` -> `0x0040_0000`; Phase 2 replaces this with strict 4 KiB W^X tables).
  3. Enable PAE (`CR4.PAE`), load `CR3`, set `EFER.LME | EFER.NXE`, enable paging and write-protect (`CR0.PG | CR0.WP`), load 64-bit boot GDT, and far-jump to `.code64` -> higher-half `primary_high`.
  4. Zero `.bss`, switch `%rsp` to 64 KiB `BOOT_STACK`, and call `kmain_x86_64(boot_info_phys)`.
  5. `early_init()` initializes COM1 (`0x3F8`, 115200 8N1), permanent 64-bit GDT/TSS (IST1 `#DF`), and IDT (vectors `0..=31`), then `kmain_x86_64` prints the boot banner, CPUID info, and readiness status before entering an idle `hlt` loop.

---

## 4. Syscall ABI Mapping (`vibe-abi` stays unchanged)

Syscall numbers and errno conventions in `libs/abi` remain identical (`x8` -> `rax`, return -> `rax`, negative = `-errno`):

| Logical | `aarch64` | `x86_64` (`syscall`) |
|---|---|---|
| Syscall number | `x8` | `rax` |
| Args 0..5 | `x0..x5` | `rdi, rsi, rdx, r10, r8, r9` |
| Return value | `x0` | `rax` |
| Clobbered by hw | — | `rcx` (saved RIP), `r11` (saved RFLAGS) |
| Entry/exit | `svc #0` / `eret` | `syscall` / `sysretq` (with `SWAPGS` + kernel stack switch) |

*(Note: `r10` replaces `rcx` as arg 3 because `syscall` clobbers `rcx` with user `RIP` — standard System V/Linux convention.)*

---

## 5. Phased Implementation Milestones

Each phase must build and pass in `qemu-system-x86_64 -accel kvm -cpu host -display none -serial stdio`:

1. **Phase 1 — Boot & Serial Hello (`kmain`)** *(verified GREEN in GitHub Actions CI run `50785248443`, commit `7dec165`)*
   - Added `x86_64-unknown-none` target (`rust-toolchain.toml`, `.cargo/config.toml` with `-C relocation-model=static` and 4 KiB page flags), `kernel/linker-x86_64.ld`, and `kernel/build.rs` arch selection (Xen PVH ELF64 direct boot).
   - Gated `kernel/src/arch/mod.rs`, `kernel/src/mm/layout.rs` (canonical 48-bit layout), `kernel/src/main.rs` (`kmain_x86_64`), and `kernel/src/panic.rs` with `#[cfg(target_arch = "...")]` while preserving `aarch64` 100%.
   - Implemented `kernel/src/arch/x86_64/{mod,boot,cpu,gdt,idt,uart16550}.rs` reaching Rust `kmain_x86_64` and printing CPUID info, PVH `hvm_start_info` physical address, layout constants, and GDT/TSS/IDT readiness over COM1 (`0x3F8`).
   - Added Linux `x86_64` `Accel::Kvm` detection in `xtask/src/qemu.rs`, `x86_64` `syscall`/`ud2` in `libs/rt/src/sys.rs`, and `.github/workflows/x86_64-ci.yml`.
2. **Phase 2 — Memory, Interrupts, Timer, SMP** *(verified GREEN in GitHub Actions CI run `50794499311`, commit `f9ac7f2`, `-smp 2`)*
   - PVH boot info parser (`arch/x86_64/pvh.rs`): `hvm_start_info` magic/memmap parsing (`127 MiB` across 2 RAM regions, `rsdp=0xf5290`).
   - Strict 4 KiB W^X 4-level paging (`arch/x86_64/mmu.rs`): `.text` R+X, `.rodata` R+NX, `.data`/`.bss` RW+NX, direct map RW+NX, `IOREMAP_BASE` UC MMIO mapping, AP trampoline `0x8000` R+X / mailbox `0x9000` RW+NX.
   - Zero-alloc ACPI RSDP/RSDT/XSDT/MADT parser (`arch/x86_64/acpi.rs`), LAPIC/IOAPIC + 8259 PIC masking (`apic.rs`), PIT ch2-calibrated tickless one-shot LAPIC timer (`timer.rs`, `ticks_per_ms=62428`), and IDT IRQ stubs (`0x40`/`0x41`/`0xFF`) + `idt::reload()`.
   - Cooperative callee-saved context switch (`context.rs`), FXSAVE/FXRSTOR FPU init (`fpu.rs`), and INIT-SIPI-SIPI AP bring-up (`smp.rs`, `online cpus=2/2` on QEMU `q35`).
3. **Phase 3 — Userspace & `vibe-rt`** *(verified GREEN in GitHub Actions CI run `50898803407`, commit `f9707ae`, `-smp 2`, AND confirmed on bare-metal Celeron 1007U KVM `-smp 2`)*
   - GDT reordered for `IA32_STAR`/`SYSRET` (`0x08` KCS, `0x10` KDS, `0x18` UDS `0x1B`, `0x20` UCS `0x23`, `0x28` TSS 16-byte with `IST1` `#DF`, `A=1` pre-set) + `gdt::set_kernel_rsp0()`.
   - Per-CPU `IA32_GS_BASE` / `IA32_KERNEL_GS_BASE` pool (`arch/x86_64/percpu.rs`, zero `static mut`).
   - `EFER.SCE`, `IA32_STAR`/`LSTAR`/`SFMASK` (`TF|IF|DF|NT|AC`), `SWAPGS` `syscall_entry` with canonical lower-half `rcx` check before `sysretq` + `iretq` fallback for `TF`/`RF` (`arch/x86_64/syscall.rs`).
   - Real Ring-3 execution self-test (`DEBUG_WRITE`, `NOP`, `PROCESS_EXIT(42)`) on strict W^X `PTE_USER` pages in PML4 slot 1 (`x86_64: hello from ring3 via syscall`, `x86_64: ring3 syscall ok`, `vibeOS x86_64: phase3 ok`).
   - `proc/elf.rs` (`EM_X86_64` = 62 validator + W^X/canonical/overlap self-test), `proc/usercopy.rs` (canonical lower-half bounds + SMAP `stac`/`clac` guard + fault landing pad), and `syscall/mod.rs` (`X86_64SyscallFrame` ABI mapping).
   - `libs/rt/src/sys.rs` audited (`syscall` / `ud2`); ARM64-only tests and `copy_dead_stack` callers gated in `user/tests/src/{child,t_crypto,t_polish,t_review,t_sched,t_ssh,t_stress,t_tls}.rs`.
   - `cargo check -p vibe-rt --target x86_64-unknown-none` and `cargo check -p tests --target x86_64-unknown-none` added to `.github/workflows/x86_64-ci.yml` and GREEN (artifact `vibeos-x86_64-phase3`).
4. **Phase 4 — `#PF` Fixup, Per-CPU SMP Syscall, ELF64 Ring-3 Exec, & VirtIO-PCI Probe** *(verified GREEN in GitHub Actions CI run `50902745645`, commit `76c74f2`, `-smp 2 -device virtio-rng-pci -device virtio-gpu-pci`, AND confirmed on bare-metal Celeron 1007U KVM)*
   - Zero-alloc ACPI `MCFG` parser (`arch/x86_64/acpi.rs`: `find_mcfg()` reusing validated RSDT/XSDT walker).
   - IDT vector 14 `#PF` ring-0 usercopy fixup recovery (`arch/x86_64/idt.rs` calling `proc::usercopy::fixup_target`, verified by `usercopy::x86_64_fault_fixup_self_test()` against unmapped `0x1_0000` and upper-half `0xFFFF_8000_0000_0000`) plus `EXTRA_IRQ_HANDLERS` and LAPIC EOI for future PCI MSI vectors.
   - Per-CPU GDT/TSS/`#DF` IST1 pools (`arch/x86_64/gdt.rs`: `init_ap`, `set_kernel_rsp0_for`) wired into `smp.rs` AP bring-up alongside `percpu::init_ap` and `syscall::init` (`ring3_ready_cpus == online_cpus == 2/2`).
   - Zero-alloc `EM_X86_64` ELF64 parser (`proc/elf.rs`: `parse_x86_64`, `build_ring3_smoke_elf`) + `syscall::exec_ring3_segments` executing a strict W^X 2-segment ELF64 binary (`.text` R+X, `.rodata` R-only, RIP-relative load -> `x86_64: hello from elf64 ring3`, `exit=7`).
   - PCI config space driver (`arch/x86_64/pci.rs`: ACPI `MCFG` ECAM mapped UC per bus with legacy `0xCF8`/`0xCFC` fallback, `virtio-pci` cap `0x09` walk, safe `COMMON_CFG` probe + clean reset): detected `ecam=true total=6 virtio=2 (rng=1 gpu=1)` on QEMU `q35`.
   - `#[cfg(target_arch)]` platform strings in `user/{about,settings,sh}` (`"x86_64"` / `"QEMU q35"`, `aarch64` preserved verbatim).
   - CI checks `vibe-rt`, `tests`, `init`, `sh`, `compositor`, `about`, and `settings` on `x86_64-unknown-none`, all 17 COM1 markers, artifact `vibeos-x86_64-phase4`.
5. **Phase 5 — UART RX IRQ Shell, IOAPIC Routing, VirtIO 1.0 RNG/GPU DMA, & Linked ELF64 Userland** *(verified GREEN in GitHub Actions CI run `50913472450`, commit `1fd1d3e`, `-smp 2 -device virtio-rng-pci -device virtio-gpu-pci`)*
   - Lock-free 256-byte COM1 RX ring buffer (`arch/x86_64/uart16550.rs`: `enable_rx_irq`, `handle_rx_irq`, `try_read_byte`, tickless `read_byte_irq_wait` using atomic `sti; hlt`), ISA IRQ4 -> vector `0x44` via IOAPIC honoring MADT ISOs (`arch/x86_64/apic.rs`: `route_isa_irq`), and `IRQ_VEC_UART = 0x44` stub (`arch/x86_64/idt.rs`, zero double EOI).
   - Real VirtIO 1.0 modern split-virtqueue DMA transactions (`arch/x86_64/pci.rs`): `virtio-rng-pci` returned 16B entropy (`84db9c511629cc346ce666ce67b2d6aa`) and `virtio-gpu-pci` `GET_DISPLAY_INFO` returned `1280x800 (enabled=1)`.
   - Tickless zero-alloc interactive serial diagnostic shell (`vibeOS> ` commands: `help info cpus mem pci rng gpu halt`), verified in CI via scripted `help`/`info` input.
   - Strict W^X 4 KiB-aligned static userland linker script (`user/linker-x86_64.ld`); real `rustc`-linked `EM_X86_64` `ET_EXEC` ELF64 binaries `true` and `false` built with `--config profile.release.lto=false` and verified (`entry=0x400000`, `.text` R+E, `.bss` RW, `W^X=strict`).
   - CI enforces all 23 Phase 1–5 COM1 markers and uploads `vibeos-x86_64-phase5` (`vibe-kernel-x86_64.elf`, `true-x86_64.elf`, `false-x86_64.elf`, `serial-x86_64.log`).
6. **Phase 6 — PVH Initrd `VIBEIMG1`, Isolated PML4 `/bin/true`+`/bin/false`, VirtIO-GPU 2D FB, & ACPI Poweroff** *(verified GREEN in GitHub Actions CI run `50947383757`, commit `1b6d6ef`, `-smp 2 -device virtio-rng-pci -device virtio-gpu-pci -initrd system-x86_64.img`, `QEMU exit code: 0`)*
   - PVH module parsing (`arch/x86_64/pvh.rs`: `HvmModlistEntry`, `first_module`, `module_slice`) + `FrameAllocator::reserve_range` in `mmu.rs` protecting `-initrd` and extending the direct map.
   - Isolated per-process PML4 helpers (`mmu::create_user_pml4`, `switch_cr3`, `free_user_pml4_lower`) and `syscall::exec_elf_in_pml4` passing valid `vibe_abi::StartupInfo` in `rdi` with `rsp % 16 == 8`.
   - Zero-alloc `VIBEIMG1` reader (`proc/elf.rs`: `image_entry_count`, `find_in_image`), verified executing real `rustc`-linked `bin/true` (`exit=0`) and `bin/false` (`exit=1`) from `system-x86_64.img` (`5054464` bytes).
   - Live VirtIO-GPU 2D framebuffer boot screen (`arch/x86_64/pci.rs`: `RESOURCE_CREATE_2D`, chained `RESOURCE_ATTACH_BACKING`, `SET_SCANOUT`, `TRANSFER_TO_HOST_2D`, `RESOURCE_FLUSH` at `640x480`, kept active on screen when `gpu_fb_ok == true`).
   - Interactive shell `poweroff` command (QEMU q35 `0x604` / PIIX4 `0xB004` ACPI shutdown -> clean `QEMU exit code: 0`), all 29 CI markers, artifact `vibeos-x86_64-phase6`.
7. **Phase 7 — Full `init`/`sh`, VirtIO-PCI Drivers, & Graphical Desktop (QEMU + KVM)**
   - Wire full `syscall::dispatch` handlers, scheduler/object/IPC glue, and MSI/MSI-X -> LAPIC vectors (`EXTRA_IRQ_HANDLERS`) for `drivers/virtio/{blk,net,gpu,input,rng}.rs`.
   - Pack and boot `/bin/init`, `/bin/sh`, and the graphical desktop (`compositor`, `terminal`, `files`, `editor`, `calc`, `monitor`, `settings`) under QEMU x86_64 + KVM (optional bare-metal Celeron 1007U drivers remain a separate follow-up: Legacy BIOS/GRUB Multiboot2, Intel AHCI `8086:1e03`, VBE/GOP `8086:0156`, USB xHCI/EHCI `8086:1e31`/`1e2d`/`1e26`, Atheros QCA8172 `1969:10a0`, AR9485 `168c:0032`, Intel HDA `8086:1e20`).

---

## 6. Low-RAM Build Strategy (Celeron 1007U, 1.8 GiB RAM)

To avoid swap thrashing / OOM when compiling on this host:
- Never use `--release` (`lto = "fat"`, `codegen-units = 1`) on 1.8 GiB RAM; add/use a dev or thin-LTO profile.
- Build with `CARGO_BUILD_JOBS=1` (`-j 1`).
- Start QEMU with `--mem 128 --smp 1` (headless) or `--mem 256` (desktop); vibeOS itself uses ~11 MiB idle.
- Install prerequisites on Debian 12 (bookworm):
  ```sh
  sudo apt update
  sudo apt install -y qemu-system-x86 build-essential curl
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  rustup target add x86_64-unknown-none
  ```
- **Build/CI status:** Local host has no `rustc`/`cargo`/`qemu-system-x86_64`; Phases 1–6 are verified GREEN via GitHub Actions (`.github/workflows/x86_64-ci.yml`) on mirror repo `ryann4444555-commits/vibeOS` (`vibeos-x86_64-phase6` artifact from run `50947383757` containing `vibe-kernel-x86_64.elf`, `system-x86_64.img`, `true-x86_64.elf`, `false-x86_64.elf`, and `serial-x86_64.log`). Phases 3 and 4 were also confirmed passing on bare-metal Celeron 1007U KVM (`-smp 2`). Note: `deepocean0075-star` is shadow-flagged on GitHub, so CI runs on `ryann`.
