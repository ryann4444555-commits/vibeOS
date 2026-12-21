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
3. **Phase 3 — Userspace & `vibe-rt`**
   - `STAR`/`LSTAR`/`SFMASK` MSR setup + `SWAPGS` syscall trampoline.
   - `libs/rt/src/sys.rs` `cfg(target_arch = "x86_64")` `syscall` + `ud2`.
   - `proc/elf.rs` accepting `EM_X86_64` (62) and `proc/usercopy.rs` with `SMAP`/`stac`/`clac` (or page-fault fixup table).
   - Gate ARM-specific tests in `user/tests/` behind `#[cfg(target_arch = "aarch64")]`.
   - Boot `/bin/init` + `/bin/sh` over serial console on KVM.
4. **Phase 4 — VirtIO-PCI & Graphical Desktop**
   - Wire x86 PCI configuration space access (legacy `0xCF8/0xCFC` or ECAM from ACPI `MCFG`).
   - Reuse existing `drivers/virtio/{blk,net,gpu,input,rng}.rs` over `virtio-pci` with MSI/MSI-X -> LAPIC vectors.
   - Boot full graphical desktop (`compositor`, `terminal`, `files`, `editor`, `calc`, `monitor`, `settings`) under QEMU x86_64 + KVM.
5. **Phase 5 — Optional Bare-Metal Notes (Celeron 1007U, out of scope for Phase 1–4)**
   - Separate follow-up drivers required for bare-metal on this laptop: Legacy BIOS/GRUB Multiboot2, Intel AHCI (`8086:1e03`), VBE/GOP linear framebuffer (`8086:0156`), USB xHCI/EHCI (`8086:1e31`, `1e2d`, `1e26`), Atheros QCA8172 (`1969:10a0`), Atheros AR9485 Wi-Fi (`168c:0032`), Intel HDA (`8086:1e20`).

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
- **Build/CI status:** Local host has no `rustc`/`cargo`/`qemu-system-x86_64`; Phases 1 and 2 are verified GREEN via GitHub Actions (`.github/workflows/x86_64-ci.yml`) on mirror repo `ryann4444555-commits/vibeOS` (`vibeos-x86_64-phase2` artifact containing `vibe-kernel-x86_64.elf` + `serial-x86_64.log` for local KVM testing). Note: `deepocean0075-star` is shadow-flagged on GitHub, so CI runs on `ryann`.
