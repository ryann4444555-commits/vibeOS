//! Static ELF64 (`ET_EXEC`) loader and validator.
//!
//! - On `aarch64`: loads `EM_AARCH64` (183) executables into a process [`Vm`].
//! - On `x86_64`: validates `EM_X86_64` (62) executables (W^X, canonical lower-half bounds,
//!   page congruence, non-overlapping segments, executable entry point).
//!
//! Every `PT_LOAD` segment is validated (inside the file, inside the user image window, page
//! congruent, no overlap, never writable *and* executable) before anything is mapped.
//! Read-only segments of files that live in physical memory (the system image) are mapped
//! **zero-copy** straight from the file's VMO, so program text is shared by every process
//! running it; writable segments get a private anonymous VMO initialised from the file, with
//! the `.bss` tail left to lazy zero-fill.

#[cfg(target_arch = "aarch64")]
use alloc::sync::Arc;
#[cfg(target_arch = "aarch64")]
use alloc::vec::Vec;

use vibe_abi::limits;
#[cfg(target_arch = "aarch64")]
use vibe_abi::vm as prot;

#[cfg(target_arch = "aarch64")]
use super::vm::{MMAP_BASE, Vm};
#[cfg(target_arch = "aarch64")]
use crate::arch::mmu::PAGE_SIZE;
#[cfg(target_arch = "aarch64")]
use crate::object::vmo::Vmo;
#[cfg(target_arch = "aarch64")]
use crate::object::{Error, KResult};

#[cfg(target_arch = "x86_64")]
const PAGE_SIZE: usize = crate::arch::x86_64::mmu::PAGE_SIZE as usize;

const PT_LOAD: u32 = 1;
const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;
#[cfg(target_arch = "aarch64")]
const EXPECTED_MACHINE: u16 = EM_AARCH64;
#[cfg(target_arch = "x86_64")]
const EXPECTED_MACHINE: u16 = EM_X86_64;
const ET_EXEC: u16 = 2;
const MAX_PHDRS: usize = 32;

/// The bytes of an executable plus, when available, a VMO over them for zero-copy mapping.
#[cfg(target_arch = "aarch64")]
pub struct Image<'a> {
    pub data: &'a dyn Fn(usize, &mut [u8]) -> KResult<()>,
    pub size: usize,
    pub vmo: Option<Arc<Vmo>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment {
    pub vaddr: usize,
    pub offset: usize,
    pub filesz: usize,
    pub memsz: usize,
    pub flags: u32,
}

#[cfg(target_arch = "aarch64")]
#[derive(Debug, PartialEq, Eq)]
pub struct Parsed {
    pub entry: usize,
    pub segments: Vec<Segment>,
}

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], o: usize) -> usize {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes")) as usize
}

/// Parses and validates the headers. Pure function of the file contents (unit-tested).
#[cfg(target_arch = "aarch64")]
pub fn parse(read: &dyn Fn(usize, &mut [u8]) -> KResult<()>, size: usize) -> KResult<Parsed> {
    let bad = Error::BAD_ELF;
    if size < 64 {
        return Err(bad);
    }
    let mut eh = [0u8; 64];
    read(0, &mut eh)?;
    if &eh[0..4] != b"\x7fELF" || eh[4] != 2 || eh[5] != 1 || eh[6] != 1 {
        return Err(bad);
    }
    if u16_at(&eh, 0x10) != ET_EXEC || u16_at(&eh, 0x12) != EXPECTED_MACHINE {
        return Err(bad);
    }
    let entry = u64_at(&eh, 0x18);
    let phoff = u64_at(&eh, 0x20);
    let phentsize = u16_at(&eh, 0x36) as usize;
    let phnum = u16_at(&eh, 0x38) as usize;
    if phentsize != 56 || phnum == 0 || phnum > MAX_PHDRS {
        return Err(bad);
    }
    let ph_end = phoff
        .checked_add(phnum * phentsize)
        .filter(|&e| e <= size)
        .ok_or(bad)?;
    let mut ph = alloc::vec![0u8; ph_end - phoff];
    read(phoff, &mut ph)?;

    let mut segs: Vec<Segment> = Vec::new();
    for i in 0..phnum {
        let p = &ph[i * phentsize..(i + 1) * phentsize];
        if u32_at(p, 0) != PT_LOAD {
            continue;
        }
        let s = Segment {
            flags: u32_at(p, 4),
            offset: u64_at(p, 8),
            vaddr: u64_at(p, 16),
            filesz: u64_at(p, 32),
            memsz: u64_at(p, 40),
        };
        if s.memsz == 0 {
            continue;
        }
        let file_end = s.offset.checked_add(s.filesz).ok_or(bad)?;
        let mem_end = s.vaddr.checked_add(s.memsz).ok_or(bad)?;
        if s.filesz > s.memsz
            || file_end > size
            || s.vaddr < limits::USER_MIN
            || mem_end > MMAP_BASE
            || s.vaddr % PAGE_SIZE != s.offset % PAGE_SIZE
            || (s.flags & PF_W != 0 && s.flags & PF_X != 0)
        {
            return Err(bad);
        }
        segs.push(s);
    }
    if segs.is_empty() {
        return Err(bad);
    }
    segs.sort_unstable_by_key(|s| s.vaddr);
    for w in segs.windows(2) {
        let a_end = (w[0].vaddr + w[0].memsz).next_multiple_of(PAGE_SIZE);
        if a_end > w[1].vaddr & !(PAGE_SIZE - 1) {
            return Err(bad);
        }
    }
    let in_exec = segs
        .iter()
        .any(|s| s.flags & PF_X != 0 && (s.vaddr..s.vaddr + s.memsz).contains(&entry));
    if !in_exec {
        return Err(bad);
    }
    Ok(Parsed {
        entry,
        segments: segs,
    })
}

#[cfg(target_arch = "aarch64")]
fn seg_prot(flags: u32) -> u32 {
    let mut p = 0;
    if flags & (PF_R | PF_X | PF_W) != 0 {
        p |= prot::READ;
    }
    if flags & PF_W != 0 {
        p |= prot::WRITE;
    }
    if flags & PF_X != 0 {
        p |= prot::EXEC;
    }
    p
}

/// Loads `img` into `vm`; returns the entry point.
#[cfg(target_arch = "aarch64")]
pub fn load(vm: &Vm, img: &Image) -> KResult<usize> {
    let parsed = parse(img.data, img.size)?;
    let mut need_icache_sync = false;
    for s in &parsed.segments {
        let p = seg_prot(s.flags);
        let page_off = s.vaddr % PAGE_SIZE;
        let va = s.vaddr - page_off;
        let len = (page_off + s.memsz).next_multiple_of(PAGE_SIZE);
        let file_pages_len = (page_off + s.filesz).next_multiple_of(PAGE_SIZE);
        // Segment protections are final: `vm_protect` may only remove rights from them.
        match &img.vmo {
            // Read-only segment fully backed by the file: share the file's pages.
            Some(file) if p & prot::WRITE == 0 && file_pages_len == len => {
                vm.map(
                    file.clone(),
                    s.offset - page_off,
                    len,
                    p,
                    p,
                    Some(va),
                    false,
                )?;
            }
            _ => {
                let vmo = Vmo::new_anon(len)?;
                let mut buf = alloc::vec![0u8; s.filesz.min(64 * 1024)];
                let mut done = 0;
                while done < s.filesz {
                    let n = buf.len().min(s.filesz - done);
                    (img.data)(s.offset + done, &mut buf[..n])?;
                    vmo.write(page_off + done, &buf[..n])?;
                    done += n;
                }
                if p & prot::EXEC != 0 {
                    // Code written through the data side must reach the point of
                    // unification before it is fetched.
                    for i in 0..len / PAGE_SIZE {
                        if let Some(pa) = vmo.page_if_committed(i) {
                            crate::arch::cpu::dcache_clean_pou(pa.to_virt().as_usize(), PAGE_SIZE);
                        }
                    }
                    need_icache_sync = true;
                }
                vm.map(vmo, 0, len, p, p, Some(va), false)?;
            }
        }
    }
    if need_icache_sync {
        crate::arch::cpu::icache_invalidate_all();
    }
    Ok(parsed.entry)
}

#[cfg(target_arch = "x86_64")]
pub const MAX_X86_64_SEGS: usize = 8;

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X86_64Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub file_off: usize,
    pub filesz: usize,
    pub flags: u32,
}

#[cfg(target_arch = "x86_64")]
impl X86_64Segment {
    #[inline]
    pub const fn is_writable(&self) -> bool {
        self.flags & PF_W != 0
    }

    #[inline]
    pub const fn is_executable(&self) -> bool {
        self.flags & PF_X != 0
    }
}

#[cfg(target_arch = "x86_64")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X86_64ElfImage {
    pub entry: u64,
    pub segs: [X86_64Segment; MAX_X86_64_SEGS],
    pub seg_count: usize,
}

/// Zero-allocation parser for static `EM_X86_64` ELF64 (`ET_EXEC`) images.
///
/// Checks ELF64/LE/v1 header, `e_machine == EM_X86_64` (62), program header bounds, `PT_LOAD`
/// strict W^X (`!(PF_W && PF_X)`), canonical lower-half bounds (`USER_MIN <= vaddr` and
/// `vaddr + memsz <= USER_END` with overflow checks), page congruence, non-overlapping segment
/// page ranges, and that `e_entry` falls within an executable `PT_LOAD` segment.
#[cfg(target_arch = "x86_64")]
pub fn parse_x86_64(bytes: &[u8]) -> Result<X86_64ElfImage, &'static str> {
    let size = bytes.len();
    if size < 64 {
        return Err("elf buffer smaller than ELF64 header");
    }
    let eh = &bytes[0..64];
    if &eh[0..4] != b"\x7fELF" || eh[4] != 2 || eh[5] != 1 || eh[6] != 1 {
        return Err("invalid ELF64 identification header");
    }
    if u16_at(eh, 0x10) != ET_EXEC {
        return Err("ELF type is not ET_EXEC");
    }
    if u16_at(eh, 0x12) != EXPECTED_MACHINE {
        return Err("ELF machine is not EM_X86_64");
    }

    let entry = u64_at(eh, 0x18) as u64;
    let phoff = u64_at(eh, 0x20);
    let phentsize = u16_at(eh, 0x36) as usize;
    let phnum = u16_at(eh, 0x38) as usize;
    if phentsize != 56 || phnum == 0 || phnum > MAX_PHDRS {
        return Err("invalid ELF64 program header table");
    }
    let ph_bytes = phnum
        .checked_mul(phentsize)
        .ok_or("program header size overflow")?;
    let ph_end = phoff
        .checked_add(ph_bytes)
        .filter(|&e| e <= size)
        .ok_or("program headers out of bounds")?;
    let ph = &bytes[phoff..ph_end];

    let mut segs = [X86_64Segment::default(); MAX_X86_64_SEGS];
    let mut seg_count = 0usize;

    for i in 0..phnum {
        let p = &ph[i * phentsize..(i + 1) * phentsize];
        if u32_at(p, 0) != PT_LOAD {
            continue;
        }
        let s = Segment {
            flags: u32_at(p, 4),
            offset: u64_at(p, 8),
            vaddr: u64_at(p, 16),
            filesz: u64_at(p, 32),
            memsz: u64_at(p, 40),
        };
        if s.memsz == 0 {
            continue;
        }
        if s.flags & PF_W != 0 && s.flags & PF_X != 0 {
            return Err("PT_LOAD violates W^X (PF_W | PF_X)");
        }
        let file_end = s.offset.checked_add(s.filesz).ok_or("file range overflow")?;
        let mem_end = s.vaddr.checked_add(s.memsz).ok_or("vaddr range overflow")?;
        if s.filesz > s.memsz {
            return Err("PT_LOAD filesz exceeds memsz");
        }
        if file_end > size {
            return Err("PT_LOAD file range out of bounds");
        }
        if s.vaddr < limits::USER_MIN || mem_end > limits::USER_END {
            return Err("PT_LOAD outside canonical lower-half user window");
        }
        if s.vaddr % PAGE_SIZE != s.offset % PAGE_SIZE {
            return Err("PT_LOAD vaddr/offset not page congruent");
        }
        if seg_count >= MAX_X86_64_SEGS {
            return Err("ELF exceeds MAX_X86_64_SEGS PT_LOAD segments");
        }
        segs[seg_count] = X86_64Segment {
            vaddr: s.vaddr as u64,
            memsz: s.memsz as u64,
            file_off: s.offset,
            filesz: s.filesz,
            flags: s.flags,
        };
        seg_count += 1;
    }

    if seg_count == 0 {
        return Err("ELF contains no non-empty PT_LOAD segments");
    }

    let page_mask = !((PAGE_SIZE as u64) - 1);
    for i in 0..seg_count {
        let a_start = segs[i].vaddr & page_mask;
        let a_end = segs[i]
            .vaddr
            .checked_add(segs[i].memsz)
            .and_then(|e| e.checked_next_multiple_of(PAGE_SIZE as u64))
            .ok_or("PT_LOAD page end overflow")?;
        for j in (i + 1)..seg_count {
            let b_start = segs[j].vaddr & page_mask;
            let b_end = segs[j]
                .vaddr
                .checked_add(segs[j].memsz)
                .and_then(|e| e.checked_next_multiple_of(PAGE_SIZE as u64))
                .ok_or("PT_LOAD page end overflow")?;
            if a_start < b_end && b_start < a_end {
                return Err("overlapping PT_LOAD segments");
            }
        }
    }

    let in_exec = segs[..seg_count].iter().any(|s| {
        s.flags & PF_X != 0
            && entry >= s.vaddr
            && s.vaddr.checked_add(s.memsz).is_some_and(|end| entry < end)
    });
    if !in_exec {
        return Err("ELF entry point not inside an executable PT_LOAD segment");
    }

    Ok(X86_64ElfImage {
        entry,
        segs,
        seg_count,
    })
}

/// Zero-allocation validator for static `EM_X86_64` ELF64 (`ET_EXEC`) images.
#[cfg(target_arch = "x86_64")]
pub fn validate_x86_64(bytes: &[u8]) -> Result<usize, &'static str> {
    parse_x86_64(bytes).map(|img| img.entry as usize)
}

#[cfg(target_arch = "x86_64")]
const SMOKE_TEXT_VA: u64 = 0x0000_0080_0040_0000;
#[cfg(target_arch = "x86_64")]
const SMOKE_RODATA_VA: u64 = 0x0000_0080_0040_1000;
#[cfg(target_arch = "x86_64")]
const SMOKE_TEXT_FILE_OFF: usize = 0x1000;
#[cfg(target_arch = "x86_64")]
const SMOKE_RODATA_FILE_OFF: usize = 0x2000;
#[cfg(target_arch = "x86_64")]
const SMOKE_MSG: &[u8] = b"x86_64: hello from elf64 ring3\n";
#[cfg(target_arch = "x86_64")]
pub const SMOKE_EXPECTED_EXIT: u64 = 7;

#[cfg(target_arch = "x86_64")]
const _: () = {
    assert!(vibe_abi::sys::NOP == 0);
    assert!(vibe_abi::sys::DEBUG_WRITE == 1);
    assert!(vibe_abi::sys::PROCESS_EXIT == 11);
    assert!(SMOKE_MSG.len() == 31);
    assert!(SMOKE_EXPECTED_EXIT == 7);
    assert!(SMOKE_RODATA_VA - (SMOKE_TEXT_VA + 0x14) == 0x0FEC);
};

// Position-independent Ring-3 payload mapped at `SMOKE_TEXT_VA` (R+X), reading `SMOKE_MSG`
// from `SMOKE_RODATA_VA` (R-only):
//   0x00: 66 8c c8              mov ax, cs
//   0x03: 66 83 e0 03           and ax, 3
//   0x07: 66 83 f8 03           cmp ax, 3
//   0x0b: 75 45                 jne 0x52 (fail)
//   0x0d: 48 8d 3d ec 0f 00 00  lea rdi, [rip + 0x0fec]  ; 0x0000_0080_0040_1000
//   0x14: be 1f 00 00 00        mov esi, 31              ; SMOKE_MSG.len()
//   0x19: b8 01 00 00 00        mov eax, 1               ; sys::DEBUG_WRITE
//   0x1e: 0f 05                 syscall
//   0x20: 48 83 f8 1f           cmp rax, 31
//   0x24: 75 2c                 jne 0x52 (fail)
//   0x26: bf 78 56 34 12        mov edi, 0x12345678
//   0x2b: 31 c0                 xor eax, eax             ; sys::NOP
//   0x2d: 0f 05                 syscall
//   0x2f: 48 85 c0              test rax, rax
//   0x32: 75 1e                 jne 0x52 (fail)
//   0x34: 48 81 ff 78 56 34 12  cmp rdi, 0x12345678
//   0x3b: 75 15                 jne 0x52 (fail)
//   0x3d: 57                    push rdi
//   0x3e: 5e                    pop rsi
//   0x3f: 48 39 f7              cmp rdi, rsi
//   0x42: 75 0e                 jne 0x52 (fail)
//   0x44: b8 0b 00 00 00        mov eax, 11              ; sys::PROCESS_EXIT
//   0x49: bf 07 00 00 00        mov edi, 7               ; SMOKE_EXPECTED_EXIT
//   0x4e: 0f 05                 syscall
//   0x50: 0f 0b                 ud2
//   0x52: b8 0b 00 00 00        mov eax, 11              ; sys::PROCESS_EXIT (fail)
//   0x57: bf 01 00 00 00        mov edi, 1
//   0x5c: 0f 05                 syscall
//   0x5e: 0f 0b                 ud2
#[cfg(target_arch = "x86_64")]
const SMOKE_CODE: [u8; 96] = [
    0x66, 0x8C, 0xC8,
    0x66, 0x83, 0xE0, 0x03,
    0x66, 0x83, 0xF8, 0x03,
    0x75, 0x45,
    0x48, 0x8D, 0x3D, 0xEC, 0x0F, 0x00, 0x00,
    0xBE, 0x1F, 0x00, 0x00, 0x00,
    0xB8, 0x01, 0x00, 0x00, 0x00,
    0x0F, 0x05,
    0x48, 0x83, 0xF8, 0x1F,
    0x75, 0x2C,
    0xBF, 0x78, 0x56, 0x34, 0x12,
    0x31, 0xC0,
    0x0F, 0x05,
    0x48, 0x85, 0xC0,
    0x75, 0x1E,
    0x48, 0x81, 0xFF, 0x78, 0x56, 0x34, 0x12,
    0x75, 0x15,
    0x57,
    0x5E,
    0x48, 0x39, 0xF7,
    0x75, 0x0E,
    0xB8, 0x0B, 0x00, 0x00, 0x00,
    0xBF, 0x07, 0x00, 0x00, 0x00,
    0x0F, 0x05,
    0x0F, 0x0B,
    0xB8, 0x0B, 0x00, 0x00, 0x00,
    0xBF, 0x01, 0x00, 0x00, 0x00,
    0x0F, 0x05,
    0x0F, 0x0B,
];

/// Zero-allocation parser for the `VIBEIMG1` read-only system image (`vibe_abi::image`).
#[cfg(target_arch = "x86_64")]
struct VibeImgHeader {
    entry_count: usize,
    entries_off: usize,
    names_off: usize,
    names_len: usize,
    total_size: usize,
}

#[cfg(target_arch = "x86_64")]
fn parse_vibe_image_header(img: &[u8]) -> Result<VibeImgHeader, &'static str> {
    use vibe_abi::image::{ENTRY_SIZE, HEADER_SIZE, Header, MAGIC, VERSION};

    if img.len() < HEADER_SIZE {
        return Err("VIBEIMG1 image smaller than header");
    }
    // SAFETY: `img.len() >= HEADER_SIZE` and `read_unaligned` handles arbitrary alignment.
    let hdr = unsafe { (img.as_ptr() as *const Header).read_unaligned() };
    if hdr.magic != MAGIC {
        return Err("VIBEIMG1 invalid magic");
    }
    if hdr.version != VERSION {
        return Err("VIBEIMG1 unsupported version");
    }
    let total_size = usize::try_from(hdr.total_size).map_err(|_| "VIBEIMG1 total_size overflow")?;
    if total_size < HEADER_SIZE || total_size > img.len() {
        return Err("VIBEIMG1 total_size out of bounds");
    }
    let entry_count =
        usize::try_from(hdr.entry_count).map_err(|_| "VIBEIMG1 entry_count overflow")?;
    let entries_off =
        usize::try_from(hdr.entries_off).map_err(|_| "VIBEIMG1 entries_off overflow")?;
    let entries_bytes = entry_count
        .checked_mul(ENTRY_SIZE)
        .ok_or("VIBEIMG1 entries size overflow")?;
    let entries_end = entries_off
        .checked_add(entries_bytes)
        .ok_or("VIBEIMG1 entries end overflow")?;
    if entries_off < HEADER_SIZE || entries_end > total_size {
        return Err("VIBEIMG1 entries table out of bounds");
    }
    let names_off = usize::try_from(hdr.names_off).map_err(|_| "VIBEIMG1 names_off overflow")?;
    let names_len = usize::try_from(hdr.names_len).map_err(|_| "VIBEIMG1 names_len overflow")?;
    let names_end = names_off
        .checked_add(names_len)
        .ok_or("VIBEIMG1 names end overflow")?;
    if names_off < HEADER_SIZE || names_end > total_size {
        return Err("VIBEIMG1 names table out of bounds");
    }
    Ok(VibeImgHeader {
        entry_count,
        entries_off,
        names_off,
        names_len,
        total_size,
    })
}

/// Validates a `VIBEIMG1` image and returns its entry count.
#[cfg(target_arch = "x86_64")]
pub fn image_entry_count(img: &[u8]) -> Result<usize, &'static str> {
    parse_vibe_image_header(img).map(|h| h.entry_count)
}

/// Looks up `name` (with or without leading `'/'`) inside a `VIBEIMG1` system image and returns
/// a slice pointing directly into `img` (zero-copy, zero-alloc).
#[cfg(target_arch = "x86_64")]
pub fn find_in_image<'a>(img: &'a [u8], name: &str) -> Result<&'a [u8], &'static str> {
    use vibe_abi::image::{ENTRY_SIZE, Entry};

    let h = parse_vibe_image_header(img)?;
    let target = name.strip_prefix('/').unwrap_or(name);
    let names = &img[h.names_off..h.names_off + h.names_len];

    for i in 0..h.entry_count {
        let off = h.entries_off + i * ENTRY_SIZE;
        // SAFETY: `parse_vibe_image_header` verified `entries_off + entry_count * ENTRY_SIZE <= total_size <= img.len()`,
        // and `read_unaligned` handles arbitrary byte alignment.
        let entry = unsafe { (img.as_ptr().add(off) as *const Entry).read_unaligned() };
        let name_off = entry.name_off as usize;
        let name_len = entry.name_len as usize;
        let name_end = name_off
            .checked_add(name_len)
            .ok_or("VIBEIMG1 entry name overflow")?;
        if name_end > h.names_len {
            return Err("VIBEIMG1 entry name out of bounds");
        }
        let Ok(entry_name) = core::str::from_utf8(&names[name_off..name_end]) else {
            return Err("VIBEIMG1 entry name is not valid UTF-8");
        };
        if entry_name == target {
            let data_off =
                usize::try_from(entry.data_off).map_err(|_| "VIBEIMG1 data_off overflow")?;
            let data_size = usize::try_from(entry.size).map_err(|_| "VIBEIMG1 data size overflow")?;
            let data_end = data_off
                .checked_add(data_size)
                .ok_or("VIBEIMG1 data end overflow")?;
            if data_end > h.total_size {
                return Err("VIBEIMG1 entry data out of bounds");
            }
            return Ok(&img[data_off..data_end]);
        }
    }
    Err("VIBEIMG1 entry not found")
}

/// Writes a self-contained, strict W^X 2-segment `EM_X86_64` ELF64 smoke image into `buf`
/// (`.text` R+X at `0x0000_0080_0040_0000`, `.rodata` R-only at `0x0000_0080_0040_1000`),
/// returning the total image length in bytes.
#[cfg(target_arch = "x86_64")]
pub fn build_ring3_smoke_elf(buf: &mut [u8]) -> Result<usize, &'static str> {
    let total = SMOKE_RODATA_FILE_OFF
        .checked_add(SMOKE_MSG.len())
        .ok_or("smoke ELF size overflow")?;
    if buf.len() < total {
        return Err("buffer too small for ring3 smoke ELF64");
    }
    buf[..total].fill(0);
    write_ehdr(&mut buf[..total], EM_X86_64, SMOKE_TEXT_VA, 2);
    write_phdr(
        &mut buf[..total],
        0,
        PF_R | PF_X,
        SMOKE_TEXT_FILE_OFF as u64,
        SMOKE_TEXT_VA,
        SMOKE_CODE.len() as u64,
        SMOKE_CODE.len() as u64,
    );
    write_phdr(
        &mut buf[..total],
        1,
        PF_R,
        SMOKE_RODATA_FILE_OFF as u64,
        SMOKE_RODATA_VA,
        SMOKE_MSG.len() as u64,
        SMOKE_MSG.len() as u64,
    );
    buf[SMOKE_TEXT_FILE_OFF..SMOKE_TEXT_FILE_OFF + SMOKE_CODE.len()].copy_from_slice(&SMOKE_CODE);
    buf[SMOKE_RODATA_FILE_OFF..SMOKE_RODATA_FILE_OFF + SMOKE_MSG.len()].copy_from_slice(SMOKE_MSG);
    Ok(total)
}

#[cfg(target_arch = "x86_64")]
fn write_ehdr(buf: &mut [u8], machine: u16, entry: u64, phnum: u16) {
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[0x10..0x12].copy_from_slice(&ET_EXEC.to_le_bytes());
    buf[0x12..0x14].copy_from_slice(&machine.to_le_bytes());
    buf[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // e_version
    buf[0x18..0x20].copy_from_slice(&entry.to_le_bytes());
    buf[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[0x34..0x36].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[0x36..0x38].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[0x38..0x3A].copy_from_slice(&phnum.to_le_bytes());
}

#[cfg(target_arch = "x86_64")]
fn write_phdr(
    buf: &mut [u8],
    index: usize,
    flags: u32,
    offset: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
) {
    let base = 64 + index * 56;
    buf[base..base + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
    buf[base + 4..base + 8].copy_from_slice(&flags.to_le_bytes());
    buf[base + 8..base + 16].copy_from_slice(&offset.to_le_bytes());
    buf[base + 16..base + 24].copy_from_slice(&vaddr.to_le_bytes());
    buf[base + 24..base + 32].copy_from_slice(&vaddr.to_le_bytes());
    buf[base + 32..base + 40].copy_from_slice(&filesz.to_le_bytes());
    buf[base + 40..base + 48].copy_from_slice(&memsz.to_le_bytes());
    buf[base + 48..base + 56].copy_from_slice(&(PAGE_SIZE as u64).to_le_bytes());
}

/// Phase 3 self-test verifying `EM_X86_64` ELF64 acceptance and rejection of invalid images
/// (`EM_AARCH64`, W+X, kernel upper-half, non-canonical, `USER_END` crossing, overflow, overlap,
/// `filesz > memsz`, and non-executable entry point).
#[cfg(target_arch = "x86_64")]
pub fn x86_64_self_test() -> Result<(), &'static str> {
    const TEXT_VA: u64 = 0x0040_0000;
    const DATA_VA: u64 = 0x0040_1000;
    const BUF_LEN: usize = 256;

    // 1. Minimal valid single-segment EM_X86_64 ELF64 (R+X).
    let mut buf = [0u8; BUF_LEN];
    write_ehdr(&mut buf, EM_X86_64, TEXT_VA, 1);
    write_phdr(&mut buf, 0, PF_R | PF_X, 0, TEXT_VA, 128, 128);
    if validate_x86_64(&buf) != Ok(TEXT_VA as usize) {
        return Err("valid EM_X86_64 ELF64 was rejected");
    }

    // 2. Reject EM_AARCH64.
    let mut bad = buf;
    write_ehdr(&mut bad, EM_AARCH64, TEXT_VA, 1);
    if validate_x86_64(&bad).is_ok() {
        return Err("EM_AARCH64 ELF64 was not rejected");
    }

    // 3. Reject W+X segment.
    let mut bad = buf;
    write_phdr(&mut bad, 0, PF_R | PF_W | PF_X, 0, TEXT_VA, 128, 128);
    if validate_x86_64(&bad).is_ok() {
        return Err("W+X PT_LOAD segment was not rejected");
    }

    // 4. Reject kernel upper-half segment.
    let mut bad = buf;
    let upper = 0xFFFF_8000_0000_0000u64;
    write_ehdr(&mut bad, EM_X86_64, upper, 1);
    write_phdr(&mut bad, 0, PF_R | PF_X, 0, upper, 128, 128);
    if validate_x86_64(&bad).is_ok() {
        return Err("kernel upper-half PT_LOAD was not rejected");
    }

    // 5. Reject non-canonical segment.
    let mut bad = buf;
    let non_canon = 0x0000_8000_0000_0000u64;
    write_ehdr(&mut bad, EM_X86_64, non_canon, 1);
    write_phdr(&mut bad, 0, PF_R | PF_X, 0, non_canon, 128, 128);
    if validate_x86_64(&bad).is_ok() {
        return Err("non-canonical PT_LOAD was not rejected");
    }

    // 6. Reject segment crossing canonical USER_END boundary.
    let mut bad = buf;
    let edge = 0x0000_7FFF_FFFF_F000u64;
    write_ehdr(&mut bad, EM_X86_64, edge, 1);
    write_phdr(&mut bad, 0, PF_R | PF_X, 0, edge, 128, 0x2000);
    if validate_x86_64(&bad).is_ok() {
        return Err("PT_LOAD crossing USER_END was not rejected");
    }

    // 7. Reject vaddr + memsz integer overflow.
    let mut bad = buf;
    let ovf = 0xFFFF_FFFF_FFFF_F000u64;
    write_ehdr(&mut bad, EM_X86_64, ovf, 1);
    write_phdr(&mut bad, 0, PF_R | PF_X, 0, ovf, 128, 0x2000);
    if validate_x86_64(&bad).is_ok() {
        return Err("overflowing PT_LOAD was not rejected");
    }

    // 8. Reject filesz > memsz.
    let mut bad = buf;
    write_phdr(&mut bad, 0, PF_R | PF_X, 0, TEXT_VA, 129, 128);
    if validate_x86_64(&bad).is_ok() {
        return Err("PT_LOAD with filesz > memsz was not rejected");
    }

    // 9. Reject entry point inside non-executable segment.
    let mut bad = buf;
    write_phdr(&mut bad, 0, PF_R, 0, TEXT_VA, 128, 128);
    if validate_x86_64(&bad).is_ok() {
        return Err("non-executable entry segment was not rejected");
    }

    // 10. Accept valid two-segment W^X ELF64 (R+X .text + RW .data).
    let mut two = [0u8; BUF_LEN];
    write_ehdr(&mut two, EM_X86_64, TEXT_VA, 2);
    write_phdr(&mut two, 0, PF_R | PF_X, 0, TEXT_VA, BUF_LEN as u64, BUF_LEN as u64);
    write_phdr(&mut two, 1, PF_R | PF_W, 0, DATA_VA, 0, 128);
    if validate_x86_64(&two) != Ok(TEXT_VA as usize) {
        return Err("valid two-segment EM_X86_64 ELF64 was rejected");
    }

    // 11. Reject overlapping PT_LOAD segments on the same page.
    write_phdr(&mut two, 1, PF_R | PF_W, 0, TEXT_VA, 0, 128);
    if validate_x86_64(&two).is_ok() {
        return Err("overlapping PT_LOAD segments were not rejected");
    }

    Ok(())
}
