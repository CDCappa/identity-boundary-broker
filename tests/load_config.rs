//! Every executable carries `DependentLoadFlags = LOAD_LIBRARY_SEARCH_SYSTEM32` in its load configuration. Read from
//! the built files, so a build that lost the linker flag fails here rather than shipping.

use std::path::Path;

const LOAD_LIBRARY_SEARCH_SYSTEM32: u16 = 0x800;

fn u16_at(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// The file offset of a relative virtual address, through the section table.
fn file_offset(b: &[u8], sections: usize, count: usize, rva: u32) -> usize {
    for i in 0..count {
        let s = sections + i * 40;
        let (va, raw_size, raw_ptr) = (u32_at(b, s + 12), u32_at(b, s + 16), u32_at(b, s + 20));
        if rva >= va && rva < va + raw_size {
            return (rva - va + raw_ptr) as usize;
        }
    }
    panic!("RVA 0x{rva:x} is in no section");
}

/// `DependentLoadFlags` of a PE32+ image, or `None` when its load configuration is too short to hold the field.
fn dependent_load_flags(path: &Path) -> Option<u16> {
    let b = std::fs::read(path).unwrap();
    let pe = u32_at(&b, 0x3c) as usize;
    assert_eq!(&b[pe..pe + 4], b"PE\0\0", "{}", path.display());
    let optional = pe + 24;
    assert_eq!(u16_at(&b, optional), 0x20b, "not PE32+");
    let sections = optional + u16_at(&b, pe + 20) as usize;
    let count = u16_at(&b, pe + 6) as usize;
    // Data directory 10 is the load configuration; the directories start at 112 in a PE32+ optional header.
    let dir = optional + 112 + 10 * 8;
    let (rva, size) = (u32_at(&b, dir), u32_at(&b, dir + 4));
    assert!(rva != 0, "{} has no load configuration", path.display());
    let lc = file_offset(&b, sections, count, rva);
    // IMAGE_LOAD_CONFIG_DIRECTORY64.DependentLoadFlags is a WORD at offset 78; its own Size field says what is present.
    let declared = u32_at(&b, lc) as usize;
    (declared.min(size as usize) >= 80).then(|| u16_at(&b, lc + 78))
}

#[test]
fn every_executable_loads_its_imports_from_system32_only() {
    for exe in [
        env!("CARGO_BIN_EXE_broker"),
        env!("CARGO_BIN_EXE_relay"),
        env!("CARGO_BIN_EXE_ibb-setup"),
        env!("CARGO_BIN_EXE_handout"),
    ] {
        assert_eq!(dependent_load_flags(Path::new(exe)), Some(LOAD_LIBRARY_SEARCH_SYSTEM32), "{exe}");
    }
}
