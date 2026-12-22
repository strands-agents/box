//! Bun's table of the files that `bun build --compile` packs into a program, read as data, and the native libraries in it under the names that Bun gives their copies.

use std::ops::Range;

/// The operating system whose program format and library extension the reader follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum System {
    /// Mach-O programs, whose `bun:ffi` copies end in `.dylib`.
    Macos,
    /// ELF programs, whose `bun:ffi` copies end in `.so`.
    Linux,
}

impl System {
    /// The system that `box` runs on.
    pub fn host() -> Self {
        if cfg!(target_os = "macos") {
            Self::Macos
        } else {
            Self::Linux
        }
    }

    /// The extension of a copy that `bun:ffi` opens (`src/runtime/ffi/ffi_body.rs`).
    pub fn library_extension(self) -> &'static str {
        match self {
            Self::Macos => "dylib",
            Self::Linux => "so",
        }
    }
}

/// One native library of the table, under the name that Bun gives its copy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Library {
    /// `.bun-<user ID>-<wyhash of the bytes>.<extension>`, the name that Bun looks for before it
    /// writes a copy (`src/runtime/jsc_hooks.rs`, `resolve_embedded_file_to_buf`).
    pub name: String,
    /// Where the library's bytes lie in the program file.
    pub bytes: Range<usize>,
}

// --- Bun 1.4.4's layout: oven-sh/bun tag bun-v1.4.4, src/standalone_graph/StandaloneModuleGraph.rs ---

/// The last bytes of the graph.
const TRAILER: &[u8] = b"\n---- Bun! ----\n";

/// `Offsets`, just before the trailer: `byte_count` as a u64, then `modules_ptr`,
/// `entry_point_id`, `compile_exec_argv_ptr`, and `flags`.
const OFFSETS: usize = 32;

/// `CompiledModuleGraphFile`: six (offset, length) u32 pairs into the graph, the first two for
/// the name and the contents, then the one-byte `encoding`, `loader`, `module_format`, and `side`.
const RECORD: usize = 52;

/// The folder of Bun's virtual file system that each packed file's name starts with
/// (`BASE_PUBLIC_PATH`).
const BUNFS: &[u8] = b"/$bunfs/";

/// `Loader::File`: a packed file, which `bun:ffi` opens when it is a library; Bun fixes each
/// loader's number, because native plugins read it.
const LOADER_FILE: u8 = 5;

/// `Loader::Napi`: a Node-API add-on, which `process.dlopen` opens.
const LOADER_NAPI: u8 = 10;

/// The magic number of a 64-bit little-endian Mach-O file.
const MH_MAGIC_64: u32 = 0xfeed_facf;

/// The identification bytes of a 64-bit little-endian ELF file.
const ELF64_LE: &[u8] = b"\x7fELF\x02\x01";

/// The native libraries that the Bun table of `program` packs and the program's loader can load,
/// named for a box whose user ID is `user`, or why the table is not one that this reader knows.
pub fn native_libraries(program: &[u8], system: System, user: u32) -> Result<Vec<Library>, String> {
    let (section, machine) = section(program, system)?;
    let program_c_library = c_library(program);
    let library = system.library_extension();
    let suffix = format!(".{library}");
    let mut libraries = Vec::new();
    for record in records(program, graph(program, section)?)? {
        let extension = match record.loader {
            LOADER_NAPI => "node",
            LOADER_FILE if record.name.ends_with(suffix.as_bytes()) => library,
            _ => continue,
        };
        let bytes = &program[record.contents.clone()];
        if !is_library(bytes, system, machine) {
            continue;
        }
        // Bun maps a library into its own process, whose loader never loads one built for the
        // other C library: OpenCode packs a musl copy of its terminal library beside the glibc one.
        if program_c_library
            .zip(c_library(bytes))
            .is_some_and(|(program, library)| program != library)
        {
            continue;
        }
        libraries.push(Library {
            name: format!(".bun-{user}-{:x}.{extension}", wyhash(0, bytes)),
            bytes: record.contents,
        });
    }
    libraries.sort_by_key(|library| library.bytes.start);
    if libraries
        .windows(2)
        .any(|pair| pair[0].bytes.end > pair[1].bytes.start)
    {
        return Err("two native libraries overlap, which Bun's table never does".into());
    }
    libraries.sort_by(|one, other| one.name.cmp(&other.name));
    let mut copies: Vec<Library> = Vec::with_capacity(libraries.len());
    for library in libraries {
        match copies.last() {
            // The same bytes packed twice make one copy.
            Some(last) if last.name == library.name => {
                if program[last.bytes.clone()] != program[library.bytes.clone()] {
                    return Err(format!(
                        "two different native libraries share the name {}",
                        library.name
                    ));
                }
            }
            _ => copies.push(library),
        }
    }
    Ok(copies)
}

/// The file range of the section that holds Bun's graph in `program`, as Bun writes it for
/// `system`, and the program's CPU: its Mach-O CPU type or its ELF machine.
fn section(program: &[u8], system: System) -> Result<(Range<usize>, u32), String> {
    match system {
        System::Macos => macho_section(program),
        System::Linux => elf_section(program),
    }
}

/// The file range of the graph that `section` holds after its u64 length.
fn graph(program: &[u8], section: Range<usize>) -> Result<Range<usize>, String> {
    let length = u64_at(&program[section.clone()], 0)
        .ok_or("the section that holds the graph is shorter than its length")?;
    let start = section.start + 8;
    usize::try_from(length)
        .ok()
        .and_then(|length| start.checked_add(length))
        .filter(|end| *end <= section.end)
        .map(|end| start..end)
        .ok_or_else(|| "the graph is longer than its section".into())
}

/// The `__BUN,__bun` section of a thin 64-bit Mach-O `program`, and the program's CPU type.
fn macho_section(program: &[u8]) -> Result<(Range<usize>, u32), String> {
    const LC_SEGMENT_64: u32 = 0x19;
    const SEGMENT: &[u8; 16] = b"__BUN\0\0\0\0\0\0\0\0\0\0\0";
    const SECTION: &[u8; 16] = b"__bun\0\0\0\0\0\0\0\0\0\0\0";
    if u32_at(program, 0) != Some(MH_MAGIC_64) {
        return Err("it is not a thin 64-bit Mach-O program".into());
    }
    let cut = || "its load commands run past the end of the file".to_string();
    let cpu = u32_at(program, 4).ok_or_else(cut)?;
    let count = u32_at(program, 16).ok_or_else(cut)?;
    let size = u32_at(program, 20).ok_or_else(cut)?;
    let commands = program.get(32..32 + size as usize).ok_or_else(cut)?;
    let mut at = 0_usize;
    for _ in 0..count {
        let kind = u32_at(commands, at).ok_or_else(cut)?;
        let length = u32_at(commands, at + 4).ok_or_else(cut)? as usize;
        if length < 8 {
            return Err("a load command is shorter than its header".into());
        }
        let command = commands.get(at..at + length).ok_or_else(cut)?;
        if kind == LC_SEGMENT_64 && command.get(8..24) == Some(&SEGMENT[..]) {
            let sections = u32_at(command, 64).ok_or_else(cut)? as usize;
            for index in 0..sections {
                let header = command
                    .get(72 + index * 80..72 + (index + 1) * 80)
                    .ok_or_else(cut)?;
                if header[..16] == *SECTION {
                    let size = u64_at(header, 40).ok_or_else(cut)?;
                    let offset = u32_at(header, 48).ok_or_else(cut)?;
                    return Ok((file_range(program, offset.into(), size)?, cpu));
                }
            }
        }
        at += length;
    }
    Err("it has no __BUN,__bun section".into())
}

/// The `.bun` section of a 64-bit little-endian ELF `program`, and the program's machine.
fn elf_section(program: &[u8]) -> Result<(Range<usize>, u32), String> {
    if !program.starts_with(ELF64_LE) {
        return Err("it is not a 64-bit little-endian ELF program".into());
    }
    let cut = || "its section headers run past the end of the file".to_string();
    let machine = u16_at(program, 18).ok_or_else(cut)?;
    let table = u64_at(program, 0x28)
        .and_then(|table| usize::try_from(table).ok())
        .ok_or_else(cut)?;
    if u16_at(program, 0x3a) != Some(64) {
        return Err("its section headers are not 64 bytes each".into());
    }
    let count = u16_at(program, 0x3c).ok_or_else(cut)?;
    let names = u16_at(program, 0x3e).ok_or_else(cut)?;
    let header = |index: u16| {
        let at = table.checked_add(usize::from(index) * 64)?;
        program.get(at..at.checked_add(64)?)
    };
    let names = header(names).ok_or_else(cut)?;
    let names = &program[file_range(
        program,
        u64_at(names, 24).ok_or_else(cut)?,
        u64_at(names, 32).ok_or_else(cut)?,
    )?];
    for index in 0..count {
        let header = header(index).ok_or_else(cut)?;
        let name = u32_at(header, 0)
            .and_then(|at| names.get(at as usize..))
            .and_then(|rest| rest.split(|byte| *byte == 0).next());
        if name == Some(&b".bun"[..]) {
            let offset = u64_at(header, 24).ok_or_else(cut)?;
            let size = u64_at(header, 32).ok_or_else(cut)?;
            return Ok((file_range(program, offset, size)?, machine.into()));
        }
    }
    Err("it has no .bun section".into())
}

/// The range of `size` bytes at `offset` of `program`, when the file holds them.
fn file_range(program: &[u8], offset: u64, size: u64) -> Result<Range<usize>, String> {
    let start = usize::try_from(offset).ok();
    let end = start
        .zip(usize::try_from(size).ok())
        .and_then(|(start, size)| start.checked_add(size));
    match (start, end) {
        (Some(start), Some(end)) if end <= program.len() => Ok(start..end),
        _ => Err("a section runs past the end of the file".into()),
    }
}

/// One record of the table.
struct Record<'a> {
    /// The file's name in Bun's virtual folder, such as `/$bunfs/root/libopentui-9egwjp6h.so`.
    name: &'a [u8],
    /// Where the file's bytes lie in the program file.
    contents: Range<usize>,
    /// The loader that Bun packed the file with.
    loader: u8,
}

/// Each record of the graph that `graph` spans in `program`, checked against Bun 1.4's layout:
/// the trailer, a byte count that ends where the offsets start, and a table of whole records whose
/// names and contents lie before the offsets and whose names start in Bun's virtual folder.
fn records(program: &[u8], graph: Range<usize>) -> Result<Vec<Record<'_>>, String> {
    let bytes = &program[graph.clone()];
    let offsets = bytes
        .len()
        .checked_sub(OFFSETS + TRAILER.len())
        .ok_or("the graph is shorter than its trailer")?;
    if !bytes.ends_with(TRAILER) {
        return Err("the graph does not end in Bun's trailer".into());
    }
    let fields = &bytes[offsets..offsets + OFFSETS];
    if u64_at(fields, 0) != Some(offsets as u64) {
        return Err("the graph's byte count does not end where its offsets start".into());
    }
    let table = pointer(fields, 8, offsets).ok_or("the table of files lies outside the graph")?;
    let table = &bytes[table];
    if !table.len().is_multiple_of(RECORD) {
        return Err(format!(
            "the table of files is {} bytes, which is not a whole number of {RECORD}-byte records",
            table.len()
        ));
    }
    table
        .as_chunks::<RECORD>()
        .0
        .iter()
        .enumerate()
        .map(|(index, record)| {
            let outside = || format!("record {index} points outside the graph");
            let name = &bytes[pointer(record, 0, offsets).ok_or_else(outside)?];
            let contents = pointer(record, 8, offsets).ok_or_else(outside)?;
            if !name.starts_with(BUNFS) {
                return Err(format!(
                    "record {index} names a file outside Bun's virtual folder /$bunfs/"
                ));
            }
            Ok(Record {
                name,
                contents: graph.start + contents.start..graph.start + contents.end,
                loader: record[49],
            })
        })
        .collect()
}

/// The range that the (offset, length) u32 pair at `at` of `fields` names in the first `end` bytes
/// of the graph.
fn pointer(fields: &[u8], at: usize, end: usize) -> Option<Range<usize>> {
    let offset = u32_at(fields, at)? as usize;
    let stop = offset.checked_add(u32_at(fields, at + 4)? as usize)?;
    (stop <= end).then_some(offset..stop)
}

/// Whether `bytes` are a library that `system`'s loader maps for the CPU `machine`: a Mach-O
/// dynamic library or bundle, or an ELF shared object.
fn is_library(bytes: &[u8], system: System, machine: u32) -> bool {
    const MH_DYLIB: u32 = 6;
    const MH_BUNDLE: u32 = 8;
    const ET_DYN: u16 = 3;
    match system {
        System::Macos => {
            u32_at(bytes, 0) == Some(MH_MAGIC_64)
                && u32_at(bytes, 4) == Some(machine)
                && matches!(u32_at(bytes, 12), Some(MH_DYLIB | MH_BUNDLE))
        }
        System::Linux => {
            bytes.starts_with(ELF64_LE)
                && u16_at(bytes, 16) == Some(ET_DYN)
                && u16_at(bytes, 18).map(u32::from) == Some(machine)
        }
    }
}

/// The C library that a Linux program or library links, by the name its loader looks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CLibrary {
    /// glibc's `libc.so.6`.
    Glibc,
    /// musl's `libc.so`, or `libc.musl-<cpu>.so.1` in an Alpine build.
    Musl,
}

/// The C library among the `DT_NEEDED` names of the 64-bit little-endian ELF `image`, or `None`
/// for a Mach-O file, an image that names neither, or a dynamic section that the file lacks.
fn c_library(image: &[u8]) -> Option<CLibrary> {
    const PT_LOAD: u32 = 1;
    const PT_DYNAMIC: u32 = 2;
    const DT_NULL: u64 = 0;
    const DT_NEEDED: u64 = 1;
    const DT_STRTAB: u64 = 5;
    if !image.starts_with(ELF64_LE) || u16_at(image, 0x36)? != 56 {
        return None;
    }
    let table = usize::try_from(u64_at(image, 0x20)?).ok()?;
    let headers = (0..usize::from(u16_at(image, 0x38)?))
        .map(|index| image.get(table.checked_add(index * 56)?..)?.get(..56))
        .collect::<Option<Vec<_>>>()?;
    let field = |bytes: &[u8], at| usize::try_from(u64_at(bytes, at)?).ok();
    let dynamic = headers
        .iter()
        .find(|header| u32_at(header, 0) == Some(PT_DYNAMIC))?;
    let entries = image
        .get(field(dynamic, 8)?..)?
        .get(..field(dynamic, 32)?)?;
    let mut needed = Vec::new();
    let mut strings_address = None;
    for entry in entries.as_chunks::<16>().0 {
        let entry = entry.as_slice();
        match u64_at(entry, 0)? {
            DT_NULL => break,
            DT_NEEDED => needed.push(field(entry, 8)?),
            DT_STRTAB => strings_address = Some(field(entry, 8)?),
            _ => {}
        }
    }
    // DT_STRTAB is an address: the load segment that maps it gives its place in the file.
    let strings_address = strings_address?;
    let strings = headers
        .iter()
        .filter(|header| u32_at(header, 0) == Some(PT_LOAD))
        .find_map(|load| {
            let into = strings_address.checked_sub(field(load, 16)?)?;
            (into < field(load, 32)?).then(|| field(load, 8)?.checked_add(into))?
        })?;
    needed.into_iter().find_map(|name| {
        let name = image
            .get(strings.checked_add(name)?..)?
            .split(|byte| *byte == 0)
            .next()?;
        match name {
            b"libc.so.6" => Some(CLibrary::Glibc),
            b"libc.so" => Some(CLibrary::Musl),
            _ if name.starts_with(b"libc.musl-") => Some(CLibrary::Musl),
            _ => None,
        }
    })
}

/// The `N` bytes at `at` of `bytes`, when `bytes` holds them.
fn bytes_at<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at.checked_add(N)?)?.try_into().ok()
}

/// The little-endian u16 at `at` of `bytes`.
fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    bytes_at(bytes, at).map(u16::from_le_bytes)
}

/// The little-endian u32 at `at` of `bytes`.
fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    bytes_at(bytes, at).map(u32::from_le_bytes)
}

/// The little-endian u64 at `at` of `bytes`.
fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    bytes_at(bytes, at).map(u64::from_le_bytes)
}

// --- wyhash, final version 4, as Bun's `bun.hash` (src/wyhash/lib.rs, `Wyhash::hash`) ---

/// The secret of wyhash final version 4.
const SECRET: [u64; 4] = [
    0xa076_1d64_78bd_642f,
    0xe703_7ed1_a0b4_28db,
    0x8ebc_6af0_9c88_c6e3,
    0x5899_65cc_7537_4cc3,
];

/// The wyhash of `input` with `seed`; Bun names a copy by the hash with seed 0.
fn wyhash(seed: u64, input: &[u8]) -> u64 {
    let multiply = |a: u64, b: u64| {
        let product = u128::from(a) * u128::from(b);
        (product as u64, (product >> 64) as u64)
    };
    let mix = |a: u64, b: u64| {
        let (low, high) = multiply(a, b);
        low ^ high
    };
    let read4 = |at: usize| u64::from(u32_at(input, at).expect("four bytes of the input"));
    let read8 = |at: usize| u64_at(input, at).expect("eight bytes of the input");
    let length = input.len();
    let mut state = [seed ^ mix(seed ^ SECRET[0], SECRET[1]); 3];
    let (a, b) = if length <= 16 {
        if length >= 4 {
            let end = length - 4;
            let quarter = (length >> 3) << 2;
            (
                (read4(0) << 32) | read4(quarter),
                (read4(end) << 32) | read4(end - quarter),
            )
        } else if length > 0 {
            let a = (u64::from(input[0]) << 16)
                | (u64::from(input[length >> 1]) << 8)
                | u64::from(input[length - 1]);
            (a, 0)
        } else {
            (0, 0)
        }
    } else {
        let mut at = 0;
        if length >= 48 {
            while at < length - 48 {
                for (lane, value) in state.iter_mut().enumerate() {
                    let word = at + 16 * lane;
                    *value = mix(read8(word) ^ SECRET[lane + 1], read8(word + 8) ^ *value);
                }
                at += 48;
            }
            state[0] ^= state[1] ^ state[2];
        }
        while at + 16 < length {
            state[0] = mix(read8(at) ^ SECRET[1], read8(at + 8) ^ state[0]);
            at += 16;
        }
        (read8(length - 16), read8(length - 8))
    };
    let (a, b) = multiply(a ^ SECRET[1], b ^ state[0]);
    mix(a ^ SECRET[0] ^ length as u64, b ^ SECRET[1])
}

/// Program files with a Bun table, which the tests of `box` build.
#[cfg(any(test, feature = "test-support"))]
pub mod fixture {
    use super::{ELF64_LE, MH_MAGIC_64, System, TRAILER};

    /// The CPU of each fixture: arm64 as a Mach-O CPU type and as an ELF machine.
    const ARM64: (u32, u16) = (0x0100_000c, 183);

    /// A library of `system`'s format for the fixtures' CPU, whose bytes after its header are
    /// `body`.
    pub fn library(system: System, body: &[u8]) -> Vec<u8> {
        let mut bytes = header(system, false);
        bytes.extend_from_slice(body);
        bytes
    }

    /// A Linux library for the fixtures' CPU that links each of `needed`, whose bytes after its
    /// header are `body`.
    pub fn linked_library(needed: &[&str], body: &[u8]) -> Vec<u8> {
        let mut bytes = header(System::Linux, false);
        bytes.resize(64, 0);
        bytes.extend_from_slice(body);
        link(&mut bytes, needed);
        bytes
    }

    /// A Linux program that links each of `needed` and whose Bun table packs `files`.
    pub fn linked_program(needed: &[&str], files: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut bytes = elf(&graph(files));
        link(&mut bytes, needed);
        bytes
    }

    /// Append to the ELF file `bytes` a string table, a dynamic section that names each of
    /// `needed`, and two program headers, a load segment of the whole file at an address other than
    /// 0 and the dynamic segment, and point the file's header at them.
    fn link(bytes: &mut Vec<u8>, needed: &[&str]) {
        // so that `DT_STRTAB`, an address, differs from the string table's offset in the file
        const LOAD_ADDRESS: usize = 0x40_0000;
        let strings = bytes.len();
        bytes.push(0);
        let mut names = Vec::new();
        for name in needed {
            names.push(bytes.len() - strings);
            bytes.extend_from_slice(name.as_bytes());
            bytes.push(0);
        }
        let dynamic = bytes.len();
        let entry = |tag: u64, value: usize| [tag, value as u64].map(u64::to_le_bytes).concat();
        for name in names {
            bytes.extend(entry(1, name));
        }
        bytes.extend(entry(5, LOAD_ADDRESS + strings));
        bytes.extend(entry(0, 0));
        let dynamic_size = bytes.len() - dynamic;
        let headers = bytes.len();
        let segment = |kind: u32, offset: usize, size: usize| {
            let mut header = [kind, 0].map(u32::to_le_bytes).concat();
            let address = LOAD_ADDRESS + offset;
            header.extend(
                [offset, address, address, size, size, 8]
                    .map(|value| (value as u64).to_le_bytes())
                    .concat(),
            );
            header
        };
        bytes.extend(segment(1, 0, headers + 2 * 56));
        bytes.extend(segment(2, dynamic, dynamic_size));
        bytes[0x20..0x28].copy_from_slice(&(headers as u64).to_le_bytes());
        bytes[0x36..0x3a].copy_from_slice(&[56_u16, 2].map(u16::to_le_bytes).concat());
    }

    /// A program of `system`'s format whose Bun table packs `files`, each as its name, its
    /// loader, and its bytes.
    pub fn program(system: System, files: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let graph = graph(files);
        match system {
            System::Macos => macho(&graph),
            System::Linux => elf(&graph),
        }
    }

    /// Bun's graph of `files`: each name and its bytes, the table of records, the offsets, and the
    /// trailer.
    fn graph(files: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let pair = |offset: usize, length: usize| {
            [offset, length]
                .map(|value| u32::try_from(value).expect("a small fixture").to_le_bytes())
                .concat()
        };
        let mut graph = Vec::new();
        let mut table = Vec::new();
        for (name, loader, contents) in files {
            table.extend(pair(graph.len(), name.len()));
            graph.extend_from_slice(name.as_bytes());
            table.extend(pair(graph.len(), contents.len()));
            graph.extend_from_slice(contents);
            graph.push(0);
            table.extend([0_u8; 32]);
            table.extend([0, *loader, 0, 0]);
        }
        let modules = pair(graph.len(), table.len());
        graph.extend(table);
        let byte_count = graph.len() as u64;
        graph.extend(byte_count.to_le_bytes());
        graph.extend(modules);
        graph.extend([0_u8; 16]);
        graph.extend(TRAILER);
        graph
    }

    /// The header of a 64-bit little-endian file of `system`'s format for the fixtures' CPU: an
    /// executable, or else a library.
    fn header(system: System, executable: bool) -> Vec<u8> {
        match system {
            System::Macos => [MH_MAGIC_64, ARM64.0, 0, if executable { 2 } else { 6 }]
                .map(u32::to_le_bytes)
                .concat(),
            System::Linux => {
                let mut bytes = ELF64_LE.to_vec();
                bytes.resize(16, 0);
                bytes.extend(u16::to_le_bytes(if executable { 2 } else { 3 }));
                bytes.extend(ARM64.1.to_le_bytes());
                bytes
            }
        }
    }

    /// A thin Mach-O program with one load command, the segment `__BUN` with the section
    /// `__bun` that holds the u64 length of `graph` and then `graph`.
    fn macho(graph: &[u8]) -> Vec<u8> {
        let commands = 72 + 80;
        let offset = 32 + commands;
        let mut bytes = header(System::Macos, true);
        bytes.extend(
            [1_u32, commands as u32, 0, 0]
                .map(u32::to_le_bytes)
                .concat(),
        );
        bytes.extend([0x19_u32, commands as u32].map(u32::to_le_bytes).concat());
        bytes.extend(*b"__BUN\0\0\0\0\0\0\0\0\0\0\0");
        bytes.extend([0_u8; 32]);
        bytes.extend([0_u32, 0, 1, 0].map(u32::to_le_bytes).concat());
        bytes.extend(*b"__bun\0\0\0\0\0\0\0\0\0\0\0");
        bytes.extend(*b"__BUN\0\0\0\0\0\0\0\0\0\0\0");
        bytes.extend(0_u64.to_le_bytes());
        bytes.extend((graph.len() as u64 + 8).to_le_bytes());
        bytes.extend((offset as u32).to_le_bytes());
        bytes.extend([0_u8; 28]);
        bytes.extend((graph.len() as u64).to_le_bytes());
        bytes.extend_from_slice(graph);
        bytes
    }

    /// An ELF program with three sections: none, `.bun` with the u64 length of `graph` and then
    /// `graph`, and the section names.
    fn elf(graph: &[u8]) -> Vec<u8> {
        let names = b"\0.bun\0.shstrtab\0";
        let data = 64;
        let names_at = data + 8 + graph.len();
        let table = names_at + names.len();
        let mut bytes = header(System::Linux, true);
        bytes.resize(0x28, 0);
        bytes.extend((table as u64).to_le_bytes());
        bytes.resize(0x3a, 0);
        bytes.extend([64_u16, 3, 2].map(u16::to_le_bytes).concat());
        bytes.extend((graph.len() as u64).to_le_bytes());
        bytes.extend_from_slice(graph);
        bytes.extend_from_slice(names);
        let section = |name: u32, kind: u32, offset: usize, size: usize| {
            let mut header = [name, kind].map(u32::to_le_bytes).concat();
            header.extend([0_u8; 16]);
            header.extend([offset as u64, size as u64].map(u64::to_le_bytes).concat());
            header.resize(64, 0);
            header
        };
        bytes.extend(section(0, 0, 0, 0));
        bytes.extend(section(1, 1, data, 8 + graph.len()));
        bytes.extend(section(6, 3, names_at, names.len()));
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::fixture::{library, program};
    use super::*;

    /// A program that the hand readers listed (`bunfs_list.py` for Mach-O, `bun_elf.py` for ELF).
    struct Listed {
        /// The sha256 of the program file.
        sha256: &'static str,
        system: System,
        /// The user ID in the names that the readers printed.
        user: u32,
        /// The sha256 of their listing of every record, in `listing`'s format.
        listing: &'static str,
        /// Each native library that they copied and the program's loader can load: its name, where
        /// its bytes start, and its length.
        libraries: &'static [(&'static str, usize, usize)],
    }

    /// OpenCode 2.6.1 from npm: `@opencode/cli-darwin-arm64` and `@opencode/cli-linux-arm64`.
    const OPENCODE_2_6_1: [Listed; 2] = [
        Listed {
            sha256: "2acaa978bed7935411026d2bc7ccb99ba8cf3630f630bfffc6243ecced20b8d7",
            system: System::Macos,
            user: 503,
            listing: "7361a67319c681b5228bb7edfffc78e8d11a09556b7a0fc0b06a466039dca75c",
            libraries: &[
                (".bun-503-1c3b2337968e21fc.dylib", 174_685_180, 6_912_640),
                (".bun-503-295fc1275a70d982.dylib", 205_844_811, 9_660_064),
                (".bun-503-6925a1eb1c637c1f.node", 219_338_413, 12_043_104),
                (".bun-503-c22f2ef692948d9e.node", 202_786_739, 342_608),
                (".bun-503-fd81bbbf39446d13.dylib", 231_559_441, 487_936),
            ],
        },
        Listed {
            sha256: "d932ecf9d2d27313abcadc0a97219091389ddde79dcfd66bdb446c29e549a2c9",
            system: System::Linux,
            user: 0,
            listing: "767bba1c2398315b55856d37ce11140c99429eb047aeb1305f682675ce91109b",
            libraries: &[
                (".bun-0-30e2ad7edfdd324b.node", 242_107_492, 19_381_096),
                (".bun-0-b33b961d4ee18dbd.node", 224_579_162, 457_680),
                (".bun-0-c8e322a0565857a6.so", 261_666_513, 544_992),
                (".bun-0-ccf6474c05643054.so", 228_255_138, 9_451_704),
                (".bun-0-cf4a6c9aacf94cd0.so", 195_561_851, 7_828_392),
            ],
        },
    ];

    /// Every record of `program`'s table, as the hand readers print it: the section, the graph,
    /// the count, then each record's index, name, start, length, loader, and, for a name that
    /// ends in `.dylib`, `.node`, or `.so`, the wyhash of its bytes.
    fn listing(program: &[u8], system: System) -> String {
        let (section_at, _) = section(program, system).expect("a section");
        let graph_at = graph(program, section_at.clone()).expect("a graph");
        let records = records(program, graph_at.clone()).expect("a table");
        let mut text = format!(
            "section\t{}\t{}\ngraph\t{}\t{}\nrecords\t{}\n",
            section_at.start,
            section_at.len(),
            graph_at.start,
            graph_at.len(),
            records.len()
        );
        for (index, record) in records.iter().enumerate() {
            let bytes = &program[record.contents.clone()];
            let native = [&b".dylib"[..], b".node", b".so"]
                .iter()
                .any(|suffix| record.name.ends_with(suffix));
            let hash = if native {
                format!("{:x}", wyhash(0, bytes))
            } else {
                String::new()
            };
            text.push_str(&format!(
                "{index}\t{}\t{}\t{}\t{}\t{hash}\n",
                String::from_utf8_lossy(record.name),
                record.contents.start,
                bytes.len(),
                record.loader
            ));
        }
        text
    }

    /// `digest` as lowercase hexadecimal.
    fn hex(digest: &[u8]) -> String {
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn opencode_2_6_1_reads_as_the_hand_readers_read_it() {
        let Some(programs) = std::env::var_os("BOX_TEST_BUN_PROGRAMS") else {
            println!("skipping: BOX_TEST_BUN_PROGRAMS names no OpenCode 2.6.1 program file");
            return;
        };
        for path in std::env::split_paths(&programs) {
            let program = std::fs::read(&path).expect("a program file");
            let sha256 = hex(ring::digest::digest(&ring::digest::SHA256, &program).as_ref());
            let listed = OPENCODE_2_6_1
                .iter()
                .find(|listed| listed.sha256 == sha256)
                .unwrap_or_else(|| panic!("the hand readers did not list {}", path.display()));
            let text = listing(&program, listed.system);
            assert_eq!(
                hex(ring::digest::digest(&ring::digest::SHA256, text.as_bytes()).as_ref()),
                listed.listing,
                "{}:\n{text}",
                path.display()
            );
            let libraries: Vec<(String, usize, usize)> =
                native_libraries(&program, listed.system, listed.user)
                    .expect("a table the reader knows")
                    .into_iter()
                    .map(|library| (library.name, library.bytes.start, library.bytes.len()))
                    .collect();
            let expected: Vec<(String, usize, usize)> = listed
                .libraries
                .iter()
                .map(|(name, start, length)| (name.to_string(), *start, *length))
                .collect();
            assert_eq!(libraries, expected, "{}", path.display());
        }
    }

    #[test]
    fn wyhash_gives_the_upstream_test_vectors() {
        // wangyi-fudan/wyhash test_vector.cpp, as Bun's src/wyhash/lib.rs tests them.
        for (seed, input, expected) in [
            (0, "", 0x0409_638e_e2bd_e459_u64),
            (1, "a", 0xa841_2d09_1b5f_e0a9),
            (2, "abc", 0x32dd_92e4_b291_5153),
            (3, "message digest", 0x8619_1240_89a3_a16b),
            (4, "abcdefghijklmnopqrstuvwxyz", 0x7a43_afb6_1d7f_5f40),
            (
                5,
                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                0xff42_329b_90e5_0d58,
            ),
            (
                6,
                "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                0xc39c_ab13_b115_aad3,
            ),
            // The hand reader's values at the two length bounds, 16 and 48 bytes.
            (0, "0123456789abcdef", 0xc304_e72c_387c_d229),
            (
                0,
                "0123456789abcdef0123456789abcdef0123456789abcdef",
                0xf838_bb25_1f42_7d71,
            ),
        ] {
            assert_eq!(wyhash(seed, input.as_bytes()), expected, "{input:?}");
        }
    }

    #[test]
    fn each_native_library_gets_the_name_bun_asks_for_and_nothing_else_is_copied() {
        for (system, library_name) in [
            (System::Macos, "libopentui-9egwjp6h.dylib"),
            (System::Linux, "libopentui-9egwjp6h.so"),
        ] {
            // A hash below 2^60, whose name shows that Bun writes the hash without leading zeros.
            let opentui = (0..)
                .map(|attempt| library(system, format!("opentui {attempt}").as_bytes()))
                .find(|bytes| wyhash(0, bytes) >> 60 == 0)
                .expect("a library with a short hash");
            let watcher = library(system, b"watcher");
            let helper = library(system, b"opencode-pty");
            let program = program(
                system,
                &[
                    ("/$bunfs/root/chunk-36r0a5wk.js", 1, b"export {}"),
                    (
                        &format!("/$bunfs/root/{library_name}"),
                        LOADER_FILE,
                        &opentui,
                    ),
                    ("/$bunfs/root/watcher-b681ffr4.node", LOADER_NAPI, &watcher),
                    ("/$bunfs/root/opencode-pty-0m3nrv4h.", LOADER_FILE, &helper),
                    ("/$bunfs/root/tree-sitter-tsx.wasm", LOADER_FILE, b"\0asm"),
                ],
            );
            let names: Vec<String> = native_libraries(&program, system, 503)
                .expect("a table the reader knows")
                .into_iter()
                .map(|library| library.name)
                .collect();
            let extension = system.library_extension();
            let mut expected = vec![
                format!(".bun-503-{:x}.{extension}", wyhash(0, &opentui)),
                format!(".bun-503-{:x}.node", wyhash(0, &watcher)),
            ];
            expected.sort();
            assert_eq!(names, expected, "{system:?}");
        }
    }

    /// **A packed file is copied only when it is a library for the program's system and CPU**: not
    /// a file of the other system, of another CPU, of 32 bits, or a program.
    #[test]
    fn a_packed_library_for_another_system_or_cpu_is_not_copied() {
        let mut other_cpu = library(System::Linux, b"x86-64");
        other_cpu[18..20].copy_from_slice(&62_u16.to_le_bytes());
        let mut elf32 = library(System::Linux, b"32-bit");
        elf32[4] = 1;
        let mut elf_program = library(System::Linux, b"program");
        elf_program[16..18].copy_from_slice(&2_u16.to_le_bytes());
        let linux = program(
            System::Linux,
            &[
                (
                    "/$bunfs/root/a.so",
                    LOADER_FILE,
                    &library(System::Macos, b"mach-o"),
                ),
                ("/$bunfs/root/b.so", LOADER_FILE, &other_cpu),
                ("/$bunfs/root/c.node", LOADER_NAPI, b"not a library"),
                ("/$bunfs/root/d.so", LOADER_FILE, &elf32),
                ("/$bunfs/root/e.so", LOADER_FILE, &elf_program),
            ],
        );
        assert_eq!(native_libraries(&linux, System::Linux, 0), Ok(Vec::new()));
        let mut other_cpu = library(System::Macos, b"x86-64");
        other_cpu[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes());
        let mut macho32 = library(System::Macos, b"32-bit");
        macho32[0..4].copy_from_slice(&0xfeed_face_u32.to_le_bytes());
        let mut macho_program = library(System::Macos, b"program");
        macho_program[12..16].copy_from_slice(&2_u32.to_le_bytes());
        let macos = program(
            System::Macos,
            &[
                (
                    "/$bunfs/root/a.dylib",
                    LOADER_FILE,
                    &library(System::Linux, b"elf"),
                ),
                ("/$bunfs/root/b.dylib", LOADER_FILE, &other_cpu),
                ("/$bunfs/root/c.dylib", LOADER_FILE, &macho32),
                ("/$bunfs/root/d.dylib", LOADER_FILE, &macho_program),
            ],
        );
        assert_eq!(native_libraries(&macos, System::Macos, 501), Ok(Vec::new()));
    }

    /// **A packed library built for the other C library is not copied**, and one that names no C
    /// library is, for a glibc program and for a musl one.
    #[test]
    fn a_packed_library_for_the_other_c_library_is_not_copied() {
        let glibc = fixture::linked_library(&["libm.so.6", "libc.so.6"], b"glibc");
        let musl = fixture::linked_library(&["libc.so"], b"musl");
        let no_c_library = fixture::linked_library(&[], b"no C library");
        for (program_c_library, kept) in [("libc.so.6", &glibc), ("libc.musl-aarch64.so.1", &musl)]
        {
            let program = fixture::linked_program(
                &["libstdc++.so.6", program_c_library],
                &[
                    ("/$bunfs/root/librust_pty-z67bvqqc.so", LOADER_FILE, &glibc),
                    (
                        "/$bunfs/root/librust_pty_musl-y7vvr9vw.so",
                        LOADER_FILE,
                        &musl,
                    ),
                    (
                        "/$bunfs/root/libfff_c-y4r1jqmq.so",
                        LOADER_FILE,
                        &no_c_library,
                    ),
                ],
            );
            let names: Vec<String> = native_libraries(&program, System::Linux, 0)
                .expect("a table the reader knows")
                .into_iter()
                .map(|library| library.name)
                .collect();
            let mut expected = [kept, &no_c_library]
                .map(|bytes| format!(".bun-0-{:x}.so", wyhash(0, bytes)))
                .to_vec();
            expected.sort();
            assert_eq!(names, expected, "{program_c_library}");
        }
    }

    #[test]
    fn a_library_packed_twice_makes_one_copy() {
        let opentui = library(System::Linux, b"opentui");
        let program = program(
            System::Linux,
            &[
                ("/$bunfs/root/a.so", LOADER_FILE, &opentui),
                ("/$bunfs/root/b.so", LOADER_FILE, &opentui),
            ],
        );
        let libraries = native_libraries(&program, System::Linux, 0).expect("a table");
        assert_eq!(libraries.len(), 1, "{libraries:?}");
        assert_eq!(program[libraries[0].bytes.clone()], opentui[..]);
    }

    #[test]
    fn a_table_that_bun_1_4_does_not_write_is_refused() {
        let opentui = library(System::Linux, b"opentui");
        let files: &[(&str, u8, &[u8])] = &[("/$bunfs/root/a.so", LOADER_FILE, &opentui)];
        let good = program(System::Linux, files);
        let (section_at, _) = section(&good, System::Linux).expect("a section");
        let graph_at = graph(&good, section_at.clone()).expect("a graph");
        let offsets = graph_at.end - TRAILER.len() - OFFSETS;
        let table = offsets - RECORD;
        let changed = |at: usize, bytes: &[u8]| {
            let mut program = good.clone();
            program[at..at + bytes.len()].copy_from_slice(bytes);
            native_libraries(&program, System::Linux, 0).expect_err("a refusal")
        };
        for (at, bytes, reason) in [
            (graph_at.end - 1, &b"!"[..], "trailer"),
            (
                section_at.start,
                &10_u64.to_le_bytes()[..],
                "shorter than its trailer",
            ),
            (offsets, &1_u64.to_le_bytes()[..], "byte count"),
            (offsets + 12, &51_u32.to_le_bytes()[..], "whole number"),
            (offsets + 8, &u32::MAX.to_le_bytes()[..], "table of files"),
            (
                table,
                &u32::MAX.to_le_bytes()[..],
                "record 0 points outside",
            ),
            (
                table + 8,
                &u32::MAX.to_le_bytes()[..],
                "record 0 points outside",
            ),
            (
                graph_at.start + 1,
                &b"x"[..],
                "outside Bun's virtual folder",
            ),
            (
                section_at.start,
                &u64::MAX.to_le_bytes()[..],
                "longer than its section",
            ),
        ] {
            let refused = changed(at, bytes);
            assert!(refused.contains(reason), "{reason}: {refused}");
        }
    }

    #[test]
    fn a_program_whose_format_the_reader_does_not_know_is_refused() {
        let elf = program(System::Linux, &[]);
        let macho = program(System::Macos, &[]);
        for (system, mut program, renamed, reason) in [
            (
                System::Linux,
                elf.clone(),
                b".bun\0".as_slice(),
                "no .bun section",
            ),
            (
                System::Macos,
                macho.clone(),
                b"__bun\0".as_slice(),
                "no __BUN,__bun",
            ),
        ] {
            let at = program
                .windows(renamed.len())
                .position(|window| window == renamed)
                .expect("the section's name");
            program[at + 1] = b'x';
            let refused = native_libraries(&program, system, 0).expect_err("no section");
            assert!(refused.contains(reason), "{refused}");
        }
        let refused = native_libraries(&macho, System::Linux, 0).expect_err("a Mach-O program");
        assert!(
            refused.contains("not a 64-bit little-endian ELF"),
            "{refused}"
        );
        let refused = native_libraries(&elf, System::Macos, 0).expect_err("an ELF program");
        assert!(refused.contains("not a thin 64-bit Mach-O"), "{refused}");
        for system in [System::Linux, System::Macos] {
            let program = program(system, &[]);
            let cut = &program[..program.len() / 2];
            let refused = native_libraries(cut, system, 0).expect_err("a cut program");
            assert!(
                refused.contains("past the end of the file"),
                "{system:?}: {refused}"
            );
        }
        let mut wide = elf.clone();
        wide[0x3a..0x3c].copy_from_slice(&40_u16.to_le_bytes());
        let refused = native_libraries(&wide, System::Linux, 0).expect_err("40-byte headers");
        assert!(refused.contains("not 64 bytes each"), "{refused}");
        // A load command of no length would be read again and again.
        let mut endless = macho.clone();
        endless[36..40].copy_from_slice(&0_u32.to_le_bytes());
        let refused = native_libraries(&endless, System::Macos, 0).expect_err("no length");
        assert!(refused.contains("shorter than its header"), "{refused}");
    }

    #[test]
    fn two_libraries_that_overlap_are_refused() {
        let first = library(System::Linux, b"first");
        let second = library(System::Linux, b"second");
        let mut program = program(
            System::Linux,
            &[
                ("/$bunfs/root/a.so", LOADER_FILE, &first),
                ("/$bunfs/root/b.so", LOADER_FILE, &second),
            ],
        );
        let (section_at, _) = section(&program, System::Linux).expect("a section");
        let graph_at = graph(&program, section_at).expect("a graph");
        let table = graph_at.end - TRAILER.len() - OFFSETS - 2 * RECORD;
        let contents: [u8; 8] = program[table + 8..table + 16].try_into().expect("a pair");
        program[table + RECORD + 8..table + RECORD + 16].copy_from_slice(&contents);
        let refused = native_libraries(&program, System::Linux, 0).expect_err("an overlap");
        assert!(refused.contains("overlap"), "{refused}");
    }
}
