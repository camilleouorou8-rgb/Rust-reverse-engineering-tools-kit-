use capstone::arch::{arm, arm64, mips, x86, BuildsCapstone};
use capstone::prelude::*;
use clap::{Parser, Subcommand};
use colored::*;
use goblin::Object;
use md5::compute as md5_compute;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use yara::{Compiler, MetadataValue};

// ─────────────────────────────────────────────────────────────────────────────
//  CLI
// ─────────────────────────────────────────────────────────────────────────────

#[derive(Parser)]
#[command(
    name    = "revrust",
    about   = "⚙  RevRust — Binary Reverse Engineering Toolkit",
    version = "0.2.0"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// General file info: format, arch, entry point, hashes
    Info { file: PathBuf },

    /// List imported symbols and dynamic libraries
    Imports { file: PathBuf },

    /// List exported symbols with addresses
    Exports { file: PathBuf },

    /// Dump section headers with entropy
    Sections { file: PathBuf },

    /// Extract printable strings from the binary
    Strings {
        file: PathBuf,
        /// Minimum string length
        #[arg(short, long, default_value = "4")]
        min_len: usize,
    },

    /// Hex dump of a section or the whole file
    Hexdump {
        file: PathBuf,
        /// Section name, e.g. .text
        #[arg(short, long)]
        section: Option<String>,
        /// Max bytes to show
        #[arg(short, long, default_value = "256")]
        limit: usize,
    },

    /// Full disassembly via Capstone (x86-64 / x86-32 / ARM / AArch64 / MIPS)
    Disasm {
        file: PathBuf,
        /// Section to disassemble (default: .text)
        #[arg(short, long, default_value = ".text")]
        section: String,
        /// Max bytes to disassemble
        #[arg(short, long, default_value = "512")]
        limit: usize,
    },

    /// Detect file type via magic bytes
    Magic { file: PathBuf },

    /// Shannon entropy per section — detects packing / encryption
    Entropy { file: PathBuf },

    /// YARA signature scan (14 built-in rules + optional custom rule file)
    Yara {
        file: PathBuf,
        /// Path to a custom .yar rule file
        #[arg(short, long)]
        rules: Option<PathBuf>,
        /// Suppress per-string match detail
        #[arg(short, long)]
        quiet: bool,
    },
}

// ─────────────────────────────────────────────────────────────────────────────
//  Entry point
// ─────────────────────────────────────────────────────────────────────────────

fn main() {
    let cli = Cli::parse();
    print_banner();

    let result = match &cli.command {
        Commands::Info    { file }                     => cmd_info(file),
        Commands::Imports { file }                     => cmd_imports(file),
        Commands::Exports { file }                     => cmd_exports(file),
        Commands::Sections{ file }                     => cmd_sections(file),
        Commands::Strings { file, min_len }            => cmd_strings(file, *min_len),
        Commands::Hexdump { file, section, limit }     => cmd_hexdump(file, section.as_deref(), *limit),
        Commands::Disasm  { file, section, limit }     => cmd_disasm(file, section, *limit),
        Commands::Magic   { file }                     => cmd_magic(file),
        Commands::Entropy { file }                     => cmd_entropy(file),
        Commands::Yara    { file, rules, quiet }       => cmd_yara(file, rules.as_deref(), *quiet),
    };

    if let Err(e) = result {
        eprintln!("{} {}", "✗ Error:".red().bold(), e);
        std::process::exit(1);
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Shared helpers
// ─────────────────────────────────────────────────────────────────────────────

fn print_banner() {
    println!("{}", "  ____          ____            _   ".cyan().bold());
    println!("{}", " |  _ \\ _____  |  _ \\ _   _ __| |_ ".cyan().bold());
    println!("{}", " | |_) / _ \\ \\/ /| _` | | | / _` __|".cyan().bold());
    println!("{}", " |  _ <  __/>  <| (_| | |_| \\__ |_ ".cyan().bold());
    println!("{}", " |_| \\_\\___/_/\\_\\\\__,_|\\__,_|___/  ".cyan().bold());
    println!("{}", "  Binary Reverse Engineering Toolkit — v0.2.0\n".dimmed());
}

fn read_file(path: &PathBuf) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("Cannot read '{}': {}", path.display(), e))
}

fn section_hdr(title: &str) {
    println!("\n{} {}", "▶".yellow().bold(), title.white().bold());
    println!("{}", "─".repeat(68).dimmed());
}

fn parse_object(bytes: &[u8]) -> Result<Object<'_>, String> {
    Object::parse(bytes).map_err(|e| format!("Parse error: {e}"))
}

/// Return (&section_bytes, virtual_base_address) for an ELF section by name.
fn elf_section_bytes<'a>(bytes: &'a [u8], name: &str) -> Result<(&'a [u8], u64), String> {
    match parse_object(bytes)? {
        Object::Elf(elf) => {
            let sh = elf.section_headers.iter()
                .find(|s| elf.shdr_strtab.get_at(s.sh_name) == Some(name))
                .ok_or_else(|| format!("Section '{name}' not found"))?;
            let start = sh.sh_offset as usize;
            let end   = (start + sh.sh_size as usize).min(bytes.len());
            Ok((&bytes[start..end], sh.sh_addr))
        }
        _ => Err("Section lookup is only supported for ELF binaries".into()),
    }
}

fn hexdump_block(data: &[u8], base: u64) {
    for (i, chunk) in data.chunks(16).enumerate() {
        let addr  = base + (i * 16) as u64;
        let hex   : Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
        let ascii : String = chunk.iter()
            .map(|&b| if b.is_ascii_graphic() { b as char } else { '.' })
            .collect();
        println!(
            "  {}  {:<47}  {}",
            format!("{addr:08x}").yellow(),
            hex.join(" ").cyan(),
            ascii.green()
        );
    }
}

fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() { return 0.0; }
    let mut freq = [0usize; 256];
    for &b in data { freq[b as usize] += 1; }
    let len = data.len() as f64;
    freq.iter().fold(0.0, |acc, &c| {
        if c == 0 { acc } else { let p = c as f64 / len; acc - p * p.log2() }
    })
}

fn entropy_label(e: f64) -> ColoredString {
    if      e > 7.2 { "■ Very High — likely packed/encrypted".red().bold()  }
    else if e > 6.5 { "■ High — possibly compressed".yellow().bold()         }
    else if e > 5.0 { "■ Medium — normal code/data".white()                  }
    else            { "■ Low — plaintext/sparse".green()                      }
}

fn elf_type_str(t: u16) -> &'static str {
    match t {
        1 => "Relocatable (ET_REL)",  2 => "Executable (ET_EXEC)",
        3 => "Shared Object (ET_DYN)", 4 => "Core (ET_CORE)",
        _ => "Unknown",
    }
}

fn elf_machine_str(m: u16) -> &'static str {
    match m {
        3 => "x86 (EM_386)", 62 => "x86-64 (EM_X86_64)", 40 => "ARM (EM_ARM)",
        183 => "AArch64 (EM_AARCH64)", 8 => "MIPS (EM_MIPS)", 20 => "PowerPC (EM_PPC)",
        _ => "Other",
    }
}

fn elf_section_flags(flags: u64) -> String {
    let mut f = String::new();
    if flags & 0x1 != 0 { f.push('W'); }
    if flags & 0x2 != 0 { f.push('A'); }
    if flags & 0x4 != 0 { f.push('X'); }
    if f.is_empty() { f.push('-'); }
    f
}

fn sym_type_str(t: u8) -> &'static str {
    match t { 0 => "NOTYPE", 1 => "OBJECT", 2 => "FUNC", 3 => "SECTION", 4 => "FILE", _ => "OTHER" }
}

fn detect_magic(bytes: &[u8]) -> String {
    if bytes.len() < 4 { return "Too small".into(); }
    match &bytes[..4] {
        [0x7f, b'E', b'L', b'F']  => "ELF Executable (Linux/Unix)".into(),
        [b'M', b'Z', ..]          => "PE / DOS Executable (Windows)".into(),
        [0xcf, 0xfa, 0xed, 0xfe]  => "Mach-O 64-bit LE (macOS/iOS)".into(),
        [0xce, 0xfa, 0xed, 0xfe]  => "Mach-O 32-bit LE (macOS/iOS)".into(),
        [b'!', b'<', b'a', b'r']  => "Static Library Archive (.a)".into(),
        [0x89, b'P', b'N', b'G']  => "PNG Image".into(),
        [b'G', b'I', b'F', b'8']  => "GIF Image".into(),
        [0xff, 0xd8, 0xff, ..]    => "JPEG Image".into(),
        [b'P', b'K', 0x03, 0x04]  => "ZIP / JAR / APK / DOCX".into(),
        [b'%', b'P', b'D', b'F']  => "PDF Document".into(),
        [0xca, 0xfe, 0xba, 0xbe]  => "Java Class / Mach-O Fat Binary".into(),
        [b'd', b'e', b'x', b'\n'] => "Android DEX".into(),
        [0x1f, 0x8b, ..]          => "gzip Compressed Data".into(),
        [b'B', b'Z', b'h', ..]    => "bzip2 Compressed Data".into(),
        [0xfd, b'7', b'z', b'X']  => "XZ / LZMA Compressed Data".into(),
        _ => if bytes.iter().all(|b| b.is_ascii()) { "Plain Text / Script".into() }
             else { format!("Unknown (0x{:02x}{:02x}{:02x}{:02x})", bytes[0], bytes[1], bytes[2], bytes[3]) }
    }
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_info
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_info(path: &PathBuf) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr("File Information");

    let md5    = format!("{:x}", md5_compute(&bytes));
    let sha256 = { let mut h = Sha256::new(); h.update(&bytes); format!("{:x}", h.finalize()) };

    println!("  {:20} {}", "Path:".cyan(), path.display());
    println!("  {:20} {} bytes ({:.2} KB)", "Size:".cyan(), bytes.len(), bytes.len() as f64 / 1024.0);
    println!("  {:20} {}", "MD5:".cyan(), md5);
    println!("  {:20} {}", "SHA256:".cyan(), sha256);
    println!("  {:20} {}", "Magic:".cyan(), detect_magic(&bytes).green());

    match parse_object(&bytes)? {
        Object::Elf(elf) => {
            println!("  {:20} {}", "Format:".cyan(), "ELF".green().bold());
            println!("  {:20} {}", "Class:".cyan(), if elf.is_64 { "64-bit" } else { "32-bit" });
            println!("  {:20} {}", "Endian:".cyan(), if elf.little_endian { "Little-endian" } else { "Big-endian" });
            println!("  {:20} {}", "Binary type:".cyan(), elf_type_str(elf.header.e_type));
            println!("  {:20} {}", "Machine:".cyan(), elf_machine_str(elf.header.e_machine));
            println!("  {:20} 0x{:x}", "Entry point:".cyan(), elf.header.e_entry);
            println!("  {:20} {}", "Sections:".cyan(), elf.section_headers.len());
            println!("  {:20} {}", "Dynamic libs:".cyan(), elf.libraries.len());
        }
        Object::PE(pe) => {
            println!("  {:20} {}", "Format:".cyan(), "PE".green().bold());
            println!("  {:20} {}", "Type:".cyan(), if pe.is_64 { "PE32+ (64-bit)" } else { "PE32 (32-bit)" });
            println!("  {:20} 0x{:x}", "Entry RVA:".cyan(), pe.entry);
            println!("  {:20} {}", "Sections:".cyan(), pe.sections.len());
        }
        Object::Mach(mach) => {
            println!("  {:20} {}", "Format:".cyan(), "Mach-O".green().bold());
            match mach {
                goblin::mach::Mach::Binary(m) => println!("  {:20} 0x{:x}", "Entry:".cyan(), m.entry),
                goblin::mach::Mach::Fat(_)    => println!("  {:20} {}", "Sub-type:".cyan(), "Fat / Universal binary"),
            }
        }
        Object::Archive(_) => println!("  {:20} {}", "Format:".cyan(), "Static Archive (.a)".green()),
        Object::Unknown(m) => println!("  {:20} Unknown (magic 0x{m:x})", "Format:".cyan()),
        _ => {}
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_imports
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_imports(path: &PathBuf) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr("Imports / Dynamic Dependencies");

    match parse_object(&bytes)? {
        Object::Elf(elf) => {
            if !elf.libraries.is_empty() {
                println!("  {} Shared libraries:", "→".green());
                for lib in &elf.libraries { println!("    {}", lib.yellow()); }
                println!();
            }
            let imports: Vec<_> = elf.dynsyms.iter().filter(|s| s.is_import()).collect();
            println!("  {} Imported symbols ({}):", "→".green(), imports.len());
            for sym in &imports {
                if let Some(name) = elf.dynstrtab.get_at(sym.st_name) {
                    println!("    {:50} {}", name.cyan(), sym_type_str(sym.st_type()).dimmed());
                }
            }
        }
        Object::PE(pe) => {
            println!("  {} PE imports ({}):", "→".green(), pe.imports.len());
            for imp in &pe.imports {
                println!("    {:50} from {}", imp.name.cyan(), imp.dll.yellow());
            }
        }
        _ => println!("  {}", "Format not supported.".red()),
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_exports
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_exports(path: &PathBuf) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr("Exported Symbols");

    match parse_object(&bytes)? {
        Object::Elf(elf) => {
            let mut exports: Vec<_> = elf.syms.iter()
                .filter(|s| s.is_function() && s.st_value != 0)
                .collect();
            exports.sort_by_key(|s| s.st_value);
            println!("  {} function symbols:", exports.len());
            for sym in exports {
                if let Some(name) = elf.strtab.get_at(sym.st_name) {
                    println!("    {}  size={:<6}  {}",
                        format!("0x{:016x}", sym.st_value).yellow(),
                        sym.st_size, name.cyan());
                }
            }
        }
        Object::PE(pe) => {
            for exp in &pe.exports {
                if let Some(name) = exp.name {
                    println!("    {}  {}", format!("0x{:08x}", exp.rva).yellow(), name.cyan());
                }
            }
        }
        _ => println!("  {}", "Format not supported.".red()),
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_sections
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_sections(path: &PathBuf) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr("Section Headers");

    match parse_object(&bytes)? {
        Object::Elf(elf) => {
            println!("  {:<22} {:>10} {:>10} {:>18}  {:<5}  {}",
                "Name".white().bold(), "Offset".white().bold(), "Size".white().bold(),
                "VAddr".white().bold(), "Flg".white().bold(), "Entropy".white().bold());
            println!("  {}", "─".repeat(76).dimmed());
            for sh in &elf.section_headers {
                let name  = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("?");
                let flags = elf_section_flags(sh.sh_flags);
                let start = sh.sh_offset as usize;
                let end   = (start + sh.sh_size as usize).min(bytes.len());
                let ent   = if sh.sh_size > 0 {
                    format!("{:.3}", shannon_entropy(&bytes[start..end]))
                } else { "-".into() };
                println!("  {:<22} 0x{:08x} 0x{:08x} 0x{:016x}  {:<5}  {}",
                    name.cyan(), sh.sh_offset, sh.sh_size, sh.sh_addr, flags.yellow(), ent);
            }
        }
        Object::PE(pe) => {
            println!("  {:<20} {:>10} {:>10}  {}", "Name".white().bold(),
                "VAddr".white().bold(), "Size".white().bold(), "Characteristics".white().bold());
            for s in &pe.sections {
                let name = std::str::from_utf8(&s.name).unwrap_or("?").trim_matches('\0');
                println!("  {:<20} 0x{:08x} 0x{:08x}  0x{:08x}",
                    name.cyan(), s.virtual_address, s.virtual_size, s.characteristics);
            }
        }
        _ => println!("  {}", "Format not supported.".red()),
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_strings
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_strings(path: &PathBuf, min_len: usize) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr(&format!("Strings (min length = {min_len})"));

    let mut strings: Vec<(usize, String)> = Vec::new();
    let mut cur = String::new();
    let mut start = 0usize;

    for (i, &b) in bytes.iter().enumerate() {
        if b.is_ascii_graphic() || b == b' ' {
            if cur.is_empty() { start = i; }
            cur.push(b as char);
        } else {
            if cur.len() >= min_len { strings.push((start, cur.clone())); }
            cur.clear();
        }
    }
    if cur.len() >= min_len { strings.push((start, cur)); }

    println!("  Found {} strings\n", strings.len());
    for (offset, s) in &strings {
        let display = if s.contains("http") || s.contains("://") { s.blue().bold().to_string() }
            else if s.contains('/') || s.starts_with('\\') { s.yellow().to_string() }
            else if s.len() > 20 { s.green().to_string() }
            else { s.white().to_string() };
        println!("  {}  {}", format!("0x{offset:08x}").dimmed(), display);
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_hexdump
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_hexdump(path: &PathBuf, section_name: Option<&str>, limit: usize) -> Result<(), String> {
    let bytes = read_file(path)?;

    if let Some(name) = section_name {
        section_hdr(&format!("Hexdump — section '{name}'"));
        let (data, base) = elf_section_bytes(&bytes, name)?;
        hexdump_block(&data[..limit.min(data.len())], base);
    } else {
        section_hdr("Hexdump — file start");
        hexdump_block(&bytes[..limit.min(bytes.len())], 0);
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_disasm — powered by Capstone
// ─────────────────────────────────────────────────────────────────────────────

/// Architecture tag used internally to pick the right Capstone builder branch.
#[derive(Debug, Clone, Copy)]
enum ArchKind { X86_64, X86_32, Arm, Arm64, Mips }

fn detect_arch(bytes: &[u8]) -> Result<ArchKind, String> {
    match parse_object(bytes)? {
        Object::Elf(elf) => match elf.header.e_machine {
            62  => Ok(ArchKind::X86_64),
            3   => Ok(ArchKind::X86_32),
            40  => Ok(ArchKind::Arm),
            183 => Ok(ArchKind::Arm64),
            8   => Ok(ArchKind::Mips),
            m   => Err(format!("Unsupported ELF machine 0x{m:x}")),
        },
        Object::PE(pe) => Ok(if pe.is_64 { ArchKind::X86_64 } else { ArchKind::X86_32 }),
        _ => Ok(ArchKind::X86_64),
    }
}

fn build_capstone(arch: ArchKind) -> Result<Capstone, String> {
    let cs = match arch {
        ArchKind::X86_64 => Capstone::new()
            .x86().mode(x86::ArchMode::Mode64)
            .detail(true).build(),
        ArchKind::X86_32 => Capstone::new()
            .x86().mode(x86::ArchMode::Mode32)
            .detail(true).build(),
        ArchKind::Arm => Capstone::new()
            .arm().mode(arm::ArchMode::Arm)
            .detail(true).build(),
        ArchKind::Arm64 => Capstone::new()
            .arm64().mode(arm64::ArchMode::Arm)
            .detail(true).build(),
        ArchKind::Mips => Capstone::new()
            .mips().mode(mips::ArchMode::Mips32)
            .detail(true).build(),
    };
    cs.map_err(|e| format!("Capstone init: {e}"))
}

fn arch_label(arch: ArchKind) -> &'static str {
    match arch {
        ArchKind::X86_64 => "x86-64",
        ArchKind::X86_32 => "x86-32",
        ArchKind::Arm    => "ARM (32-bit)",
        ArchKind::Arm64  => "AArch64",
        ArchKind::Mips   => "MIPS-32",
    }
}

fn cmd_disasm(path: &PathBuf, section: &str, limit: usize) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr(&format!("Disassembly — '{}' (Capstone)", section));

    let arch = detect_arch(&bytes)?;
    let cs   = build_capstone(arch)?;

    println!("  {} {}\n", "Architecture:".cyan(), arch_label(arch).green());

    // Try ELF section first, fall back to raw bytes at offset 0
    let (data, base_va) = elf_section_bytes(&bytes, section)
        .unwrap_or((&bytes as &[u8], 0));
    let data = &data[..limit.min(data.len())];

    let insns = cs.disasm_all(data, base_va)
        .map_err(|e| format!("Disassembly failed: {e}"))?;

    println!("  Disassembled {} instructions from {} bytes\n",
        insns.len(), data.len());

    for insn in insns.iter() {
        let addr = format!("{:016x}", insn.address());
        let raw  = insn.bytes().iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
        let mn   = insn.mnemonic().unwrap_or("?");
        let ops  = insn.op_str().unwrap_or("");

        let mn_col = match mn {
            m if m.starts_with('j') || m == "b" || m == "bl" || m == "blx" || m == "bne" || m == "beq"
                => mn.red().bold().to_string(),
            "call" | "callq" | "bl" => mn.magenta().bold().to_string(),
            "ret"  | "retq"         => mn.yellow().bold().to_string(),
            "nop"                   => mn.dimmed().to_string(),
            "push" | "pop"          => mn.bright_blue().to_string(),
            _                       => mn.green().to_string(),
        };

        println!("  {}  {:<24}  {}  {}",
            addr.yellow(),
            raw.dimmed(),
            format!("{mn_col:<10}"),
            ops.white()
        );
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_magic
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_magic(path: &PathBuf) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr("Magic Byte Detection");

    println!("  {:20} {}", "Detected:".cyan(), detect_magic(&bytes).green().bold());
    let hex: Vec<String> = bytes[..16.min(bytes.len())].iter().map(|b| format!("{b:02x}")).collect();
    println!("  {:20} {}", "First 16 bytes:".cyan(), hex.join(" ").yellow());
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_entropy
// ─────────────────────────────────────────────────────────────────────────────

fn cmd_entropy(path: &PathBuf) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr("Entropy Analysis");

    match parse_object(&bytes)? {
        Object::Elf(elf) => {
            println!("  {:<24} {:>8}  {}", "Section".white().bold(),
                "Entropy".white().bold(), "Assessment".white().bold());
            println!("  {}", "─".repeat(62).dimmed());
            for sh in &elf.section_headers {
                let name  = elf.shdr_strtab.get_at(sh.sh_name).unwrap_or("?");
                if sh.sh_size == 0 { continue; }
                let start = sh.sh_offset as usize;
                let end   = (start + sh.sh_size as usize).min(bytes.len());
                let e     = shannon_entropy(&bytes[start..end]);
                println!("  {:<24} {:>7.4}   {}", name.cyan(), e, entropy_label(e));
            }
        }
        Object::PE(pe) => {
            println!("  {:<20} {:>8}  {}", "Section".white().bold(),
                "Entropy".white().bold(), "Assessment".white().bold());
            for s in &pe.sections {
                let name  = std::str::from_utf8(&s.name).unwrap_or("?").trim_matches('\0');
                let start = s.pointer_to_raw_data as usize;
                let size  = s.size_of_raw_data    as usize;
                if size == 0 { continue; }
                let end   = (start + size).min(bytes.len());
                let e     = shannon_entropy(&bytes[start..end]);
                println!("  {:<20} {:>7.4}   {}", name.cyan(), e, entropy_label(e));
            }
        }
        _ => println!("  {}", "Format not supported (ELF / PE only).".red()),
    }
    Ok(())
}

// ─────────────────────────────────────────────────────────────────────────────
//  cmd_yara — YARA signature scan
// ─────────────────────────────────────────────────────────────────────────────

const BUILTIN_RULES: &str = r#"
rule ELF_binary {
    meta: description = "ELF executable or shared object" severity = "info"
    strings: $magic = { 7F 45 4C 46 }
    condition: $magic at 0
}
rule PE_binary {
    meta: description = "Windows PE/DOS executable" severity = "info"
    strings: $magic = { 4D 5A }
    condition: $magic at 0
}
rule Mach_O_64 {
    meta: description = "Mach-O 64-bit binary (macOS/iOS)" severity = "info"
    strings: $magic = { CF FA ED FE }
    condition: $magic at 0
}
rule packed_UPX {
    meta: description = "UPX packer detected" severity = "high"
    strings: $a = "UPX!" ascii $b = "UPX0" ascii $c = "UPX1" ascii
    condition: any of them
}
rule crypto_AES_sbox {
    meta: description = "AES S-box constants (possible crypto code)" severity = "medium"
    strings: $sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
    condition: $sbox
}
rule crypto_RSA_key {
    meta: description = "RSA key material (DER SEQUENCE or PEM header)" severity = "medium"
    strings: $der = { 30 82 } $pem = "-----BEGIN RSA" ascii
    condition: $der or $pem
}
rule shell_commands {
    meta: description = "Shell interpreter or execve strings present" severity = "medium"
    strings: $sh = "/bin/sh" ascii $bash = "/bin/bash" ascii $execve = "execve" ascii $cmd = "cmd.exe" ascii nocase
    condition: any of them
}
rule network_indicators {
    meta: description = "Network-related strings (socket + HTTP/HTTPS)" severity = "medium"
    strings: $socket = "socket" ascii $connect = "connect" ascii $http = "HTTP/1." ascii $https = "https://" ascii
    condition: 2 of them
}
rule base64_payload {
    meta: description = "Long base64-like blob (possible encoded payload)" severity = "high"
    strings: $b64 = /[A-Za-z0-9+\/]{80,}={0,2}/ ascii
    condition: $b64
}
rule anti_debug {
    meta: description = "Anti-debugging techniques (ptrace / IsDebuggerPresent)" severity = "high"
    strings: $p = "ptrace" ascii $i = "IsDebuggerPresent" ascii $n = "NtQueryInformationProcess" ascii
    condition: any of them
}
rule ransomware_indicators {
    meta: description = "Ransomware-like strings (.locked, bitcoin, ransom, decrypt)" severity = "critical"
    strings: $locked = ".locked" ascii nocase $bitcoin = "bitcoin" ascii nocase $ransom = "ransom" ascii nocase $decrypt = "decrypt" ascii nocase
    condition: 3 of them
}
rule embedded_PE {
    meta: description = "PE header found at non-zero offset — possible dropper/injector" severity = "critical"
    strings: $mz = { 4D 5A }
    condition: $mz and not ($mz at 0) and ($mz in (1..filesize))
}
rule compressed_gzip {
    meta: description = "gzip stream embedded in file" severity = "medium"
    strings: $gz = { 1F 8B 08 }
    condition: $gz
}
rule linker_metadata {
    meta: description = "Standard ELF section names present" severity = "info"
    strings: $text = ".text" ascii $data = ".data" ascii $bss = ".bss" ascii
    condition: 2 of them
}
"#;

fn get_severity<'a>(m: &'a yara::Rule<'a>) -> &'a str {
    m.metadatas.iter()
        .find(|md| md.identifier == "severity")
        .and_then(|md| if let MetadataValue::String(s) = md.value { Some(s) } else { None })
        .unwrap_or("info")
}

fn get_description<'a>(m: &'a yara::Rule<'a>) -> &'a str {
    m.metadatas.iter()
        .find(|md| md.identifier == "description")
        .and_then(|md| if let MetadataValue::String(s) = md.value { Some(s) } else { None })
        .unwrap_or("")
}

fn severity_colored(sev: &str) -> String {
    match sev {
        "critical" => sev.red().bold().to_string(),
        "high"     => sev.red().to_string(),
        "medium"   => sev.yellow().to_string(),
        _          => sev.cyan().to_string(),
    }
}

fn cmd_yara(path: &PathBuf, rule_file: Option<&Path>, quiet: bool) -> Result<(), String> {
    let bytes = read_file(path)?;
    section_hdr("YARA Signature Scan");

    let compiler = Compiler::new()
        .map_err(|e| format!("YARA compiler init: {e}"))?;

    let compiler = compiler.add_rules_str(BUILTIN_RULES)
        .map_err(|e| format!("Built-in rules: {e}"))?;

    let compiler = if let Some(rf) = rule_file {
        let rule_src = fs::read_to_string(rf)
            .map_err(|e| format!("Cannot read rule file '{}': {e}", rf.display()))?;
        let c = compiler.add_rules_str(&rule_src)
            .map_err(|e| format!("Custom rules: {e}"))?;
        println!("  {} Custom rules loaded: {}", "✓".green(), rf.display());
        c
    } else {
        compiler
    };

    let builtin_count = BUILTIN_RULES.matches("rule ").count();
    println!("  {} {builtin_count} built-in rules active\n", "✓".green());

    let rules = compiler.compile_rules()
        .map_err(|e| format!("Compilation: {e}"))?;

    let matches = rules.scan_mem(&bytes, 10)
        .map_err(|e| format!("Scan: {e}"))?;

    if matches.is_empty() {
        println!("  {} No rules matched.", "○".dimmed());
        return Ok(());
    }

    println!("  {} {} rule(s) matched:\n", "●".red().bold(), matches.len());

    for m in &matches {
        let sev  = get_severity(m);
        let desc = get_description(m);

        println!("  {} [{}]  {}",
            "▸".yellow(),
            severity_colored(sev),
            m.identifier.white().bold()
        );
        if !desc.is_empty() {
            println!("    {} {}", "│".dimmed(), desc.dimmed());
        }

        if !quiet {
            for yrstr in &m.strings {
                for mat in &yrstr.matches {
                    let preview: String = mat.data.iter().take(40)
                        .map(|&b| if b.is_ascii_graphic() || b == b' ' { b as char } else { '.' })
                        .collect();
                    println!("    {}  {} {}  {}  {}",
                        "└".dimmed(),
                        "offset".dimmed(),
                        format!("0x{:08x}", mat.offset).yellow(),
                        yrstr.identifier.dimmed(),
                        format!("\"{}\"", preview).green()
                    );
                }
            }
        }
        println!();
    }

    // Summary
    println!("{}", "─".repeat(68).dimmed());
    let critical = matches.iter().filter(|m| get_severity(m) == "critical").count();
    let high     = matches.iter().filter(|m| get_severity(m) == "high").count();
    let medium   = matches.iter().filter(|m| get_severity(m) == "medium").count();
    let info     = matches.len() - critical - high - medium;
    println!("  Summary:  {} critical  {} high  {} medium  {} info",
        critical.to_string().red().bold(),
        high.to_string().red(),
        medium.to_string().yellow(),
        info.to_string().cyan()
    );

    Ok(())
}
