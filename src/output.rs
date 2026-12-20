// output.rs -- report sink: stdout or a plain text file (-o / --output).

use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::Path;

pub enum Sink {
    Console(io::Stdout),
    File(BufWriter<File>),
}

impl Sink {
    pub fn new(path: Option<&Path>) -> io::Result<Sink> {
        match path {
            None => Ok(Sink::Console(io::stdout())),
            Some(p) => Ok(Sink::File(BufWriter::new(File::create(p)?))),
        }
    }
    pub fn is_file(&self) -> bool {
        match self {
            Sink::File(_) => true,
            Sink::Console(_) => false,
        }
    }
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Sink::Console(s) => s.write(buf),
            Sink::File(f) => f.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Sink::Console(s) => s.flush(),
            Sink::File(f) => f.flush(),
        }
    }
}

pub fn section(out: &mut dyn Write, title: &str) -> io::Result<()> {
    writeln!(out)?;
    writeln!(out, "== {} ==", title)?;
    writeln!(out, "{}", "-".repeat(64))
}

pub fn kv(out: &mut dyn Write, key: &str, val: &str) -> io::Result<()> {
    writeln!(out, "  {:<24} {}", key, val)
}

pub fn hex_bytes(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 3);
    for (i, b) in data.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        s.push_str(&format!("{:02x}", b));
    }
    s
}

// Small, dependency-free CRC32 (IEEE 802.3), handy for sample identification.
pub fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut c = i as u32;
        let mut k = 0;
        while k < 8 {
            if c & 1 != 0 {
                c = 0xedb8_8320u32 ^ (c >> 1);
            } else {
                c >>= 1;
            }
            k += 1;
        }
        table[i] = c;
        i += 1;
    }
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc = table[((crc ^ (b as u32)) & 0xff) as usize] ^ (crc >> 8);
    }
    crc ^ 0xffff_ffffu32
}
