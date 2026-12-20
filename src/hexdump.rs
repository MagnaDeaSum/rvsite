// hexdump.rs -- full-file hex + ASCII dump, 16 bytes per line (xxd style).

use std::io::{self, Write};

const PER_LINE: usize = 16;

fn ascii_col(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    for &b in bytes {
        if (0x20..=0x7e).contains(&b) {
            s.push(b as char);
        } else {
            s.push('.');
        }
    }
    s
}

pub fn report(data: &[u8], out: &mut dyn Write) -> io::Result<()> {
    let width = if data.len() > 0xffff_ffff { 16 } else { 8 };
    writeln!(out, "  {} bytes, {} lines, {} bytes/line", data.len(),
        (data.len() + PER_LINE - 1) / PER_LINE, PER_LINE)?;
    writeln!(out)?;
    let mut o = 0usize;
    while o < data.len() {
        let end = if o + PER_LINE < data.len() { o + PER_LINE } else { data.len() };
        let row = &data[o..end];
        let mut hx = String::with_capacity(PER_LINE * 3);
        for i in 0..PER_LINE {
            if i > 0 { hx.push(' '); }
            if i < row.len() {
                hx.push_str(&format!("{:02x}", row[i]));
            } else {
                hx.push_str("  ");
            }
        }
        if width == 16 {
            writeln!(out, "{:016x}:  {}  |{}|", o, hx, ascii_col(row))?;
        } else {
            writeln!(out, "{:08x}:  {}  |{}|", o, hx, ascii_col(row))?;
        }
        o = end;
    }
    Ok(())
}
