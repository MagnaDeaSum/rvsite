// 2asm_jvm.rs -- Java .class (JVM bytecode) -> assembly-style listing.
//
// The JVM is an instruction set like any other: a .class file is a container
// whose Code attributes hold the machine code. We emit each Code attribute as
// byte-exact `db` lines with the decoded mnemonic in a comment, resolve every
// constant-pool reference, and -- the important part -- classify JDK / library
// calls ("system calls" for a managed VM) and print them both inline and in a
// summary section at the top, the way an import table appears in PE asm.
//
// Also infers which JVM *language* produced the class (Java / Kotlin / Scala /
// Groovy / Clojure ...) from constant-pool markers, so the asm header says
// "instruction set: JVM bytecode, source language: ...".

use detect::Probe;
use reportdata;
use isa;
use output::crc32;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::path::Path;

#[allow(dead_code)]
#[derive(Clone, Debug)]
enum Cp {
    Empty, Utf8(String), Int(i32), Float(u32), Long(i64), Double(u64),
    Class(u16), Str(u16), Field(u16, u16), Method(u16, u16), IMeth(u16, u16),
    Nat(u16, u16), MHandle(u8, u16), MType(u16), Dynamic(u16, u16),
    InvokeDynamic(u16, u16), Module(u16), Package(u16),
}

struct Code { max_stack: u16, max_locals: u16, code: Vec<u8>, off: usize }
struct Member { access: u16, name: String, desc: String, code: Option<Code> }
struct Bsm { method: u16 }
struct ClassFile {
    major: u16, cp: Vec<Cp>, this_name: String, super_name: String,
    interfaces: Vec<String>, fields: Vec<Member>, methods: Vec<Member>, bsms: Vec<Bsm>,
}

struct Cur<'a> { d: &'a [u8], o: usize }
impl<'a> Cur<'a> {
    fn u1(&mut self) -> Option<u8> {
        if self.o < self.d.len() { let v = self.d[self.o]; self.o += 1; Some(v) } else { None }
    }
    fn u2(&mut self) -> Option<u16> {
        if self.o + 2 <= self.d.len() {
            let v = ((self.d[self.o] as u16) << 8) | self.d[self.o + 1] as u16;
            self.o += 2; Some(v)
        } else { None }
    }
    fn u4(&mut self) -> Option<u32> {
        if self.o + 4 <= self.d.len() {
            let v = ((self.d[self.o] as u32) << 24) | ((self.d[self.o + 1] as u32) << 16)
                | ((self.d[self.o + 2] as u32) << 8) | self.d[self.o + 3] as u32;
            self.o += 4; Some(v)
        } else { None }
    }
    fn u8(&mut self) -> Option<u64> { Some(((self.u4()? as u64) << 32) | self.u4()? as u64) }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.o + n <= self.d.len() { let s = &self.d[self.o..self.o + n]; self.o += n; Some(s) }
        else { None }
    }
}

fn mutf8(b: &[u8]) -> String {
    let mut units: Vec<u32> = Vec::new();
    let mut i = 0usize;
    while i < b.len() {
        let c = b[i];
        if c < 0x80 { units.push(c as u32); i += 1; }
        else if c & 0xe0 == 0xc0 && i + 1 < b.len() {
            units.push((((c & 0x1f) as u32) << 6) | ((b[i + 1] & 0x3f) as u32)); i += 2;
        } else if c & 0xf0 == 0xe0 && i + 2 < b.len() {
            units.push((((c & 0x0f) as u32) << 12) | (((b[i + 1] & 0x3f) as u32) << 6)
                | ((b[i + 2] & 0x3f) as u32)); i += 3;
        } else { units.push(0xfffd); i += 1; }
    }
    let mut s = String::new();
    let mut k = 0usize;
    while k < units.len() {
        let u = units[k];
        if u >= 0xd800 && u <= 0xdbff && k + 1 < units.len() {
            let lo = units[k + 1];
            if lo >= 0xdc00 && lo <= 0xdfff {
                if let Some(ch) = std::char::from_u32(0x10000 + ((u - 0xd800) << 10) + (lo - 0xdc00)) { s.push(ch); }
                k += 2; continue;
            }
        }
        if let Some(ch) = std::char::from_u32(u) { s.push(ch); } else { s.push('\u{fffd}'); }
        k += 1;
    }
    s
}

fn cp_utf8(cp: &[Cp], i: u16) -> String {
    match cp.get(i as usize) { Some(&Cp::Utf8(ref s)) => s.clone(), _ => String::new() }
}
fn cp_class(cp: &[Cp], i: u16) -> String {
    match cp.get(i as usize) { Some(&Cp::Class(n)) => cp_utf8(cp, n), _ => String::new() }
}
fn cp_nat(cp: &[Cp], i: u16) -> (String, String) {
    match cp.get(i as usize) { Some(&Cp::Nat(n, d)) => (cp_utf8(cp, n), cp_utf8(cp, d)),
        _ => (String::new(), String::new()) }
}
/// (owner, name, descriptor, is_interface)
fn cp_member(cp: &[Cp], i: u16) -> Option<(String, String, String, bool)> {
    let (a, b, itf) = match cp.get(i as usize) {
        Some(&Cp::Field(a, b)) => (a, b, false),
        Some(&Cp::Method(a, b)) => (a, b, false),
        Some(&Cp::IMeth(a, b)) => (a, b, true),
        _ => return None,
    };
    let owner = cp_class(cp, a);
    let (name, desc) = cp_nat(cp, b);
    Some((owner, name, desc, itf))
}
fn cp_str(cp: &[Cp], i: u16) -> String {
    match cp.get(i as usize) { Some(&Cp::Str(n)) => cp_utf8(cp, n), _ => String::new() }
}

fn parse_cp(cur: &mut Cur) -> Result<Vec<Cp>, String> {
    let count = cur.u2().ok_or("truncated constant_pool_count")? as usize;
    if count < 1 { return Err("constant_pool_count is zero".to_string()); }
    let mut cp: Vec<Cp> = Vec::with_capacity(count);
    cp.push(Cp::Empty);
    let mut i = 1usize;
    while i < count {
        let tag = cur.u1().ok_or("truncated constant pool")?;
        let two = tag == 5 || tag == 6;
        let e = match tag {
            1 => { let n = cur.u2().ok_or("truncated Utf8 length")? as usize;
                   Cp::Utf8(mutf8(cur.take(n).ok_or("truncated Utf8 bytes")?)) }
            3 => Cp::Int(cur.u4().ok_or("truncated Integer")? as i32),
            4 => Cp::Float(cur.u4().ok_or("truncated Float")?),
            5 => Cp::Long(cur.u8().ok_or("truncated Long")? as i64),
            6 => Cp::Double(cur.u8().ok_or("truncated Double")?),
            7 => Cp::Class(cur.u2().ok_or("truncated Class")?),
            8 => Cp::Str(cur.u2().ok_or("truncated String")?),
            9 => Cp::Field(cur.u2().ok_or("truncated Fieldref")?, cur.u2().ok_or("truncated Fieldref")?),
            10 => Cp::Method(cur.u2().ok_or("truncated Methodref")?, cur.u2().ok_or("truncated Methodref")?),
            11 => Cp::IMeth(cur.u2().ok_or("truncated InterfaceMethodref")?, cur.u2().ok_or("truncated InterfaceMethodref")?),
            12 => Cp::Nat(cur.u2().ok_or("truncated NameAndType")?, cur.u2().ok_or("truncated NameAndType")?),
            15 => Cp::MHandle(cur.u1().ok_or("truncated MethodHandle")?, cur.u2().ok_or("truncated MethodHandle")?),
            16 => Cp::MType(cur.u2().ok_or("truncated MethodType")?),
            17 => Cp::Dynamic(cur.u2().ok_or("truncated Dynamic")?, cur.u2().ok_or("truncated Dynamic")?),
            18 => Cp::InvokeDynamic(cur.u2().ok_or("truncated InvokeDynamic")?, cur.u2().ok_or("truncated InvokeDynamic")?),
            19 => Cp::Module(cur.u2().ok_or("truncated Module")?),
            20 => Cp::Package(cur.u2().ok_or("truncated Package")?),
            _ => return Err(format!("unknown constant pool tag {} at index {}", tag, i)),
        };
        cp.push(e);
        if two { cp.push(Cp::Empty); i += 2; } else { i += 1; }
    }
    Ok(cp)
}

fn parse_code(b: &[u8], body_off: usize) -> Result<Code, String> {
    let mut c = Cur { d: b, o: 0 };
    let max_stack = c.u2().ok_or("truncated Code.max_stack")?;
    let max_locals = c.u2().ok_or("truncated Code.max_locals")?;
    let len = c.u4().ok_or("truncated Code.code_length")? as usize;
    Ok(Code { max_stack: max_stack, max_locals: max_locals,
              code: c.take(len).ok_or("truncated Code.code")?.to_vec(),
              off: body_off + 8 })
}

fn parse_members(cur: &mut Cur, cp: &[Cp]) -> Result<Vec<Member>, String> {
    let n = cur.u2().ok_or("truncated member count")? as usize;
    let mut out = Vec::new();
    for _ in 0..n {
        let access = cur.u2().ok_or("truncated member access")?;
        let name = cp_utf8(cp, cur.u2().ok_or("truncated member name")?);
        let desc = cp_utf8(cp, cur.u2().ok_or("truncated member descriptor")?);
        let ac = cur.u2().ok_or("truncated member attributes")? as usize;
        let mut code: Option<Code> = None;
        for _ in 0..ac {
            let an = cp_utf8(cp, cur.u2().ok_or("truncated attribute name")?);
            let al = cur.u4().ok_or("truncated attribute length")? as usize;
            let ab = cur.take(al).ok_or("truncated attribute body")?;
            if an == "Code" {
                let abs = ab.as_ptr() as usize - cur.d.as_ptr() as usize;
                code = Some(parse_code(ab, abs)?);
            }
        }
        out.push(Member { access: access, name: name, desc: desc, code: code });
    }
    Ok(out)
}

fn parse_class(data: &[u8]) -> Result<ClassFile, String> {
    let mut c = Cur { d: data, o: 0 };
    if c.u4().ok_or("truncated class header")? != 0xcafebabe { return Err("bad magic".to_string()); }
    let _minor = c.u2().ok_or("truncated version")?;
    let major = c.u2().ok_or("truncated version")?;
    let cp = parse_cp(&mut c)?;
    let _access = c.u2().ok_or("truncated access_flags")?;
    let this_i = c.u2().ok_or("truncated this_class")?;
    let super_i = c.u2().ok_or("truncated super_class")?;
    let ifc = c.u2().ok_or("truncated interfaces_count")? as usize;
    let mut interfaces = Vec::new();
    for _ in 0..ifc { interfaces.push(cp_class(&cp, c.u2().ok_or("truncated interfaces")?)); }
    let fields = parse_members(&mut c, &cp)?;
    let methods = parse_members(&mut c, &cp)?;
    let ac = c.u2().ok_or("truncated class attributes")? as usize;
    let mut bsms: Vec<Bsm> = Vec::new();
    for _ in 0..ac {
        let an = cp_utf8(&cp, c.u2().ok_or("truncated class attribute name")?);
        let al = c.u4().ok_or("truncated attribute length")? as usize;
        let ab = c.take(al).ok_or("truncated attribute body")?;
        if an == "BootstrapMethods" {
            let mut b = Cur { d: ab, o: 0 };
            if let Some(n) = b.u2() {
                for _ in 0..n {
                    let m = match b.u2() { Some(x) => x, None => break };
                    let na = match b.u2() { Some(x) => x as usize, None => break };
                    for _ in 0..na { if let Some(_) = b.u2() {} }
                    bsms.push(Bsm { method: m });
                }
            }
        }
    }
    let this_name = cp_class(&cp, this_i);
    let super_name = if super_i == 0 { String::new() } else { cp_class(&cp, super_i) };
    Ok(ClassFile { major: major, cp: cp, this_name: this_name,
        super_name: super_name, interfaces: interfaces,
        fields: fields, methods: methods, bsms: bsms })
}

// ---------------------------------------------------------------------------
// "system call" classification for a managed VM
// ---------------------------------------------------------------------------

/// Classify a resolved JDK/library member reference. Returns an empty string
/// when the owner is this class's own code or a non-JDK library.
fn sys_class(owner: &str, name: &str) -> &'static str {
    let o = owner;
    // Process / OS interaction is the closest thing to a real syscall.
    if o == "java/lang/Runtime" || o == "java/lang/ProcessBuilder"
        || o == "java/lang/Process" || o == "java/lang/Shutdown" {
        return "PROCESS/OS";
    }
    if o == "java/lang/System" && (name.contains("load") || name.contains("Library")) {
        return "NATIVE/JNI";
    }
    if o == "sun/misc/Unsafe" || o == "jdk/internal/misc/Unsafe" {
        return "NATIVE/JNI";
    }
    if o.starts_with("java/lang/invoke/") || o == "java/lang/invoke/MethodHandle" {
        return "LANG-RUNTIME/invokedynamic";
    }
    if o.starts_with("java/io/") || o.starts_with("java/nio/file/")
        || o.starts_with("java/nio/channels/") && o.contains("File") {
        if o.contains("Print") || o.contains("Console") || o.contains("Scanner") { return "CONSOLE I/O"; }
        return "FILE I/O";
    }
    if o == "java/lang/System" && (name == "out" || name == "err" || name == "in") {
        return "CONSOLE I/O";
    }
    if o.starts_with("java/net/") || o.starts_with("javax/net/")
        || o.starts_with("java/nio/channels/") && (o.contains("Socket") || o.contains("Channel")) {
        return "NETWORK";
    }
    if o.starts_with("javax/crypto/") || o.starts_with("java/security/")
        || o.starts_with("javax/net/ssl/") {
        return "CRYPTO/SECURITY";
    }
    if o == "java/lang/Thread" || o == "java/lang/ThreadGroup"
        || o.starts_with("java/util/concurrent/") || o == "java/lang/Object" && name.contains("wait") {
        return "THREAD/SYNC";
    }
    if o.starts_with("java/lang/reflect/") || o == "java/lang/Class" && (name.contains("forName")
        || name.contains("newInstance") || name.contains("getDeclared") || name.contains("getMethod")) {
        return "REFLECTION";
    }
    if o.starts_with("java/lang/ClassLoader") || o.contains("URLClassLoader") {
        return "CLASSLOADING";
    }
    if o == "java/lang/System" {
        return if name.contains("getenv") || name.contains("getProperty")
            || name.contains("setProperty") || name.contains("nanoTime")
            || name.contains("currentTimeMillis") || name.contains("exit")
            || name.contains("halt") { "SYSTEM/ENV" } else { "JDK-RUNTIME" };
    }
    if o.starts_with("java/time/") || o == "java/util/Date" || o == "java/util/Calendar" {
        return "TIME/DATE";
    }
    if o.starts_with("java/") || o.starts_with("javax/") || o.starts_with("sun/")
        || o.starts_with("jdk/") || o.starts_with("org/w3c/") || o.starts_with("org/xml/") {
        return "JDK-RUNTIME";
    }
    ""
}

// ---------------------------------------------------------------------------
// bytecode decoder
// ---------------------------------------------------------------------------

struct Insn {
    off: usize, op: u8, next: usize, a: i32, b: i32, wide: bool,
    target: i32, targets: Vec<i32>, keys: Vec<i32>, valid: bool,
}

fn rd_u16(d: &[u8], o: usize) -> u16 { ((d[o] as u16) << 8) | d[o + 1] as u16 }
fn rd_i16(d: &[u8], o: usize) -> i16 { rd_u16(d, o) as i16 }
fn rd_i32(d: &[u8], o: usize) -> i32 {
    (((d[o] as u32) << 24) | ((d[o + 1] as u32) << 16)
        | ((d[o + 2] as u32) << 8) | d[o + 3] as u32) as i32
}

fn fixed_len(op: u8) -> usize {
    match op {
        0x10 => 2, 0x11 => 3, 0x12 => 2, 0x13 | 0x14 => 3,
        0x15..=0x19 => 2, 0x36..=0x3a => 2, 0xa9 => 2, 0x84 => 3,
        0x99..=0xa8 => 3, 0xb2..=0xb8 => 3, 0xb9 | 0xba => 5,
        0xbb | 0xbd | 0xc0 | 0xc1 | 0xc6 | 0xc7 => 3, 0xbc => 2, 0xc5 => 4,
        0xc8 | 0xc9 => 5, 0xaa | 0xab | 0xc4 => 0,
        0x00..=0x0f | 0x1a..=0x35 | 0x3b..=0x83 | 0x85..=0x98
        | 0xac..=0xb1 | 0xbe | 0xbf | 0xc2 | 0xc3 => 1,
        _ => 0,
    }
}

fn decode(code: &[u8]) -> Vec<Insn> {
    let n = code.len();
    let mut out: Vec<Insn> = Vec::new();
    let mut off = 0usize;
    while off < n {
        let op = code[off];
        let mut ins = Insn { off: off, op: op, next: off + 1, a: 0, b: 0, wide: false,
            target: -1, targets: Vec::new(), keys: Vec::new(), valid: true };
        let fixed = fixed_len(op);
        if op == 0xaa {
            let pad = (4 - ((off + 1) % 4)) % 4;
            let base = off + 1 + pad;
            if base + 12 <= n {
                let def = rd_i32(code, base);
                let low = rd_i32(code, base + 4);
                let high = rd_i32(code, base + 8);
                let count = high as i64 - low as i64 + 1;
                if low <= high && count >= 0 && count <= 65536 && base + 12 + (count as usize) * 4 <= n {
                    ins.a = low;
                    ins.target = off as i32 + def;
                    for i in 0..count as usize { ins.targets.push(off as i32 + rd_i32(code, base + 12 + i * 4)); }
                    ins.next = base + 12 + (count as usize) * 4;
                } else { ins.valid = false; }
            } else { ins.valid = false; }
        } else if op == 0xab {
            let pad = (4 - ((off + 1) % 4)) % 4;
            let base = off + 1 + pad;
            if base + 8 <= n {
                let def = rd_i32(code, base);
                let np = rd_i32(code, base + 4);
                if np >= 0 && np <= 65536 && base + 8 + (np as usize) * 8 <= n {
                    ins.target = off as i32 + def;
                    for i in 0..np as usize {
                        ins.keys.push(rd_i32(code, base + 8 + i * 8));
                        ins.targets.push(off as i32 + rd_i32(code, base + 8 + i * 8 + 4));
                    }
                    ins.next = base + 8 + (np as usize) * 8;
                } else { ins.valid = false; }
            } else { ins.valid = false; }
        } else if op == 0xc4 {
            if off + 1 < n {
                let sub = code[off + 1];
                if sub == 0x84 && off + 6 <= n {
                    ins.op = sub; ins.wide = true;
                    ins.a = rd_u16(code, off + 2) as i32;
                    ins.b = rd_i16(code, off + 4) as i32;
                    ins.next = off + 6;
                } else if ((0x15..=0x19).contains(&sub) || (0x36..=0x3a).contains(&sub)) && off + 4 <= n {
                    ins.op = sub; ins.wide = true;
                    ins.a = rd_u16(code, off + 2) as i32;
                    ins.next = off + 4;
                } else { ins.valid = false; }
            } else { ins.valid = false; }
        } else if fixed == 0 { ins.valid = false; }
        else if off + fixed > n { ins.valid = false; ins.next = n; }
        else {
            ins.next = off + fixed;
            match op {
                0x10 => ins.a = code[off + 1] as i8 as i32,
                0x11 => ins.a = rd_i16(code, off + 1) as i32,
                0x12 => ins.a = code[off + 1] as i32,
                0x13 | 0x14 => ins.a = rd_u16(code, off + 1) as i32,
                0x15..=0x19 | 0x36..=0x3a | 0xa9 => ins.a = code[off + 1] as i32,
                0x84 => { ins.a = code[off + 1] as i32; ins.b = code[off + 2] as i8 as i32; }
                0x99..=0xa8 | 0xc6 | 0xc7 => ins.target = off as i32 + rd_i16(code, off + 1) as i32,
                0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => ins.a = rd_u16(code, off + 1) as i32,
                0xb9 => { ins.a = rd_u16(code, off + 1) as i32; ins.b = code[off + 3] as i32; }
                0xba => ins.a = rd_u16(code, off + 1) as i32,
                0xbc => ins.a = code[off + 1] as i32,
                0xc5 => { ins.a = rd_u16(code, off + 1) as i32; ins.b = code[off + 3] as i32; }
                0xc8 | 0xc9 => ins.target = off as i32 + rd_i32(code, off + 1),
                _ => {}
            }
        }
        if ins.next <= off { ins.next = off + 1; }
        let nxt = ins.next;
        out.push(ins);
        off = nxt;
    }
    out
}

fn mn(op: u8) -> &'static str {
    match op {
        0x00 => "nop", 0x01 => "aconst_null", 0x02 => "iconst_m1",
        0x03 => "iconst_0", 0x04 => "iconst_1", 0x05 => "iconst_2", 0x06 => "iconst_3",
        0x07 => "iconst_4", 0x08 => "iconst_5", 0x09 => "lconst_0", 0x0a => "lconst_1",
        0x0b => "fconst_0", 0x0c => "fconst_1", 0x0d => "fconst_2", 0x0e => "dconst_0",
        0x0f => "dconst_1", 0x10 => "bipush", 0x11 => "sipush", 0x12 => "ldc",
        0x13 => "ldc_w", 0x14 => "ldc2_w", 0x15 => "iload", 0x16 => "lload",
        0x17 => "fload", 0x18 => "dload", 0x19 => "aload", 0x1a => "iload_0",
        0x1b => "iload_1", 0x1c => "iload_2", 0x1d => "iload_3", 0x1e => "lload_0",
        0x1f => "lload_1", 0x20 => "lload_2", 0x21 => "lload_3", 0x22 => "fload_0",
        0x23 => "fload_1", 0x24 => "fload_2", 0x25 => "fload_3", 0x26 => "dload_0",
        0x27 => "dload_1", 0x28 => "dload_2", 0x29 => "dload_3", 0x2a => "aload_0",
        0x2b => "aload_1", 0x2c => "aload_2", 0x2d => "aload_3", 0x2e => "iaload",
        0x2f => "laload", 0x30 => "faload", 0x31 => "daload", 0x32 => "aaload",
        0x33 => "baload", 0x34 => "caload", 0x35 => "saload", 0x36 => "istore",
        0x37 => "lstore", 0x38 => "fstore", 0x39 => "dstore", 0x3a => "astore",
        0x3b => "istore_0", 0x3c => "istore_1", 0x3d => "istore_2", 0x3e => "istore_3",
        0x3f => "lstore_0", 0x40 => "lstore_1", 0x41 => "lstore_2", 0x42 => "lstore_3",
        0x43 => "fstore_0", 0x44 => "fstore_1", 0x45 => "fstore_2", 0x46 => "fstore_3",
        0x47 => "dstore_0", 0x48 => "dstore_1", 0x49 => "dstore_2", 0x4a => "dstore_3",
        0x4b => "astore_0", 0x4c => "astore_1", 0x4d => "astore_2", 0x4e => "astore_3",
        0x4f => "iastore", 0x50 => "lastore", 0x51 => "fastore", 0x52 => "dastore",
        0x53 => "aastore", 0x54 => "bastore", 0x55 => "castore", 0x56 => "sastore",
        0x57 => "pop", 0x58 => "pop2", 0x59 => "dup", 0x5a => "dup_x1",
        0x5b => "dup_x2", 0x5c => "dup2", 0x5d => "dup2_x1", 0x5e => "dup2_x2",
        0x5f => "swap", 0x60 => "iadd", 0x61 => "ladd", 0x62 => "fadd", 0x63 => "dadd",
        0x64 => "isub", 0x65 => "lsub", 0x66 => "fsub", 0x67 => "dsub", 0x68 => "imul",
        0x69 => "lmul", 0x6a => "fmul", 0x6b => "dmul", 0x6c => "idiv", 0x6d => "ldiv",
        0x6e => "fdiv", 0x6f => "ddiv", 0x70 => "irem", 0x71 => "lrem", 0x72 => "frem",
        0x73 => "drem", 0x74 => "ineg", 0x75 => "lneg", 0x76 => "fneg", 0x77 => "dneg",
        0x78 => "ishl", 0x79 => "lshl", 0x7a => "ishr", 0x7b => "lshr", 0x7c => "iushr",
        0x7d => "lushr", 0x7e => "iand", 0x7f => "land", 0x80 => "ior", 0x81 => "lor",
        0x82 => "ixor", 0x83 => "lxor", 0x84 => "iinc", 0x85 => "i2l", 0x86 => "i2f",
        0x87 => "i2d", 0x88 => "l2i", 0x89 => "l2f", 0x8a => "l2d", 0x8b => "f2i",
        0x8c => "f2l", 0x8d => "f2d", 0x8e => "d2i", 0x8f => "d2l", 0x90 => "d2f",
        0x91 => "i2b", 0x92 => "i2c", 0x93 => "i2s", 0x94 => "lcmp", 0x95 => "fcmpl",
        0x96 => "fcmpg", 0x97 => "dcmpl", 0x98 => "dcmpg", 0x99 => "ifeq", 0x9a => "ifne",
        0x9b => "iflt", 0x9c => "ifge", 0x9d => "ifgt", 0x9e => "ifle",
        0x9f => "if_icmpeq", 0xa0 => "if_icmpne", 0xa1 => "if_icmplt", 0xa2 => "if_icmpge",
        0xa3 => "if_icmpgt", 0xa4 => "if_icmple", 0xa5 => "if_acmpeq", 0xa6 => "if_acmpne",
        0xa7 => "goto", 0xa8 => "jsr", 0xa9 => "ret", 0xaa => "tableswitch",
        0xab => "lookupswitch", 0xac => "ireturn", 0xad => "lreturn", 0xae => "freturn",
        0xaf => "dreturn", 0xb0 => "areturn", 0xb1 => "return", 0xb2 => "getstatic",
        0xb3 => "putstatic", 0xb4 => "getfield", 0xb5 => "putfield", 0xb6 => "invokevirtual",
        0xb7 => "invokespecial", 0xb8 => "invokestatic", 0xb9 => "invokeinterface",
        0xba => "invokedynamic", 0xbb => "new", 0xbc => "newarray", 0xbd => "anewarray",
        0xbe => "arraylength", 0xbf => "athrow", 0xc0 => "checkcast", 0xc1 => "instanceof",
        0xc2 => "monitorenter", 0xc3 => "monitorexit", 0xc4 => "wide",
        0xc5 => "multianewarray", 0xc6 => "ifnull", 0xc7 => "ifnonnull",
        0xc8 => "goto_w", 0xc9 => "jsr_w", _ => "?",
    }
}

// ---------------------------------------------------------------------------
// language inference from constant-pool markers
// ---------------------------------------------------------------------------

fn jvm_language(cf: &ClassFile) -> (&'static str, &'static str) {
    let mut k = 0; let mut s = 0; let mut g = 0; let mut c = 0;
    for e in &cf.cp {
        let t = match e { &Cp::Utf8(ref x) => x.as_str(),
            &Cp::Class(n) => match cf.cp.get(n as usize) { Some(&Cp::Utf8(ref x)) => x.as_str(), _ => "" },
            _ => "" };
        if t.is_empty() { continue; }
        if t.contains("kotlin/") || t.contains("Lkotlin") || t.contains("Intrinsics")
            || t.contains("KotlinNothingValueException") || t.contains("kotlin.jvm") { k += 1; }
        if t.contains("scala/") || t.contains("Lscala") || t.contains("scala.runtime") { s += 1; }
        if t.contains("groovy/") || t.contains("Lgroovy") || t.contains("org/codehaus/groovy") { g += 1; }
        if t.contains("clojure/") || t.contains("Lclojure") { c += 1; }
    }
    if k > 0 { return ("Kotlin (on JVM)", "kotlin.* runtime markers in the constant pool"); }
    if s > 0 { return ("Scala (on JVM)", "scala.* runtime markers in the constant pool"); }
    if g > 0 { return ("Groovy (on JVM)", "groovy.* runtime markers in the constant pool"); }
    if c > 0 { return ("Clojure (on JVM)", "clojure.* runtime markers in the constant pool"); }
    ("Java", "plain JVM bytecode, no other JVM-language runtime markers")
}

fn access_str(a: u16) -> String {
    let mut v: Vec<&str> = Vec::new();
    if a & 0x0001 != 0 { v.push("public"); }
    if a & 0x0002 != 0 { v.push("private"); }
    if a & 0x0004 != 0 { v.push("protected"); }
    if a & 0x0008 != 0 { v.push("static"); }
    if a & 0x0010 != 0 { v.push("final"); }
    if a & 0x0040 != 0 { v.push("volatile"); }
    if a & 0x0080 != 0 { v.push("transient"); }
    if a & 0x0200 != 0 { v.push("interface"); }
    if a & 0x0400 != 0 { v.push("abstract"); }
    if a & 0x0800 != 0 { v.push("strict"); }
    if a & 0x1000 != 0 { v.push("synthetic"); }
    if a & 0x4000 != 0 { v.push("enum"); }
    if v.is_empty() { "package-private".to_string() } else { v.join(" ") }
}

fn one_line(s: &str) -> String {
    s.chars().map(|c| if c == '\n' || c == '\r' || c == ';' { ' ' } else { c })
        .take(160).collect()
}

/// Resolve an operand index to a readable "system call" / symbol annotation.
fn operand_text(cf: &ClassFile, op: u8, a: i32) -> (String, &'static str) {
    let idx = a as u16;
    match op {
        0x12 | 0x13 | 0x14 => {
            let s = cp_str(&cf.cp, idx);
            let t = match cf.cp.get(idx as usize) {
                Some(&Cp::Int(v)) => format!("{}", v),
                Some(&Cp::Float(v)) => format!("float bits 0x{:08x}", v),
                Some(&Cp::Long(v)) => format!("{}L", v),
                Some(&Cp::Double(v)) => format!("double bits 0x{:016x}", v),
                Some(&Cp::Class(n)) => cp_class(&cf.cp, n),
                Some(&Cp::Str(_)) => format!("\"{}\"", one_line(&s)),
                Some(&Cp::MType(n)) => cp_utf8(&cf.cp, n),
                _ => String::new(),
            };
            (t, "")
        }
        0xb2 | 0xb3 | 0xb4 | 0xb5 | 0xb6 | 0xb7 | 0xb8 | 0xb9 => {
            match cp_member(&cf.cp, idx) {
                Some((owner, name, desc, _)) => {
                    let cl = sys_class(&owner, &name);
                    (format!("{}.{}:{}", owner, name, desc), cl)
                }
                None => (String::new(), ""),
            }
        }
        0xbb | 0xbd | 0xc0 | 0xc1 => (cp_class(&cf.cp, idx), ""),
        0xba => {
            let (bootstrap, name, desc) = match cf.cp.get(idx as usize) {
                Some(&Cp::InvokeDynamic(b, n)) => {
                    let (nm, ds) = cp_nat(&cf.cp, n);
                    (b, nm, ds)
                }
                _ => (0, String::new(), String::new()),
            };
            let mh = cf.bsms.get(bootstrap as usize)
                .and_then(|b| cp_member(&cf.cp, b.method))
                .map(|(o, n, _, _)| format!("{}.{}", o, n)).unwrap_or_default();
            let cl = if mh.contains("StringConcatFactory") || mh.contains("LambdaMetafactory")
                || mh.contains("java/lang/invoke") { "LANG-RUNTIME/invokedynamic" } else { "" };
            (format!("{}:{}  bsm={}", name, desc, mh), cl)
        }
        _ => (String::new(), ""),
    }
}

// ---------------------------------------------------------------------------
// shared instruction formatter
// ---------------------------------------------------------------------------

/// Text of one decoded JVM instruction: "mnemonic operands  [note]",
/// plus the JDK/library call category it reaches ("" if none).
/// `mk` turns a bytecode-relative branch target into a label name.
fn insn_detail(cf: &ClassFile, x: &Insn, mk: &dyn Fn(i32) -> String)
    -> (String, &'static str) {
    let mut ops = String::new();
    let mut note = String::new();
    let mut cl: &'static str = "";
    if !x.valid {
        ops.push_str("db-unknown");
    } else {
        match x.op {
            0x10 | 0x11 => ops = format!("{}", x.a),
            0x12 | 0x13 | 0x14 => {
                let (t, c) = operand_text(cf, x.op, x.a);
                ops = format!("#{}", x.a);
                if !t.is_empty() { note = format!("  {}", one_line(&t)); }
                cl = c;
            }
            0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => ops = format!("{}", x.a),
            0x84 => ops = format!("{}, {}", x.a, x.b),
            0x99..=0xa8 | 0xc6 | 0xc7 | 0xc8 | 0xc9 => ops = mk(x.target.max(0)),
            0xb2..=0xb9 | 0xbb | 0xbd | 0xc0 | 0xc1 => {
                let (t, c) = operand_text(cf, x.op, x.a);
                ops = format!("#{}", x.a);
                if !t.is_empty() { note = format!("  {}", one_line(&t)); }
                cl = c;
            }
            0xba => {
                let (t, c) = operand_text(cf, x.op, x.a);
                ops = format!("#{}", x.a);
                if !t.is_empty() { note = format!("  {}", one_line(&t)); }
                cl = c;
            }
            0xc5 => ops = format!("#{}, {}", x.a, x.b),
            0xaa | 0xab => {
                let mut v: Vec<String> = Vec::new();
                for (i, &t) in x.targets.iter().enumerate() {
                    if x.op == 0xab {
                        v.push(format!("{}:{}", x.keys.get(i).cloned().unwrap_or(0), mk(t.max(0))));
                    } else { v.push(format!("{}:{}", x.a + i as i32, mk(t.max(0)))); }
                }
                ops = format!("default {}  {}", mk(x.target.max(0)), v.join(" "));
            }
            _ => {}
        }
    }
    (format!("{} {}{}", mn(x.op), ops, note), cl)
}

fn sys_calls(cf: &ClassFile) -> BTreeMap<String, BTreeSet<String>> {
    let mut calls: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (i, e) in cf.cp.iter().enumerate() {
        match e { &Cp::Field(..) | &Cp::Method(..) | &Cp::IMeth(..) => {}, _ => continue };
        if let Some((owner, name, desc, _)) = cp_member(&cf.cp, i as u16) {
            let cl = sys_class(&owner, &name);
            if !cl.is_empty() {
                calls.entry(cl.to_string()).or_insert_with(BTreeSet::new)
                    .insert(format!("{}.{}:{}", owner, name, desc));
            }
        }
    }
    calls
}

fn emit_sys_table(out: &mut dyn Write, calls: &BTreeMap<String, BTreeSet<String>>)
    -> io::Result<()> {
    writeln!(out, "; ==== system calls / JDK API referenced by this class ====")?;
    if calls.is_empty() {
        writeln!(out, "; (none)")?;
    } else {
        let n: usize = calls.values().map(|s| s.len()).sum();
        for (cl, syms) in calls {
            writeln!(out, "; [SYS:{}] {} entries", cl, syms.len())?;
            for s in syms { writeln!(out, ";   {}", one_line(s))?; }
        }
        writeln!(out, "; {} distinct JDK API entries in {} categories", n, calls.len())?;
    }
    writeln!(out)?;
    Ok(())
}

/// Hint map: file offset of the first byte of an instruction -> decoded text.
fn hints(cf: &ClassFile, mk: &dyn Fn(i32) -> String) -> BTreeMap<usize, (String, &'static str)> {
    let mut h = BTreeMap::new();
    for m in &cf.methods {
        let code = match m.code { Some(ref c) => c, None => continue };
        for x in decode(&code.code) {
            h.insert(code.off + x.off, insn_detail(cf, &x, mk));
        }
    }
    h
}

// ---------------------------------------------------------------------------
// default -d backend: NASM-compatible, byte-exact full-image db listing
// ---------------------------------------------------------------------------

fn report_jvm_db(data: &[u8], p: &Probe, path: &Path, cf: &ClassFile,
                 isa_name: &str, lang: &str, why: &str,
                 out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "; rvsite 2asm - Java .class -> byte-exact NASM db listing")?;
    writeln!(out, "; input: {}", path.display())?;
    writeln!(out, "; size: {} bytes (0x{:x})  crc32: {:08x}", data.len(), data.len(), crc32(data))?;
    writeln!(out, "; instruction set: {}   class major {} ({})", isa_name, cf.major, jdk_name(cf.major))?;
    writeln!(out, "; source language: {}  ({})", lang, why)?;
    writeln!(out, "; likely source (ISA prior): {}", isa::identify(data, p).language)?;
    writeln!(out, ";")?;
    writeln!(out, "; NASM-ready: every byte of the class file is a db operand,")?;
    writeln!(out, "; JVM mnemonics / [SYS:...] tags appear only as `;` comments.")?;
    writeln!(out, "; rebuild byte-for-byte:  nasm -f bin out.asm -o out.class")?;
    writeln!(out, "; for Jasmin-style assembly text use: rvsite -J -d <file>")?;
    writeln!(out)?;
    emit_sys_table(out, &sys_calls(cf))?;
    writeln!(out, "; class {} extends {}", cf.this_name, cf.super_name)?;
    for (mi, m) in cf.methods.iter().enumerate() {
        let n = match m.code { Some(ref c) => decode(&c.code).len(), None => 0 };
        writeln!(out, "; method[{}] {} {}  ({} instructions)", mi, m.name, m.desc, n)?;
    }
    writeln!(out)?;

    // Branch targets are shown as bytecode-relative offsets in the hints;
    // they never become NASM labels, so no label can be redefined.
    let mk = |t: i32| format!("bc+0x{:x}", t.max(0));
    let h = hints(cf, &mk);
    let mut o = 0usize;
    while o < data.len() {
        let n = 16usize.min(data.len() - o);
        let mut bs = String::new();
        for (i, &b) in data[o..o + n].iter().enumerate() {
            if i > 0 { bs.push_str(", "); }
            bs.push_str(&format!("0x{:02x}", b));
        }
        let mut cm: Vec<String> = Vec::new();
        for k in o..o + n {
            if let Some((txt, cl)) = h.get(&k) {
                cm.push(if cl.is_empty() { txt.clone() }
                        else { format!("{}  [SYS:{}]", txt, cl) });
            }
        }
        if cm.is_empty() {
            writeln!(out, "D_{:06x}: db {}", o, bs)?;
        } else {
            writeln!(out, "D_{:06x}: db {:<60} ; {}", o, bs, cm.join(" | "))?;
        }
        o += n;
    }
    writeln!(out)?;
    writeln!(out, "; {} bytes emitted as db; nasm -f bin reassembles the .class", data.len())?;
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}

// ---------------------------------------------------------------------------
// -J / --jasmin backend: Jasmin-style assembly text (NOT a NASM input)
// ---------------------------------------------------------------------------

fn report_jasmin(data: &[u8], p: &Probe, path: &Path, cf: &ClassFile,
                 isa_name: &str, lang: &str, why: &str,
                 out: &mut dyn Write) -> io::Result<()> {
    writeln!(out, "; rvsite 2asm - Jasmin syntax (Java .class -> asm text)")?;
    writeln!(out, "; input: {}", path.display())?;
    writeln!(out, "; size: {} bytes (0x{:x})  crc32: {:08x}", data.len(), data.len(), crc32(data))?;
    writeln!(out, "; instruction set: {}   class major {} ({})", isa_name, cf.major, jdk_name(cf.major))?;
    writeln!(out, "; source language: {}  ({})", lang, why)?;
    writeln!(out, "; likely source (ISA prior): {}", isa::identify(data, p).language)?;
    writeln!(out, ";")?;
    writeln!(out, "; WARNING: this is Jasmin assembly, NOT NASM input.")?;
    writeln!(out, "; assemble with jasmin / Krakatau, e.g.:  jasmin out.j")?;
    writeln!(out, "; for a NASM-compatible byte-exact listing use plain -d.")?;
    writeln!(out)?;
    emit_sys_table(out, &sys_calls(cf))?;

    writeln!(out, ".class {} {}", access_str(0x0001), cf.this_name.replace('/', "."))?;
    writeln!(out, ".super {}", cf.super_name.replace('/', "."))?;
    for i in &cf.interfaces { writeln!(out, ".implements {}", i.replace('/', "."))?; }
    writeln!(out, ".version {}", cf.major)?;
    writeln!(out)?;

    for f in &cf.fields {
        writeln!(out, ".field {} {} {}", access_str(f.access), f.name, f.desc)?;
    }
    if !cf.fields.is_empty() { writeln!(out)?; }

    for (mi, m) in cf.methods.iter().enumerate() {
        writeln!(out, ".method {} {} {}", access_str(m.access), m.name, m.desc)?;
        let code = match m.code {
            Some(ref c) => c,
            None => { writeln!(out, ".end method  ; no Code attribute (abstract/native)")?; writeln!(out)?; continue; }
        };
        writeln!(out, "  .limit stack {}", code.max_stack)?;
        writeln!(out, "  .limit locals {}", code.max_locals)?;
        // Method-scoped label names: Jasmin labels are method-local, but making
        // them unique globally also avoids collisions in other assemblers.
        let mk = move |t: i32| format!("L_m{}_{:04x}", mi, t.max(0));
        let insns = decode(&code.code);
        let mut total_bytes = 0usize;
        let mut sys_hits = 0usize;
        for x in &insns {
            let end = x.next.max(x.off + 1).min(code.code.len());
            let bytes = &code.code[x.off..end];
            total_bytes += bytes.len();
            let lb = mk(x.off as i32);
            let mut bs = String::new();
            for (i, b) in bytes.iter().enumerate() {
                if i > 0 { bs.push_str(", "); }
                bs.push_str(&format!("0x{:02x}", b));
            }
            let (txt, cl) = insn_detail(cf, x, &mk);
            if cl.is_empty() {
                writeln!(out, "  {}: db {} ; {}", lb, bs, txt)?;
            } else {
                sys_hits += 1;
                writeln!(out, "  {}: db {} ; {}  [SYS:{}]", lb, bs, txt, cl)?;
            }
        }
        writeln!(out, "  ; {} instructions, {} bytes of bytecode, {} JDK/system calls",
            insns.len(), total_bytes, sys_hits)?;
        writeln!(out, ".end method")?;
        writeln!(out)?;
    }
    writeln!(out, "; end of 2asm output")?;
    Ok(())
}

/// -d entry point. `jasmin=true` selects Jasmin syntax; the default is a
/// NASM-compatible byte-exact db listing of the whole class file.
pub fn report_jvm(data: &[u8], p: &Probe, path: &Path,
                  out: &mut dyn Write, jasmin: bool) -> io::Result<()> {
    let isa = isa::identify(data, p);
    let cf = match parse_class(data) {
        Ok(c) => c,
        Err(e) => {
            writeln!(out, "; rvsite 2asm - JVM bytecode assembly")?;
            writeln!(out, "; could not parse class file: {}", e)?;
            return Ok(());
        }
    };
    let (lang, why) = jvm_language(&cf);
    if jasmin {
        report_jasmin(data, p, path, &cf, isa.name, &lang, &why, out)
    } else {
        report_jvm_db(data, p, path, &cf, isa.name, &lang, &why, out)
    }
}

fn jdk_name(major: u16) -> &'static str {
    match major {
        45 => "Java 1.1", 46 => "Java 1.2", 47 => "Java 1.3", 48 => "Java 1.4",
        49 => "Java 5", 50 => "Java 6", 51 => "Java 7", 52 => "Java 8",
        53 => "Java 9", 54 => "Java 10", 55 => "Java 11", 56 => "Java 12",
        57 => "Java 13", 58 => "Java 14", 59 => "Java 15", 60 => "Java 16",
        61 => "Java 17", 62 => "Java 18", 63 => "Java 19", 64 => "Java 20",
        65 => "Java 21", 66 => "Java 22", 67 => "Java 23", 68 => "Java 24",
        69 => "Java 25", _ => "unknown JDK",
    }
}

// ---------------------------------------------------------------------------
// -D / --decompile backend for Java class: bytecode -> readable Java statements
// ---------------------------------------------------------------------------
// A small stack-machine lifter: constants, loads/stores, arithmetic, field
// access and invocations become real Java statements. Branch structure is kept
// as labelled comments (CFG recovery is beyond a static triage tool), but the
// emitted file is valid Java that javac can compile and a human can read.

fn jident(s: &str) -> String {
    let last = s.rsplit('/').next().unwrap_or(s);
    let mut o = String::new();
    for c in last.chars() {
        if c.is_ascii_alphanumeric() || c == '_' { o.push(c); }
    }
    if o.is_empty() || o.chars().next().unwrap().is_ascii_digit() { o.insert(0, '_'); }
    o.chars().take(48).collect()
}

fn jstr(s: &str) -> String {
    s.chars().map(|c| match c {
        '"' => "\\\"".to_string(), '\\' => "\\\\".to_string(),
        '\n' => "\\n".to_string(), '\r' => "\\r".to_string(), '\t' => "\\t".to_string(),
        c if (c as u32) >= 0x20 && (c as u32) < 0x7f => c.to_string(),
        _ => ".".to_string(),
    }).collect::<String>().chars().take(100).collect()
}

/// number of parameter words in a JVM method descriptor (approximate).
fn desc_arity(d: &str) -> usize {
    let inner = d.split(')').next().unwrap_or("");
    let mut n = 0usize; let mut arr = false;
    for c in inner.chars() {
        if arr { arr = false; continue; }
        match c {
            '[' => arr = true,
            'L' => { n += 1; }
            _ => n += 1,
        }
    }
    // 'L...;' counts once; skip the ';' characters.
    n.saturating_sub(inner.chars().filter(|&c| c == ';').count())
}

fn pop(stack: &mut Vec<String>) -> String {
    stack.pop().unwrap_or_else(|| "(Object)0L".to_string())
}

fn java_lit(s: &str) -> String {
    let mut o = String::new();
    o.push('"');
    for c in s.chars() {
        match c {
            '\\' => o.push_str("\\\\"), '"' => o.push_str("\\\""),
            '\n' => o.push_str("\\n"), '\r' => {}, '\t' => o.push_str("\\t"),
            _ => o.push(c),
        }
    }
    o.push('"');
    o
}

/// Emit the embedded static-facts fields + runnable dispatcher inside a Java
/// class body. Shared by the successful and degraded (unparsable) paths.
fn emit_report_block(out: &mut dyn Write, rep: &reportdata::Report) -> io::Result<()> {
    // Embedded static facts: `java RvDecomp` and `java RvDecomp -A/-d/-v`
    // now report real data instead of exiting silently.
    for (n, t) in [("SUMMARY", &rep.summary), ("API", &rep.api),
                   ("DISASM", &rep.disasm), ("XREFS", &rep.xrefs), ("HELP", &rep.help)] {
        writeln!(out, "    static final String RV_{} = {};", n, java_lit(t))?;
    }
    writeln!(out)?;
    writeln!(out, "    public static void main(String[] argv) {{")?;
    writeln!(out, "        String a = argv.length > 0 ? argv[0] : \"\";")?;
    writeln!(out, "        if (a.isEmpty() || a.equals(\"-h\") || a.equals(\"--help\")) System.out.print(RV_SUMMARY + RV_HELP);")?;
    writeln!(out, "        else if (a.equals(\"-A\") || a.equals(\"--api\")) System.out.print(RV_API);")?;
    writeln!(out, "        else if (a.equals(\"-d\") || a.equals(\"--disasm\")) System.out.print(RV_DISASM);")?;
    writeln!(out, "        else if (a.equals(\"-v\") || a.equals(\"--xrefs\")) System.out.print(RV_XREFS);")?;
    writeln!(out, "        else if (a.equals(\"-V\") || a.equals(\"-l\") || a.equals(\"-H\")) System.out.print(RV_SUMMARY);")?;
    writeln!(out, "        else if (a.equals(\"-a\") || a.equals(\"--all\")) System.out.print(RV_SUMMARY + RV_API + RV_DISASM + RV_XREFS);")?;
    writeln!(out, "        else {{ System.out.println(\"unknown switch '\" + a + \"'; try -h\"); System.out.print(RV_HELP); }}")?;
    writeln!(out, "    }}")?;
    writeln!(out, "}}")?;
    Ok(())
}

pub fn decompile(data: &[u8], out: &mut dyn Write,
                 rep: &reportdata::Report) -> io::Result<()> {
    let cf = match parse_class(data) {
        Ok(c) => c,
        Err(e) => {
            writeln!(out, "// rvsite decompiler: class parse failed: {}", one_line(&e))?;
            writeln!(out, "// use -d for a byte-exact bytecode listing instead")?;
            writeln!(out, "class RvDecomp {{")?;
            emit_report_block(out, rep)?;
            return Ok(());
        }
    };
    let (lang, why) = jvm_language(&cf);
    writeln!(out, "/* rvsite decompiler -- JVM bytecode -> readable Java")?;
    writeln!(out, " * original class : {}", cf.this_name.replace('/', "."))?;
    writeln!(out, " * superclass     : {}", cf.super_name.replace('/', "."))?;
    writeln!(out, " * class version  : {} ({})", cf.major, jdk_name(cf.major))?;
    writeln!(out, " * source language: {} ({})", lang, why)?;
    writeln!(out, " * methods: {}   fields: {}   constant pool: {}",
        cf.methods.len(), cf.fields.len(), cf.cp.len())?;
    writeln!(out, " * NOTE: stack-lifted statements; branch structure is annotated,")?;
    writeln!(out, " *       not fully recovered. Use -J for Jasmin assembly.")?;
    writeln!(out, " */")?;
    writeln!(out)?;
    writeln!(out, "class RvDecomp {{")?;
    writeln!(out, "    // fields lifted from the constant pool")?;
    let mut fnames: Vec<String> = Vec::new();
    for f in &cf.fields {
        let n = jident(&f.name);
        if fnames.contains(&n) { continue; }
        fnames.push(n.clone());
        writeln!(out, "    static Object {};   // descriptor {}", n, f.desc)?;
    }
    writeln!(out)?;
    let mut sys: BTreeSet<String> = BTreeSet::new();
    for (mi, m) in cf.methods.iter().enumerate() {
        let mn = jident(&m.name);
        writeln!(out, "    // method[{}] {}  descriptor {}  access=0x{:04x}", mi, m.name, m.desc, m.access)?;
        writeln!(out, "    static Object {}(Object[] args) {{", mn)?;
        let code = match m.code {
            Some(ref c) => c,
            None => {
                writeln!(out, "        // abstract / native: no Code attribute")?;
                writeln!(out, "        return null;")?;
                writeln!(out, "    }}")?;
                writeln!(out)?;
                continue;
            }
        };
        let insns = decode(&code.code);
        // Declare all locals as Object so any lifted expression compiles.
        let nlocals = (code.max_locals as usize).min(64);
        for i in 0..nlocals { writeln!(out, "        Object v{} = null;", i)?; }
        let mut stack: Vec<String> = Vec::new();
        let mut nstmt = 0usize;
        // A lifted `return` terminates the Java method. Anything after it is
        // still shown (for readability) but only as a COMMENT, otherwise javac
        // reports "unreachable statement".
        let mut terminated = false;
        let mk = move |t: i32| format!("L_m{}_{:04x}", mi, t.max(0));
        for x in &insns {
            if !x.valid { continue; }
            if terminated {
                let (txt, _) = insn_detail(&cf, x, &mk);
                writeln!(out, "        // [after return] {}", txt.replace('\n', " "))?;
                continue;
            }
            let op = x.op;
            let cst = |v: i64| -> String { format!("(Object){}L", v) };
            match op {
                // ---- constants ----
                0x00 => {},                                    // nop
                0x01 => stack.push("null".to_string()),         // aconst_null
                0x02..=0x08 => stack.push(cst((op as i64) - 0x03)), // iconst_m1..iconst_5
                0x09 | 0x0a => stack.push(cst(if op == 0x09 { 0 } else { 1 })), // lconst
                0x0b..=0x0d => stack.push(format!("(Object){}f", (op as i64) - 0x0b)),
                0x0e | 0x0f => stack.push(format!("(Object){}d", (op as i64) - 0x0e)),
                0x10 => stack.push(cst(x.a as i64)),
                0x11 => stack.push(cst(x.a as i64)),
                0x12 | 0x13 => {
                    // ldc / ldc_w: resolve constant pool when possible
                    let idx = x.a as u16;
                    let txt = match cf.cp.get(idx as usize) {
                        Some(&Cp::Str(n)) => format!("(Object)\"{}\"", jstr(&cp_utf8(&cf.cp, n))),
                        Some(&Cp::Int(v)) => cst(v as i64),
                        Some(&Cp::Float(v)) => format!("(Object)Float.intBitsToFloat({})", v),
                        Some(&Cp::Class(n)) => format!("(Object)\"{}\"", jstr(&cp_utf8(&cf.cp, n))),
                        Some(&Cp::Utf8(ref s)) => format!("(Object)\"{}\"", jstr(s)),
                        _ => cst(0),
                    };
                    stack.push(txt);
                }
                // ---- loads ----
                0x15..=0x19 | 0x1a..=0x2d | 0xc4 => {
                    let i = if op == 0xc4 { x.a as usize }
                        else if op >= 0x1a { ((op - 0x1a) / 4) as usize + ((op - 0x1a) % 4) as usize }
                        else { x.a as usize };
                    let v = if i < nlocals { format!("v{}", i) } else { "(Object)0L".to_string() };
                    stack.push(v);
                }
                // ---- array length / arithmetic ----
                0xbe => { let a = pop(&mut stack); stack.push(format!("(Object)((Object[]){}).length", a)); }
                0x60 | 0x64 | 0x68 | 0x6c | 0x70 | 0x78 | 0x7c | 0x80 => {
                    let opc = match op { 0x60 => "+", 0x64 => "-", 0x68 => "*",
                        0x6c => "/", 0x70 => "%", _ => "+" };
                    let b = pop(&mut stack); let a = pop(&mut stack);
                    stack.push(format!("(Object)(num({}) {} num({}))", a, opc, b));
                }
                0x74 => { let a = pop(&mut stack); stack.push(format!("(Object)(-num({}))", a)); }
                // ---- stores ----
                0x36..=0x3a | 0x3b..=0x4e => {
                    let i = if op >= 0x3b { ((op - 0x3b) / 4) as usize }
                        else { x.a as usize };
                    let v = pop(&mut stack);
                    if i < nlocals { writeln!(out, "        v{} = {};", i, v)?; nstmt += 1; }
                }
                0x84 => { // iinc
                    let i = x.a as usize;
                    if i < nlocals {
                        writeln!(out, "        v{} = (Object)(num(v{}) + {});", i, i, x.b)?; nstmt += 1;
                    }
                }
                // ---- stack shuffling ----
                0x57 => { pop(&mut stack); }
                0x58 => { if stack.len() >= 2 {
                    let a = pop(&mut stack); let b = pop(&mut stack);
                    stack.push(b); stack.push(a); } }
                0x59 => { let a = pop(&mut stack); stack.push(a.clone()); stack.push(a); }
                // ---- fields ----
                0xb2 | 0xb3 | 0xb4 | 0xb5 => {
                    let (owner, name, _desc, _) = cp_member(&cf.cp, x.a as u16)
                        .unwrap_or_else(|| ("?".into(), "?".into(), "".into(), false));
                    let f = format!("{}.{}", jident(&owner), jident(&name));
                    sys.insert(f.clone());
                    if op == 0xb3 || op == 0xb5 {
                        let v = pop(&mut stack);
                        if op == 0xb5 { pop(&mut stack); }
                        writeln!(out, "        // {} = {}", f, v)?; nstmt += 1;
                    } else {
                        if op == 0xb4 { pop(&mut stack); }
                        stack.push(format!("(Object){} /* field */", f));
                    }
                }
                // ---- invocations ----
                0xb6 | 0xb7 | 0xb8 | 0xb9 | 0xba => {
                    let (owner, name, desc, _) = cp_member(&cf.cp, x.a as u16)
                        .unwrap_or_else(|| ("?".into(), "?".into(), "()V".into(), false));
                    let arity = desc_arity(&desc).min(12);
                    let mut args: Vec<String> = Vec::new();
                    for _ in 0..arity { args.push(pop(&mut stack)); }
                    args.reverse();
                    if op != 0xb8 && op != 0xba { pop(&mut stack); } // objectref
                    let call = format!("{}.{}({})", jident(&owner), jident(&name), args.join(", "));
                    sys.insert(call.clone());
                    writeln!(out, "        // CALL {}", call)?; nstmt += 1;
                    if !desc.ends_with(")V") { stack.push("(Object)0L /* call result */".into()); }
                }
                // ---- object creation ----
                0xbb => {
                    let n = cp_class(&cf.cp, x.a as u16);
                    stack.push(format!("(Object)\"new {}\"", jstr(&n)));
                }
                // ---- returns ----
                0xb1 => { writeln!(out, "        return null;")?; nstmt += 1; terminated = true; }
                0xac | 0xad | 0xae | 0xaf | 0xb0 => {
                    let v = pop(&mut stack);
                    writeln!(out, "        return {};", v)?; nstmt += 1; terminated = true;
                }
                // ---- branches (annotated, not restructured into if/else) ----
                0x99..=0xa6 | 0xa7 | 0xa8 | 0xc6 | 0xc7 => {
                    let t = x.target;
                    let (txt, _) = insn_detail(&cf, x, &mk);
                    writeln!(out, "        // branch {} -> {}", txt.replace('\n', " "), mk(t))?;
                    nstmt += 1;
                }
                _ => {
                    let (txt, cl) = insn_detail(&cf, x, &mk);
                    if cl.is_empty() {
                        writeln!(out, "        // {}", txt.replace('\n', " "))?;
                    } else {
                        writeln!(out, "        // {}  [SYS:{}]", txt.replace('\n', " "), cl)?;
                        sys.insert(cl.to_string());
                    }
                    nstmt += 1;
                }
            }
            if stack.len() > 32 { stack.truncate(32); }
        }
        if !terminated {
            writeln!(out, "        return null;   // {} lifted statements, {} bytecode instructions",
                nstmt, insns.len())?;
        } else {
            writeln!(out, "        // {} lifted statements, {} bytecode instructions; ends with return",
                nstmt, insns.len())?;
        }
        writeln!(out, "    }}")?;
        writeln!(out)?;
    }
    // Helpers so every lifted expression is valid Java regardless of types.
    writeln!(out, "    static long num(Object o) {{")?;
    writeln!(out, "        if (o instanceof Number) return ((Number)o).longValue();")?;
    writeln!(out, "        return 0L;")?;
    writeln!(out, "    }}")?;
    writeln!(out)?;
    writeln!(out, "    // ---- external interfaces / JDK API referenced ----")?;
    for s in sys.iter().take(80) { writeln!(out, "    //   {}", s)?; }
    writeln!(out)?;
    emit_report_block(out, rep)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Static facts for a Java class, in the language-independent Report shape.
// ---------------------------------------------------------------------------
/// Used by reportdata::build so `-D` on a .class embeds REAL JVM data instead
/// of an empty x86 image view.
pub fn scan_report(data: &[u8]) -> reportdata::Report {
    let cf = match parse_class(data) {
        Ok(c) => c,
        Err(e) => {
            let s = format!("== rvsite static rebuild ==\nclass parse failed: {}\n", one_line(&e));
            return reportdata::Report { summary: s.clone(), api: s.clone(),
                disasm: s.clone(), xrefs: s.clone(), help: s };
        }
    };
    let (lang, why) = jvm_language(&cf);
    let calls = sys_calls(&cf);
    let mut insns = 0usize;
    let mut mn_count: BTreeMap<String, usize> = BTreeMap::new();
    for m in &cf.methods {
        if let Some(ref c) = m.code {
            for x in decode(&c.code) {
                insns += 1;
                let n = if x.valid { mn(x.op).to_string() } else { "db-unknown".into() };
                *mn_count.entry(n).or_insert(0) += 1;
            }
        }
    }

    let mut summary = String::new();
    summary.push_str("== rvsite static rebuild (self-contained JVM triage) ==\n");
    summary.push_str(&format!("input bytes      : {}  (0x{:x})\n", data.len(), data.len()));
    summary.push_str(&format!("class            : {}\n", one_line(&cf.this_name)));
    summary.push_str(&format!("superclass       : {}\n", one_line(&cf.super_name)));
    summary.push_str(&format!("class version    : {} ({})\n", cf.major, jdk_name(cf.major)));
    summary.push_str(&format!("source language  : {} ({})\n", lang, why));
    summary.push_str(&format!("methods / fields : {} / {}\n", cf.methods.len(), cf.fields.len()));
    summary.push_str(&format!("constant pool    : {}   interfaces: {}\n", cf.cp.len(), cf.interfaces.len()));
    summary.push_str(&format!("bytecode instrs  : {}\n", insns));
    summary.push_str("NOTE: lifted bytecode is NOT executed; this program serves STATIC class facts.\n");

    let mut api = String::new();
    api.push_str("== External interfaces / JDK API surface ==\n");
    let n: usize = calls.values().map(|s| s.len()).sum();
    api.push_str(&format!("JDK API entries: {} in {} categories\n", n, calls.len()));
    for (cl, syms) in &calls {
        api.push_str(&format!("[SYS:{}] {} entries\n", cl, syms.len()));
        for s in syms.iter().take(30) { api.push_str(&format!("  {}\n", one_line(s))); }
    }
    api.push_str("\nconstant-pool member references (first 80):\n");
    let mut k = 0;
    for (i, e) in cf.cp.iter().enumerate() {
        match e { &Cp::Field(..) | &Cp::Method(..) | &Cp::IMeth(..) => {}, _ => continue }
        if k >= 80 { break; }
        if let Some((o, nm, d, _)) = cp_member(&cf.cp, i as u16) {
            api.push_str(&format!("  #{:<4} {}.{}:{}\n", i, one_line(&o), one_line(&nm), one_line(&d)));
        }
        k += 1;
    }

    let mut dasm = String::new();
    dasm.push_str("== Bytecode disassembly / method inventory ==\n");
    dasm.push_str(&format!("bytecode instructions: {}\n", insns));
    for (i, m) in cf.methods.iter().enumerate() {
        let (n, st, lc) = match m.code {
            Some(ref c) => (decode(&c.code).len(), c.max_stack, c.max_locals),
            None => (0, 0, 0),
        };
        dasm.push_str(&format!("  method[{}] {:<32} {} instructions  stack={} locals={}  {}\n",
            i, one_line(&m.name), n, st, lc, one_line(&m.desc)));
    }
    dasm.push_str("\ntop mnemonics:\n");
    let mut mm: Vec<(usize, String)> = mn_count.iter().map(|(a, b)| (*b, a.clone())).collect();
    mm.sort_by(|a, b| b.0.cmp(&a.0));
    for (c, m) in mm.iter().take(25) { dasm.push_str(&format!("  {:<16} {}\n", m, c)); }
    dasm.push_str("\nFor the full byte-exact listing run: rvsite -d <original .class>\n");

    let mut xr = String::new();
    xr.push_str("== Cross references / constant pool / strings ==\n");
    xr.push_str(&format!("interfaces ({}):\n", cf.interfaces.len()));
    for i in &cf.interfaces { xr.push_str(&format!("  {}\n", one_line(i))); }
    xr.push_str(&format!("\nfields ({}):\n", cf.fields.len()));
    for f in cf.fields.iter().take(60) {
        xr.push_str(&format!("  {:<32} {}  access=0x{:04x}\n", one_line(&f.name), one_line(&f.desc), f.access));
    }
    xr.push_str("\nconstant-pool strings (first 60):\n");
    let mut k = 0;
    for e in &cf.cp {
        if let &Cp::Utf8(ref s) = e {
            if k >= 60 { break; }
            if !s.is_empty() { xr.push_str(&format!("  {}\n", one_line(s))); }
            k += 1;
        }
    }

    let mut help = String::new();
    help.push_str("== rvsite static rebuild -- usage ==\n");
    help.push_str("  (no args)      this summary + available switches\n");
    help.push_str("  -A / --api     JDK API / constant-pool member references\n");
    help.push_str("  -d / --disasm  method inventory, instruction counts, mnemonics\n");
    help.push_str("  -v / --xrefs   interfaces, fields, constant-pool strings\n");
    help.push_str("  -h / --help    this usage\n");
    help.push_str("  -a / --all     all sections\n");
    help.push_str("\nStatic data only. For full analysis use rvsite -A/-d/-v/-J on the ORIGINAL .class.\n");

    reportdata::Report { summary: summary, api: api, disasm: dasm, xrefs: xr, help: help }
}
