// 2asm_x86.rs -- x86-64 long-mode instruction decoder (Intel syntax).
// Part of the "2asm" module. Pure std, no on-disk tables, no external crates.
// Scope: integer + common SSE/AVX instructions emitted by C compilers
// (GCC/MinGW/MSVC/Clang). Unknown bytes become `db 0xNN` so the byte
// stream never desynchronizes.

#[derive(Clone, Debug)]
pub struct Insn {
    pub addr: u64,
    pub len: usize,
    pub bytes: Vec<u8>,
    pub mn: String,
    pub ops: String,
    pub target: Option<u64>, // control-flow target (call/jmp/jcc/loop)
    pub mem: Option<u64>,    // RIP-relative memory target (IAT, .rdata, GOT, ...)
    pub disp0: bool,         // redundant zero displacement: NASM would shorten the encoding
    pub force_db: bool,      // encoding not reproducible by NASM text (VEX, lost prefix, ...)
}

fn reg(idx: u8, sz: u8, rex: bool) -> String {
    let i = (idx & 15) as usize;
    let t8 = ["al", "cl", "dl", "bl", "spl", "bpl", "sil", "dil",
              "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"];
    let t8n = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh",
               "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"];
    let t16 = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di",
               "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"];
    let t32 = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi",
               "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];
    let t64 = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
               "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    match sz {
        1 => if rex || idx >= 8 { t8[i] } else { t8n[i] },
        2 => t16[i],
        4 => t32[i],
        _ => t64[i],
    }.to_string()
}

fn xmm(i: u8) -> String { format!("xmm{}", i) }
fn szname(sz: u8) -> &'static str {
    match sz { 1 => "byte ptr ", 2 => "word ptr ", 4 => "dword ptr ", 8 => "qword ptr ", _ => "" }
}
fn hex(v: u64) -> String { format!("0x{:x}", v) }
fn shex(v: i64) -> String { if v < 0 { format!("-0x{:x}", -(v as i128)) } else { format!("0x{:x}", v) } }

#[derive(Clone, Default)]
struct Vex { m: u8, pp: u8, w: bool, l: bool, vvvv: u8, r: bool, x: bool, b: bool }

#[derive(Clone, Default)]
struct Pfx {
    lock: bool,
    rep: u8, // 0 none, 0xf2 repne, 0xf3 rep
    seg: Option<&'static str>,
    opsz: bool,
    addrsz: bool,
    rex: u8,
    vex: Option<Vex>,
}

impl Pfx {
    fn w(&self) -> bool { self.vex.as_ref().map_or(self.rex & 8 != 0, |v| v.w) }
    fn r(&self) -> bool { self.vex.as_ref().map_or(self.rex & 4 != 0, |v| v.r) }
    fn x(&self) -> bool { self.vex.as_ref().map_or(self.rex & 2 != 0, |v| v.x) }
    fn b(&self) -> bool { self.vex.as_ref().map_or(self.rex & 1 != 0, |v| v.b) }
    fn osz(&self, byte_op: bool, default64: bool) -> u8 {
        if byte_op { 1 }
        else if self.w() { 8 }
        else if self.opsz { 2 }
        else if default64 { 8 }
        else { 4 }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Form {
    Null, Reg, Rm, RmR, RRm, RmImm, RegImm, AccImm,
    Rel8, Rel32, Imm8, Imm16, Imm32, Moffs, Movsxd, Custom,
}

// rmx: 0 = reg:GPR rm:GPR/mem
//      1 = reg:XMM rm:XMM/mem
//      2 = reg:XMM rm:GPR/mem
//      3 = reg:GPR rm:XMM/mem
// kind (Form::Custom): 1 imul3, 2 enter, 3 sse+imm8, 4 shift imm/1/cl,
//                      5 shld/shrd imm8, 6 vex/0f38/0f3a, 7 movsxd-ish extras
#[derive(Clone)]
struct Desc {
    mn: &'static str,
    f: Form,
    byte: bool,     // whole-instruction operand size is 8-bit
    d64: bool,      // default 64-bit (push/pop)
    imm8sx: bool,   // imm8 sign-extended to operand size
    imm32sx: bool,  // imm32 sign-extended to 64
    src_sz: u8,     // override r/m size (movzx/movsx)
    rmx: u8,
    kind: u8,
}

fn d(mn: &'static str, f: Form) -> Desc {
    Desc { mn, f, byte: false, d64: false, imm8sx: false, imm32sx: false,
           src_sz: 0, rmx: 0, kind: 0 }
}

const ALU: [&str; 8] = ["add", "or", "adc", "sbb", "and", "sub", "xor", "cmp"];
const SHIFT: [&str; 8] = ["rol", "ror", "rcl", "rcr", "shl", "shr", "shl", "sar"];
const GRP3: [&str; 8] = ["test", "test", "not", "neg", "mul", "imul", "div", "idiv"];
const GRP5: [&str; 8] = ["inc", "dec", "call", "db", "jmp", "db", "push", "db"];
const CC: [&str; 16] = ["o", "no", "b", "ae", "e", "ne", "be", "a",
                        "s", "ns", "p", "np", "l", "ge", "le", "g"];

struct Dec<'a> { c: &'a [u8], p: usize, addr: u64, pf: Pfx, short: bool, disp0: bool,
              disp_wide: bool, rip_disp: Option<i64>,
              used_r: bool, used_x: bool, used_b: bool, quirk: bool }

impl<'a> Dec<'a> {
    fn u8(&mut self) -> u8 {
        if self.p >= self.c.len() { self.short = true; self.p += 1; return 0; }
        let v = self.c[self.p]; self.p += 1; v
    }
    fn i8(&mut self) -> i64 { self.u8() as i8 as i64 }
    fn u16(&mut self) -> u64 { let a = self.u8() as u64; a | (self.u8() as u64) << 8 }
    fn u32(&mut self) -> u64 { let a = self.u16(); a | self.u16() << 16 }
    fn i32(&mut self) -> i64 { self.u32() as u32 as i32 as i64 }
    fn u64(&mut self) -> u64 { let a = self.u32(); a | self.u32() << 32 }

    fn prefixes(&mut self) {
        loop {
            if self.p >= self.c.len() { return; }
            let b = self.c[self.p];
            match b {
                0xf0 => { self.pf.lock = true; self.p += 1; }
                0xf2 | 0xf3 => { self.pf.rep = b; self.p += 1; }
                0x2e => { self.pf.seg = Some("cs"); self.p += 1; }
                0x36 => { self.pf.seg = Some("ss"); self.p += 1; }
                0x3e => { self.pf.seg = Some("ds"); self.p += 1; }
                0x26 => { self.pf.seg = Some("es"); self.p += 1; }
                0x64 => { self.pf.seg = Some("fs"); self.p += 1; }
                0x65 => { self.pf.seg = Some("gs"); self.p += 1; }
                0x66 => { self.pf.opsz = true; self.p += 1; }
                0x67 => { self.pf.addrsz = true; self.p += 1; }
                0x40..=0x4f => { self.pf.rex = b; self.p += 1; }
                0xc5 | 0xc4 => {
                    let mut v = Vex::default();
                    if b == 0xc5 {
                        if self.p + 2 > self.c.len() { self.p = self.c.len(); self.short = true; return; }
                        let b1 = self.c[self.p + 1]; self.p += 2;
                        v.r = b1 & 0x80 == 0;
                        v.vvvv = (!b1 >> 3) & 15;
                        v.l = b1 & 4 != 0; v.pp = b1 & 3; v.m = 1;
                    } else {
                        if self.p + 3 > self.c.len() { self.p = self.c.len(); self.short = true; return; }
                        let b1 = self.c[self.p + 1]; let b2 = self.c[self.p + 2]; self.p += 3;
                        v.r = b1 & 0x80 == 0; v.x = b1 & 0x40 == 0; v.b = b1 & 0x20 == 0;
                        v.m = b1 & 0x1f; v.w = b2 & 0x80 != 0;
                        v.vvvv = (!b2 >> 3) & 15; v.l = b2 & 4 != 0; v.pp = b2 & 3;
                    }
                    if v.pp == 1 { self.pf.opsz = true; }
                    else if v.pp == 2 { self.pf.rep = 0xf3; }
                    else if v.pp == 3 { self.pf.rep = 0xf2; }
                    self.pf.vex = Some(v);
                }
                _ => return,
            }
        }
    }

    // (text, reg_field, rip_relative_target)
    fn modrm(&mut self, rm_sz: u8, xmm_mode: bool) -> (String, u8, Option<u64>) {
        let rx = self.pf.rex != 0 || self.pf.vex.is_some();
        let m = self.u8();
        let md = m >> 6;
        let rg = ((m >> 3) & 7) | if self.pf.r() { 8 } else { 0 };
        let rm = m & 7;
        if md == 3 {
            if self.pf.b() { self.used_b = true; }
            let t = if xmm_mode { xmm(rm | if self.pf.b() { 8 } else { 0 }) }
                    else { reg(rm | if self.pf.b() { 8 } else { 0 }, rm_sz, rx) };
            return (t, rg, None);
        }
        let asz = if self.pf.addrsz { 4 } else { 8 };
        let mut base: Option<String> = None;
        let mut index: Option<String> = None;
        let mut scale = 1u8;
        let mut disp = 0i64;
        let mut has_disp = false;
        let mut riprel = false;
        if rm == 4 {
            let s = self.u8();
            scale = 1u8 << (s >> 6);
            let ix = ((s >> 3) & 7) | if self.pf.x() { 8 } else { 0 };
            if !((s >> 3) & 7 == 4 && !self.pf.x()) {
                index = Some(reg(ix, asz, rx));
                if self.pf.x() { self.used_x = true; }
            } else if s >> 6 != 0 {
                // SIB scale bits are ignored when there is no index register;
                // NASM canonicalizes them to 0 (e.g. 0x64 -> 0x24), changing bytes.
                self.quirk = true;
            }
            let bs = s & 7;
            if bs == 5 && md == 0 {
                disp = self.i32(); has_disp = true;
                // NASM may rewrite a no-base SIB ([r13*2]) as base+index
                // with a shorter disp8 form, changing bytes and length.
                self.quirk = true;
            }
            else {
                base = Some(reg(bs | if self.pf.b() { 8 } else { 0 }, asz, rx));
                if self.pf.b() { self.used_b = true; }
            }
        } else if rm == 5 && md == 0 {
            disp = self.i32(); has_disp = true;
            if !self.pf.addrsz { riprel = true; }
        } else {
            base = Some(reg(rm | if self.pf.b() { 8 } else { 0 }, asz, rx));
            if self.pf.b() { self.used_b = true; }
        }
        if md == 1 { disp = self.i8(); has_disp = true; riprel = false; if disp == 0 { self.disp0 = true; } }
        if md == 2 {
            disp = self.i32(); has_disp = true; riprel = false;
            if disp == 0 { self.disp0 = true; }
            else if disp >= -128 && disp <= 127 { self.disp_wide = true; }
        }
        let mut s = String::from("[");
        if let Some(sg) = self.pf.seg { s.push_str(sg); s.push(':'); }
        if riprel { s.push_str(if asz == 4 { "eip" } else { "rip" }); }
        else if let Some(ref b) = base { s.push_str(b); }
        if let Some(ref ix) = index {
            if s != "[" && !s.ends_with(':') { s.push('+'); }
            s.push_str(&ix);
            if scale > 1 { s.push('*'); s.push_str(&scale.to_string()); }
        }
        if has_disp && (disp != 0 || (base.is_none() && index.is_none() && !riprel)) {
            if riprel || base.is_some() || index.is_some() {
                if disp < 0 { s.push_str("-0x"); s.push_str(&format!("{:x}", -(disp as i128))); }
                else { s.push_str("+0x"); s.push_str(&format!("{:x}", disp)); }
            } else { s.push_str(&hex(disp as u64)); }
        }
        s.push(']');
        if riprel { self.rip_disp = Some(disp); }
        let mem = if riprel { Some((self.addr as i128 + self.p as i128 + disp as i128) as u64) }
                  else { None };
        (s, rg, mem)
    }
}

fn grp(op: u8, rg: u8, pf: &Pfx) -> Option<Desc> {
    let mut x = match op {
        0x80 => Desc { mn: ALU[(rg & 7) as usize], f: Form::RmImm, byte: true, ..d("", Form::Null) },
        0x81 => Desc { mn: ALU[(rg & 7) as usize], f: Form::RmImm, imm32sx: pf.w(), ..d("", Form::Null) },
        0x83 => Desc { mn: ALU[(rg & 7) as usize], f: Form::RmImm, imm8sx: true, ..d("", Form::Null) },
        0x8f => if rg == 0 { Desc { mn: "pop", f: Form::Rm, d64: true, ..d("", Form::Null) } }
                else { return None },
        0xc0 | 0xc1 | 0xd0 | 0xd1 | 0xd2 | 0xd3 =>
            Desc { mn: SHIFT[(rg & 7) as usize], f: Form::Custom, kind: 4,
                   byte: op == 0xc0 || op == 0xd0 || op == 0xd2, ..d("", Form::Null) },
        0xf6 | 0xf7 =>
            Desc { mn: GRP3[(rg & 7) as usize],
                   f: if rg == 0 || rg == 1 { Form::RmImm } else { Form::Rm },
                   byte: op == 0xf6, imm32sx: op == 0xf7 && pf.w(), ..d("", Form::Null) },
        0xfe => if rg < 2 { Desc { mn: if rg == 0 { "inc" } else { "dec" },
                    f: Form::Rm, byte: true, ..d("", Form::Null) } } else { return None },
        0xff => Desc { mn: GRP5[(rg & 7) as usize], f: Form::Rm,
                       // inc/dec default to 32-bit; call/jmp/push default 64-bit
                       d64: rg == 2 || rg == 4 || rg == 6, ..d("", Form::Null) },
        _ => return None,
    };
    if op == 0xff && (rg == 3 || rg == 5 || rg == 7) { return None; }
    if op == 0xf7 { x.imm32sx = pf.w() && (rg == 0 || rg == 1); }
    Some(x)
}

fn alu_desc(mn: &'static str, op: u8) -> Desc {
    let rel = op & 7; // 0..5 within an ALU group (base is a multiple of 8)
    // 38 /r r/m8,r8 ; 39 /r r/m,r ; 3a /r r8,r/m8 ; 3b /r r,r/m ; 3c/3d AL,imm
    if rel < 4 {
        Desc { mn, f: if rel < 2 { Form::RmR } else { Form::RRm },
               byte: rel == 0 || rel == 2, ..d("", Form::Null) }
    } else {
        Desc { mn, f: Form::AccImm, byte: rel == 4, ..d("", Form::Null) }
    }
}

fn desc1(op: u8, pf: &Pfx) -> Option<Desc> {
    let mut x = match op {
        0x00..=0x05 => alu_desc("add", op),
        0x08..=0x0d => alu_desc("or", op),
        0x10..=0x15 => alu_desc("adc", op),
        0x18..=0x1d => alu_desc("sbb", op),
        0x20..=0x25 => alu_desc("and", op),
        0x28..=0x2d => alu_desc("sub", op),
        0x30..=0x35 => alu_desc("xor", op),
        0x38..=0x3d => alu_desc("cmp", op),
        0x50..=0x5f => Desc { mn: if op < 0x58 { "push" } else { "pop" },
                              f: Form::Reg, d64: true, ..d("", Form::Null) },
        0x63 => Desc { src_sz: 4, ..d("movsxd", Form::Movsxd) }, // r64 <- r/m32
        0x68 => d("push", Form::Imm32),
        0x69 => Desc { mn: "imul", f: Form::Custom, kind: 1, imm32sx: !pf.w(), ..d("", Form::Null) },
        0x6a => d("push", Form::Imm8),
        0x6b => Desc { mn: "imul", f: Form::Custom, kind: 1, imm8sx: true, ..d("", Form::Null) },
        0x70..=0x7f => d("jcc", Form::Rel8),
        0x84 | 0x85 => Desc { mn: "test", f: Form::RmR, byte: op == 0x84, ..d("", Form::Null) },
        0x86 | 0x87 => Desc { mn: "xchg", f: Form::RmR, byte: op == 0x86, ..d("", Form::Null) },
        0x88..=0x8b => Desc { mn: "mov", f: if op <= 0x89 { Form::RmR } else { Form::RRm },
                              byte: op == 0x88 || op == 0x8a, ..d("", Form::Null) },
        0x8d => d("lea", Form::RRm),
        0x90..=0x97 => d("nop", Form::Null),
        0x98 => d(if pf.w() { "cdqe" } else if pf.opsz { "cbw" } else { "cwde" }, Form::Null),
        0x99 => d(if pf.w() { "cqo" } else if pf.opsz { "cwd" } else { "cdq" }, Form::Null),
        0x9b => d("fwait", Form::Null),
        0x9c => d("pushfq", Form::Null),
        0x9d => d("popfq", Form::Null),
        0x9e => d("sahf", Form::Null),
        0x9f => d("lahf", Form::Null),
        0xa0..=0xa3 => d("mov", Form::Moffs),
        0xa4..=0xa7 | 0xaa..=0xaf => d("str", Form::Null),
        0xa8 => Desc { mn: "test", f: Form::AccImm, byte: true, ..d("", Form::Null) },
        0xa9 => Desc { mn: "test", f: Form::AccImm, imm32sx: pf.w(), ..d("", Form::Null) },
        0xb0..=0xb7 => Desc { mn: "mov", f: Form::RegImm, byte: true, ..d("", Form::Null) },
        0xb8..=0xbf => d("mov", Form::RegImm),
        0xc2 => d("ret", Form::Imm16),
        0xc3 => d("ret", Form::Null),
        0xc6 | 0xc7 => Desc { mn: "mov", f: Form::RmImm, byte: op == 0xc6,
                              imm32sx: pf.w() && op == 0xc7, ..d("", Form::Null) },
        0xc8 => Desc { f: Form::Custom, kind: 2, ..d("enter", Form::Null) },
        0xc9 => d("leave", Form::Null),
        0xcc => d("int3", Form::Null),
        0xcd => d("int", Form::Imm8),
        0xe0..=0xe3 => d("loop", Form::Rel8),
        0xe8 => d("call", Form::Rel32),
        0xe9 => d("jmp", Form::Rel32),
        0xeb => d("jmp", Form::Rel8),
        0xe4..=0xe7 | 0xec..=0xef => d("io", Form::Null),
        0xf4 => d("hlt", Form::Null),
        0xf5 => d("cmc", Form::Null),
        0xf8..=0xfd => d(match op { 0xf8 => "clc", 0xf9 => "stc", 0xfa => "cli",
                                     0xfb => "sti", 0xfc => "cld", _ => "std" }, Form::Null),
        0xd8..=0xdf => d("fpu", Form::Rm),
        0x62 | 0x82 | 0x9a | 0xea | 0xd4 | 0xd5 | 0xd6 | 0xd7 | 0xce | 0xcf |
        0xca | 0xcb | 0x60 | 0x61 | 0x06 | 0x07 | 0x0e | 0x16 | 0x17 | 0x1e | 0x1f |
        0x27 | 0x2f | 0x37 | 0x3f | 0x8c | 0x8e => return None,
        0x80 | 0x81 | 0x83 | 0x8f | 0xc0 | 0xc1 | 0xd0 | 0xd1 | 0xd2 | 0xd3 |
        0xf6 | 0xf7 | 0xfe | 0xff => return None, // handled as groups
        _ => return None,
    };
    if op == 0xc8 { x.f = Form::Custom; }
    Some(x)
}

fn sse_sfx(pf: &Pfx) -> &'static str {
    match pf.rep { 0xf3 => "ss", 0xf2 => "sd", _ => if pf.opsz { "pd" } else { "ps" } }
}

fn desc0f(op: u8, pf: &Pfx) -> Option<Desc> {
    let mut x = match op {
        0x05 => d("syscall", Form::Null),
        0x0b => d("ud2", Form::Null),
        0x31 => d("rdtsc", Form::Null),
        0x77 => d("emms", Form::Null),
        0xa2 => d("cpuid", Form::Null),
        0xba => Desc { mn: "bt", f: Form::Custom, kind: 8, ..d("", Form::Null) },
        0x1f => d("nop", Form::Rm),
        0x10..=0x17 => {
            let mn: &'static str = match op {
                0x10 | 0x11 => match (pf.rep, pf.opsz) {
                    (0xf3, _) => "movss", (0xf2, _) => "movsd",
                    (_, true) => "movupd", _ => "movups",
                },
                0x12 | 0x13 => match (pf.rep, pf.opsz) {
                    (0xf3, _) => "movsldup", (0xf2, _) => "movddup",
                    (_, true) => "movlpd", _ => "movlps",
                },
                0x14 | 0x15 => if pf.opsz {
                    if op == 0x14 { "unpcklpd" } else { "unpckhpd" }
                } else { if op == 0x14 { "unpcklps" } else { "unpckhps" } },
                _ => match (pf.rep, pf.opsz) {
                    (0xf3, _) => "movshdup", (0xf2, _) => "movddup",
                    (_, true) => "movhpd", _ => "movhps",
                },
            };
            Desc { mn, f: if op % 2 == 0 { Form::RRm } else { Form::RmR },
                   rmx: 1, ..d("", Form::Null) }
        }
        0x28 | 0x29 => Desc { mn: if pf.opsz { "movapd" } else { "movaps" },
                              f: if op == 0x28 { Form::RRm } else { Form::RmR },
                              rmx: 1, ..d("", Form::Null) },
        0x2a => Desc { mn: if pf.rep == 0xf2 { "cvtsi2sd" } else { "cvtsi2ss" },
                       f: Form::RRm, rmx: 2, ..d("", Form::Null) },
        0x2c => Desc { mn: if pf.rep == 0xf2 { "cvttsd2si" } else { "cvttss2si" },
                       f: Form::RRm, rmx: 3, ..d("", Form::Null) },
        0x2d => Desc { mn: if pf.rep == 0xf2 { "cvtsd2si" } else { "cvtss2si" },
                       f: Form::RRm, rmx: 3, ..d("", Form::Null) },
        0x40..=0x4f => d("cmovcc", Form::RRm),
        0x50 => Desc { mn: if pf.opsz { "movmskpd" } else { "movmskps" },
                       f: Form::RRm, rmx: 3, ..d("", Form::Null) },
        0x51 | 0x54 | 0x55 | 0x56 | 0x57 | 0x58 | 0x59 | 0x5c | 0x5d | 0x5e | 0x5f => {
            let core = match op { 0x51 => "sqrt", 0x54 => "and", 0x55 => "andn",
                0x56 => "or", 0x57 => "xor", 0x58 => "add", 0x59 => "mul",
                0x5c => "sub", 0x5d => "min", 0x5e => "div", _ => "max" };
            let sf = sse_sfx(pf);
            let mn: &'static str = match (core, sf) {
                ("sqrt", "ps") => "sqrtps", ("sqrt", "pd") => "sqrtpd",
                ("sqrt", "ss") => "sqrtss", ("sqrt", "sd") => "sqrtsd",
                ("and", "ps") => "andps", ("and", "pd") => "andpd",
                ("andn", "ps") => "andnps", ("andn", "pd") => "andnpd",
                ("or", "ps") => "orps", ("or", "pd") => "orpd",
                ("xor", "ps") => "xorps", ("xor", "pd") => "xorpd",
                ("add", "ps") => "addps", ("add", "pd") => "addpd",
                ("add", "ss") => "addss", ("add", "sd") => "addsd",
                ("mul", "ps") => "mulps", ("mul", "pd") => "mulpd",
                ("mul", "ss") => "mulss", ("mul", "sd") => "mulsd",
                ("sub", "ps") => "subps", ("sub", "pd") => "subpd",
                ("sub", "ss") => "subss", ("sub", "sd") => "subsd",
                ("min", "ps") => "minps", ("min", "pd") => "minpd",
                ("min", "ss") => "minss", ("min", "sd") => "minsd",
                ("div", "ps") => "divps", ("div", "pd") => "divpd",
                ("div", "ss") => "divss", ("div", "sd") => "divsd",
                ("max", "ps") => "maxps", ("max", "pd") => "maxpd",
                ("max", "ss") => "maxss", ("max", "sd") => "maxsd",
                _ => "sse",
            };
            Desc { mn, f: Form::RRm, rmx: 1, ..d("", Form::Null) }
        }
        0x6e => Desc { mn: if pf.w() { "movq" } else { "movd" },
                       f: Form::RRm, rmx: 2, ..d("", Form::Null) },
        0x6f => Desc { mn: if pf.rep == 0xf3 { "movdqu" } else { "movdqa" },
                       f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0x70 => {
            let mn = match pf.rep {
                0xf2 => "pshuflw",
                0xf3 => "pshufhw",
                _ => if pf.opsz { "pshufd" } else { "sse70" },
            };
            Desc { mn, f: Form::Custom, kind: 3, rmx: 1, ..d("", Form::Null) }
        }
        0x7e => {
            if pf.rep == 0xf3 {
                Desc { mn: "movq", f: Form::RRm, rmx: 1, ..d("", Form::Null) }
            } else {
                Desc { mn: if pf.w() { "movq" } else { "movd" },
                       f: Form::RmR, rmx: 2, ..d("", Form::Null) }
            }
        }
        0x7f => Desc { mn: if pf.rep == 0xf3 { "movdqu" } else { "movdqa" },
                       f: Form::RmR, rmx: 1, ..d("", Form::Null) },
        0x80..=0x8f => d("jcc", Form::Rel32),
        0x90..=0x9f => Desc { mn: "setcc", f: Form::Rm, byte: true, ..d("", Form::Null) },
        0xa3 => d("bt", Form::RmR),
        0xa4 | 0xa5 => Desc { mn: "shld", f: Form::Custom, kind: 5, ..d("", Form::Null) },
        0xac | 0xad => Desc { mn: "shrd", f: Form::Custom, kind: 5, ..d("", Form::Null) },
        0xab => d("bts", Form::RmR),
        0xaf => d("imul", Form::RRm),
        0xb0 | 0xb1 => Desc { mn: "cmpxchg", f: Form::RmR, byte: op == 0xb0, ..d("", Form::Null) },
        0xb3 => d("btr", Form::RmR),
        0xb6 | 0xb7 => Desc { mn: "movzx", f: Form::RRm,
                              src_sz: if op == 0xb6 { 1 } else { 2 }, ..d("", Form::Null) },
        0xbb => d("btc", Form::RmR),
        0xbc => d("bsf", Form::RRm),
        0xbd => d("bsr", Form::RRm),
        0xbe | 0xbf => Desc { mn: "movsxd" , f: Form::RRm,
                              src_sz: if op == 0xbe { 1 } else { 2 }, ..d("", Form::Null) },
        0xc0 | 0xc1 => Desc { mn: "xadd", f: Form::RmR, byte: op == 0xc0, ..d("", Form::Null) },
        0xc6 => Desc { mn: "shufps", f: Form::Custom, kind: 3, rmx: 1, ..d("", Form::Null) },
        0xc8..=0xcf => d("bswap", Form::Null),
        0x2e => Desc { mn: if pf.rep == 0xf2 { "ucomisd" } else { "ucomiss" }, f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0x2f => Desc { mn: if pf.rep == 0xf2 { "comisd" } else { "comiss" }, f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0x5a => Desc { mn: match (pf.rep, pf.opsz) {
                (0xf3, _) => "cvtss2sd", (0xf2, _) => "cvtsd2ss",
                (_, true) => "cvtpd2ps", _ => "cvtps2pd" },
                f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0x60..=0x6d => {
            let mn: &'static str = match op {
                0x60 => "punpcklbw", 0x61 => "punpcklwd", 0x62 => "punpckldq",
                0x63 => "packsswb", 0x64 => "pcmpgtb", 0x65 => "pcmpgtw",
                0x66 => "pcmpgtd", 0x67 => "packuswb", 0x68 => "punpckhbw",
                0x69 => "punpckhwd", 0x6a => "punpckhdq", 0x6b => "packssdw",
                0x6c => "punpcklqdq", _ => "punpckhqdq",
            };
            Desc { mn, f: Form::RRm, rmx: 1, ..d("", Form::Null) }
        }
        0x74 => Desc { mn: "pcmpeqb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0x75 => Desc { mn: "pcmpeqw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0x76 => Desc { mn: "pcmpeqd", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xd1 => Desc { mn: "psrlw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xd2 => Desc { mn: "psrld", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xd3 => Desc { mn: "psrlq", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xd4 => Desc { mn: "paddq", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xd5 => Desc { mn: "pmullw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xd6 => Desc { mn: "movq", f: Form::RmR, rmx: 1, ..d("", Form::Null) },
        0xd7 => Desc { mn: "pmovmskb", f: Form::RRm, rmx: 3, ..d("", Form::Null) },
        0xd8 => Desc { mn: "psubusb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xd9 => Desc { mn: "psubusw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xda => Desc { mn: "pminub", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xdb => Desc { mn: "pand", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xdc => Desc { mn: "paddusb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xdd => Desc { mn: "paddusw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xde => Desc { mn: "pmaxub", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xdf => Desc { mn: "pandn", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe0 => Desc { mn: "pavgb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe1 => Desc { mn: "psraw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe2 => Desc { mn: "psrad", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe3 => Desc { mn: "pavgw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe4 => Desc { mn: "pmulhuw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe5 => Desc { mn: "pmulhw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe8 => Desc { mn: "psubsb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xe9 => Desc { mn: "psubsw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xea => Desc { mn: "pminsw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xeb => Desc { mn: "por", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xec => Desc { mn: "paddsb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xed => Desc { mn: "paddsw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xee => Desc { mn: "pmaxsw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xef => Desc { mn: "pxor", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf1 => Desc { mn: "psllw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf2 => Desc { mn: "pslld", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf3 => Desc { mn: "psllq", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf4 => Desc { mn: "pmuludq", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf5 => Desc { mn: "pmaddwd", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf6 => Desc { mn: "psadbw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf8 => Desc { mn: "psubb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xf9 => Desc { mn: "psubw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xfa => Desc { mn: "psubd", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xfb => Desc { mn: "psubq", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xfc => Desc { mn: "paddb", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xfd => Desc { mn: "paddw", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        0xfe => Desc { mn: "paddd", f: Form::RRm, rmx: 1, ..d("", Form::Null) },
        _ => return None,
    };
    if op == 0xbe || op == 0xbf { x.mn = "movsx"; }
    Some(x)
}

fn mnemonic_override(map: u8, op: u8, pf: &Pfx) -> Option<String> {
    if map == 1 {
        if (0x70..=0x7f).contains(&op) { return Some(format!("j{}", CC[(op - 0x70) as usize])); }
        if (0xe0..=0xe3).contains(&op) {
            return Some(match op { 0xe0 => "loopne", 0xe1 => "loope", 0xe2 => "loop", _ => "jrcxz" }.to_string());
        }
        if (0xa4..=0xa7).contains(&op) || (0xaa..=0xaf).contains(&op) {
            let rep = match pf.rep { 0xf3 => "rep ", 0xf2 => "repne ", _ => "" };
            let core = match op { 0xa4 | 0xa5 => "movs", 0xa6 | 0xa7 => "cmps",
                0xaa | 0xab => "stos", 0xac | 0xad => "lods", _ => "scas" };
            let suf = if op % 2 == 0 { "b" } else if pf.opsz { "w" } else if pf.w() { "q" } else { "d" };
            return Some(format!("{}{}{}", rep, core, suf));
        }
        if (0xe4..=0xe7).contains(&op) || (0xec..=0xef).contains(&op) {
            return Some((if op % 2 == 0 { "in" } else { "out" }).to_string());
        }
        if (0x90..=0x97).contains(&op) && ((op & 7) != 0 || pf.b()) { return Some("xchg".to_string()); }
    }
    if map == 2 {
        if (0x80..=0x8f).contains(&op) { return Some(format!("j{}", CC[(op - 0x80) as usize])); }
        if (0x90..=0x9f).contains(&op) { return Some(format!("set{}", CC[(op - 0x90) as usize])); }
        if (0x40..=0x4f).contains(&op) { return Some(format!("cmov{}", CC[(op - 0x40) as usize])); }
    }
    None
}

fn imm_value(z: &mut Dec, dc: &Desc, osz: u8) -> String {
    if dc.imm8sx { shex(z.i8()) }
    else if dc.byte { hex(z.u8() as u64) }
    else if dc.imm32sx { shex(z.i32()) }
    else if osz == 2 { hex(z.u16()) }
    else { hex(z.u32()) }
}

/// Decode one instruction at `code[0]` whose virtual address is `addr`.
pub fn decode(code: &[u8], addr: u64) -> Insn {
    if code.is_empty() {
        return Insn { addr, len: 1, bytes: vec![0], mn: "db".into(), ops: "0x00".into(),
                      target: None, mem: None, disp0: false, force_db: true };
    }
    let mut z = Dec { c: code, p: 0, addr, pf: Pfx::default(), short: false, disp0: false,
                      disp_wide: false, rip_disp: None,
                      used_r: false, used_x: false, used_b: false, quirk: false };
    z.prefixes();
    let vex = z.pf.vex.is_some();
    let mut map = if vex {
        match z.pf.vex.as_ref().unwrap().m { 1 => 2, 2 => 3, 3 => 4, _ => 2 }
    } else { 1 };
    let op = z.u8();
    let mut eff_op = op;
    let mut desc: Option<Desc> = None;

    if map == 1 && op == 0x0f {
        let o2 = z.u8();
        eff_op = o2;
        map = match o2 { 0x38 => 3, 0x3a => 4, _ => 2 };
        if map == 2 { desc = desc0f(o2, &z.pf); }
        else { let _ = z.u8(); }
    } else if map == 2 {
        desc = desc0f(op, &z.pf);
    } else if map == 3 || map == 4 {
        // 0F38/0F3A or VEX with m=2/3
    } else {
        desc = desc1(op, &z.pf);
    }
    if map == 2 && matches!(eff_op, 0x71 | 0x72 | 0x73) {
        let mm = if z.p < z.c.len() { z.c[z.p] } else { 0 };
        let rg = (mm >> 3) & 7;
        let mn_opt: Option<&'static str> = match (eff_op, rg) {
            (0x71, 2) => Some("psrlw"), (0x71, 4) => Some("psraw"), (0x71, 6) => Some("psllw"),
            (0x72, 2) => Some("psrld"), (0x72, 4) => Some("psrad"), (0x72, 6) => Some("pslld"),
            (0x73, 2) => Some("psrlq"), (0x73, 3) => Some("psrldq"),
            (0x73, 6) => Some("psllq"), (0x73, 7) => Some("pslldq"),
            _ => None,
        };
        if let Some(m) = mn_opt {
            desc = Some(Desc { mn: m, f: Form::Custom, kind: 9, rmx: 1, ..d("", Form::Null) });
        }
    }
    let is_grp = map == 1 && [0x80u8, 0x81, 0x83, 0x8f, 0xc0, 0xc1, 0xd0, 0xd1,
        0xd2, 0xd3, 0xf6, 0xf7, 0xfe, 0xff].contains(&eff_op);

    if map == 3 || map == 4 || vex && !matches!(map, 2) {
        desc = Some(Desc { mn: "sse38", f: Form::Custom, kind: 6, rmx: 1, ..d("", Form::Null) });
    }

    let ov = mnemonic_override(map, eff_op, &z.pf);
    // Group opcodes pick their mnemonic from modrm.reg BEFORE we can parse
    // the operand, so peek the reg field now to get the operand size right.
    let group_dc = if is_grp {
        let m = if z.p < z.c.len() { z.c[z.p] } else { 0 };
        let rg = ((m >> 3) & 7) | if z.pf.r() { 8 } else { 0 };
        grp(eff_op, rg, &z.pf)
    } else { None };
    let dc = if is_grp { group_dc.unwrap_or_else(|| d("db", Form::Null)) }
             else { desc.clone().unwrap_or_else(|| d("db", Form::Null)) };
    if dc.mn == "db" {
        // Unknown opcode: consume the whole instruction as raw bytes instead
        // of a single byte, otherwise a multi-byte SSE/integer instruction
        // (e.g. 66 0F EF D2 = pxor) desynchronizes the linear sweep, swallows
        // the next instruction's prefix and silently changes instruction
        // lengths in the reassembled output.
        let no_modrm;
        if is_grp {
            no_modrm = false;
        } else if map == 2 {
            no_modrm = matches!(eff_op,
                0x05 | 0x06 | 0x07 | 0x08 | 0x09 | 0x0b |
                0x30..=0x35 | 0x37 | 0x77 | 0xa0 | 0xa1 | 0xa2 |
                0xa8 | 0xa9 | 0xaa | 0xc8..=0xcf);
        } else if map == 1 {
            no_modrm = !(eff_op == 0x8c || eff_op == 0x8e);
        } else {
            no_modrm = false; // 0F38 / 0F3A / VEX forms have ModRM
        }
        if !no_modrm {
            let _ = z.modrm(4, false);
            let imm8 = match map {
                2 => matches!(eff_op, 0x70 | 0x71 | 0x72 | 0x73 | 0xba |
                                            0xc2 | 0xc4 | 0xc5 | 0xc6),
                4 => true,
                _ => false,
            };
            if imm8 { let _ = z.u8(); }
        }
        let l = z.p.max(1).min(code.len());
        return Insn { addr, len: l, bytes: code[..l].to_vec(), mn: "db".to_string(),
                      ops: String::new(), target: None, mem: None, disp0: false,
                      force_db: true };
    }
    let mut osz = z.pf.osz(dc.byte, dc.d64);
    // SSE GPR operands (movd/cvtsi2s*/movmskps/...) are 32-bit, or 64-bit
    // with REX.W; a 66 prefix on those opcodes is a mandatory SSE prefix,
    // NOT an operand-size override (otherwise `movd xmm0, eax` became the
    // invalid `movd xmm0, ax`).
    if dc.rmx == 2 || dc.rmx == 3 {
        osz = if z.pf.w() { 8 } else { 4 };
    }
    let rm_sz = if dc.src_sz > 0 { dc.src_sz } else { osz };
    let xmm_mode = dc.rmx == 1 || dc.rmx == 3 || dc.kind == 6 || dc.kind == 9;

    let need_modrm = match dc.f {
        Form::Rm | Form::RmR | Form::RRm | Form::RmImm | Form::Movsxd => true,
        Form::Custom => dc.kind != 2, // enter has no modrm
        _ => false,
    } || is_grp;

    let mut rmtext = String::new();
    let mut rgfield = 0u8;
    let mut mem = None;
    if need_modrm {
        let (t, g, m) = z.modrm(rm_sz, xmm_mode);
        rmtext = t; rgfield = g; mem = m;
    }
    let rex = z.pf.rex != 0 || vex;
    let mut mn = ov.unwrap_or_else(|| dc.mn.to_string());
    if mn == "db" { /* handled below */ }
    // VEX only prefixes SIMD instructions; VEX + jcc/cmov/setcc is not a
    // real encoding (linear sweep over data can produce it).
    if vex && dc.mn != "db" && (dc.rmx != 0 || dc.kind == 6) && !mn.starts_with('v') {
        mn = format!("v{}", mn);
    }
    if map == 1 && op == 0x90 && z.pf.rep == 0xf3 { mn = "pause".to_string(); }
    if z.pf.lock { mn = format!("lock {}", mn); }

    let regtext = || if dc.rmx == 1 || dc.rmx == 2 { xmm(rgfield) }
                     else { reg(rgfield, osz, rex) };
    let rsztxt = || if xmm_mode { "" } else { szname(rm_sz) };
    let rmpart = || if rmtext.starts_with('[') { format!("{}{}", rsztxt(), rmtext) }
                    else { rmtext.clone() };
    let mut ops = String::new();
    let mut target: Option<u64> = None;

    match dc.f {
        Form::Null => {
            if mn == "xchg" && map == 1 {
                let r = (op & 7) | if z.pf.b() { 8 } else { 0 };
                ops = format!("{}, {}", reg(0, osz, rex), reg(r, osz, rex));
            } else if map == 2 && (0xc8..=0xcf).contains(&eff_op) {
                ops = reg(eff_op - 0xc8 | if z.pf.b() { 8 } else { 0 }, osz, rex);
            }
        }
        Form::Reg => ops = reg((op & 7) | if z.pf.b() { 8 } else { 0 }, 8, rex),
        Form::Rm => {
            if dc.rmx == 1 || dc.rmx == 3 {
                ops = if dc.rmx == 1 { format!("{}, {}", xmm(rgfield), rmpart()) }
                      else { format!("{}, {}", reg(rgfield, osz, rex), rmpart()) };
            } else { ops = rmpart(); }
        }
        Form::RmR => ops = format!("{}, {}", rmpart(), regtext()),
        Form::RRm => ops = format!("{}, {}", regtext(), rmpart()),
        Form::RmImm => ops = format!("{}, {}", rmpart(), imm_value(&mut z, &dc, osz)),
        Form::RegImm => {
            let is64 = !dc.byte && z.pf.w();
            let v = if dc.byte { z.u8() as u64 }
                    else if is64 { z.u64() }
                    else if z.pf.opsz { z.u16() } else { z.u32() };
            if is64 { mn = "movabs".to_string(); }
            ops = format!("{}, {}", reg((op & 7) | if z.pf.b() { 8 } else { 0 }, osz, rex), hex(v));
        }
        Form::AccImm => {
            let v = if dc.byte { z.u8() as u64 }
                    else if dc.imm32sx { z.i32() as u32 as u64 }
                    else if osz == 2 { z.u16() } else { z.u32() };
            let s = if dc.imm32sx { shex(v as u32 as i32 as i64) } else { hex(v) };
            ops = format!("{}, {}", reg(0, osz, rex), s);
        }
        Form::Rel8 | Form::Rel32 => {
            let rel = if dc.f == Form::Rel8 { z.i8() } else { z.i32() };
            let t = (addr as i128 + z.p as i128 + rel as i128) as u64;
            target = Some(t); ops = hex(t);
        }
        Form::Imm8 => ops = hex(z.u8() as u64),
        Form::Imm16 => ops = hex(z.u16()),
        Form::Imm32 => ops = hex(z.u32()),
        Form::Moffs => {
            let a = z.u64();
            mem = Some(a);
            ops = format!("{}, [{}]", reg(0, if op == 0xa0 || op == 0xa2 { 1 } else { osz }, rex), hex(a));
        }
        Form::Movsxd => ops = format!("{}, {}", reg(rgfield, if z.pf.w() { 8 } else { 4 }, rex), rmpart()),
        Form::Custom => match dc.kind {
            1 => { // imul reg, r/m, imm (imm32 is sign-extended to 64)
                let v = if dc.imm8sx { shex(z.i8()) }
                        else if osz == 2 { hex(z.u16()) }
                        else { let x = z.u32();
                               if x >= 0x8000_0000 { shex(x as u32 as i32 as i64) }
                               else { hex(x) } };
                ops = format!("{}, {}, {}", reg(rgfield, osz, rex), rmpart(), v);
            }
            2 => ops = format!("{}, {}", hex(z.u16()), hex(z.u8() as u64)), // enter
            3 => ops = format!("{}, {}, {}", xmm(rgfield), rmpart(), hex(z.u8() as u64)),
            4 => {
                let cnt = match eff_op { 0xc0 | 0xc1 => hex(z.u8() as u64),
                                        0xd0 | 0xd1 => "1".to_string(), _ => "cl".to_string() };
                let sz = if dc.byte { 1 } else { z.pf.osz(false, false) };
                let p = if rmtext.starts_with('[') { format!("{}{}", szname(sz), rmtext) }
                        else { rmtext.clone() };
                ops = format!("{}, {}", p, cnt);
            }
            5 => {
                let v = if eff_op == 0xa4 || eff_op == 0xac { hex(z.u8() as u64) } else { "cl".to_string() };
                ops = format!("{}, {}, {}", rmpart(), reg(rgfield, osz, rex), v);
            }
            6 => {
                let vv = z.pf.vex.as_ref().map(|v| v.vvvv).unwrap_or(0);
                let imm = if map == 4 { format!(", {}", hex(z.u8() as u64)) } else { String::new() };
                ops = format!("{}, {}, {}{}", xmm(rgfield), xmm(vv), rmtext, imm);
                mn = format!("sse{}", if z.pf.opsz { "66" } else if z.pf.rep == 0xf3 { "f3" }
                    else if z.pf.rep == 0xf2 { "f2" } else { "" });
            }
            8 => {
                let bm = match rgfield & 7 {
                    4 => "bt", 5 => "bts", 6 => "btr", 7 => "btc", _ => "db",
                };
                mn = bm.to_string();
                let imm = z.u8();
                ops = format!("{}, {}", rmpart(), hex(imm as u64));
            }
            9 => {
                let imm = z.u8();
                ops = format!("{}, {}", rmpart(), hex(imm as u64));
            }
            _ => ops = rmpart(),
        },
    }

    // Track which REX bits the decoded form actually consumes, so redundant
    // REX.W/R/X/B bits can be preserved as raw bytes instead of being dropped
    // by NASM (which would shift every following address).
    if z.pf.r() && !is_grp {
        let uses_reg = match dc.f {
            Form::RmR | Form::RRm | Form::Movsxd => true,
            Form::Rm => dc.rmx == 1 || dc.rmx == 3,
            Form::Custom => dc.kind == 1 || dc.kind == 3 || dc.kind == 5 || dc.kind == 6,
            _ => false,
        };
        if uses_reg { z.used_r = true; }
    }
    if z.pf.b() {
        match dc.f {
            Form::Reg | Form::RegImm => { z.used_b = true; }
            Form::Null => {
                if mn == "xchg" && map == 1 { z.used_b = true; }
                if mn == "bswap" && map == 2 { z.used_b = true; }
            }
            _ => {}
        }
    }
    let op_uses_size = match dc.f {
        Form::Rel8 | Form::Rel32 | Form::Imm8 | Form::Imm16 | Form::Imm32
        | Form::Null | Form::Reg => false,
        Form::Custom => dc.kind == 1 || dc.kind == 4 || dc.kind == 5 || dc.kind == 8,
        _ => true,
    };
    let mut w_used = z.pf.w() && !dc.byte && op_uses_size && !dc.d64;
    if dc.rmx == 1 { w_used = false; }
    if z.pf.w() && (mn == "cdqe" || mn == "cqo" || mn == "bswap" || mn == "xchg") {
        w_used = true;
    }
    let mut rex_unused = false;
    if z.pf.rex != 0 {
        let bits = z.pf.rex & 0x0f;
        if bits & 8 != 0 && !w_used { rex_unused = true; }
        if bits & 4 != 0 && !z.used_r { rex_unused = true; }
        if bits & 2 != 0 && !z.used_x { rex_unused = true; }
        if bits & 1 != 0 && !z.used_b { rex_unused = true; }
    }
    let indirect = (mn == "call" || mn == "jmp") && dc.f == Form::Rm;
    if indirect { target = None; }
    let l = z.p.max(1).min(code.len());
    let bytes = code[..l].to_vec();
    // The RIP-relative target depends on the *full* instruction length. modrm()
    // only knows the length up to the displacement, so immediates were missing
    // here (mov [rip+d], imm32 came out 4 bytes short, shifting the operand).
    if let Some(d) = z.rip_disp {
        mem = Some((addr as i128 + l as i128 + d as i128) as u64);
    }
    // Detect encodings NASM would legally shorten (shifting every following
    // address): small ALU acc/group immediates, small push/imul immediates,
    // shift-by-1 imm8 forms, and C6/C7 register-destination moves.
    let mut imm_short = false;
    if map == 1 && l >= 4 {
        let v = i32::from_le_bytes([code[l - 4], code[l - 3], code[l - 2], code[l - 1]]);
        let fits_i8 = v >= -128 && v <= 127;
        if fits_i8 {
            if dc.f == Form::AccImm && !dc.byte && (eff_op & 7) == 5 { imm_short = true; }
            if eff_op == 0x81 || eff_op == 0x69 || eff_op == 0x68 { imm_short = true; }
        }
    }
    if map == 1 && (eff_op == 0xc0 || eff_op == 0xc1) && l >= 1 && code[l - 1] == 1 {
        imm_short = true;
    }
    if map == 1 && (eff_op == 0xc6 || eff_op == 0xc7) {
        let ilen = if eff_op == 0xc6 { 1usize } else { 4usize };
        if l >= ilen + 1 {
            let modrm = code[l - ilen - 1];
            if modrm >> 6 == 3 { imm_short = true; }
        }
    }
    let bad = dc.mn == "db" || z.short;
    if bad {
        // Emit exactly one byte as db and advance by one: never desynchronize
        // on an unknown or truncated encoding.
        Insn { addr, len: 1, bytes: code[..1].to_vec(), mn: "db".to_string(),
               ops: format!("0x{:02x}", code[0]), target: None, mem: None, disp0: false,
               force_db: true }
    } else {
        let moffs = map == 1 && (0xa0..=0xa3).contains(&eff_op);
        Insn { addr, len: l, bytes, mn, ops, target, mem, disp0: z.disp0,
               force_db: vex || z.pf.addrsz || moffs || z.disp_wide || rex_unused || imm_short || z.quirk }
    }
}
