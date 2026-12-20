// dynpcap.rs -- Wireshark-inspired packet dissection and libpcap export.
//
// The ptrace tracer sees socket buffers, not frames. To make the capture
// useful outside this tool, each buffer is wrapped in a synthetic
// Ethernet/IP/TCP|UDP frame (valid checksums) so that Wireshark, tcpdump and
// any pcap reader can open it. The same dissector is used on the way back
// (--pcap-read), on live events and on proxy traffic.

use dynevent::{ascii, hex, Event, EvKind};
use std::fs;
use std::io::{self, Write};
use std::path::Path;

pub struct PacketInfo {
    pub proto: String,
    pub src: String,
    pub dst: String,
    pub sport: u16,
    pub dport: u16,
    pub len: usize,
    pub info: String,
}

fn be16(d: &[u8], o: usize) -> u16 {
    if o + 2 > d.len() { return 0; }
    ((d[o] as u16) << 8) | d[o + 1] as u16
}
fn be32(d: &[u8], o: usize) -> u32 {
    if o + 4 > d.len() { return 0; }
    ((d[o] as u32) << 24) | ((d[o + 1] as u32) << 16) | ((d[o + 2] as u32) << 8) | d[o + 3] as u32
}
fn wr16(d: &mut [u8], o: usize, v: u16) {
    if o + 2 <= d.len() { d[o] = (v >> 8) as u8; d[o + 1] = v as u8; }
}
fn wr32(d: &mut [u8], o: usize, v: u32) {
    if o + 4 <= d.len() {
        d[o] = (v >> 24) as u8; d[o + 1] = (v >> 16) as u8;
        d[o + 2] = (v >> 8) as u8; d[o + 3] = v as u8;
    }
}
fn cksum(d: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < d.len() { sum += be16(d, i) as u32; i += 2; }
    if i < d.len() { sum += (d[i] as u32) << 8; }
    while sum >> 16 != 0 { sum = (sum & 0xffff) + (sum >> 16); }
    !(sum as u16)
}

/// Split "1.2.3.4:443", "[::1]:443" or "host:port" into (text ip, port).
pub fn split_endpoint(s: &str) -> (String, u16) {
    let (ip, port) = if s.starts_with('[') {
        if let Some(k) = s.find("]:") { (s[1..k].to_string(), s[k + 2..].parse().unwrap_or(0)) }
        else { (s.to_string(), 0) }
    } else if let Some(k) = s.rfind(':') {
        (s[..k].to_string(), s[k + 1..].parse().unwrap_or(0))
    } else { (s.to_string(), 0) };
    (ip, port)
}

pub fn endpoint(ip: &str, port: u16) -> String {
    if ip.contains(':') { format!("[{}]:{}", ip, port) } else { format!("{}:{}", ip, port) }
}

fn ip4_bytes(ip: &str) -> [u8; 4] {
    let mut o = [0u8; 4];
    for (i, p) in ip.split('.').take(4).enumerate() { o[i] = p.parse().unwrap_or(0); }
    o
}
fn ip4_text(d: &[u8]) -> String {
    if d.len() < 4 { return "0.0.0.0".into(); }
    format!("{}.{}.{}.{}", d[0], d[1], d[2], d[3])
}
fn ip6_bytes(ip: &str) -> [u8; 16] {
    let mut o = [0u8; 16];
    let parts: Vec<&str> = ip.split(':').collect();
    let mut words = Vec::new();
    let mut expanded = false;
    for (i, p) in parts.iter().enumerate() {
        if p.is_empty() {
            if !expanded {
                let holes = 8usize.saturating_sub(parts.len() - 1);
                for _ in 0..holes { words.push(0u16); }
                expanded = true;
            }
        } else if let Ok(v) = u16::from_str_radix(p, 16) { words.push(v); }
        else if i + 1 == parts.len() { // IPv4-mapped tail
            let b = ip4_bytes(p);
            words.push(((b[0] as u16) << 8) | b[1] as u16);
            words.push(((b[2] as u16) << 8) | b[3] as u16);
        }
    }
    for (i, w) in words.into_iter().take(8).enumerate() { o[i * 2] = (w >> 8) as u8; o[i * 2 + 1] = w as u8; }
    o
}
fn ip6_text(d: &[u8]) -> String {
    if d.len() < 16 { return "::".into(); }
    let mut w = [0u16; 8];
    for i in 0..8 { w[i] = ((d[i * 2] as u16) << 8) | d[i * 2 + 1] as u16; }
    // keep it simple and unambiguous for reports
    w.iter().map(|x| format!("{:x}", x)).collect::<Vec<String>>().join(":")
}

/// Decode a Linux sockaddr_in / sockaddr_in6 blob.
pub fn parse_sockaddr(d: &[u8]) -> Option<(u16, String, u16)> {
    if d.len() < 8 { return None; }
    let fam = u16::from_le_bytes([d[0], d[1]]);
    let port = be16(d, 2);
    match fam {
        2 => Some((fam, ip4_text(&d[4..8]), port)),
        10 if d.len() >= 24 => Some((fam, ip6_text(&d[8..24]), port)),
        _ => Some((fam, "0.0.0.0".into(), port)),
    }
}

/// Build a full Ethernet frame around a captured socket payload.
pub fn synthesize(src: &str, dst: &str, tcp: bool, payload: &[u8], seqno: u32) -> Vec<u8> {
    let (sip, sport) = split_endpoint(src);
    let (dip, dport) = split_endpoint(dst);
    let v6 = sip.contains(':') || dip.contains(':');
    let ihl = if v6 { 40 } else { 20 };
    let thl = if tcp { 20 } else { 8 };
    let total = 14 + ihl + thl + payload.len();
    let mut f = vec![0u8; total];
    // Ethernet: dst/src MAC (locally administered), then ethertype.
    for i in 0..6 { f[i] = 0x02; f[6 + i] = 0x52; }
    wr16(&mut f, 12, if v6 { 0x86dd } else { 0x0800 });
    let proto_num = if tcp { 6u8 } else { 17u8 };
    if v6 {
        wr32(&mut f, 14, 0x60000000);
        wr16(&mut f, 18, (thl + payload.len()) as u16);
        f[20] = proto_num; f[21] = 64;
        let sb = ip6_bytes(&sip); let db = ip6_bytes(&dip);
        f[22..38].copy_from_slice(&sb); f[38..54].copy_from_slice(&db);
    } else {
        f[14] = 0x45; f[15] = 0;
        wr16(&mut f, 16, (ihl + thl + payload.len()) as u16);
        wr16(&mut f, 18, 0x1a2b); // identification
        f[22] = 64; f[23] = proto_num;
        f[26..30].copy_from_slice(&ip4_bytes(&sip));
        f[30..34].copy_from_slice(&ip4_bytes(&dip));
        wr16(&mut f, 24, 0);
        let c = cksum(&f[14..34]);
        wr16(&mut f, 24, c);
    }
    let o = 14 + ihl;
    wr16(&mut f, o, sport); wr16(&mut f, o + 2, dport);
    if tcp {
        wr32(&mut f, o + 4, seqno);
        wr32(&mut f, o + 8, 1);
        f[o + 12] = 0x50; f[o + 13] = 0x18; // PSH, ACK
        wr16(&mut f, o + 14, 0xffff);
    } else {
        wr16(&mut f, o + 4, (thl + payload.len()) as u16);
    }
    f[o + thl..].copy_from_slice(payload);
    // transport checksum with pseudo header
    let mut pseudo = Vec::with_capacity(40 + thl + payload.len());
    if v6 {
        pseudo.extend_from_slice(&f[22..54]);
        pseudo.extend_from_slice(&[(thl + payload.len()) as u8]);
        pseudo.push(0); pseudo.push(0); pseudo.push(0); pseudo.push(proto_num);
    } else {
        pseudo.extend_from_slice(&f[26..34]);
        pseudo.push(0); pseudo.push(proto_num);
        pseudo.push(((thl + payload.len()) >> 8) as u8);
        pseudo.push((thl + payload.len()) as u8);
    }
    let plen = pseudo.len();
    pseudo.extend_from_slice(&f[o..]);
    let co = if tcp { o + 16 } else { o + 6 };
    wr16(&mut f, co, 0);
    // recompute checksum over pseudo + header with checksum field zeroed
    let mut buf = pseudo[..plen].to_vec();
    let mut seg = f[o..].to_vec();
    let cpos = co - o;
    if cpos + 2 <= seg.len() { seg[cpos] = 0; seg[cpos + 1] = 0; }
    buf.extend_from_slice(&seg);
    let c = cksum(&buf);
    let cv = if !tcp && c == 0 { 0xffff } else { c };
    wr16(&mut f, co, cv);
    f
}

/// Parse a synthetic (or real Ethernet) frame into a readable summary.
pub fn dissect(f: &[u8]) -> PacketInfo {
    let mut p = PacketInfo { proto: "ETH".into(), src: "-".into(), dst: "-".into(),
        sport: 0, dport: 0, len: f.len(), info: String::new() };
    if f.len() < 14 { p.info = "short frame".into(); return p; }
    let et = be16(f, 12);
    let (ihl, proto, sip, dip): (usize, u8, String, String) = match et {
        0x0800 => {
            if f.len() < 34 { p.info = "short IPv4".into(); return p; }
            let h = ((f[14] & 0x0f) as usize) * 4;
            (14 + h, f[23], ip4_text(&f[26..30]), ip4_text(&f[30..34]))
        },
        0x86dd => {
            if f.len() < 54 { p.info = "short IPv6".into(); return p; }
            (54, f[20], ip6_text(&f[22..38]), ip6_text(&f[38..54]))
        },
        _ => { p.info = format!("ethertype 0x{:04x}", et); return p; }
    };
    p.src = endpoint(&sip, 0); p.dst = endpoint(&dip, 0);
    if f.len() < ihl + 8 { p.info = "short transport header".into(); return p; }
    p.sport = be16(f, ihl); p.dport = be16(f, ihl + 2);
    p.src = endpoint(&sip, p.sport); p.dst = endpoint(&dip, p.dport);
    let tl = if proto == 6 { (((f[ihl + 12] >> 4) as usize) * 4).max(20) } else { 8 };
    if f.len() < ihl + tl { p.info = "truncated transport".into(); return p; }
    let body = &f[ihl + tl..];
    p.proto = if proto == 6 { "TCP".to_string() } else if proto == 17 { "UDP".to_string() } else { format!("IP:{}", proto) };
    p.info = if proto == 6 {
        let flags = f[ihl + 13];
        format!("[{}] seq={} ack={} len={}",
            tcp_flags(flags), be32(f, ihl + 4), be32(f, ihl + 8), body.len())
    } else { format!("len={}", body.len()) };
    if body.is_empty() { return p; }
    if let Some(s) = http_info(body) { p.proto = "HTTP".into(); p.info = s; return p; }
    if p.dport == 53 || p.sport == 53 {
        if let Some(s) = dns_info(body) { p.proto = "DNS".into(); p.info = s; return p; }
    }
    if let Some(s) = tls_info(body) { p.proto = "TLS".into(); p.info = s; return p; }
    if body.len() <= 96 {
        let printable = body.iter().filter(|&&c| c == b'\n' || c == b'\r' || c == b'\t' || (c >= 0x20 && c < 0x7f)).count();
        if printable * 10 >= body.len() * 9 {
            p.info = format!("{} \"{}\"", p.info, ascii(body, 80).replace('\n', "\\n"));
        }
    }
    p
}

fn tcp_flags(f: u8) -> String {
    let names = [(0x02, "SYN"), (0x10, "ACK"), (0x08, "PSH"), (0x01, "FIN"), (0x04, "RST"), (0x20, "URG")];
    let v: Vec<&str> = names.iter().filter(|x| f & x.0 != 0).map(|x| x.1).collect();
    if v.is_empty() { "-".into() } else { v.join(",") }
}

pub fn http_info(d: &[u8]) -> Option<String> {
    let head_end = d.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(d.len().min(1024));
    let head = String::from_utf8_lossy(&d[..head_end.min(1024)]).into_owned();
    let first = head.lines().next().unwrap_or("").trim().to_string();
    if first.is_empty() { return None; }
    let verbs = ["GET ", "POST ", "PUT ", "HEAD ", "DELETE ", "OPTIONS ", "PATCH ", "CONNECT ", "TRACE "];
    let is_req = verbs.iter().any(|v| first.starts_with(v));
    let is_resp = first.starts_with("HTTP/");
    if !is_req && !is_resp { return None; }
    let mut host = String::new();
    for l in head.lines().skip(1) {
        if l.to_ascii_lowercase().starts_with("host:") { host = l[5..].trim().to_string(); }
    }
    let extra = if is_req && host.is_empty() {
        // absolute URI form used against a proxy
        first.split_whitespace().nth(1).unwrap_or("").to_string()
    } else { host };
    Some(format!("{} {} | {} bytes", first, extra, d.len()))
}

pub fn dns_info(d: &[u8]) -> Option<String> {
    if d.len() < 12 { return None; }
    let id = be16(d, 0);
    let flags = be16(d, 2);
    let qd = be16(d, 4) as usize;
    let mut o = 12usize;
    let mut names = Vec::new();
    for _ in 0..qd.min(8) {
        let mut labels = Vec::new();
        loop {
            if o >= d.len() { break; }
            let n = d[o] as usize; o += 1;
            if n == 0 { break; }
            if n > 63 || o + n > d.len() { return None; }
            labels.push(String::from_utf8_lossy(&d[o..o + n]).into_owned());
            o += n;
        }
        if o + 4 > d.len() { break; }
        let qt = be16(d, o); o += 4;
        let ty = match qt { 1 => "A", 28 => "AAAA", 5 => "CNAME", 15 => "MX", 16 => "TXT", 33 => "SRV", _ => "?" };
        names.push(format!("{} {}", labels.join("."), ty));
    }
    if names.is_empty() { return None; }
    Some(format!("id=0x{:04x} {} q={} {}", id,
        if flags & 0x8000 != 0 { "response" } else { "query" }, qd, names.join("; ")))
}

/// TLS ClientHello SNI (and handshake type) without decrypting anything.
pub fn tls_info(d: &[u8]) -> Option<String> {
    if d.len() < 6 || d[0] != 0x16 || d[1] != 0x03 { return None; }
    let hs = 5;
    if d.len() <= hs || d[hs] != 1 { return Some("TLS handshake (not ClientHello)".into()); }
    if d.len() < hs + 38 { return Some("TLS ClientHello (short)".into()); }
    let mut o = hs + 4 + 2 + 32; // handshake hdr + version/random + session id len byte
    if o >= d.len() { return None; }
    let sid = d[o] as usize; o += 1 + sid;
    if o + 2 > d.len() { return None; }
    let clen = be16(d, o) as usize; o += 2;
    let _ = clen;
    if o + 2 > d.len() { return None; }
    let comp = d[o] as usize; o += 1 + comp;
    if o + 2 > d.len() { return None; }
    let ext_len = be16(d, o) as usize; o += 2;
    let end = (o + ext_len).min(d.len());
    while o + 4 <= end {
        let typ = be16(d, o); let n = be16(d, o + 2) as usize; o += 4;
        if typ == 0 && o + 2 <= end {
            let list = be16(d, o) as usize; o += 2;
            let mut q = o;
            let stop = (o + list).min(end);
            while q + 3 <= stop {
                let l = be16(d, q + 1) as usize; q += 3;
                if q + l > stop { break; }
                if d.get(q.saturating_sub(1)) == Some(&0) {
                    return Some(format!("TLS ClientHello SNI={}",
                        String::from_utf8_lossy(&d[q..q + l]).into_owned()));
                }
                q += l;
            }
        }
        o = (o + n).min(end);
    }
    Some("TLS ClientHello (no SNI)".into())
}

/// Make a packet Event from a socket buffer (also used by the HTTP proxy).
pub fn event_from_payload(pid: u32, src: &str, dst: &str, tcp: bool,
                          payload: &[u8], seqno: u32) -> Event {
    let frame = synthesize(src, dst, tcp, payload, seqno);
    let info = dissect(&frame);
    let mut e = Event::packet(pid, &info.proto, &info.src, &info.dst,
        payload.iter().take(4096).cloned().collect(), frame, &info.info);
    if e.detail.is_empty() { e.detail = format!("{} -> {}", e.src, e.dst); }
    e
}

pub fn write_pcap(path: &Path, events: &[Event]) -> io::Result<usize> {
    let mut f = fs::File::create(path)?;
    // libpcap global header, little endian, LINKTYPE_ETHERNET
    let gh: [u8; 24] = [0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0,
                        0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0];
    f.write_all(&gh)?;
    let mut n = 0;
    for e in events {
        if e.kind != EvKind::Packet { continue; }
        let owned;
        let frame = if e.frame.is_empty() {
            let tcp = e.name != "UDP" && e.name != "DNS";
            owned = synthesize(&e.src, &e.dst, tcp, &e.payload, (n as u32 + 1) * 1000);
            &owned
        } else { &e.frame };
        let sec = (e.t / 1000) as u32;
        let usec = ((e.t % 1000) * 1000) as u32;
        let len = frame.len() as u32;
        f.write_all(&sec.to_le_bytes())?;
        f.write_all(&usec.to_le_bytes())?;
        f.write_all(&len.to_le_bytes())?;
        f.write_all(&len.to_le_bytes())?;
        f.write_all(frame)?;
        n += 1;
    }
    f.flush()?;
    Ok(n)
}

pub fn read_pcap(path: &Path) -> io::Result<Vec<(u32, u32, Vec<u8>)>> {
    let d = fs::read(path)?;
    if d.len() < 24 { return Err(io::Error::new(io::ErrorKind::InvalidData, "pcap too short")); }
    let le = d[0] == 0xd4 && d[1] == 0xc3 && d[2] == 0xb2 && d[3] == 0xa1;
    if !le { return Err(io::Error::new(io::ErrorKind::InvalidData, "only little-endian pcap is supported")); }
    let link = u32::from_le_bytes([d[20], d[21], d[22], d[23]]);
    if link != 1 { return Err(io::Error::new(io::ErrorKind::InvalidData, "unsupported link type")); }
    let mut out = Vec::new();
    let mut o = 24;
    while o + 16 <= d.len() {
        let sec = u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]]);
        let usec = u32::from_le_bytes([d[o + 4], d[o + 5], d[o + 6], d[o + 7]]);
        let cap = u32::from_le_bytes([d[o + 8], d[o + 9], d[o + 10], d[o + 11]]) as usize;
        o += 16;
        if o + cap > d.len() { break; }
        out.push((sec, usec, d[o..o + cap].to_vec()));
        o += cap;
    }
    Ok(out)
}

/// Wireshark-style "packet list" text for a saved capture.
pub fn pcap_text(records: &[(u32, u32, Vec<u8>)]) -> String {
    let mut s = String::from("No.     Time        Source                  Destination             Protocol  Length  Info\n");
    let base = records.first().map(|r| (r.0 as u64) * 1000 + (r.1 as u64) / 1000).unwrap_or(0);
    for (i, r) in records.iter().enumerate() {
        let t = (r.0 as u64) * 1000 + (r.1 as u64) / 1000;
        let dt = t.saturating_sub(base);
        let p = dissect(&r.2);
        s.push_str(&format!("{:>6} {:>9}.{:03} {:>22} -> {:<22} {:<8} {:>6}  {}\n",
            i + 1, dt / 1000, dt % 1000, p.src, p.dst, p.proto, r.2.len(), p.info));
    }
    s
}

pub fn frame_hex(frame: &[u8]) -> String { hex(frame) }
