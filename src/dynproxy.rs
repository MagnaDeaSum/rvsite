// dynproxy.rs -- mitmproxy-inspired local HTTP(S) capture proxy (std only).
//
// The GUI starts this on port+1. Targets launched through --capture get
// HTTP_PROXY / HTTPS_PROXY / ALL_PROXY pointed at it, so GUI applications
// (browsers, updaters, Electron apps, ...) are covered by the same capture
// path as command line tools. Plain HTTP requests and responses are parsed
// and dissected; HTTPS CONNECT tunnels are relayed with host / TLS SNI
// metadata captured (no certificate generation, no TLS termination).

use dynpcap;
use dynevent::{ascii, Event, EvKind};
use dynsession::{push_local, push_many_local, Shared};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

pub fn serve(port: u16, sh: Arc<Shared>) {
    let l = match TcpListener::bind(("127.0.0.1", port)) {
        Ok(x) => x,
        Err(e) => { eprintln!("rvsite: cannot bind proxy port {}: {}", port, e); return; }
    };
    if sh.port == 0 { println!("rvsite: HTTP(S) capture proxy listening on 127.0.0.1:{}", port); }
    for c in l.incoming() {
        match c {
            Ok(st) => { let s = sh.clone(); thread::spawn(move || { handle(st, s); }); },
            Err(_) => break,
        }
    }
}

fn emit(sh: &Arc<Shared>, e: Event) {
    if sh.port == 0 {
        println!("{}", e.line(e.t.saturating_sub(1)));
        push_local(sh, e);
    } else {
        push_local(sh, e);
    }
}

fn read_head(st: &mut TcpStream) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
    let _ = st.set_read_timeout(Some(Duration::from_secs(15)));
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let end;
    loop {
        match st.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
        if let Some(k) = buf.windows(4).position(|w| w == b"\r\n\r\n") { end = k; break; }
        if buf.len() > 1 << 20 { return None; }
    }
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = head.lines();
    let first = lines.next().unwrap_or("").to_string();
    let mut hdrs = Vec::new();
    for l in lines {
        if let Some(k) = l.find(':') {
            hdrs.push((l[..k].trim().to_ascii_lowercase(), l[k + 1..].trim().to_string()));
        }
    }
    Some((first, hdrs, buf[end + 4..].to_vec()))
}

fn hdr<'a>(h: &'a [(String, String)], k: &str) -> &'a str {
    h.iter().find(|x| x.0 == k).map(|x| x.1.as_str()).unwrap_or("")
}

fn hostport(url: &str) -> (String, u16) {
    let rest = url.strip_prefix("http://").unwrap_or(url);
    let hp = rest.split('/').next().unwrap_or(rest);
    if hp.starts_with('[') {
        if let Some(k) = hp.find("]:") {
            return (hp[..=k].to_string(), hp[k + 2..].parse().unwrap_or(80));
        }
        return (hp.to_string(), 80);
    }
    match hp.rfind(':') {
        Some(k) => (hp[..k].to_string(), hp[k + 1..].parse().unwrap_or(80)),
        None => (hp.to_string(), 80),
    }
}

fn origin_form(url: &str) -> String {
    if let Some(i) = url.find("://") {
        let rest = &url[i + 3..];
        return match rest.find('/') { Some(k) => rest[k..].to_string(), None => "/".into() };
    }
    url.to_string()
}

fn local_addr(st: &TcpStream) -> String {
    st.local_addr().map(|a| a.to_string()).unwrap_or_else(|_| "127.0.0.1:0".into())
}
fn peer_addr(st: &TcpStream) -> String {
    st.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "127.0.0.1:0".into())
}

fn handle(mut client: TcpStream, sh: Arc<Shared>) {
    let (first, hdrs, extra) = match read_head(&mut client) { Some(x) => x, None => return };
    let mut it = first.split_whitespace();
    let method = it.next().unwrap_or("GET").to_string();
    let target = it.next().unwrap_or("/").to_string();

    if method == "CONNECT" {
        let (host, port) = hostport(&target);
        let mut e = Event::new(EvKind::Http, 0, "CONNECT", &format!("{} via {}", target, first));
        e.src = peer_addr(&client); e.dst = target.clone();
        emit(&sh, e);
        let addr = format!("{}:{}", host.trim_matches(|c| c == '[' || c == ']'), port);
        let server = match TcpStream::connect_timeout(&addr.parse().unwrap_or_else(|_| "127.0.0.1:1".parse().unwrap()), Duration::from_secs(8)) {
            Ok(s) => s,
            Err(err) => {
                let _ = client.write_all(b"HTTP/1.0 502 Bad Gateway\r\n\r\n");
                let mut x = Event::new(EvKind::Note, 0, "proxy-error", &format!("CONNECT {} failed: {}", target, err));
                x.dst = target;
                emit(&sh, x);
                return;
            }
        };
        let _ = client.write_all(b"HTTP/1.0 200 Connection established\r\n\r\n");
        let mut c2 = match client.try_clone() { Ok(x) => x, Err(_) => return };
        let mut s2 = match server.try_clone() { Ok(x) => x, Err(_) => return };
        let sh1 = sh.clone(); let sh2 = sh.clone();
        let src = peer_addr(&client); let dst = target.clone();
        let t1 = thread::spawn(move || { relay(&mut c2, &mut s2, sh1, src, dst, true, extra); });
        let mut c3 = match client.try_clone() { Ok(x) => x, Err(_) => return };
        let src2 = peer_addr(&client); let dst2 = target.clone();
        thread::spawn(move || {
            let mut sv = server;
            relay(&mut sv, &mut c3, sh2, dst2, src2, true, Vec::new());
        });
        let _ = t1.join();
        return;
    }

    let (host, port) = if target.starts_with("http://") { hostport(&target) }
        else { hostport(hdr(hdrs.as_slice(), "host")) };
    let (h, p) = if host.is_empty() { ("127.0.0.1".to_string(), 80u16) } else { (host, port) };
    let addr = format!("{}:{}", h.trim_matches(|c| c == '[' || c == ']'), p);
    let mut server = match TcpStream::connect_timeout(&addr.parse().unwrap_or_else(|_| "127.0.0.1:1".parse().unwrap()), Duration::from_secs(8)) {
        Ok(s) => s,
        Err(err) => {
            let _ = client.write_all(b"HTTP/1.0 502 Bad Gateway\r\n\r\n");
            let x = Event::new(EvKind::Note, 0, "proxy-error", &format!("{} {} failed: {}", method, target, err));
            emit(&sh, x);
            return;
        }
    };
    let mut req = format!("{} {} HTTP/1.1\r\n", method, origin_form(&target));
    for (k, v) in &hdrs {
        if k == "proxy-connection" || k == "proxy-authorization" || k == "connection" { continue; }
        req.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !hdrs.iter().any(|x| x.0 == "host") { req.push_str(&format!("Host: {}\r\n", h)); }
    req.push_str("Connection: close\r\n\r\n");
    let mut body = extra;
    let clen = hdr(&hdrs, "content-length").parse::<usize>().unwrap_or(0);
    while body.len() < clen {
        let mut t = [0u8; 2048];
        match client.read(&mut t) { Ok(0) | Err(_) => break, Ok(n) => body.extend_from_slice(&t[..n]) }
    }
    let mut wire = req.into_bytes();
    wire.extend_from_slice(&body);
    let mut ev = Event::new(EvKind::Http, 0, &method,
        &format!("{} {} | {} request bytes | {}", method, target, wire.len(),
            dynpcap::http_info(&wire).unwrap_or_default()));
    ev.src = peer_addr(&client); ev.dst = addr.clone();
    emit(&sh, ev);
    let pk = dynpcap::event_from_payload(0, &local_addr(&client), &addr, true,
        &wire[..wire.len().min(4096)], 1);
    if sh.port == 0 { println!("{}", pk.line(pk.t.saturating_sub(1))); }
    push_local(&sh, pk);
    let _ = server.write_all(&wire);
    let mut resp = Vec::new();
    let mut t = [0u8; 4096];
    let _ = server.set_read_timeout(Some(Duration::from_secs(10)));
    loop {
        match server.read(&mut t) {
            Ok(0) => break,
            Ok(n) => {
                resp.extend_from_slice(&t[..n]);
                // stream as we go: forward immediately
                if client.write_all(&t[..n]).is_err() { break; }
                if resp.len() > 65536 { break; }
            },
            Err(_) => break,
        }
    }
    let status = dynpcap::http_info(&resp).unwrap_or_else(|| format!("{} response bytes", resp.len()));
    let mut re = Event::new(EvKind::Http, 0, &method, &format!("{} {} -> {}", method, target, status));
    re.src = addr.clone(); re.dst = peer_addr(&client);
    emit(&sh, re);
    let pk2 = dynpcap::event_from_payload(0, &addr, &local_addr(&client), true,
        &resp[..resp.len().min(4096)], 2);
    if sh.port == 0 { println!("{}", pk2.line(pk2.t.saturating_sub(1))); }
    push_local(&sh, pk2);
}

/// Relay one direction of a CONNECT tunnel, capturing the first chunk.
fn relay(a: &mut TcpStream, b: &mut TcpStream, sh: Arc<Shared>,
         src: String, dst: String, capture_first: bool, first: Vec<u8>) {
    let mut buf = [0u8; 8192];
    let mut seq = 3u32;
    if !first.is_empty() {
        capture(&sh, &src, &dst, &first, seq);
        if b.write_all(&first).is_err() { return; }
        seq += 1;
    }
    let _ = a.set_read_timeout(Some(Duration::from_secs(30)));
    loop {
        match a.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if capture_first && seq < 9 { capture(&sh, &src, &dst, &buf[..n], seq); }
                if b.write_all(&buf[..n]).is_err() { break; }
                seq += 1;
            }
        }
    }
    let _ = b.flush();
}

fn capture(sh: &Arc<Shared>, src: &str, dst: &str, d: &[u8], seq: u32) {
    let chunk = &d[..d.len().min(4096)];
    if let Some(info) = dynpcap::tls_info(chunk) {
        let mut e = Event::new(EvKind::Tls, 0, "ClientHello", &info);
        e.src = src.to_string(); e.dst = dst.to_string(); e.bytes = chunk.len();
        if sh.port == 0 { println!("{}", e.line(e.t.saturating_sub(1))); }
        push_local(sh, e);
    }
    let pk = dynpcap::event_from_payload(0, src, dst, true, chunk, seq * 1000);
    let mut evs = vec![pk.clone()];
    if let Some(h) = dynpcap::http_info(chunk) {
        let mut he = Event::new(EvKind::Http, 0, "TUNNEL", &h);
        he.src = src.to_string(); he.dst = dst.to_string(); he.bytes = chunk.len();
        evs.push(he);
    }
    push_many_local(sh, evs);
    if sh.port == 0 { println!("{}", pk.line(pk.t.saturating_sub(1))); }
    let _ = ascii(chunk, 0); // keep the ascii helper in the same translation unit
}
