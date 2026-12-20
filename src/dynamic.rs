// dynamic.rs -- dispatch for all live-analysis modes (std only).

use args::{Mode, Options};
use dynevent;
use dynexplain;
use dynproxy;
use dynpcap;
use dynreport;
use dynfront;
use dynsession;
use dyntrace::{self, CaptureConfig};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};

/// Every live mode gets the same foreground/background channel: the program
/// owns the console, monitor text goes to the sink, :: orders come from stdin.
fn live_view(o: &Options, c: &mut CaptureConfig) -> Option<Arc<Mutex<dynfront::Front>>> {
    match o.mode {
        Mode::CaptureCmd | Mode::CapturePid | Mode::DebugCmd | Mode::DebugPid | Mode::Explain => {
            let sc = dynfront::SinkConfig {
                clip: o.clip, monitor_log: o.monitor_log.clone(),
                copy_log: o.copy_log.clone(), target_log: o.target_log.clone(),
                quiet: o.quiet, plain: o.split == -1,
                prefix: o.prefix.clone(), echo: !o.no_echo || o.echo, cmds: o.cmds.clone(),
            };
            let sp = Arc::new(Mutex::new(dynfront::Front::new(&sc)));
            sp.lock().unwrap().start_stdin();
            c.front = Some(sp.clone());
            Some(sp)
        },
        _ => None,
    }
}
use std::time::Instant;

fn live_session() -> Option<dynsession::Session> {
    let s = dynsession::read_session()?;
    if dynsession::alive(&s) { Some(s) } else { None }
}

fn cfg(o: &Options) -> CaptureConfig {
    CaptureConfig {
        session: live_session(),
        pcap: o.pcap.clone(),
        json: o.json_out.clone(),
        output: o.output.clone(),
        link_static: o.link_static.clone(),
        duration: o.duration,
        quiet: o.quiet,
        no_proxy: o.no_proxy,
        split: o.split,
        copy_log: o.copy_log.clone(),
        target_log: o.target_log.clone(),
        front: None,
    }
}

fn token() -> String {
    format!("{:x}{:x}", std::process::id(), dynevent::now_ms())
}

pub fn run(o: &Options) -> i32 {
    let mut base = cfg(o);
    let view = live_view(o, &mut base);
    let code = match o.mode {
        Mode::Gui => {
            let mut profile = String::new();
            if let Some(ref p) = o.link_static {
                match dynreport::static_profile(p) {
                    Ok(pr) => {
                        profile = dynreport::profile_meta(&pr);
                        println!("rvsite: static -A profile linked: {} ({} APIs, {} dependencies)",
                            pr.path, pr.apis.len(), pr.deps.len());
                    },
                    Err(e) => eprintln!("rvsite: static profile skipped: {}", e),
                }
            }
            let port = if o.port == 0 { dynsession::DEFAULT_PORT } else { o.port };
            let proxy = if port >= 65535 { port.saturating_sub(1) } else { port + 1 };
            if o.duration.is_some() {
                // A watchdog lets automated tests stop the GUI cleanly.
                let secs = o.duration.unwrap();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(secs));
                    dynsession::remove_session();
                    std::process::exit(0);
                });
            }
            dynsession::serve(port, proxy, token(), &profile)
        },
        Mode::Proxy => {
            let sh = Arc::new(dynsession::Shared {
                store: Mutex::new(dynevent::EventStore::new(20000)),
                meta: Mutex::new(Vec::new()), token: token(), port: 0,
                proxy: o.port, pid: std::process::id(), started: Instant::now(),
            });
            dynproxy::serve(o.port, sh);
            0
        },
        Mode::CaptureCmd => {
            let c = base.clone();
            if c.session.is_some() { eprintln!("rvsite: live GUI session detected; streaming events"); }
            dyntrace::capture_command(&o.command, &c)
        },
        Mode::CapturePid => {
            let c = base.clone();
            if c.session.is_some() { eprintln!("rvsite: live GUI session detected; streaming events"); }
            dyntrace::capture_pid(o.pid, &c)
        },
        Mode::DebugCmd => {
            let c = base.clone();
            if c.session.is_some() { eprintln!("rvsite: live GUI session detected; streaming events"); }
            dyntrace::interactive_debug(&o.command, &c)
        },
        Mode::DebugPid => {
            let c = base.clone();
            if c.session.is_some() { eprintln!("rvsite: live GUI session detected; streaming events"); }
            dyntrace::interactive_debug_pid(o.pid, &c)
        },
        Mode::Explain => {
            let c = base.clone();
            if c.session.is_some() { eprintln!("rvsite: live GUI session detected; streaming events"); }
            let mut guard = view.as_ref().unwrap().lock().unwrap();
            dynexplain::run(&o.command, &c, &mut guard)
        },
        Mode::PcapRead => {
            let p = match o.input.as_ref() {
                Some(x) => x, None => { eprintln!("rvsite: missing pcap file"); return 2; }
            };
            match dynpcap::read_pcap(p) {
                Ok(recs) => {
                    print!("{}", dynpcap::pcap_text(&recs));
                    let mut m: BTreeMap<String, usize> = BTreeMap::new();
                    for r in &recs {
                        let d = dynpcap::dissect(&r.2);
                        *m.entry(d.proto).or_insert(0) += 1;
                    }
                    println!("\n== protocol summary ==");
                    for (k, v) in &m { println!("  {:<10} {}", k, v); }
                    let _ = std::io::stdout().flush();
                    0
                },
                Err(e) => { eprintln!("rvsite: cannot read pcap '{}': {}", p.display(), e); 4 }
            }
        },
        Mode::DynReport => {
            let (events, mut meta) = if let Some(ref p) = o.events {
                match dynevent::read_json(p) {
                    Ok(v) => (v, String::new()),
                    Err(e) => { eprintln!("rvsite: cannot read event log: {}", e); return 4; }
                }
            } else if let Some(s) = live_session() {
                let evs = dynsession::fetch_events(&s, 0);
                let m = dynsession::fetch_profile(&s).unwrap_or_default();
                (evs, m)
            } else {
                eprintln!("rvsite: no live GUI session and no --events <FILE>; nothing to report");
                return 2;
            };
            if let Some(ref p) = o.link_static {
                match dynreport::static_profile(p) {
                    Ok(pr) => {
                        let extra = dynreport::profile_meta(&pr);
                        if let Some(s) = live_session() {
                            for line in extra.lines() { let _ = dynsession::post_meta(&s, line); }
                        }
                        if !meta.contains(&extra) {
                            if !meta.is_empty() { meta.push('\n'); }
                            meta.push_str(&extra);
                        }
                    },
                    Err(e) => eprintln!("rvsite: static profile skipped: {}", e),
                }
            }
            let text = dynreport::render_report(&events, &meta);
            match o.output {
                Some(ref p) => match dynevent::write_text(p, &text) {
                    Ok(()) => { println!("rvsite: dynamic report written to {}", p.display()); 0 },
                    Err(e) => { eprintln!("rvsite: cannot write report: {}", e); 4 }
                },
                None => { print!("{}", text); let _ = std::io::stdout().flush(); 0 }
            }
        },
        Mode::Static => 0,
    };
    if let Some(sp) = view {
        sp.lock().unwrap().finish(base.copy_log.as_deref(), base.target_log.as_deref());
    }
    code
}
