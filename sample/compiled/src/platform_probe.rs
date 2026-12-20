// platform_probe.rs -- a tiny Rust program really cross-compiled by rvsite --cross to
// five platforms (Win64 / Linux 32,64 / macOS Intel,ARM), serving as the "compiled per-platform executable" samples.
// No third-party crates, so cross-compiling with rustc --target needs no extra downloads.
fn main() {
    let v: [i32; 5] = [3, 1, 4, 1, 5];
    let mut s = 0i64;
    for x in &v { s += *x as i64; }
    println!("rvsite sample: sum={} arch={}", s, std::env::consts::ARCH);
}
