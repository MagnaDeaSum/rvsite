// hello.rs -- Rust sample source, really compiled by rustc into ELF64 (with signatures such as rust_begin_unwind)
fn fold(v: &[i32]) -> i64 {
    v.iter().map(|x| *x as i64 * 3).sum()
}

fn main() {
    let v = vec![3, 1, 4, 1, 5];
    let tag = "rvsite-rust-sample";
    println!("{} fold={} args={}", tag, fold(&v), std::env::args().count());
}
