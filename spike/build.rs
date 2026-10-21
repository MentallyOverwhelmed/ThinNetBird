fn main() {
    println!("cargo:rerun-if-changed=proto/netbird.proto");
    let mut cfg = prost_build::Config::new();
    cfg.bytes([".management"]);
    cfg.compile_protos(&["proto/netbird.proto"], &["proto"]).unwrap();
}
