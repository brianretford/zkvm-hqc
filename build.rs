fn main() {
    println!("cargo:rerun-if-changed=zkvm_hqc.rs");
    risc0_build::embed_methods();
}
