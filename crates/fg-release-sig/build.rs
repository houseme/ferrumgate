fn main() {
    println!("cargo:rerun-if-env-changed=FERRUMGATE_SIGNING_PUBKEY");
}
