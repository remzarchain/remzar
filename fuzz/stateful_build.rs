// Compile the CURRENT production consensus file with narrowly scoped fuzz probes.
// Production source files are never edited. No consensus method is replaced.
use std::{env,fs,path::PathBuf};
fn main() {
    let manifest=PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap());
    let source=manifest.join("../src/blockchain/blockchain_000_consensus.rs");
    println!("cargo:rerun-if-changed={}",source.display());
    println!("cargo:rerun-if-changed=stateful_build.rs");
    let text=fs::read_to_string(source).unwrap();
    let mut output=text.lines().map(|line| {
        if let Some(rest)=line.strip_prefix("//!") {format!("//{rest}\n")} else {format!("{line}\n")}
    }).collect::<String>();
    output.push_str(r#"
impl BlockchainConsensus {
    // Enter only at the verified-local-proof cache boundary. Proof cryptography
    // and puzzle solving are deliberately outside this lifecycle target.
    pub fn fuzz_store_verified(&mut self, proof: PorPuzzleProof) {
        self.local_puzzle_cache.store(proof);
    }
    pub fn fuzz_invalidate_context(&mut self, height:u64, parent:[u8;64]) {
        self.invalidate_stale_staged_local_puzzle(height,parent);
    }
    pub fn fuzz_outbound(&self) -> Option<&PorPuzzleProof> {
        self.local_puzzle_cache.outbound.as_ref()
    }
}
"#);
    fs::write(PathBuf::from(env::var_os("OUT_DIR").unwrap()).join("stateful_consensus.rs"),output).unwrap();
}
