/*
 * @file ports.rs
 * @brief The ports in memory do what the ports say.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The ports in memory do what the ports say.

use splicefuzz_contract::ports;
use splicefuzz_synthetic::{MemoryCorpus, MemoryFindings};

#[test]
fn the_corpus_in_memory_passes() {
    ports::corpus(|entries| MemoryCorpus::new(entries.iter().copied()));
}

#[test]
fn the_findings_in_memory_pass() {
    ports::findings(MemoryFindings::default);
}
