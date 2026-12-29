/*
 * @file lib.rs
 * @brief The files of a campaign: the seeds it reads and the directory it writes.
 * @author Santiago Caicedo
 * @date 2026-12-25
 * @since 0.2.0
 * @copyright Apache-2.0
 */

//! @brief The files of a campaign: the seeds it reads and the directory it writes.
//!
//! * [`load_seeds`] reads a directory that somebody else may have written.
//! * [`load_dictionary`] reads a dictionary with the same care.
//! * [`CorpusDirectory`] writes a directory that has inputs and nothing else.
//! * [`Campaign`] creates the output directory and writes in it. The engine
//!   stores its findings through it, as a
//!   [`FindingSink`](splicefuzz_engine::FindingSink).
//! * [`Queue`] is the [`Corpus`](splicefuzz_engine::Corpus) of the engine, and
//!   writes the entries that a campaign adds.
//! * [`OutputDirectory`] reads one, and [`OutputDirectory::rebuild`] makes a
//!   saved input again from its seed.
//! * [`OutputDirectory::findings`] lists the inputs of a directory of findings, and
//!   [`ReportDirectory`] writes what a triage of them found.
//!
//! **A kill does not corrupt anything.** Each file is created whole or not at
//! all, and an input appears after the record that says where it comes from.
//!
//! **The files are not trusted.** An output directory can be edited, or come
//! from another machine, so it is read with the same care as the seeds: only
//! regular files, no links, and a limit on every size.
//!
//! The layout is specified in `docs/output-directory.md`.
//!
//! @example
//!
//! ```
//! use splicefuzz_core::Signal;
//! use splicefuzz_core::lineage::{EntryId, Lineage};
//! use splicefuzz_core::mutation::MutationOp;
//! use splicefuzz_engine::{Finding, FindingKind};
//! use splicefuzz_store::{Campaign, SeedLimits, StoreLimits, load_seeds};
//!
//! # let root = std::env::temp_dir().join(format!("store-example-{}", std::process::id()));
//! # std::fs::create_dir(&root)?;
//! std::fs::create_dir(root.join("seeds"))?;
//! std::fs::write(root.join("seeds/greeting"), "hello")?;
//! let corpus = load_seeds(&root.join("seeds"), &SeedLimits::default())?;
//! let mut campaign = Campaign::create(&root.join("out"), corpus.seeds, StoreLimits::default())?;
//!
//! let saved = campaign.save(&Finding {
//!     kind: FindingKind::Crashed {
//!         signal: Signal::new(6).ok_or("no such signal")?,
//!     },
//!     execution: 1,
//!     input: b"Jello",
//!     lineage: &Lineage::Derived {
//!         parent: EntryId::new(0),
//!         ops: vec![MutationOp::SetByte { offset: 0, value: b'J' }],
//!     },
//!     diagnostics: b"what the target wrote on standard error",
//!     earlier: &[],
//! })?;
//! assert_eq!(saved.to_string(), "crashes/id:000000,sig:06");
//! assert_eq!(campaign.output().rebuild(saved)?.bytes, b"Jello");
//! # std::fs::remove_dir_all(root)?;
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

mod campaign;
mod corpus;
mod dictionary;
mod error;
mod existing;
mod findings;
mod layout;
mod output;
mod report;
mod seeds;

pub use campaign::{Campaign, Queue};
pub use corpus::{CorpusDirectory, CorpusError, is_plain};
pub use dictionary::{DictionaryLoadError, load_dictionary};
pub use error::StoreError;
pub use existing::{Entries, Existing, Kept};
pub use findings::{Findings, FindingsFolder, MAX_ENTRIES};
pub use layout::{SavedInput, StoredFile};
pub use output::{OutputDirectory, Rebuilt, Step, StoreLimits, reserve};
pub use report::{ReportDirectory, ReportError, ReportFile};
pub use seeds::{LoadError, Seed, SeedLimits, Seeds, SkipReason, Skipped, load_seeds};
pub use splicefuzz_os::directory::{DirectoryError, FileName, NameError, Operation};
pub use splicefuzz_os::file::ReadError;

/// @brief Compiles the example of the README with the other examples.
#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
