# splicefuzz-store

The files of the [splicefuzz](https://github.com/santyxswc/splicefuzz) fuzzer: it reads a directory of seeds as hostile input, and keeps the output directory of a campaign, with the inputs, where each one comes from, and what the target said. Linux only.

A file gets its name when all of its contents are on the disk, so a fuzzer that is killed leaves no half-written input. Nothing but the checkpoint is overwritten, and no link is followed. A saved input can be rebuilt from its seed and compared with the stored file.

```rust,no_run
use std::path::Path;

use splicefuzz_core::Signal;
use splicefuzz_core::lineage::{EntryId, Lineage};
use splicefuzz_core::mutation::MutationOp;
use splicefuzz_engine::{Finding, FindingKind};
use splicefuzz_store::{Campaign, SeedLimits, StoreLimits, load_seeds};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let corpus = load_seeds(Path::new("seeds"), &SeedLimits::default())?;
    let mut campaign = Campaign::create(Path::new("out"), corpus.seeds, StoreLimits::default())?;

    // An input made from the first seed ended the target with SIGABRT.
    let saved = campaign.save(&Finding {
        kind: FindingKind::Crashed {
            signal: Signal::new(6).ok_or("no such signal")?,
        },
        execution: 1,
        input: b"Jello",
        lineage: &Lineage::Derived {
            parent: EntryId::new(0),
            ops: vec![MutationOp::SetByte { offset: 0, value: b'J' }],
        },
        diagnostics: b"what the target wrote on standard error",
        earlier: &[],
    })?;
    assert_eq!(saved.to_string(), "crashes/id:000000,sig:06");
    assert_eq!(campaign.output().rebuild(saved)?.bytes, b"Jello");
    Ok(())
}
```

A crash that a new process did not repeat is a `FindingKind::NotReproduced`. It goes to `not-reproduced/`, and `earlier` has the inputs that the same process had run before.

`Campaign::queue` gives the `Queue`, which is the `Corpus` of the engine: it has the seeds, and writes the inputs that a campaign with coverage adds, each with its lineage. `Campaign::save_dictionary` keeps the words that the target gave. `OutputDirectory` reads a directory that somebody else may have written, and rebuilds an input through all the entries it comes from.

`Campaign::checkpoint` stores where the engine is, always whole. `Existing` opens a directory to go on from there: it gives the checkpoint, the entries and the findings that it speaks of, and removes what is newer. One process at a time can work in a directory.

`load_dictionary` reads the file of a dictionary with the rules of a seed, and `CorpusDirectory` writes a directory that has inputs and nothing else, such as a corpus that was reduced.

`OutputDirectory::findings` lists the saved crashes and hangs, the smallest first, with the reason for each entry that is not one. `ReportDirectory` writes the directory of a triage: the report in three forms, and a package for each group.

The layout of the directory is specified in [`docs/output-directory.md`](https://github.com/santyxswc/splicefuzz/blob/main/docs/output-directory.md).
