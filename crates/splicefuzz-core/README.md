# splicefuzz-core

The domain types of [splicefuzz](https://github.com/santyxswc/splicefuzz), a coverage-guided fuzzer for C and C++ programs.

What it has:

* `Verdict` says what one execution of the target ended as: it completed with an exit code, it crashed with a signal, it did not end in time, or it went over a limit of the fuzzer.
* `Escaped` displays bytes that the target controls without their effects. No control character and no escape sequence reaches the terminal, and the original bytes can be read back from what is displayed.
* `coverage` says whether an execution reached something new. A `Trace` has one count for each edge of the target. `classify` puts the counts in `Buckets`, and `Seen` compares the result with everything before it and gives a `Novelty`. A trace also has a name, `PathId`, to count how often it was seen. Counts that were not put in buckets cannot be compared: it does not compile.
* `comparison` is what a target compared: two operands of at most 32 bytes, what kind of comparison it was, and its place in the program.
* `rng` is the random generator of a campaign, with an independent stream for each consumer. The same seed gives the same values in every release.
* `dictionary` reads the words of a dictionary in the format of AFL, as hostile input.
* `mutation` describes the changes to an input as data, and performs them with one strict function. A change can carry bytes of its own, such as a word. `lineage` writes where an input comes from, a seed or a parent and its operations, as a canonical text record, and reads it back as hostile input.

```rust
use splicefuzz_core::Escaped;

let name = Escaped::new(b"a\\b\x1b[31m\n\xff");
assert_eq!(name.to_string(), r"a\\b\x1b[31m\x0a\xff");
```

A loop that turns 100 times is not news after one that turned 101 times, and one that turns twice is:

```rust
use splicefuzz_core::coverage::{Buckets, LengthMismatch, Novelty, Positions, Seen, Trace};

fn main() -> Result<(), LengthMismatch> {
    let mut seen = Seen::new(2);
    let unstable = Positions::new(2);
    let mut judge = |counts: [u8; 2]| {
        let mut trace = Trace::new();
        trace.reset(2);
        trace.counts_mut().copy_from_slice(&counts);
        seen.merge(&trace.classify(&Buckets::Classic), &unstable)
    };
    assert_eq!(judge([1, 101])?, Novelty::NewPosition);
    assert_eq!(judge([1, 100])?, Novelty::Nothing);
    assert_eq!(judge([1, 2])?, Novelty::NewBucket);
    Ok(())
}
```

The crate is `no_std`, has no dependencies and knows nothing about processes, files or clocks. Its lints deny panics, unchecked indexing and unchecked arithmetic. The reasons are in [ADR 0007](https://github.com/santyxswc/splicefuzz/blob/main/docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md).
