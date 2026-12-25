# splicefuzz-core

The domain types of [splicefuzz](https://github.com/santyxswc/splicefuzz), a coverage-guided fuzzer for C and C++ programs that is being written from scratch.

What it has so far:

* `Verdict` says what one execution of the target ended as: it completed with an exit code, it crashed with a signal, or it did not end in time.
* `Escaped` displays bytes that the target controls without their effects. No control character and no escape sequence reaches the terminal, and the original bytes can be read back from what is displayed.
* `rng` is the random generator of a campaign, with an independent stream for each consumer. The same seed gives the same values in every release.
* `mutation` describes the changes to an input as data, and performs them with one strict function. `lineage` writes where an input comes from, a seed or a parent and its operations, as a canonical text record, and reads it back as hostile input.

```rust
use splicefuzz_core::Escaped;

let name = Escaped::new(b"a\\b\x1b[31m\n\xff");
assert_eq!(name.to_string(), r"a\\b\x1b[31m\x0a\xff");
```

The crate is `no_std`, has no dependencies and knows nothing about processes, files or clocks. Its lints deny panics, unchecked indexing and unchecked arithmetic. The reasons are in [ADR 0007](https://github.com/santyxswc/splicefuzz/blob/main/docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md).
