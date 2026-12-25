# splicefuzz-mutators

The mutators of [splicefuzz](https://github.com/santyxswc/splicefuzz), a coverage-guided fuzzer for C and C++ programs that is being written from scratch: how a new input is made out of an existing one.

There is one so far, `Havoc`. It performs a random number of small random operations on an input (flip a bit, add to an integer, delete, copy or insert a block) and records each operation it performed. The record is data: applied to the original input, it gives the mutated bytes again. That is how splicefuzz rebuilds a saved input from the seed it descends from.

```rust
use splicefuzz_core::mutation::apply_all;
use splicefuzz_core::rng::Streams;
use splicefuzz_engine::Mutator as _;
use splicefuzz_mutators::{Havoc, HavocConfig};

fn main() -> Result<(), splicefuzz_core::mutation::ApplyAllError> {
    let config = HavocConfig { max_len: 64, ..HavocConfig::default() };
    let mut rng = Streams::from_seed(1).mutation;
    let mut input = b"GET / HTTP/1.1".to_vec();
    let mut applied = Vec::new();
    Havoc::new(config).mutate(&mut input, &mut rng, &mut applied);
    assert!(input.len() <= 64);

    let mut rebuilt = b"GET / HTTP/1.1".to_vec();
    apply_all(&mut rebuilt, &applied, 64)?;
    assert_eq!(rebuilt, input);
    Ok(())
}
```

With the same version, the same seed gives the same operations. Another version can give others: the values of the random generator of `splicefuzz-core` do not change between releases, and the operations that the mutator chooses with them can.

The crate is `no_std` and knows nothing about processes, files or clocks. Its lints deny panics, unchecked indexing and unchecked arithmetic. The reasons are in [ADR 0007](https://github.com/santyxswc/splicefuzz/blob/main/docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md).
