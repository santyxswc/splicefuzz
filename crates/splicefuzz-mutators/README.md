# splicefuzz-mutators

The mutators of [splicefuzz](https://github.com/santyxswc/splicefuzz), a coverage-guided fuzzer for C and C++ programs: how a new input is made out of an existing one.

`Havoc` performs a random number of small random operations on an input (flip a bit, add to an integer, delete, copy or insert a block) and records each operation it performed. The record is data: applied to the original input, it gives the mutated bytes again. That is how splicefuzz rebuilds a saved input from the seed it descends from.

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

There is more around it:

* `Havoc::with_dictionary` also puts the words of a dictionary over the input or into it. Without a dictionary nothing changes.
* `splice` joins the start of an input and the end of another, as two operations on the first one.
* `walk` gives every small change of an input in order: flips, sums, boundary values and words. It is lazy, says beforehand how many there are, and leaves out those that an earlier stage made.
* `InputToState` is a stage for a target that can say what it compares. Where one operand of a comparison is found in the input, it writes the other one, and it collects the words of the target. It does so once for each entry, within `ComparisonLimits`.
* `stages` puts these together as the stages of a campaign, by its configuration: `InputToState`, `Walking`, which walks a new entry once, the random stage with `Havoc`, and `Splicing`, which joins an entry with others when the queue gives nothing new. It is what `splicefuzz fuzz` uses.

```rust
use splicefuzz_core::dictionary::{DictionaryError, DictionaryLimits, parse};
use splicefuzz_core::mutation::apply_all;
use splicefuzz_mutators::walk::{Stage, Walk, WalkConfig};

fn main() -> Result<(), DictionaryError> {
    let dictionary = parse(b"magic=\"BOOM\"", 0, &DictionaryLimits::default())?;
    let walk = Walk::new(Stage::OverwriteTokens, b"xxxxx", &dictionary, WalkConfig::default());
    let children: Vec<Vec<u8>> = walk
        .filter_map(|change| {
            let mut child = b"xxxxx".to_vec();
            apply_all(&mut child, change.ops(), 64).ok()?;
            Some(child)
        })
        .collect();
    assert_eq!(children, [b"BOOMx", b"xBOOM"]);
    Ok(())
}
```

With the same version, the same seed gives the same operations. Another version can give others: the values of the random generator of `splicefuzz-core` do not change between releases, and the operations that the mutator chooses with them can.

The crate is `no_std` and knows nothing about processes, files or clocks. Its lints deny panics, unchecked indexing and unchecked arithmetic. The reasons are in [ADR 0007](https://github.com/santyxswc/splicefuzz/blob/main/docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md).
