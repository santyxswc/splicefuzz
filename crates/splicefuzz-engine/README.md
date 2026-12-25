# splicefuzz-engine

The engine of [splicefuzz](https://github.com/santyxswc/splicefuzz), and the ports it works through. The engine decides what to run and what a result means. It knows no processes and never looks at a clock: what it needs from the outside, it asks for through a trait.

**The loop of the fuzzer does not exist yet.** What exists is `Executor`, the port for running a target, `Mutator`, the port for changing an input, and `repro`, which runs a target once and reads the sanitizer report it left. An executor does not have to start a process:

```rust
use core::convert::Infallible;
use core::time::Duration;

use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{Execution, Executor};

/// Crashes if the input has an exclamation mark.
struct CrashesOnBang;

impl Executor for CrashesOnBang {
    type Error = Infallible;

    fn run(&mut self, input: &[u8]) -> Result<Execution, Infallible> {
        let verdict = match Signal::new(6) {
            Some(signal) if input.contains(&b'!') => Verdict::Crashed { signal },
            _ => Verdict::Completed { exit_code: 0 },
        };
        Ok(Execution { verdict, elapsed: Duration::ZERO })
    }

    fn diagnostics(&self) -> &[u8] {
        b""
    }
}
```

The executor that runs real programs is in [`splicefuzz-exec`](https://github.com/santyxswc/splicefuzz/tree/main/crates/splicefuzz-exec). This crate is `no_std` with `alloc`, and its lints deny panics, unchecked indexing and unchecked arithmetic. The reasons are in [ADR 0007](https://github.com/santyxswc/splicefuzz/blob/main/docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md).
