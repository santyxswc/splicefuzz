# splicefuzz-engine

The engine of [splicefuzz](https://github.com/santyxswc/splicefuzz), and the ports it works through. The engine decides what to run and what a result means. It knows no processes and never looks at a clock: what it needs from the outside, it asks for through a trait.

It has two use cases:

* `campaign` is the loop of the fuzzer. It runs the seeds, changes them until a budget is spent or somebody asks it to stop, and saves the inputs that make the target crash or time out. **It is blind for now:** it does not look at coverage. With a budget in executions, the same seed gives the same campaign, if the target depends only on its input and nothing times out.
* `repro` runs a target once and reads the sanitizer report it left.

The ports are `Executor`, `Corpus`, `Scheduler`, `Mutator`, `FindingSink`, `EventSink`, `Clock` and `StopSignal`. An executor does not have to start a process:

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
