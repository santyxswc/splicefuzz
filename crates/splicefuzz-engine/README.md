# splicefuzz-engine

The engine of [splicefuzz](https://github.com/santyxswc/splicefuzz), and the ports it works through. The engine decides what to run and what a result means. It knows no processes and never looks at a clock: what it needs from the outside, it asks for through a trait.

It has eight use cases:

* `campaign` is the loop of the fuzzer. It runs the seeds, changes them until a budget is spent or somebody asks it to stop, and saves the inputs that make the target crash or time out. When the executor reports a trace of edge counts, it also keeps the inputs that reach something new, runs each of them several times to find what changes between runs, makes them shorter, and mutates them in turn; with an executor that reports none, it is blind. With a budget in executions, the same seed gives the same campaign, if the target depends only on its input and nothing times out.
* `resumable` is `campaign`, and gives a `Memento` to a `CheckpointSink` now and then: all that the next execution depends on, as bytes. `Restored::new` checks one, which can be anything, and `resume` goes on from it as if the campaign had not been cut.
* `repro` runs a target once and reads the sanitizer report it left.
* `Triage` runs the findings of a campaign, one at a time, and puts them in groups.
* `tmin` makes an input smaller while an `Oracle` says that it does the same: that it has the same signature, or that it reaches the same edges.
* `showmap` runs a target once and lists the positions of the map that it reached, with their places and names.
* `comparisons` runs a target once and lists what it compared, with the places and names.
* `cmin` runs every input of a corpus and chooses a few that reach exactly what all of them do. None of those can be left out.

An executor that keeps its target alive can doubt what it was told. So an `Execution` has a verdict and a `Standing`: `Firm`, `NotReproduced`, which the campaign saves as a finding of its own kind, or `Slow`, which it only counts. A target that went over a limit of the executor is only counted too. The deadline of an execution can be fixed, or come from how long the seeds take.

The ports are `Executor`, `Corpus`, `Feedback`, `Scheduler`, `Stage`, `Mutator`, `FindingSink`, `EventSink`, `Clock`, `StopSignal` and, for `showmap` and `comparisons`, `Symbolizer`. Some implementations are here because they need nothing from outside: `CoverageFeedback`; the stage `Random`, which calls a mutator; and the schedulers `Uniform` and `Cycles`, which goes through the queue with the cheapest entries for each position first. An executor that can say what the target compares has two more functions, `log_comparisons` and `comparisons`. A campaign calls them once for each entry, if a stage asks for it. An executor does not have to start a process, and one that reports no coverage says that its map has no positions:

```rust
use core::convert::Infallible;
use core::time::Duration;

use splicefuzz_core::coverage::{Raw, Trace};
use splicefuzz_core::{Signal, Verdict};
use splicefuzz_engine::{Execution, Executor};

/// Crashes if the input has an exclamation mark.
struct CrashesOnBang;

impl Executor for CrashesOnBang {
    type Error = Infallible;

    fn map_len(&self) -> usize {
        0
    }

    fn run(&mut self, input: &[u8], trace: &mut Trace<Raw>) -> Result<Execution, Infallible> {
        trace.reset(0);
        let verdict = match Signal::new(6) {
            Some(signal) if input.contains(&b'!') => Verdict::Crashed { signal },
            _ => Verdict::Completed { exit_code: 0 },
        };
        Ok(Execution::firm(verdict, Duration::ZERO))
    }

    fn diagnostics(&self) -> &[u8] {
        b""
    }
}
```

The executor that runs real programs is in [`splicefuzz-exec`](https://github.com/santyxswc/splicefuzz/tree/main/crates/splicefuzz-exec). This crate is `no_std` with `alloc`, and its lints deny panics, unchecked indexing and unchecked arithmetic. The reasons are in [ADR 0007](https://github.com/santyxswc/splicefuzz/blob/main/docs/adr/0007-unsafe-in-one-crate-and-pure-crates.md).
