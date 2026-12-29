# splicefuzz-exec

The ways in which [splicefuzz](https://github.com/santyxswc/splicefuzz) runs a target. `ForkExec` starts a new process for each input. It is slow, and no execution can affect the next one through the memory of the process. `Forkserver` and `Persistent` keep the target alive. All three are an `Executor` of [`splicefuzz-engine`](https://github.com/santyxswc/splicefuzz/tree/main/crates/splicefuzz-engine).

```rust
use splicefuzz_core::Verdict;
use splicefuzz_core::coverage::Trace;
use splicefuzz_engine::Executor;
use splicefuzz_exec::{Arg, ExecError, ForkExec, Settings, TargetCommand};

fn main() -> Result<(), ExecError> {
    let command = TargetCommand {
        program: "/usr/bin/grep".into(),
        args: vec![Arg::Literal("needle".into()), Arg::InputPath],
    };
    let mut executor = ForkExec::new(command, Settings::default())?;
    let mut trace = Trace::new();
    let found = executor.run(b"hay\nneedle\n", &mut trace)?;
    assert_eq!(found.verdict, Verdict::Completed { exit_code: 0 });
    let missing = executor.run(b"hay\n", &mut trace)?;
    assert_eq!(missing.verdict, Verdict::Completed { exit_code: 1 });
    Ok(())
}
```

**Coverage.** By default the trace is empty and the target can be any program. With `CoverageMode::Guards` in `Settings::coverage`, the target has to be built with `splicefuzz cc`. `ForkExec::new` then starts it once, before any input, to ask how many edges it has: a target that does not answer, or has more than the maximum, is an `ExecError::Greeting` with the reason. After that, `run` fills the trace with one count for each edge, `ForkExec::guards` says what the target announced, and `ForkExec::addresses` asks it where its edges are. The counts come from memory that the target writes. They are copied when none of its processes is left, and can be false.

**Limits.** By default a target can use what it wants. `Settings::limits` and `SessionSettings::limits` take a `ResourceLimits`: the largest file that it can write, whose end is a `Verdict::LimitReached`, and a `MemoryLimit`. `MemoryLimit::new` chooses what that is from the `Runtimes` of the program, because a target with AddressSanitizer cannot work with a small address space. Then only each single allocation has a limit.

**Comparisons.** A target that was built with `splicefuzz cc --cmp` can say what it compares. After `log_comparisons(true)`, each execution of any of the three executors has a `ComparisonLog`, which `comparisons` gives. For the two that keep the target alive, `SessionSettings::has_log` has to be on. The log comes from memory that the target writes, like the counts, and can be false too. The example `comparisons` measures what it costs.

**Sessions.** `Session` talks to a target that stays alive. The target creates a child for each input, or, if it is a harness of libFuzzer with the driver of `splicefuzz cc`, one child that runs many. `Launched::start` starts the target, `greet` waits until it answers, and `forking` or `persistent` chooses what the children do. `run` then says what happened to an input, as far as the target says, or gives a `SessionError` that names what the target did wrong. After a timeout or such an error the target is dead, and the caller can start another session. The example `session` measures the three ways:

```text
cargo build --release --package splicefuzz-exec --example session
taskset -c 0 target/release/examples/session <program built with splicefuzz cc>
```

**Executors of a target that stays alive.** `Forkserver` has a child for each input, and `Persistent` one for many, up to a number. Both are built on `Session`, and start the target when it is needed. Two things are different from `ForkExec`: the target can die between two inputs, and it says itself how its children ended. `Retrying` starts it again, up to 3 times in a row. `Confirming` runs an input again in a `ForkExec` before a crash or a timeout is believed, and also if nothing is known about it. This is what `splicefuzz fuzz` uses:

```rust,no_run
use std::num::NonZeroU32;
use std::time::Duration;

use splicefuzz_core::coverage::Trace;
use splicefuzz_engine::{Executor, Standing};
use splicefuzz_exec::{
    Confirming, CoverageMode, ForkExec, Persistent, Retrying, SessionSettings, Settings,
    TargetCommand,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let command = TargetCommand { program: "./harness".into(), args: vec![] };
    let coverage = CoverageMode::Guards { maximum: 1 << 20 };
    let clean = ForkExec::new(command.clone(), Settings { coverage, ..Settings::default() })?;
    let guards = clean.guards().map_or(0, |known| known.guards);
    let timeout = Duration::from_millis(100);
    let many = NonZeroU32::new(1000).ok_or("zero")?;
    let fast = Persistent::new(command, guards, timeout, many, SessionSettings::default());
    let mut executor = Confirming::new(Retrying::new(fast), clean, timeout, None);

    let execution = executor.run(b"input", &mut Trace::new())?;
    if let Standing::NotReproduced { signal } = execution.standing {
        let before = executor.evidence().earlier.len();
        println!("{signal:?}, and only after some of {before} inputs");
    }
    Ok(())
}
```

**Names.** `LlvmSymbolizer` runs `llvm-symbolizer` in a process of its own to give names to those addresses. It is a `Symbolizer` of the engine. It has an empty environment, a deadline for all its answers together and a maximum for each one. It reads the debug information of the target with your permissions, or in the sandbox that `within` gives it.

The target gets a deadline, a process group, an environment with only what it was given, and an input it cannot change. **Without a `Sandbox` in its settings it can do what you can.** With one, a launcher puts it in namespaces of its own and denies it writes with Landlock, as far as the layers of the `Sandbox` say: `enter_launcher` has to be the first call in the `main` of that program. `Sandbox::started_by` has the targets started by an `Auxiliary` process, which knows them from `ForkExec::plans` and `Launched::plans`. That is no proven boundary, so run what you do not trust in a disposable machine. From `ForkExec::new` on, the process adopts the orphans of its descendants and each run kills the children that this crate did not start, so do not start others from it.

`sanitizer_options` builds the options that make the sanitizers end with a signal, which can be told from an ordinary exit. The steps of an execution are in [the architecture document](https://github.com/santyxswc/splicefuzz/blob/main/docs/architecture.md#how-a-target-is-run). The crate works on Linux only.
