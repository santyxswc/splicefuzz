# splicefuzz-exec

The ways in which [splicefuzz](https://github.com/santyxswc/splicefuzz) runs a target. `ForkExec` starts a new process for each input. It is slow, and no execution can affect the next one through the memory of the process. It is an `Executor` of [`splicefuzz-engine`](https://github.com/santyxswc/splicefuzz/tree/main/crates/splicefuzz-engine).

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

**Sessions.** `Session` talks to a target that stays alive. The target creates a child for each input, or, if it is a harness of libFuzzer with the driver of `splicefuzz cc`, one child that runs many. It is not an `Executor` yet, and **`splicefuzz fuzz` does not use it**. `Launched::start` starts the target, `greet` waits until it answers, and `forking` or `persistent` chooses what the children do. `run` then says what happened to an input, as far as the target says, or gives a `SessionError` that names what the target did wrong. After a timeout or such an error the target is dead, and the caller can start another session. The example `session` measures the three ways:

```text
cargo build --release --package splicefuzz-exec --example session
taskset -c 0 target/release/examples/session <program built with splicefuzz cc>
```

**Names.** `LlvmSymbolizer` runs `llvm-symbolizer` in a process of its own to give names to those addresses. It is a `Symbolizer` of the engine. It has an empty environment, a deadline for all its answers together and a maximum for each one. It reads the debug information of the target with your permissions.

The target gets a deadline, a process group, an environment with only what it was given, and an input it cannot change. **It is not confined:** run only programs you trust, or do it in a disposable machine. From `ForkExec::new` on, the process adopts the orphans of its descendants and each run kills the children that this crate did not start, so do not start others from it.

`sanitizer_options` builds the options that make the sanitizers end with a signal, which can be told from an ordinary exit. The steps of an execution are in [the architecture document](https://github.com/santyxswc/splicefuzz/blob/main/docs/architecture.md#how-a-target-is-run). The crate works on Linux only.
