# splicefuzz-exec

The ways in which [splicefuzz](https://github.com/santyxswc/splicefuzz) runs a target. There is one so far, `ForkExec`, which starts a new process for each input. It is slow, and no execution can affect the next one through the memory of the process.

```rust
use splicefuzz_core::Verdict;
use splicefuzz_engine::Executor;
use splicefuzz_exec::{Arg, ExecError, ForkExec, Settings, TargetCommand};

fn main() -> Result<(), ExecError> {
    let command = TargetCommand {
        program: "/usr/bin/grep".into(),
        args: vec![Arg::Literal("needle".into()), Arg::InputPath],
    };
    let mut executor = ForkExec::new(command, Settings::default())?;
    let found = executor.run(b"hay\nneedle\n")?;
    assert_eq!(found.verdict, Verdict::Completed { exit_code: 0 });
    let missing = executor.run(b"hay\n")?;
    assert_eq!(missing.verdict, Verdict::Completed { exit_code: 1 });
    Ok(())
}
```

The target gets a deadline, a process group, an environment with only what it was given, and an input it cannot change. **It is not confined:** run only programs you trust, or do it in a disposable machine. From `ForkExec::new` on, the process adopts the orphans of its descendants and each run kills the children that no `ForkExec` started, so do not start others from it.

`sanitizer_options` builds the options that make the sanitizers end with a signal, which can be told from an ordinary exit. The steps of an execution are in [the architecture document](https://github.com/santyxswc/splicefuzz/blob/main/docs/architecture.md#how-a-target-is-run). The crate works on Linux only.
