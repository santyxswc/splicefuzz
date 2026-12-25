# splicefuzz

The library behind the [`splicefuzz`](https://github.com/santyxswc/splicefuzz) command, a coverage-guided fuzzer for C and C++ programs that is being written from scratch. It works on Linux only.

**There is no fuzzer here yet.** There are two operations. `repro` runs a program once on an input, says how it ended and reads the AddressSanitizer report it left:

```rust
use splicefuzz::{ReproOptions, Verdict, repro};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::env::temp_dir().join("splicefuzz-example");
    std::fs::write(&input, "hay\nneedle\n")?;
    let mut options = ReproOptions::new(&input, "grep");
    options.args = vec!["needle".into(), "@@".into()];
    let report = repro(options)?;
    assert_eq!(report.result.verdict, Verdict::Completed { exit_code: 0 });
    assert!(!report.result.is_contradictory());
    Ok(())
}
```

`doctor` says what the host offers: kernel, namespaces, Landlock, core dumps, clang and its sanitizers.

Both results implement `serde::Serialize` and serialize to the objects that [the document of the command line](https://github.com/santyxswc/splicefuzz/blob/main/docs/cli.md) describes, where everything that the target chose is printable ASCII.

## Before using it

* **The target is not confined.** It gets a deadline, a process group and a clean environment, and otherwise it can do what you can. Run only programs you trust, or do it in a disposable machine.
* **Do not start other processes from the same one.** Both functions make the process adopt the orphans of its descendants, and kill the children that splicefuzz did not start.
* **A report is text that the target wrote.** It can be forged. Only the verdict comes from the operating system.
