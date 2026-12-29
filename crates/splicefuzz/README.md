# splicefuzz

The library behind the [`splicefuzz`](https://github.com/santyxswc/splicefuzz) command, a coverage-guided fuzzer for C and C++ programs. It works on Linux only.

The fuzzer keeps the inputs that reach new edges of a target that `cc` compiled. Such a target stays alive between inputs, and each crash is repeated in a new process before it is saved as one. `FuzzOptions::executor` chooses another way. With `CoverageMode::Off` it is blind: it takes any program, and only finds the bugs that are close to the seeds. `FuzzOptions::schedule`, `favored` and `trim` choose how the queue is gone through. A campaign with `FuzzOptions::deterministic` can be repeated from its seed, and each input it saves can be rebuilt.

| Function | What it does |
| --- | --- |
| `cc` | Compiles a target with clang and the instrumentation that reports its coverage, and links the runtime. For a harness of libFuzzer it also links a `main` |
| `fuzz` | Runs a target on random changes of the seeds, goes on from the inputs that reach something new, and saves the ones that make it crash or hang |
| `resume` | Goes on with a campaign that ended or was killed, from its last checkpoint |
| `showmap` | Runs a target once on an input, and lists the edges that it reached, with function, file and line |
| `cmin` | Copies to a new directory a few files of a corpus that together reach what all of them do |
| `lineage` | Rebuilds a saved input from its seed, and compares it with the stored file |
| `repro` | Runs a target once on an input, says how it ended and reads the report of AddressSanitizer or UndefinedBehaviorSanitizer it left |
| `triage` | Runs the crashes and the hangs of a campaign again, puts them in groups by their signature, and can write the report in three forms with a package for each group |
| `tmin` | Makes an input smaller while it has the same signature, or while it reaches the same edges |
| `doctor` | Says what the host offers: kernel, namespaces, Landlock, core dumps, clang and its sanitizers |

```rust
use splicefuzz::{ReproOptions, Verdict, repro};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let input = std::env::temp_dir().join(format!("splicefuzz-readme-{}", std::process::id()));
    std::fs::write(&input, "hay\nneedle\n")?;
    let mut options = ReproOptions::new(&input, "grep");
    options.args = vec!["needle".into(), "@@".into()];
    let report = repro(options)?;
    assert_eq!(report.result.verdict, Verdict::Completed { exit_code: 0 });
    assert!(!report.result.is_contradictory());
    std::fs::remove_file(input)?;
    Ok(())
}
```

`FuzzOptions` has the switches of a campaign: dictionaries, the schedule, trimming, splicing, walks, and what is done with the comparisons of a target that was built with `CcOptions::cmp`. `FuzzReport::comparisons` says what they were used for. Nothing is done with them by default.

The results implement `serde::Serialize` and serialize to the objects that [the document of the command line](https://github.com/santyxswc/splicefuzz/blob/main/docs/cli.md) describes, where everything that the target chose is printable ASCII.

## Before using it

* **The target has no sandbox unless you name a launcher.** With one, and where the system allows namespaces, it has no network, sees no other process and does not find your home directory. Landlock denies it every write outside of its temporary directories, also where namespaces are denied. The launcher is a program that calls `splicefuzz::sandbox::enter(std::env::args_os())` first in its `main`: yours, and then `SandboxOptions::launcher` is `/proc/self/exe`, or the command `splicefuzz`. Every report says what was in place. `SandboxOptions::confine_engine` also confines the process that calls the library, with Landlock and until it ends: it needs a process with one thread that does nothing else afterwards. Run what you do not trust in a disposable machine.
* **Do not start other processes from the same one.** `fuzz`, `resume`, `showmap`, `cmin`, `repro`, `triage`, `tmin` and `doctor` make the process adopt the orphans of its descendants, and kill the children that splicefuzz did not start. `cc` starts a compiler, so do not call it from that process either.
* **A report is text that the target wrote.** It can be forged. The coverage is what the target says too. The verdict of `repro`, `triage`, `tmin`, `showmap` and `cmin` comes from the operating system. In `fuzz`, that is so for every crash and every hang that it saves, and not for an input that is said to have completed: a target that stays alive can hide a crash.
