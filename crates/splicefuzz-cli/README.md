# splicefuzz-cli

The `splicefuzz` command. It is the beginning of a coverage-guided fuzzer for C and C++ programs on Linux. **It does not fuzz yet:** it runs a program once and says how it ended.

```text
splicefuzz repro <INPUT> [--timeout 5s] [--max-len 1MiB] [--env NAME=VALUE]...
                 [--no-symbolize] [--no-core] [--format text|json]
                 -- <TARGET> [ARGUMENTS... @@]
splicefuzz doctor [--format text|json]
```

`repro` gives the input to the target through its standard input, or through a file if an argument is `@@`. It says whether the target completed, crashed or ran out of time, and reads the AddressSanitizer report that it left. `doctor` describes the host: kernel, namespaces, Landlock, core dumps, clang and its sanitizers.

**The target is not confined.** It gets a deadline, a process group and a clean environment, and otherwise it can do what you can. Run only programs you trust, or do it in a disposable machine.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command finished. For `repro`, the run is not a finding. It does not mean that the target has no bugs |
| 1 | `repro` has a finding: the target crashed or did not end in time |
| 2 | The arguments or the input were refused |
| 3 | The target is missing or cannot be executed |
| 4 | The system failed, the output could not be written, or the verdict cannot be trusted: the target completed and left a sanitizer report |

Bytes of the target outside printable ASCII are written as `\xNN`, so it cannot send control sequences to the terminal. Every option, with an example of each output, is in [the document of the command line](https://github.com/santyxswc/splicefuzz/blob/main/docs/cli.md).

The [releases](https://github.com/santyxswc/splicefuzz/releases) have a static binary with signed provenance.
