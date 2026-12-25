# splicefuzz-cli

The `splicefuzz` command. It is the beginning of a coverage-guided fuzzer for C and C++ programs on Linux. **It is blind for now:** it does not look at coverage yet, so it only finds bugs that are close to the seeds. A campaign can be repeated from its seed, with [some limits](https://github.com/santyxswc/splicefuzz/blob/main/docs/reproducibility.md), and each input that it saves can be rebuilt.

```text
splicefuzz fuzz -i <SEEDS> -o <OUTPUT> [--seed N] [--budget 1000000x|30m]
                [--deterministic] [--max-findings 8] [--quiet] [--timeout 1s]
                [--max-len 1MiB] [--env NAME=VALUE]... [--format text|json]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz lineage <INPUT> [-o <FILE>] [--format text|json]
splicefuzz repro <INPUT> [--timeout 5s] [--max-len 1MiB] [--env NAME=VALUE]...
                 [--no-symbolize] [--no-core] [--format text|json]
                 -- <TARGET> [ARGUMENTS... @@]
splicefuzz doctor [--format text|json]
```

`fuzz` runs a target on random changes of the seeds and saves the inputs that make it crash or hang. `lineage` rebuilds one of them from its seed and shows how it was made. `repro` gives the input to the target through its standard input, or through a file if an argument is `@@`. It says whether the target completed, crashed or ran out of time, and reads the AddressSanitizer report that it left. `doctor` describes the host: kernel, namespaces, Landlock, core dumps, clang and its sanitizers.

**The target is not confined.** It gets a deadline, a process group and a clean environment, and otherwise it can do what you can. Run only programs you trust, or do it in a disposable machine.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command finished. For `repro` and `fuzz`, no run is a finding. It does not mean that the target has no bugs |
| 1 | `repro` or `fuzz` has a finding: the target crashed or did not end in time |
| 2 | The arguments, the input, the seeds or the output directory were refused |
| 3 | The target is missing or cannot be executed |
| 4 | The system failed, or a file or the output could not be written. For `repro`, also that the verdict cannot be trusted; for `lineage`, also that the output directory contradicts itself |

Bytes of the target outside printable ASCII are written as `\xNN`, so it cannot send control sequences to the terminal. Every option, with an example of each output, is in [the document of the command line](https://github.com/santyxswc/splicefuzz/blob/main/docs/cli.md).

The [releases](https://github.com/santyxswc/splicefuzz/releases) have a static binary with signed provenance.
