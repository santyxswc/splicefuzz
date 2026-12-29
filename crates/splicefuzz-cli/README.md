# splicefuzz-cli

The `splicefuzz` command, a coverage-guided fuzzer for C and C++ programs on Linux. It keeps the inputs that reach new edges of the target. The target stays alive between inputs if it can, and each crash is repeated in a new process before it is saved as one. A campaign can be repeated from its seed, with [some limits](https://github.com/santyxswc/splicefuzz/blob/main/docs/reproducibility.md), and each input that it saves can be rebuilt.

```text
splicefuzz cc [--asan] [--ubsan] [--driver] [--cmp] -- <ARGUMENTS OF clang...>
splicefuzz c++ [--asan] [--ubsan] [--driver] [--cmp] -- <ARGUMENTS OF clang++...>
splicefuzz fuzz -i <SEEDS> -o <OUTPUT> [--seed N] [--budget 1000000x|30m]
                [--deterministic] [--max-findings 8] [--buckets classic|v5]
                [--max-edges 1048576 | --blind]
                [--schedule explore|fast|uniform] [--no-favored] [--trim]
                [--cost time|work] [-x <DICTIONARY>]... [--no-splice] [--walk]
                [--block-sizes small|even] [--cmp] [--auto-dictionary]
                [--executor auto|forkexec|forkserver|persistent] [--iterations 1000]
                [--quiet] [--timeout TIME] [--hang-timeout TIME] [--max-len 1MiB]
                [--env NAME=VALUE]...
                [--format text|json]
                [--checkpoint-every 100000|none]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz fuzz --resume -o <OUTPUT> [--budget 1000000x|30m]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz showmap <INPUT> [--cmp] [--max-edges 1048576] [--timeout 5s] [--max-len 1MiB]
                   [--env NAME=VALUE]... [--no-symbolize] [--no-core]
                   [--format text|json]
                   -- <TARGET> [ARGUMENTS... @@]
splicefuzz cmin -i <CORPUS> -o <REDUCED> [--timeout 5s] [--max-len 1MiB]
                [--max-edges 1048576] [--buckets classic|v5] [--no-check]
                [--env NAME=VALUE]... [--format text|json]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz lineage <INPUT> [-o <FILE>] [--format text|json]
splicefuzz repro <INPUT> [--timeout 5s] [--max-len 1MiB] [--env NAME=VALUE]...
                 [--no-symbolize] [--no-core] [--format text|json]
                 -- <TARGET> [ARGUMENTS... @@]
splicefuzz triage <DIRECTORY> [--report <REPORT>] [--source-root <SOURCE>]
                  [--signature-frames 3] [--signature-by function|line]
                  [--max-findings 10000] [--max-groups 1000]
                  [--timeout 5s] [--hang-timeout TIME] [--max-len 1MiB]
                  [--env NAME=VALUE]... [--no-symbolize] [--no-core]
                  [--format text|md|json|sarif]
                  -- <TARGET> [ARGUMENTS... @@]
splicefuzz tmin <INPUT> -o <MINIMAL> [--keep signature|edges] [--budget 10000]
                [--signature-frames 3] [--signature-by function|line]
                [--max-edges 1048576] [--timeout 5s] [--max-len 1MiB]
                [--env NAME=VALUE]... [--no-symbolize] [--format text|json]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz doctor [--format text|json]
```

A first campaign, with a directory `seeds` that has at least one file:

```sh
splicefuzz cc --asan -- -O1 -g -o parser parser.c
splicefuzz fuzz -i seeds -o out -- ./parser @@
```

A campaign that was killed goes on with `splicefuzz fuzz --resume -o out -- ./parser @@`.

`cc` and `c++` compile a target with clang, and link a small runtime that reports which edges an input reaches. They need clang 14 or newer. `fuzz` runs the target on random changes of the seeds, goes on from the inputs that reach something new, and saves the ones that make it crash or hang. A harness for libFuzzer runs many inputs in one process, and any other target makes a copy of itself for each one. `--executor` chooses another way. `-x` gives it a dictionary. For a target that was compiled with `cc --cmp`, it also writes in the input what the target compares it with, which gets it through words and numbers that are compared all at once. And each part of how it chooses and changes inputs has a switch that turns it off. **It refuses a target that was not compiled with `cc`**, unless it has `--blind`: it then takes any program, and only finds the bugs that are close to the seeds. `showmap` lists the edges that one input reaches, with function, file and line if there is an `llvm-symbolizer`. `cmin` copies to a new directory a few files of a corpus that together reach what all of them do. `lineage` rebuilds a saved input from its seed and shows how it was made. `repro` gives the input to the target through its standard input, or through a file if an argument is `@@`. It says whether the target completed, crashed or ran out of time, and reads the report of AddressSanitizer or UndefinedBehaviorSanitizer that it left. `triage` runs the crashes and the hangs of a campaign again, puts the ones that are probably the same bug in one group, and writes a report in Markdown, JSON and SARIF. `tmin` makes an input smaller while it shows the same bug, or while it reaches the same edges. `doctor` describes the host: kernel, namespaces, Landlock, core dumps, clang and its sanitizers.

**The target runs in a sandbox where the system allows it**, with namespaces and Landlock: it has no network, sees no other process, does not find your home directory, and writes only in its own temporary directories and in what `--sandbox-write` names. Where namespaces are denied, as in most containers, Landlock still denies it those writes and your home directory, and less of the rest. The output says what was in place, and `--sandbox require` refuses to run without all of it. splicefuzz also takes from itself what it does not need, except in `showmap`: it writes only in its output and executes nothing. Run what you do not trust in a disposable machine.

## As the compiler of a build system

Under the name `splicefuzz-cc` or `splicefuzz-c++` the program takes the arguments of a compiler, so it can be the `CC` or the `CXX` of a build. `cargo install` gives only `splicefuzz`. The names are links in the same directory:

```sh
ln -s splicefuzz ~/.cargo/bin/splicefuzz-cc
ln -s splicefuzz ~/.cargo/bin/splicefuzz-c++
```

The archive of a release has them.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command finished. For `repro`, `showmap`, `fuzz`, `cmin` and `triage`, no run is a finding. For `tmin`, the result was written. It does not mean that the target has no bugs |
| 1 | `repro`, `showmap`, `fuzz` or `cmin` has a finding: the target crashed or did not end in time. For `fuzz`, also if a new process did not do it again. For `cmin`, the reduced corpus is complete. For `triage`, there is a group |
| 2 | The arguments, the input, the seeds or the output directory were refused. For `tmin`, also an input that does not do the same each time, or with nothing to keep |
| 3 | The target is missing or cannot be executed. For `showmap`, `cmin` and `tmin --keep edges`, and for `fuzz` without `--blind`, also that its coverage cannot be read |
| 4 | The system failed, or a file or the output could not be written. For `repro`, also that the verdict cannot be trusted; for `triage`, that this is so and there is no group; for `lineage`, also that the output directory contradicts itself |
| 5 | For `repro` and `showmap`: the target went over a limit of splicefuzz, such as `--file-size-limit`. It did not fail |

`cc` and `c++` end with the code of the compiler.

Bytes of the target outside printable ASCII are written as `\xNN`, so it cannot send control sequences to the terminal. Every option, with an example of each output, is in [the document of the command line](https://github.com/santyxswc/splicefuzz/blob/main/docs/cli.md).

The [releases](https://github.com/santyxswc/splicefuzz/releases) have a static binary with signed provenance.
