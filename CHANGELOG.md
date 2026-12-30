# Changelog

All notable changes to splicefuzz are recorded in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- **The protocol of the evaluation next to AFL++ and libFuzzer, written before its first run.** [`docs/evaluation.md`](docs/evaluation.md) has what is asked, how it is measured, what can be wrong with it, and the list of a published study of such evaluations, answered point by point. Every number, version and command line is in `bench/eval/protocol.toml`. **Nothing has been measured with it yet.**
- `bench/eval/`: the scripts that follow the protocol, from the download of the sources to the tables and figures. Nothing of it is part of the program.
- **What AFL++ and libFuzzer do with the roadblocks**, in ten campaigns of each kind, next to the columns of splicefuzz in [`docs/roadblocks.md`](docs/roadblocks.md#next-to-afl-and-libfuzzer). AFL++ gets through `decimal` with an option of its CmpLog, and splicefuzz does not. None gets through `checksum-word`. The scripts, the protocol and the results are in `bench/roadblocks/`.
- **Mutation testing** of the code that decides without a crash: what is new, the buckets, the energy, the protocol of the target, the signature of a crash, and what is read back from a checkpoint. `cargo xtask mutants` changes it one line at a time and fails if no test notices. CI does it for the lines of a pull request, and for all of them once a week. Of 918 mutants, 48 were missed: 41 have a test now, and 7 are the same program. No mutant showed an error. Reading the code for them found one, which is under "Fixed". [`docs/mutation-testing.md`](docs/mutation-testing.md) has the tables.

### Changed

- The image of the bench has AFL++ 5.05c in place of 5.03c. The tables of `docs/performance.md` and the pilot of `bench/cves/` were measured with 5.03c, say so, and were not measured again.

### Fixed

- **A false checkpoint could replace the deadline of an execution.** `fuzz --resume` took the deadline that a checkpoint names without a limit, also when `--timeout` gives a fixed one, where an honest checkpoint names none. With an output directory that somebody else made, an input that hangs could wait for as long as that file said, and the campaign with it. The target stayed in its sandbox, and nothing else changed. Such a checkpoint is refused now, like any other that cannot be so: it may name a deadline only if the seeds give it, and within the limits of their rule. This is in 0.8.0.
- **The weekly fuzzing of the parsers never ended.** It ran every target in one job with a limit of 60 minutes, and they need 130. The only scheduled run was cancelled at the limit, which GitHub does not count as a failure, so nothing said it. Each target has a job of its own now, a run in which one did not get its time fails, and the next week starts from the corpus of the one before.
- `fuzz/run.sh` did not run the target `dictionary` alone: it took the longest input from the target before it.

## [0.8.0] - 2026-12-29

**The target runs in a sandbox, splicefuzz gives up its own rights before it runs it, and a campaign that was killed goes on.** The sandbox is on by default and uses what the system allows to a normal user: namespaces and Landlock. Where namespaces are denied, as in most containers, Landlock is what is left, and more is open. The output of every command says what was in place.

**What to do:**

- A target that needs the network, or a file, a program or a library of the home directory, has to be given `--sandbox-show PATH` or `--sandbox off`. One that writes anywhere but in its temporary directories needs `--sandbox-write PATH`.
- A target that needs a file of more than 1 GiB or more than 2 GiB of memory has to be given `--file-size-limit` or `--memory-limit`. A script or another program that starts one with AddressSanitizer needs `--memory-limit none`, because its own file does not show the sanitizer.
- Look at what `splicefuzz doctor` says about your machine, and use `--sandbox require` if a run with less than every layer should not happen.
- If you compare output directories, leave out `splicefuzz/checkpoint` too (`-x checkpoint`): it has times.

### Added

The sandbox of the target:

- **The target runs in namespaces of its own where the system allows them.** It has no network, sees only its own processes, does not find the System V objects and message queues of the machine, and finds an empty directory in place of the home of the user, `/root`, `/run`, `/mnt`, `/media` and the output directory. Its temporary directories are new, with at most 64 MiB and one file for each 1024 bytes of that. Nothing that it starts outlives it, and it has at most 256 processes. splicefuzz starts it through a launcher, which is splicefuzz itself ([ADR 0015](docs/adr/0015-launcher-of-the-target.md)).
- **Landlock denies the target every write outside of its temporary directories**, and also TCP, UDP, commands for devices, and the sockets and signals of other processes, as far as the kernel can ([ADR 0016](docs/adr/0016-landlock-for-the-target.md)). It needs Linux 6.2 and no namespace. **Where namespaces are denied, it also hides the same files**, and the target gets one temporary directory of its own.
- `--sandbox auto|require|off`, `--sandbox-hide`, `--sandbox-show`, `--sandbox-write`, `--sandbox-tmp-size` and `--process-limit` in every command that runs a target, and `--sandbox-restart` in `fuzz`. `require` refuses to run if one layer is missing. [`docs/cli.md`](docs/cli.md#sandbox) says what each one does.
- A target that cannot start because of what is hidden gets an error that lists it and names the options that help.

The confinement of splicefuzz itself:

- **`fuzz`, `repro`, `cmin`, `tmin` and `triage` give up their own rights with Landlock before the target runs for the first time.** They write only in their output, execute nothing and have no network, as far as the kernel can deny it. Another process of splicefuzz starts the target, and can start nothing else ([ADR 0017](docs/adr/0017-confined-engine-and-auxiliary-process.md)). `showmap` does not do it. [`docs/cli.md`](docs/cli.md#the-fuzzer-confines-itself) has what each command can still read and write.

Campaigns that go on:

- **`splicefuzz fuzz --resume -o OUT -- TARGET` goes on with a campaign that was cut**, from its last checkpoint, and does again what came after it. With `--deterministic`, a campaign that is killed any number of times leaves the same files as one that never was ([ADR 0018](docs/adr/0018-checkpoint-as-a-memento.md)). It also works for a campaign that ended, with a larger budget. [`docs/cli.md`](docs/cli.md#going-on-with-a-campaign) says which options can change.
- `--checkpoint-every N|none` in `fuzz`: how often the campaign writes down where it is, in `splicefuzz/checkpoint`. The default of 100000 costs about 0.5 % of the fastest campaign ([measured](docs/performance.md#what-the-checkpoints-cost)).

Limits:

- **Every command that runs a target limits what it can use.** `--file-size-limit` is for each file that it writes, and `--memory-limit` for its memory: the address space, or each single allocation if the target has AddressSanitizer, MemorySanitizer, ThreadSanitizer or HWAddressSanitizer. `none` turns one off. [`docs/cli.md`](docs/cli.md#limits) says what they do not limit.
- **A verdict for a target that goes over the limit on the size of a file.** It is no finding. `fuzz` counts these inputs in the line `over limit` and in `limited`, and warns if they are more than half. `cmin` and `triage` list them.
- `--oom-is-bug`: an allocation that a sanitizer refuses ends the target with a report. By default `malloc` gives a null pointer, as before.

What the output says:

- The line `sandbox` of every command, one more at the start of a campaign, the object `sandbox` in the JSON, and lines in `splicefuzz/parameters`: which layers were in place and why the others were not, what Landlock denied and what the kernel was too old to deny, and whether splicefuzz itself was confined and where it could read and write.
- The limits, in the line `limits` of `fuzz`, `repro` and `triage`, the object `limits` of the JSON of every command that runs a target, and `splicefuzz/parameters`.
- For a campaign that went on, the line `resumed`, the field `resumed` of the JSON, and the event `resumed` of the log.
- `fuzz` warns once at its start if the kernel gives core dumps to a program and splicefuzz cannot stop it, because its own hard limit is 0.

`doctor`:

- It tries every layer for real, with mounts and a `/proc`, and says for each one that is missing what to do about it: the setting of Ubuntu or of the kernel that denies namespaces, with its name and the value that opens it, the container, or a kernel that is too old, with the version of Linux that has what is missing.
- New checks: `namespace_proc`, `process_limit`, `namespace_user_ipc`, `engine_confinement`, `file_size_limit`, `memory_limit`, and `resume`, which tries in the working directory what a campaign needs to go on: a file that is not replaced, a lock and a rename. `landlock` says what this kernel can deny.

**A chaos suite** kills campaigns a hundred times, between any two steps of a write, on a full disk, and without their forkserver or their launcher. [`CONTRIBUTING.md`](CONTRIBUTING.md#checks-before-a-pull-request) says how to run it.

### Changed

- **The sandbox and the limits are on by default.** What a target writes in `/tmp` is gone when it ends. It gets the variable `TMPDIR` if it was not given one. Where namespaces are denied it cannot write in `/tmp` itself, but in the directory that `TMPDIR` names.
- **Each start of a target takes about 0.5 ms more in the sandbox where Landlock is the only layer, and 2 ms more with every layer** ([measured](docs/performance.md#what-the-sandbox-costs)). It shows in `--executor forkexec`, and hardly in the other two.
- **`repro` and `showmap` have a new exit code, 5**, for a target that ended at a limit.
- Only one process works in an output directory. `fuzz` has a lock on it while it runs.
- A command creates its output before the first run of the target, and removes it if that fails. The file of `tmin` is there while it runs, empty and without permissions. `fuzz` reads the seeds before it greets the target, so an error about them comes first.
- The symbolizer of `showmap` runs in the sandbox of the target.
- `doctor` creates a directory in the working directory for a moment. The values of the checks of the namespaces are `works` or the step that failed.
- `--env ASAN_OPTIONS=max_allocation_size_mb=...` is refused if it is not what `--memory-limit` says. A target with MemorySanitizer, ThreadSanitizer or HWAddressSanitizer gets `allocator_may_return_null` and `max_allocation_size_mb` in the variable of that sanitizer.
- `fuzz` and `tmin` say in other words that no seed is left and that there is nothing to keep, because a limit is one more reason. `splicefuzz/parameters` has the line `deterministic`.

In the libraries:

- **A program that uses the library gets no sandbox until it names a launcher** in `SandboxOptions::launcher`, and is not confined itself until it sets `SandboxOptions::confine_engine`, because that lasts until the process ends.
- The options and the reports have the fields `sandbox` and `limits`. So have `Settings` and `SessionSettings`, which has `restart` too. `Summary` and the event `Progress` have `limited`, and the report of `fuzz` has `resumed`.
- `Verdict` has the variant `LimitReached`, with a `Resource`. `Error`, `ExecError`, `SpawnError`, `CalibrationOutcome` and `GreetingError` have new variants. `Watcher` has the functions `warned` and `confined`, which do nothing by default.
- `splicefuzz_monitor::triage` has `write_with`, which adds the limits and the sandbox to the JSON of a triage. `write` is as before.
- In `splicefuzz-os`, a `Launch` has `Word`s for its arguments and variables, and a field for the limits. `Supervisor` is no longer `Copy`. `probe::namespaces` is gone, and `sandbox::probe` does more. `doctor` takes the program that is the launcher.

### Security

- **A target in the sandbox cannot change, create or delete a file outside of its temporary directories, and does not find the files of the home directory.** Where namespaces work, it also reaches no network and no process of the host, and has no capability. Where they do not, a part of the network is open, and some sockets are before Linux 7.1. [The threat model](docs/threat-model.md#the-sandbox) has the list with a test for each claim, and [what is left open](docs/threat-model.md#what-the-sandbox-leaves-open).
- **An error in splicefuzz that the output of a target exploits no longer gives what the user can do.** It gives the output directory, and starting the same target again. [What it leaves open](docs/threat-model.md#what-the-confinement-of-the-engine-leaves-open) is a list.
- `fuzz --resume` treats the output directory as hostile: it confines itself before it reads the checkpoint, takes neither the target nor the sandbox from the directory, and removes only files that a campaign numbered ([threat model](docs/threat-model.md#a-campaign-that-goes-on)).
- A target cannot write a file of any size any more, or without a sanitizer reserve any amount of memory. **With a sanitizer, many small allocations still have no limit**, resident memory has none, and nothing limits the number of files where nothing can be mounted ([threat model](docs/threat-model.md#what-the-limits-leave-open)).
- The JSON of `triage`, and `report.json` in the directory of `--report`, name the paths that the sandbox hid, and the home of the user is one of them. Look at them before you share them.

## [0.7.0] - 2026-12-28

### Added

- **`splicefuzz triage` runs the crashes and the hangs of a campaign again and puts them in groups**, one for each signature, with the kind of error, a class and the CWE. It prints them as text, Markdown, JSON or SARIF 2.1.0. With `--report` it writes the last three, and a package for each group: its smallest input, what the target wrote, and the command that runs it again. The target can be another build than the one of the campaign, such as one with AddressSanitizer.
- **`splicefuzz tmin` makes an input smaller while it shows the same bug**, which is told by its signature and not only by a crash. With `--keep edges` it keeps what an input reaches. An input that does not do the same three times is refused.
- `splicefuzz repro` reads the reports of UndefinedBehaviorSanitizer, and shows them as the ones of AddressSanitizer. In the JSON, `sanitizer.status` can be `ubsan`, whose `report` also has `message`, `file`, `line` and `column`.
- `splicefuzz repro` warns if the target left a report and ended with another signal than the one of a sanitizer.
- `splicefuzz-triage` says what happened in a run (`diagnose`), which crashes are the same bug (`SignaturePolicy`, `Signature`), how bad a kind of error usually is and its CWE (`assess`), and puts the findings of a target in groups (`TriageReport`), with a page in Markdown. `splicefuzz-monitor` writes such a report as JSON (`splicefuzz.triage/1`) and as SARIF 2.1.0. [`docs/triage.md`](docs/triage.md) has the rules and what they do not tell.
- `targets/bugs/` has ten small programs with [planted bugs](targets/README.md#planted-bugs) whose truth is known.
- Two more fuzz targets, `ubsan_report` and `crash_signature`.
- [How good the groups of `triage` are](docs/triage.md#how-good-the-grouping-is), measured on 10,599 crashing inputs of eleven planted bugs and of seven libraries with nine CVEs, next to CASR. No group had two known bugs, which these bugs could hardly have shown. One bug was in two groups and the others in one. `tmin` never changed the group or the bug of an input. `bench/triage/` has the protocol and the scripts, and the image of the bench has CASR 2.13.1: build it again with `./dev.sh images bench`.

### Changed

- **`splicefuzz repro` has the exit code 4, and `contradictory` is `true`, if the target completed and left a report of UndefinedBehaviorSanitizer.** Before, that report was not read, and the exit code was 0.
- Without a report, the text of `repro` says `no AddressSanitizer or UndefinedBehaviorSanitizer report`.
- In the libraries: `ReportOutcome` has the variant `Ubsan`, and is now of `splicefuzz-triage`. `splicefuzz-engine` and `splicefuzz` still export it. `HeaderPart` has the variant `Place`, and `ParseError::NoReport` has other words. `splicefuzz::Error` and `SkipReason` of `splicefuzz-store` have new variants.
- The image for development has `python3-jsonschema`, for the test that checks the SARIF against [the schema of OASIS](testing/schemas/THIRD-PARTY.md). Build it again with `./dev.sh images stable`.

### Security

- What a target writes can choose its own group, kind and class, and nothing can tell. It cannot choose the name of a file, reach the terminal, or change the structure of a report. [The threat model](docs/threat-model.md#what-the-triage-opens) has the list, with a test for each claim.
- A package of `triage --report` has the reproducer of a bug, the raw standard error of the target and the values of `--env`. The files are only for the user (0600). Look at them before you share one.
- `triage` and `tmin` do not confine the target, like every other command.

## [0.6.0] - 2026-12-28

`splicefuzz fuzz` can use what the target compares its input with. A target that was built with `splicefuzz cc --cmp` says it, `fuzz --cmp` writes it in the input, and `fuzz --auto-dictionary` learns words from it. So a number, a word or a block that is compared all at once does not stop a campaign any more, if the program compares the bytes of the input as they are.

**What to do:** build the target with `cc --cmp`, and give `fuzz` the options `--cmp --auto-dictionary`. They are off by default, because [each one was worse on one library](docs/ablation.md#comparisons) of the four that were measured. A target that was built without `cc --cmp`, also with 0.5.0, works as before, and a campaign without the two options saves the same inputs as with 0.5.0.

### Added

Commands and options:

- `splicefuzz cc --cmp`, or `SPLICEFUZZ_CMP=1` for `splicefuzz-cc`, builds a target that can record the operands of its comparisons: integers, the cases of each `switch`, and the arguments of `memcmp`, `bcmp`, `strcmp`, `strncmp`, `strcasecmp` and `strncasecmp`. Without it, the compiler gets the same arguments as before. A target that is built with it is [up to 3 % slower with the forkserver on two small targets, and measured less exactly on libxml2](docs/performance.md#what---cmp-costs-a-campaign).
- `splicefuzz fuzz --cmp` has a [stage for what the target compares](docs/architecture.md#input-to-state), after REDQUEEN (NDSS 2019), without its transformations and without colorization. In its first turn, an entry is run once more with the comparison log on. Where one operand of a comparison is found in the entry, the other one is written over it, with at most 128 inputs for each entry.
- `splicefuzz fuzz --auto-dictionary` [learns words](docs/architecture.md#the-words-of-the-target) from the same comparisons: at most 256, for the random changes.
- `splicefuzz showmap --cmp` lists the comparisons of one input, with both operands and the place in the source, as text or as JSON (`splicefuzz.comparisons/1`).

What is written:

- `splicefuzz/auto-dictionary`, in the output directory, has the words that were learned, as a dictionary that `-x` takes. It is there only if there were some.
- The summary has a line `compared`, in every campaign with coverage. As JSON there is an object `comparisons` if the target was asked. The event `started`, the object `mutations` and `splicefuzz/parameters` say whether each of the two parts is on. The lineage record and the number in `splicefuzz/format` are the same as before.
- The protocol has a third region, [the comparison log](docs/protocol.md#the-comparison-log), and a flag with which a target says that it has it. The version is still 2, so targets of 0.5.0 work without being built again. 0.5.0 refuses a target that was built with `--cmp`.

Targets and measurements:

- Eight more [roadblocks](docs/roadblocks.md): numbers of 32 and of 64 bits, a block, a string and a `switch` with forty cases, each compared all at once, and a checksum, which this version solves; and a number in decimal and a word behind a checksum, which it does not. Each one has a gate in the CI, also the two that are not solved.
- [`docs/ablation.md`](docs/ablation.md#comparisons) has what each of the two uses of the comparisons is worth, on the roadblocks and on four libraries. Both together get through the obstacles that compare the input as it is, reach 9 % more on `md4c` and 4 % more on `libxml2`, find the crash of `c-ares` in less than half the executions, and reach 4 % less on `oniguruma`.
- `docs/performance.md` has [what `--cmp` costs a campaign](docs/performance.md#what---cmp-costs-a-campaign), next to AFL++ and to a build without it. The goals of speed are met on the two small targets, and **on libxml2, which was measured for the first time, they are not**, with `--cmp` or without: 77 % of AFL++ with the forkserver, for a goal of 80 %, and 45 % in persistent mode, for one of 50 %.
- [ADR 0013](docs/adr/0013-comparison-log.md) has the reasons for the comparison log and what it does not record.

The libraries:

- `splicefuzz-core` has `comparison`; `splicefuzz-proto` has `decode_log`, with a fuzz target; and `splicefuzz-engine` has the use case `comparisons` and, in `Executor`, `log_comparisons` and `comparisons`, with defaults for an executor that has none. `SessionSettings` of `splicefuzz-exec` has a new field, `has_log`.
- `Stage` has two more functions, `wants_comparisons` and `compared`, with defaults, and `Mutations` has the fields `comparisons` and `auto_dictionary`.
- `splicefuzz-mutators` has `InputToState` and `ComparisonLimits`. `Stages` is a type of its own and not a name for a pair.
- `splicefuzz-store` has `Campaign::save_dictionary`, and `splicefuzz` has `ComparisonReport`.
- The contract of the executors has a point about the comparisons.

### Security

- **A target with `--cmp` writes one more region of shared memory, and what it writes decides more than before.** The region is sealed, copied once and decoded with limits, by code that is fuzzed. A target that lies about its comparisons can cause at most 128 inputs for each entry and 256 words, and nothing else. The [threat model](docs/threat-model.md#what-the-comparison-log-opens) has the details, with the tests.
- **What a program compares can be a secret**, such as a key that it reads from somewhere else. With the new options it can be in `splicefuzz/auto-dictionary` and in the inputs that are saved. Look at them before you share the directory. Without them the target is not asked.
- The words of the target are escaped in the file, and no name of a file comes from them.

## [0.5.0] - 2026-12-27

`splicefuzz fuzz` goes through its queue in cycles, with the cheapest entry for each edge first, and can make new entries shorter. It takes dictionaries, joins entries when the queue gives nothing new, and its random changes are mostly short. `splicefuzz cmin` reduces a corpus.

**What to do:** add `--deterministic` to a campaign with coverage that has to be repeated, because by default the time of an entry decides how often it is changed. `--schedule uniform --no-trim --block-sizes even` saves the same inputs as 0.4.0.

### Added

Commands and options:

- `splicefuzz fuzz -x <file>`, or `--dictionary`, takes the words of a dictionary in the format of AFL. It can be repeated. The words are written in `splicefuzz/parameters`, so the file is not needed to repeat the campaign. A directory with a file for each word is not taken, and words of a level above 0 are left out with a warning.
- Entries are joined with others, the start of one and the end of another, after a cycle that added nothing. `--no-splice` turns it off.
- `--walk` makes every small change of a new entry once, up to 65536 inputs for an entry of at most 1024 bytes. AFL calls these the deterministic stages. It is off by default, and is not `--deterministic`.
- `--block-sizes` with `small`, the default, and `even`, which is what 0.4.0 did.
- `--schedule` with `explore`, the default, `fast`, after AFLFast, and `uniform`; `--no-favored`, which treats every entry the same; and `--cost`, which is `time` or `work`. `--cost work` without `--deterministic` also gives a campaign that can be repeated. `--cost time` with it is refused.
- `--trim` makes new entries shorter, with at most 512 executions for each one. A seed is not changed: its short form is a new entry. It is off by default, because [the ablation](docs/ablation.md#trimming) found the campaigns without it better. `--no-trim` says the default.
- `splicefuzz cmin -i <corpus> -o <reduced> -- <target>` copies to a new directory a few files that together reach exactly the pairs of an edge and a bucket of the whole corpus. Doing it again removes nothing. Files that crash the target or time out are listed and not kept, and give the exit code 1. Files that do not reach the same in two runs are reported.

What is written:

- The log has the events `entry_trimmed` and `cycle_started`. `started`, the summary as JSON and the parameters have the schedule, the cost, the trimming and, in an object `mutations`, the blocks, the splicing, the walks and the number of words. The progress and the summary have the cycle, the favored entries and what trimming removed.
- The lineage record has the operations `insert-bytes` and `overwrite-bytes`, which carry their own bytes, for words and for the end of another entry. `splicefuzz lineage` shows how many they are and the first 32, escaped. The number in `splicefuzz/format` is still 1: 0.4.0 refuses a record with one of them, names the line, and reads all the others.

Targets:

- An [ablation](docs/ablation.md): splicefuzz against itself with one thing changed at a time, on the three roadblocks and on four libraries with known bugs, with ten campaigns for each cell. It decided the defaults of this version. The favored entries and the short blocks are worth the most, and trimming was worth less than nothing, so it is off.
- `docs/performance.md` has the forkserver and the persistent mode next to AFL++ again, with the defaults of this version: 89 % of its executions per second with the forkserver on both targets, and 60 % and 54 % in persistent mode, where 0.4.0 had 59 % and 38 %.
- Two more [roadblocks](docs/roadblocks.md): `whole-word`, which needs a dictionary, and `two-halves`, which needs splicing. Each one has a gate in the CI, with the configurations that do not get through it too.

The libraries:

- `splicefuzz-core` has `dictionary`, a parser of dictionaries with limits and a fuzz target, `CarriedBytes`, `PathId`, `Work`, and the functions of a `Trace` without its unstable positions. `Limits::carrying` makes room in a record for the bytes of an operation.
- `splicefuzz-engine` has `cmin`, the port `Stage`, the schedulers `Cycles` and `Configured`, the set `Favored`, and `Mutations` and `BlockSizes`. A fuzz target compares the set with one that is computed from nothing.
- `splicefuzz-mutators` has `Havoc::with_dictionary`, `splice`, `walk`, and `stages`, which puts them together for a campaign.
- `splicefuzz-store` has `load_dictionary` and `CorpusDirectory`, and reads lineage records of up to 256 KiB and two bytes more for each byte of the maximum length of an input.

### Changed

- **A campaign with coverage and without `--deterministic` does not repeat any more**, unless it has `--schedule uniform` or `--cost work`. The line `repeat` says so.
- The same seed gives other inputs than in 0.4.0, also with `--deterministic` and also with `--blind`, because the blocks are shorter.
- A new entry is saved after it was calibrated, and trimmed with `--trim`, and not before. If the fuzzer is killed with SIGKILL in between, it is lost.
- The line `repeat` has the schedule, `--deterministic` if the campaign had it, and every switch that is not at its default.
- **`MutationOp` is no longer `Copy`.** In `splicefuzz-engine`, `Scheduler` has other methods and gives a `Choice`, `Ports` has `stages` in place of `mutator`, and `CampaignConfig`, `Event` and `Summary` have more. `HavocConfig` has `blocks`. In `splicefuzz`, `FuzzOptions`, `FuzzReport` and `Error` have more.

### Security

- A dictionary is a hostile file. It is opened like a seed, without following a link and only if it is a regular file, with a maximum of 1 MiB for each file, and of 16384 words of 128 bytes for all of them together. A wrong line stops `fuzz` before it creates anything, with the number of the line and never its text.
- The words are written in `splicefuzz/parameters` escaped and in quotes, so a word cannot add a line that looks like another parameter. They are there in full: if a dictionary is secret, so is that file.
- A corpus that `cmin` reads is read like seeds, and a file keeps its name only if it is plain ASCII that no shell interprets.
- [`docs/threat-model.md`](docs/threat-model.md#what-the-queue-and-the-dictionaries-open) says what the queue and the dictionaries open: a target decides what an entry costs, and what trimming and `cmin` keep, and each of those has a bound.

## [0.4.0] - 2026-12-27

`splicefuzz fuzz` does not start a process for each input any more. The target is started once and makes a copy of itself for each input, or, if it is a harness of libFuzzer, one copy runs many. What a target that stays alive says about itself is not enough for a finding: every crash and every timeout is repeated in a new process, which has the last word.

**What to do:** compile the targets again with `splicefuzz cc`, because the version of the protocol is 2 and a target of 0.3.0 is refused. Nothing else has to change. `--executor forkexec` starts a new process for each input, as 0.3.0 did. A script that reads the exit code 1 as "there is something in `crashes/`" should look at `not-reproduced/` too.

### Added

Commands and options:

- `splicefuzz fuzz --executor` chooses how an input is run: `forkexec`, `forkserver`, `persistent`, or `auto`, the default, which takes the fastest one that the target allows. The first line, the summary, the log and `splicefuzz/parameters` say which one it was. `--iterations` is how many inputs one process runs with `persistent`, 1000 by default.
- A crash or a timeout is run once more in a new process. If it crashes there, with any signal, it is a crash, saved with the signal and the report of the new process. A crash that is not repeated is saved in `not-reproduced/`, with up to 8 inputs that the same process had run before, has its own counts, and also gives the exit code 1. These runs are not counted as executions.
- An input that was running at its deadline gets more time in the new process, `--hang-timeout`: 3 times the deadline and at least 1 s, if it is not given. If it ends, it is counted as slow and not saved.
- A target that dies between inputs, or breaks the protocol, is started again. After 3 failures in a row the campaign ends with the exit code 4.
- The log has the events `executor_chosen` and `deadline_chosen`, and the field `slow`. The JSON summary has `executor`, `iterations`, `timeout_us`, `slow`, `confirmations` and `suspicious`. The number in `splicefuzz/format` is still 1.
- `splicefuzz cc` links a `main` into a harness of libFuzzer, if it is asked with `-fsanitize=fuzzer`, `--driver` or `SPLICEFUZZ_DRIVER=1`. The program runs the files of its arguments or its standard input, and can be a target of every command.

The target and the measurements:

- The runtime can be a forkserver, which creates a child for each input, and has a persistent loop, in which one child runs many inputs of a harness. `docs/protocol.md` specifies the messages.
- `docs/performance.md` has the executions per second of the three executors next to those of AFL++ and libFuzzer, measured in one session on the same small targets.
- A bench, which is not part of the released program: an image with AFL++ 5.03c, the script of those measurements, and known bugs in pinned versions of seven libraries in `bench/cves/`, tried with AFL++ and libFuzzer.
- `targets/harnesses/echo-records.c`, a harness for libFuzzer with a bug that only AddressSanitizer sees. The README fuzzes it.
- `cargo xtask binaries`, a check of the CI that no compiled program is committed.

The library crates:

- `splicefuzz-exec` has the executors `Forkserver` and `Persistent`, and `Retrying` and `Confirming`, which go around them. They are built on `Session`, which talks to a target that stays alive: every way in which the target can break the protocol is an error with a name, and every wait has a deadline. The example `session` measures it.
- `splicefuzz-proto` has the messages of the protocol and the rules of their order, with a fuzz target for both.

### Changed

- **The version of the protocol is 2.** A target that was compiled with 0.3.0 has to be compiled again.
- Without `--timeout`, the deadline of `splicefuzz fuzz` is 10 times the slowest run of the seeds, rounded up to 10 ms, between 100 ms and 1 s. With `--deterministic` it is still 1 s. The line `timeout-us` of the parameters is then `calibrated`.
- An execution of a target that writes little to its standard error is much faster, also with a new process for each input: only the part of the 1 MiB buffer that has data is read.
- In the summary, the line `repeat` names the executor, and there is a line `executor` with the deadline.
- `splicefuzz cc` links the runtime after everything else, and not before. Its forkserver has to start after the constructors of the program.
- `fuzzer` and `fuzzer-no-link` are taken out of `-fsanitize=`. Before, `-fsanitize=fuzzer` linked libFuzzer.
- `--env` refuses `SPLICEFUZZ_CONTROL_FD`, `SPLICEFUZZ_STATUS_FD` and `SPLICEFUZZ_INPUT_FD`.
- In `splicefuzz-engine`, an `Execution` has a `standing`, the port `Executor` has `evidence` and `set_timeout`, a `Finding` has `earlier`, and `FindingKind`, `Event` and `Summary` have more.
- In `splicefuzz-proto`, `runtime` has the files of the runtime in `HEADERS`, `SOURCES` and `DRIVER`, in place of one constant for each.
- In `splicefuzz`, `FuzzOptions` has `executor`, `iterations` and `hang_timeout`, its `timeout` is optional, and the observer of `fuzz` is a `Watcher`. `CcOptions` has the field `driver`.

### Security

- With `forkserver` and `persistent`, the verdict of an input comes from a process of the target and not from the kernel. An invented crash is not believed, because a new process has to repeat it. **A target that took over its forkserver can hide a crash** by saying that the input completed. `--executor forkexec` does not have this gap.
- The messages of the target are hostile input. They have one form, are checked against the child and the input that are current, and every wait has a deadline. The fuzzer sends no signal to a number that came from the target.
- A process or a thread that a harness leaves running can disturb the inputs that come after it in the same process, and a descendant in a session of its own can survive if the fuzzer is killed with SIGKILL. The [threat model](docs/threat-model.md#what-a-session-opens) has all that a target that stays alive opens. The target is still not confined.

## [0.3.0] - 2026-12-26

splicefuzz is guided by coverage now. `splicefuzz cc` compiles a target that reports which of its edges an input reaches, and `splicefuzz fuzz` keeps the inputs that reach new ones. So it finds bugs that a blind campaign does not.

**What to do:** compile the targets again with `splicefuzz cc`, which needs clang 14 or newer. A target that was not compiled with it is refused, unless `fuzz` has the option `--blind`, which does what 0.2.0 did. Each input is still a new process.

### Added

Commands and options:

- `splicefuzz cc` and `splicefuzz c++`, which run clang with the instrumentation that reports the coverage of a target, and link a small runtime into every program. `--asan` and `--ubsan` add the sanitizers. Under the names `splicefuzz-cc` and `splicefuzz-c++` the program can be the compiler of a build system.
- The archive of a release has those two names, as links to `splicefuzz`. The build of the release checks that they work.
- `splicefuzz fuzz` reads the coverage of the target, and keeps the inputs that reach something new in `queue/`, with their lineage, written as safely as a finding. It mutates them like the seeds. Each one is run 5 times in all when it enters, to find what changes between runs.
- `splicefuzz fuzz --blind` does not look at the coverage. It is the way to fuzz a program that was not compiled with `splicefuzz cc`.
- `splicefuzz fuzz --max-edges` is the most edges that the target may have, and `--buckets classic|v5` chooses the table that groups the counts.
- The progress, the summary and the log of `fuzz` have the edges of the target, the entries, the positions seen and the stability, and the log has an event for each entry that is added and for each calibration. All of it is left out if there is no coverage. `splicefuzz/parameters` has the coverage, the maximum of edges, the table and the number of calibration runs.
- `splicefuzz showmap`, a command that runs a target once and lists the edges that the input reached, each with its count, its module and offset and, if `llvm-symbolizer` is there, its function, file and line. The output is the same in every run, wherever the program is loaded. It writes text or JSON.
- `splicefuzz doctor` says whether clang accepts the options of the coverage.

The target and its measurements:

- The runtime, in C. It counts the hits of each edge in memory of the fuzzer, so a crash loses nothing, and says how many edges a program has before its `main` runs. Without a fuzzer the program behaves as before.
- `docs/protocol.md`, which specifies the memory that the two sides share.
- The first roadblock, `targets/roadblocks/magic-bytes.c`: ten campaigns of ten get through it with coverage, and none without. `docs/roadblocks.md` has the measurements. `cargo xtask coverage-plot` draws the picture in it from the log of a campaign.
- CI compiles and fuzzes a target with clang 14, which is the oldest supported version.

The library crates:

- `splicefuzz-proto`, a new `no_std` crate with the layouts of the shared memory, the decoders of what the target writes in it, which treat it as hostile and are fuzzed, and the source of the runtime.
- `splicefuzz-core` has the module `coverage`: traces of counts, the two tables of buckets, `classic` and `v5`, and the map of what was seen. Comparing counts that were not put in buckets does not compile. It is fuzzed.
- `splicefuzz-engine` has the port `Feedback`, which judges the traces, with `CoverageFeedback` as the implementation that ships, and `showmap` with the port `Symbolizer`.
- `splicefuzz-exec` has a setting for the coverage in `ForkExec`, and `LlvmSymbolizer`, which gives names to addresses.
- `splicefuzz-triage` has the parser `parse_symbols`, which is fuzzed.
- `splicefuzz-os` has memory that is shared with a target and never seen through a reference (`shared`), and a way to run a program that the user trusts (`tool`).
- `splicefuzz`, the library, has the functions `cc` and `showmap`.

### Changed

- **`splicefuzz fuzz` refuses a target that was not compiled with `splicefuzz cc`**, with the exit code 3, unless it has `--blind`.
- With coverage, a finding is saved only if it reached something new.
- `Executor` has the function `map_len`, and `run` takes the trace that it fills. `Ports` has the field `feedback`, and `Corpus` the function `add`. An executor without coverage returns 0 and leaves the trace empty.
- The error for a lineage that names no parent says that the input is not a seed, because it can be about an entry of the queue too.
- The note of `splicefuzz doctor` about `llvm-symbolizer` says that `showmap` uses it too.
- The examples in the READMEs of all the library crates are compiled and run with the tests.

### Security

- The coverage comes from memory that the target writes. The fuzzer copies it when no process of the target is left and judges only the copy, so what the target writes there can make its coverage false and nothing else.
- `splicefuzz showmap` runs `llvm-symbolizer` on files that the target names. It is another process, with an empty environment, a deadline and a maximum for its answer, and **it is not confined**. `--no-symbolize` does without it.
- The [threat model](docs/threat-model.md#what-coverage-opens) says what else this version opens: the constructors of the target run before any input, and `splicefuzz cc` trusts the compiler and its arguments.

## [0.2.0] - 2026-12-25

splicefuzz can fuzz now. It is a blind fuzzer: nothing guides it by coverage yet, so it only finds bugs that are close to the seeds. Its campaigns can be repeated from their seed. The target is still not confined.

### Added

- `splicefuzz fuzz`, a command that runs a target on random changes of a directory of seeds and saves the inputs that make it crash or hang. The budget is a number of executions or a time, and SIGINT and SIGTERM end the campaign cleanly. It saves up to 8 inputs for each way of ending, or as many as `--max-findings` says, and counts the rest. It writes a summary as text or JSON, and a log as JSON Lines.
- Campaigns that repeat. The seed is always reported, and with it and the same number of executions the same version saves the same inputs under the same names, if the target depends only on its input. A timeout can break that, and is reported. `docs/reproducibility.md` says how to check it and where it ends.
- `splicefuzz lineage`, a command that rebuilds a saved input from the seed it comes from, checks that it equals the stored file, and shows the operations.
- An output directory with the layout of AFL for the queue, the crashes and the hangs, specified in `docs/output-directory.md`. A campaign that is killed leaves no half-written input, nothing is overwritten and no link is followed. The values given with `--env` are written in it.
- `splicefuzz`, the library, has the functions `fuzz`, `lineage` and `save_new`.
- `splicefuzz-engine` has the loop of a blind fuzzer, `campaign`, and the ports it works through, so it can be used with a target that is not a process.
- `splicefuzz-core` has a random generator that gives the same values for the same seed in every release (`rng`), the mutations of an input as data (`mutation`), and the text record that says where an input comes from (`lineage`). The decoder of the record treats it as hostile and is fuzzed.
- `splicefuzz-mutators`, a new `no_std` crate with the mutator `Havoc`, which performs a random number of random operations and records them.
- `splicefuzz-store`, a new crate that reads a directory of seeds as hostile input, and writes and reads the output directory.
- `splicefuzz-monitor`, a new crate that writes the events of a campaign as JSON Lines.
- `splicefuzz-os` has open directories that no later change of a path can redirect (`directory`), a flag that SIGINT and SIGTERM set (`signal`), and random numbers of the system (`random`).

### Changed

- The crate `splicefuzz-sys` is now `splicefuzz-os`. On crates.io a name that ends in `-sys` says that the crate binds a native library, and this one is the part of splicefuzz that talks to the operating system. It is still the only crate with `unsafe` code.

## [0.1.0] - 2026-12-25

The first release. splicefuzz runs a program once on an input and says how it ended. It does not fuzz yet, and it does not confine the program it runs.

### Added

- `splicefuzz repro`, a command that runs a target once and gives a typed verdict: completed with an exit code, crashed with a signal, or timed out. It reads the AddressSanitizer report that the target left and warns when the report and the verdict do not agree. The target gets a deadline, a process group, an environment with only what it was given, and an input it cannot change. It writes text or JSON (`--format json`), escapes every byte that comes from the target, and has documented exit codes.
- `splicefuzz doctor`, a command that says what the host offers: kernel, limits, core dumps, namespaces, Landlock, clang and its sanitizers. The layers of confinement are reported and not used yet.
- `splicefuzz-triage`, a `no_std` parser of AddressSanitizer reports that treats them as hostile text, with limits on everything it keeps. It is fuzzed.
- `splicefuzz`, the library behind the commands, and the crates under it: `splicefuzz-core` and `splicefuzz-engine`, which are `no_std`; `splicefuzz-exec`, which runs the target; and `splicefuzz-sys`, the only one with `unsafe` code, all of it listed in `docs/unsafe.md`.
- A static binary for Linux on x86-64. The archive has a CycloneDX bill of materials and signed provenance, and the build is reproducible.

[Unreleased]: https://github.com/santyxswc/splicefuzz/compare/v0.8.0...HEAD
[0.8.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.8.0
[0.7.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.7.0
[0.6.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.6.0
[0.5.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.5.0
[0.4.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.4.0
[0.3.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.3.0
[0.2.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.2.0
[0.1.0]: https://github.com/santyxswc/splicefuzz/releases/tag/v0.1.0
