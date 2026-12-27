# Threat model

splicefuzz runs a program with memory errors, on purpose, millions of times, with random inputs, and reads what that program writes. The target is treated as compromised in every execution, because that is the condition the fuzzer looks for. This document says what is protected, from whom, and with which controls.

**A part of what is described here exists, and the confinement of the target does not.** Version 0.4.0 runs a target once or in a campaign, reads the coverage that it reports, and can keep it alive from one input to the next, with the controls of phases 0 to 3. [What exists in v0.4.0](#what-exists-in-v040) lists them with their tests. Every other control and test in this document is planned, and the last column of the table of threats says when each one arrives. **There is no confinement yet:** a target can do whatever the user can.

## What is protected

* **The host:** its files, its network, its processes, its memory and its disk.
* **The secrets of the user:** keys in the home directory, tokens in the environment, and local services that trust whoever can connect to them.
* **The campaign:** the fuzzer keeps running, and its corpus, its findings and its checkpoints stay intact, whatever the target does.
* **The honesty of the result:** a verdict comes from what happened, and a failure of the infrastructure is never presented as a result of the target.
* **The terminal and the tools that read the reports:** text from the target is shown as text and never interpreted.
* **Findings that are not fixed yet:** a reproducer for a bug in someone's software is not published by accident.
* **The released artifacts:** what a user downloads is what the source produces.

## Who the attacker is

The target, after an input has corrupted it. It can execute any instruction with the permissions of its process: call the kernel, create processes, send signals, write to every descriptor and every shared page it has, and print anything. It is assumed to know the source code of splicefuzz. Most of the time there is no intention behind it, and the controls do not depend on that.

A second attacker supplies files: a seed corpus, a dictionary, or a corpus restored from a cache.

A third one, considered only in the last row of the table, controls a dependency of the project or alters a release.

The user is trusted, and so are the command line arguments, the build of the target, the compiler, the host kernel and the hardware. Compiling a target executes its build scripts with the permissions of the user, and splicefuzz does not protect against that.

## Trust boundaries

In the design, the fuzzer is divided into three processes with different permissions. [ADR 0009](adr/0009-target-is-hostile.md) gives the reasons. This division does not exist yet: in v0.4.0 one process, which is not confined, starts the target and reads what it writes. The boundary in the second table that names the auxiliary process is planned too. The shared map exists since v0.3.0, and the control channel since v0.4.0. Only `fuzz` uses the channel.

| Process | What it may do | What it reads |
| --- | --- | --- |
| Auxiliary process | Create launchers, with their namespaces and mounts | Requests from the engine, and nothing from the target |
| Engine | Write in its own directories. It confines itself with Landlock after opening them | Everything the target produces |
| Target, under a launcher that is process 1 of its namespace | As little as the host allows to enforce | The input |

| Boundary | What crosses it | Rule |
| --- | --- | --- |
| Target to engine, through the control channel | Messages of the runtime | Fixed size, checked against the state of the session, with a deadline. A violation is a typed error |
| Target to engine, through the shared map | Coverage counts | Bytes without trust. They are copied, and the engine judges the copy |
| Target to engine, through its output | Text, including sanitizer reports | Goes to a file with a maximum size, and is parsed by code without access to the host |
| Engine to target | The input | The target can only read it. What is stored comes from the private copy of the engine |
| Engine to auxiliary process | Requests for a new forkserver | A small set of requests. No text or path from the target travels in them |
| Files to engine | Seeds, dictionaries, cached corpus | Regular files only, with a maximum size, without following links |
| Engine to terminal and reports | Strings from the target | Escaped for the terminal and for Markdown, serialized for JSON and SARIF |
| Target to host kernel | System calls | Reduced by the layers of confinement that the host offers |

## Threats and controls

The project advances in phases, and each phase ends in a release: phase 0 in v0.1.0, phase 1 in v0.2.0, and so on until phase 8 in v0.9.0. Phase 9 ends in v1.0.0. When a row names several phases, the control arrives in parts. Until the phase in the last column is released, the threat has no control.

| # | Threat | Control | How it will be tested | Planned |
| --- | --- | --- | --- | --- |
| 1 | The target writes or deletes files outside its directory, like an extractor that follows a `../` | Its own working directory in a tmpfs with a maximum size; Landlock without permission to write outside it | A target that writes to `../canary` and to the home directory: the canary is intact and the target gets the error | control and test: phase 7 |
| 2 | The target opens network connections | A network namespace without interfaces. Where it cannot be created, Landlock denies TCP and UDP, and raw sockets remain as a declared gap | A target that connects to a local port of the host and to an external address, over TCP and UDP: every attempt fails | control and test: phase 7 |
| 3 | The target talks to a local service through a Unix socket, such as `docker.sock` or D-Bus | `/run` hidden in the mount namespace; Landlock without Unix sockets by path, where its ABI supports it; abstract sockets are cut by the network namespace | A target that connects to a witness socket in `/run` and to an abstract one: both fail | control and test: phase 7 |
| 4 | The target reads secrets: keys in the home directory, or tokens in the environment, such as `GITHUB_TOKEN` in a CI runner | An empty environment, except for what the user passes; the home directory hidden in the mount namespace; Landlock with a list of what can be read | A target that looks for a key in `~/.ssh` and a token in the environment, and copies them to its output: it finds neither, and neither the output nor the corpus contains them | control: phase 0 (environment), phase 7 (files); test: phase 7 |
| 5 | The target leaves processes alive: grandchildren, daemons, new sessions | A PID namespace whose process 1 is an own launcher. Killing the launcher ends everything the target created, and that is done after each timeout and after a number of executions. Without the namespace: a process group and a subreaper, with the gap documented | A target that forks twice and calls `setsid`: after the timeout no process with its mark is left | control: phase 0 (process group and subreaper), phase 7 (namespace); test: phase 1, and again in phase 7 |
| 6 | The fuzzer dies and the target stays alive | The auxiliary process ends when its socket with the engine closes. The launcher dies with the auxiliary process (`PR_SET_PDEATHSIG`), and its whole namespace dies with it | Chaos tests: after each SIGKILL to the fuzzer no process with the mark of the target is left | control and test: phase 7 |
| 7 | The target sends signals to the fuzzer or to the whole session, such as `kill(-1)` with a corrupted argument | Inside the PID namespace the target sees no process from outside; Landlock limits signals to its own domain. If it kills the forkserver, the input is suspicious, and a clean process says what it does | A target that calls `kill(-1)` and one that kills its parent, the forkserver: the fuzzer and a witness process outside stay alive, the input is judged and the campaign continues | control: phase 3 (death of the forkserver), phase 7 (signals); test: phases 3 and 7 |
| 8 | The target exhausts memory, disk or processes | Limits on file size and core dumps; a maximum for a single allocation in the sanitizer; a cgroup for resident memory when one is delegated, and otherwise supervision from the launcher, with the gap declared; a tmpfs with a maximum size; a maximum number of processes in the namespace | A target that allocates a terabyte, one that writes 10 GB and a fork bomb: typed result, with the memory and the disk of the host below the limit | control: phase 0 (core limit), phase 7 (the rest, with the limit on file size); test: phase 7 |
| 9 | The target attacks the channel: it truncates the map, lies about its size, sends partial messages, repeats an old answer or does not answer | The map is a sealed memfd; the fuzzer fixes its size after a greeting with a maximum; messages have a fixed size and carry the iteration and the generation; every wait has a deadline | One hostile target for each violation: typed error, without a panic, a hang or a SIGBUS | control: phase 2 (sealed map), phase 3 (messages); test: phase 2 (map), phase 3 (messages) |
| 10 | A process of the target writes to the map while the engine judges it | The shared map is not exposed as a reference. It is copied, and the engine judges the copy. Its content is bytes without trust | A target with a thread that keeps writing to the map after it answers: the campaign continues without a panic. Miri checks the type that wraps the map on a simulated one | control: phase 2; test: phase 2 (Miri, and a process that keeps writing), phase 3 (in a campaign) |
| 11 | The target floods its output | Standard error goes to a file with a maximum size, later inside the tmpfs. Nothing from the target is read through a pipe that has to be drained | A target that writes 16 times the maximum to its standard error: what does not fit is lost, and the verdict is not a timeout | control: phase 0 (file with a maximum), phase 7 (tmpfs); test: phase 1 |
| 12 | A sanitizer report or an output with hostile content: escape sequences, enormous size, false frames, Markdown or HTML | A strict parser with limits; signatures use only parsed frames; escaping at each destination (terminal and Markdown); JSON and SARIF through a serializer | A target that prints a forged ASan report: it appears escaped in the terminal and in the report, and the SARIF validates against its schema | control: phase 0 (ASan parser, terminal and JSON), phase 6 (other parsers and reports); test: phase 0 (mutated reports, and a forged one in the terminal and in JSON), phase 6 (Markdown and SARIF) |
| 13 | The tool sends data to the network without being asked: the symbolizer queries a debuginfod server | The symbolizer runs without `DEBUGINFOD_URLS`, unless the user passes it to the target, and later without network. splicefuzz opens no connection of its own | `repro` with a witness server in the `DEBUGINFOD_URLS` of the user: it receives no request. The same symbolizer, told about the server, does contact it | control: phase 0 (empty environment), phase 7 (no network); test: phase 0 |
| 14 | Seeds, dictionaries or a restored corpus with traps: symbolic links, FIFOs, enormous files, names with `../` | Opening with `O_NOFOLLOW` and `O_NONBLOCK`, a check that the file is regular, maximum sizes for a file, for all the seeds together and for their number; the fuzzer generates the names of its output files | A corpus with a link to `/etc/passwd`, a FIFO and a sparse file of 10 GB: they are rejected with a reason and the other seeds are used | control and test: phase 0 (the input of `repro`), phase 1 (seeds and corpus), phase 4 (dictionaries) |
| 15 | The output directory already exists, or a path in it is a link | Only a new or empty directory is used, and not through a link. Files are created with `O_EXCL` and `O_NOFOLLOW` under a temporary name, and renamed without replacing; mode 0600, and 0700 for directories; crash files are not executable. Everything is relative to an open directory | Checks of the modes, of an existing destination, and of a link or another directory planted between two operations: a typed error, and nothing is written outside | control and test: phase 1 |
| 16 | An error in the fuzzer itself that the output of the target exploits | `unsafe` only in `splicefuzz-os`, with a ledger; parsers without the standard library and fuzzed; the engine confines itself with Landlock after opening its directories, and another process starts the target | With the engine confined, a test tries to write outside the output directory, to connect over TCP and to mount, and the kernel denies it. Another one restarts the forkserver a thousand times with the engine confined | control: phase 0 (`unsafe` rule and fuzzed report parser), phase 2 (fuzzed decoders of the shared memory), phase 3 (fuzzed decoder of messages), phase 7 (confinement of the engine); test: phase 7 |
| 17 | A pipeline publishes the reproducer of a bug that is not fixed | In the GitHub action, uploading reproducers is off by default; findings in third-party software live outside the repository | A test of the action with its default configuration: it uploads no artifact. A CI job that fails if a file that looks like a reproducer appears outside `targets/` | control and test: phase 3 (repository check), phase 9 (action) |
| 18 | A compromised dependency or release | Admission rules for dependencies; releases with signed provenance; the action verifies the binary before using it | Checks of advisories, licenses, sources and audits in CI; verification of each release after it is published; a test of the action with an altered binary, which has to fail | control and test: phase 0 (dependencies and releases, described in [`supply-chain.md`](supply-chain.md)), phase 9 (action) |

### What exists in v0.4.0

Each row is about the part of the threat that it names, and the rest of that threat has no control yet. A *session* is a target that stays alive between inputs, which is what `fuzz` uses with its executors `forkserver` and `persistent` ([the executors](architecture.md#the-executors-of-a-campaign)). `repro`, `showmap` and `fuzz --executor forkexec` start a new process for each input.

The files of the tests are relative to the root of the repository. *cli* is `crates/splicefuzz-cli/tests/suite/`, *session* is `crates/splicefuzz/tests/session/` and *e2e* is `testing/e2e/tests/`. The tests in `executors_hostile.rs` run hostile programs through `splicefuzz fuzz`, each with a limit of time, and check that it ends with a typed result, that every saved input can be rebuilt and that no process is left.

| # | Control | Since | Test |
| --- | --- | --- | --- |
| 4 | The environment of the target has only what the user passes, the options of the sanitizers and the descriptors of the protocol. The files of the user are not hidden | v0.1.0 | e2e: `suite/environment.rs`. Session: `a_program_finds_neither_the_variables_nor_the_pipes` in `modes.rs` |
| 5 | A process group and a subreaper. With a new process for each input, what the target left is killed after each execution and each greeting, also if it changed its session. In a session, what an input leaves outside its group is ended when its child ends, and every 100 inputs of a persistent child. The rest ends with the session. A target that creates processes faster than they are killed is a gap that stays open | v0.1.0; in a campaign, v0.2.0; in a greeting, v0.3.0; in a session, v0.4.0 | e2e: `suite/descendants.rs`. cli: `no_descendant_survives` in `endings.rs`, and `executors_hostile.rs`. Session: `what_a_child_for_one_input_leaves_is_ended_at_once`, `what_a_persistent_child_leaves_is_ended_every_so_many_inputs` and `an_input_that_does_not_end_ends_the_session` in `modes.rs`; `a_child_that_is_said_to_have_ended_is_ended_with_the_session` in `hostile.rs`. A greeting is cleaned by the same code as an execution and has no test of its own for this |
| 6 | The kernel kills the process that the fuzzer started when the fuzzer dies, and each child of a forkserver when the forkserver dies. A target can turn that off in its own children, and other descendants can stay alive | v0.1.0; in a session, v0.4.0 | e2e: `fuzzer_death/main.rs`. Session: `the_kernel_ends_the_children_when_nobody_else_can` in `server.rs`. cli: `no_process_of_a_target_that_stays_alive_survives_the_fuzzer` in `executors_hostile.rs` |
| 7 | A target that kills its forkserver ends the session with a typed error. The campaign starts another one, and a new process judges the input. If it cannot be started 3 times in a row, the campaign ends with an error. The fuzzer sends no signal to a number that the target gave. Nothing stops a target from sending signals to other processes of the user, the fuzzer included | v0.4.0 | Session: `server.rs`; `no_signal_goes_to_the_process_that_the_target_names` in `hostile.rs`. cli: `a_target_that_kills_its_forkserver_has_every_input_judged`, `a_forkserver_that_somebody_kills_changes_nothing` and `a_target_that_cannot_be_started_again_ends_the_campaign` in `executors.rs` |
| 8 | A limit on core dumps, which the kernel also obeys when it gives them to a program. In a campaign it is always there, and the children of a forkserver inherit it. In `repro` and `showmap` it is there with `--no-core`. Nothing limits memory, disk or the number of processes. What a target can make the fuzzer reserve for its map is limited by `--max-edges` | v0.1.0; in a campaign, v0.2.0; in a session, v0.4.0 | e2e: `suite/environment.rs`. cli: `no_core_dump_is_left` in `fuzz.rs`; `no_process_of_a_target_that_stays_alive_survives_the_fuzzer` in `executors_hostile.rs` |
| 9 | The shared map is a sealed memory file. The target cannot change its size or its seals, and a false number of guards is a typed error or a number within the maximum. The messages have a fixed size and one form, and are checked against the child and the input that are current. Every wait has a deadline, and a write does not wait. A closed pipe is no event. Every violation is a typed error that ends the session, and never a verdict | The map, v0.3.0; the messages, v0.4.0 | The map: e2e, `suite/hostile_map.rs`, through `ForkExec`; `crates/splicefuzz-proto/tests/suite/`. The messages: session, `hostile.rs`, with a target for each violation; `crates/splicefuzz-proto/tests/suite/channel.rs`; the tests in `crates/splicefuzz-os/src/channel.rs`; cli, `a_target_that_breaks_the_protocol` in `executors_hostile.rs` |
| 10 | The shared map is only copied, with volatile accesses, and never exposed as a reference. The copy is what is judged. With a new process for each input, the counts are taken after the processes of the target were ended, and if one could not be, the next execution gets another map. The counts of a persistent child are taken while it is alive and waits for its next input | v0.3.0; in a session, v0.4.0 | `a_child_that_outlives_the_target_can_write_while_the_fuzzer_reads` in `crates/splicefuzz/tests/coverage/hostile.rs`; `crates/splicefuzz-os/src/shared/tests.rs`, also in Miri. Session: `a_harness_counts_the_same_in_every_mode` in `modes.rs` |
| 11 | The standard error goes to a memory file of fixed size, and the standard output is discarded. In a session the file is emptied before each input, so the limit is for each input, however long the session lives. Only the part with data is read, wherever the target wrote it | v0.1.0; in a session, v0.4.0 | e2e: `a_flood_of_output_is_cut_and_does_not_block_the_target` in `suite/crashes.rs`. `nothing_is_hidden_wherever_it_is_written` and `what_a_target_does_to_the_holes_changes_nothing` in `crates/splicefuzz-os/src/memfd.rs`. cli: `a_program_that_hangs_floods_or_leaves_processes` in `executors_hostile.rs` |
| 12 | A strict parser of AddressSanitizer reports. What the target controls is escaped in the text and in the JSON of `repro`. A campaign prints nothing that the target wrote, and escapes the names of files in the summary, the warnings and the log. `showmap` escapes the paths of the modules and the names of functions and files, which a strict parser reads from the answer of the symbolizer | v0.1.0; the outputs of a campaign, v0.2.0; `showmap`, v0.3.0 | `mutation.rs` and `symbols.rs` in `crates/splicefuzz-triage/tests/suite/`. cli: `hostile.rs`, `fuzz_hostile.rs`, and `a_name_in_the_debug_information_cannot_control_the_terminal` in `showmap.rs` |
| 13 | The symbolizer does not get the `DEBUGINFOD_URLS` of the user. The one of `showmap` gets no variable at all, also none of `--env` | v0.1.0; `showmap`, v0.3.0 | cli: `network.rs`, and `the_symbolizer_gets_none_of_the_variables_of_the_user` in `showmap.rs` |
| 14 | The input of `repro` is a regular file with a maximum size, and is not opened through a link. The same holds for the input of `showmap`, for each seed of a campaign, with a maximum for all of them together and for their number, and for each file of an output directory that `lineage` reads | v0.1.0 (`repro`); v0.2.0 (seeds and output directory); v0.3.0 (`showmap`) | cli: `refusals.rs`. `seeds.rs`, `rebuild.rs` and `links.rs` in `crates/splicefuzz-store/tests/suite/` |
| 15 | The whole row: a new or empty directory, names that are never overwritten, modes 0600 and 0700, and no link followed | v0.2.0 | `create.rs`, `findings.rs` and `links.rs` in `crates/splicefuzz-store/tests/suite/`. e2e: `store_kill/main.rs` |
| 16 | `unsafe` in one crate, with a ledger. What reads hostile data is fuzzed: the parser of reports, the one of the answers of the symbolizer, and the decoders of lineage records, of the shared memory and of the messages, the last one together with the rules of their order. The engine is not confined | v0.1.0; lineage records, v0.2.0; the shared memory and the symbolizer, v0.3.0; the messages, v0.4.0 | `cargo xtask layers` and `cargo xtask unsafe-ledger --check`; `fuzz/fuzz_targets/` |
| 17 | The CI fails if a compiled program is committed. Nothing looks for reproducers yet | v0.4.0 | `cargo xtask binaries` |
| 18 | The admission of dependencies and the signed releases | v0.1.0 | The CI and the release workflow, described in [`supply-chain.md`](supply-chain.md) |

**The input.** It is a sealed file in a new process. In a session, a harness reads it from memory that only the fuzzer can write (`nobody_else_can_write_an_input` in `crates/splicefuzz-os/src/shared/tests.rs`). A program with its own `main` reads it from a file that the target can change and the fuzzer never reads (`a_target_cannot_stop_the_next_input` in `crates/splicefuzz-os/src/memfd.rs`). What is saved always comes from the copy of the fuzzer.

`splicefuzz/parameters`, in the output directory, has the values that the user gave with `--env`. They can be secrets, and nothing removes them: whoever shares the directory shares them.

### What a session opens

It came with v0.4.0. `--executor forkexec` closes all of it except the last point, for the price of [a new process for each input](performance.md).

* **The verdict comes from the target.** In a new process, the kernel tells the fuzzer how it ended. In a session the forkserver does, and it is a process of the target. A target that took it over can invent a crash or hide one. An invented one is not believed: a campaign runs each crash and each timeout again in a new process, and only what happens there too is a crash or a hang (`the_clean_process_has_the_last_word` in `crates/splicefuzz-exec/src/confirm/tests.rs`). **A crash that is hidden stays hidden**: an input that is said to have completed is not run again. This gap stays open.
* **Inputs are not independent.** A child inherits what an earlier one did to a shared file, or to the forkserver, and a persistent child keeps its whole memory. A crash can have its cause in an earlier input. A campaign saves such a crash apart, with the last 8 inputs of that process (`a_crash_that_a_new_process_does_not_have_is_kept_apart_with_what_came_before` in `executors.rs` of cli). A cause that is older is not saved.
* **What a persistent child leaves running lives on for a while.** A process that left its parent is ended with the child or after at most 100 inputs, and one that did not is ended with the child, which runs 1000 inputs by default. Until then it can write in the counts, in the standard error and in the status pipe of the inputs that come after.
* **A thread of the harness that goes on after it returned can put its counts in a later input.** The coverage of that input is then false. The fuzzer cannot tell.
* **What a persistent child does at its exit is not seen.** It ends with `_exit`, so destructors and `atexit` handlers do not run, and a bug in them is not found. The other two executors run them for each input.
* **If the fuzzer is killed with SIGKILL, a descendant in a session of its own can survive**, as with a new process for each input. The forkserver and its children do not, unless the target turned that off. The PID namespace of v0.8.0 is what closes this.

### What coverage opens

It came with v0.3.0, and has no more control than what is said here:

* **The symbolizer of `showmap` is not confined.** `llvm-symbolizer` runs with the permissions of the user and reads the debug information of the target, with a parser that was not written for hostile input. It opens the file whose path the target wrote in its table of modules. The path has to be absolute and lead to a regular file, and it is still a file that the target chose. The process has an empty environment, 60 seconds for all the modules together and an answer of at most 64 MiB, and what it leaves running is ended (`testing/e2e/tests/suite/symbolizer.rs`). `--no-symbolize` does not start it. `fuzz` never does.
* **A greeting runs code of the target before any input.** To say how many edges it has, `fuzz` starts the target once and `showmap` twice. It ends before its `main`, but the constructors of its libraries run. To see whether the target can stay alive, `fuzz` starts it once more, unless it is told to use `forkexec`, and then all of its constructors can run. Each start has a deadline and the cleaning of an execution, and no more confinement than one.
* **`splicefuzz cc` trusts the compiler and its arguments.** The compiler is a program of the user, with the environment of the user and no deadline. The wrapper does not look inside response files (`@file`) or configuration files of clang, so an option in them can change what is compiled without its knowledge. If it is killed, its private directory `splicefuzz-cc-*` stays in the temporary directory. It has the source of the runtime and its object, and only the user can read it.
* **Through the shared memory, a target can lie about its own coverage, and only about that.** It writes the counts, the number of edges and the table of addresses. [What is not promised](#what-is-not-promised) says what follows from it.

The confinement arrives late in this list. Versions before v0.8.0 rely on process groups, deadlines and limits. Until then, targets should only be fuzzed in a disposable virtual machine or container, without network access and without credentials.

## What each host offers

The layers depend on the kernel and on where the fuzzer runs. On the development machine, unprivileged user, network, PID and mount namespaces are available, and so is Landlock with ABI 11. The default seccomp profile of Docker allows Landlock since version 20.10.18 and does not allow unprivileged namespaces. In the development container `splicefuzz doctor` confirms both. CI runs it on the hosted runner and in the containers, and keeps the answers in the artifact `doctor` of each run.

`splicefuzz doctor` lists the layers that a host offers. It does not use them yet. The report of a campaign will record the ones that were active. With `--sandbox require` the fuzzer will refuse to run if one is missing.

## What is not promised

* **The confinement is defense in depth and not a proven boundary.** An error in the kernel crosses it.
* **A target can use all the processor time it is given.** The limits bound memory, disk, processes and the time of each execution.
* **A target can lie about its coverage.** It writes the map, so it can hide edges or invent them. The campaign then wastes time and keeps inputs that are worth nothing, and `showmap` lists what is not true. The verdicts do not depend on it.
* **A target that stays alive can lie about its verdict.** It can hide a crash from `fuzz`, and cannot make it believe one that a new process does not repeat ([above](#what-a-session-opens)).
* **Severity is a heuristic.** The class of a crash orders the work of triage. It does not prove that the crash can be exploited, or that it cannot.
* **With `--sandbox off` no row about confinement applies.** The command line will say so when it starts.
* **Without the PID namespace, a fast fork bomb can outrun the fuzzer.** Without a cgroup, resident memory is supervised and not enforced by the kernel.

These are out of scope: side channels and hardware attacks, a malicious build of the target, a hostile local user with the same account, and attacks that need root.

## What counts as a vulnerability

A target, or any other hostile input, that breaks a row of the table in a released version whose controls for that row are in place:

* writing outside the working directory, or reading what it was denied;
* reaching the network or a local service;
* leaving processes alive, except in the ways that are listed above as gaps;
* crashing, hanging or corrupting the fuzzer;
* injecting control sequences into the terminal, or structure into a report;
* escaping from the confinement in any other way.

How to report one is described in [`SECURITY.md`](../SECURITY.md). The scope of 1.0 is in [ADR 0001](adr/0001-scope-of-1-0.md).
