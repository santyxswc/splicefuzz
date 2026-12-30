# Performance

How many inputs per second a fuzzer gives to a target. The table has the forkserver and the persistent mode of splicefuzz 0.5.0 next to the ones of AFL++, on two small targets. They were measured in one session, on the machine where splicefuzz is developed. The runs of 0.6.0, with a library and with targets that say what they compare, are [below](#what---cmp-costs-a-campaign).

| How the target runs | `return` | `parse` |
| --- | --- | --- |
| AFL++ 5.03c, forkserver | 5 010 | 4 860 |
| splicefuzz, `forkserver` | 4 450 | 4 310 |
| AFL++ 5.03c, persistent | 141 000 | 136 000 |
| splicefuzz, `persistent` | 85 000 | 73 700 |

Executions per second of whole fuzzers: each one also chooses, changes, judges and stores inputs. Each number is the median of five passes of 50 seconds. `return` is a harness that returns at once, so what is measured is the fuzzer. `parse` reads lines of the form `key=number` and adds them up. Both are in [`bench/speed/`](../bench/speed), without a sanitizer, compiled with `-O2`. For the forkserver they are linked with a `main` that reads the standard input. In the persistent rows, one process runs many inputs, which it reads from shared memory. [The session of 0.4.0](#the-session-of-040) also has libFuzzer, and splicefuzz with a new process for each input.

## The goal

Before splicefuzz was built, it got [two goals of speed](../README.md#how-it-differs-from-other-fuzzers): at least 80 % of the executions per second of AFL++ with the forkserver, and at least 50 % in persistent mode. The second one is low on purpose. AFL++ counts an edge with instructions inside the target, and the runtime of splicefuzz is called at each edge ([ADR 0004](adr/0004-instrumentation-with-stock-clang.md)).

| Mode | Target | Goal | Ratio of the medians | Ratio in each of the five rounds | Slowest of splicefuzz by fastest of AFL++ | Met |
| --- | --- | --- | --- | --- | --- | --- |
| Forkserver | `return` | 80 % | 89 % | 87 %, 90 %, 88 %, 87 %, 93 % | 86 % | yes |
| Forkserver | `parse` | 80 % | 89 % | 89 %, 89 %, 88 %, 88 %, 97 % | 88 % | yes |
| Persistent | `return` | 50 % | 60 % | 60 %, 61 %, 61 %, 61 %, 60 % | 60 % | yes |
| Persistent | `parse` | 50 % | 54 % | 53 %, 54 %, 57 %, 57 %, 52 % | 52 % | yes |

**Both goals are met on both targets, in every round.** On `parse` in persistent mode it is by little. On libxml2, which was measured later, [neither is](#what---cmp-costs-a-campaign). These are two targets that do almost nothing, and [what the numbers do not say](#what-they-do-not-say) is true of the goal too.

This session was made with the final defaults of 0.5.0, in the way that is described [below](#how-it-was-measured), with five passes and on CPU 6. **The machine was quiet**: the load average before the passes was between 2.8 and 4.8, on 16 threads. The passes of one row differ by 9 % at most for AFL++ with the forkserver on `parse` and for splicefuzz in persistent mode on `parse`, by 4 % for the forkservers on `return`, and by less than 2 % for the others. Each pass is in [`2026-12-27-defaults.json`](../bench/speed/results/2026-12-27-defaults.json).

```sh
./dev.sh bench bench/speed/measure.py splicefuzz-forkserver aflpp-forkserver \
    splicefuzz-persistent aflpp-persistent --cpu 6 --passes 5 \
    --output bench/speed/results/2026-12-27-defaults.json
```

## The session of 0.4.0

This is the first session with all the executors, before 0.4.0 was released. The numbers are the medians of three passes:

| How the target runs | `return` | `parse` |
| --- | --- | --- |
| AFL++ 5.03c, forkserver | 4 710 | 4 240 |
| splicefuzz, `forkserver` | 4 320 | 4 180 |
| splicefuzz, `forkexec`: a new process for each input | 1 700 | 1 630 |
| AFL++ 5.03c, persistent | 136 000 | 134 000 |
| splicefuzz, `persistent` | 80 100 | 50 600 |
| libFuzzer of clang 23.1.9, in the same process | 3 670 000 | 1 240 000 |

The goals then:

| Mode | Target | Goal | Ratio of the medians | Ratio in each of the three rounds | Met |
| --- | --- | --- | --- | --- | --- |
| Forkserver | `return` | 80 % | 92 % | 97 %, 92 %, 91 % | yes |
| Forkserver | `parse` | 80 % | 99 % | 100 %, 93 %, 100 % | yes |
| Persistent | `return` | 50 % | 59 % | 61 %, 56 %, 59 % | yes |
| Persistent | `parse` | 50 % | 38 % | 38 %, 37 %, 38 % | **no** |

**With the forkserver the goal is met.** Also the slowest pass of splicefuzz has 85 % and 90 % of the fastest one of AFL++. That splicefuzz is slower on `return` is seen in the three rounds, but the difference is smaller than the spread of the passes of AFL++. On `parse` there is no difference that this measurement can show.

**In persistent mode it is met on one target of two, so it is not met.** The passes of a row differ by 6 % at most, so the distance on `parse` is not chance.

### Why not on `parse`

The inputs of splicefuzz are much longer. In a run of 15 seconds with a copy of the harness that adds up the lengths, splicefuzz gave `parse` 2 900 bytes on average, and AFL++ 59. The mutator of splicefuzz inserts blocks of up to 4096 bytes, and nothing makes an entry of the queue short again. Longer inputs take more time to change, to copy and to read, and `parse` passes an edge for each byte.

With a limit for the length the difference between the two targets goes away. These are three campaigns of 10 seconds for each limit, one after another, with the program and the CPU of the table:

| `--max-len` | `parse`, executions per second |
| --- | --- |
| `1MiB`, the default | 50 700, 52 900 and 49 800 |
| `4KiB` | 60 600, 63 500 and 57 900 |
| `128` | 82 300, 83 300 and 82 000 |
| `32` | 80 600, 82 300 and 83 800 |

**This does not meet the goal.** The goal is about the fuzzers as they come, and `--max-len 128` was tried after the result was known. It says where the time goes. In 0.5.0 it is met: the scheduler prefers short entries, and [the blocks that are inserted are shorter](architecture.md#what-a-turn-does).

The rest of the distance is there on `return` too, and is about 5 µs for each input. [The executor alone](#the-executor-alone) takes more than a whole execution of AFL++ does. An input costs a command and an answer through two [pipes](adr/0012-two-pipes-to-a-forkserver.md), and AFL++ uses a futex ([ADR 0003](adr/0003-aflpp-as-design-reference.md)). That this is the reason was not proved. The call at each edge has little weight here, because `return` has one edge. How much it costs on a target with many edges was not measured.

## The executor alone

This is another measurement, and its numbers are not to be compared with the ones of AFL++ in the tables above. There is no fuzzer: the example `session` of `splicefuzz-exec` gives the same input of one byte to the target again and again, and takes the counts. For a child of a target that stays alive it does not read the standard error. It prints the best of five rounds:

| How the target runs | `return` | `parse` |
| --- | --- | --- |
| A new process for each input | 599 µs, 1 670 per second | 603 µs, 1 660 per second |
| A child for each input | 227 µs, 4 410 per second | 229 µs, 4 360 per second |
| One child for all | 9.1 µs, 109 000 per second | 9.5 µs, 106 000 per second |

With a process for each input, almost all the time of a campaign is the one of the executor. In persistent mode it is about three quarters on `return`, where an execution of the campaign takes 12.5 µs. On `parse` the two cannot be compared, because the inputs of a campaign are much longer than one byte.

```sh
./dev.sh cargo build --release --locked --package splicefuzz-cli
./dev.sh cargo build --release --locked --package splicefuzz-exec --example session
./dev.sh target/release/splicefuzz cc --driver -- -O2 -g -o target/return bench/speed/return.c
./dev.sh taskset -c 6 target/release/examples/session target/return
```

## How it was measured

This is the session of 0.4.0, and the one of 0.5.0 differs in what [the goal](#the-goal) says. On 2026-12-27, with every process of a pass on CPU 6 of a Ryzen 7 5700G, in the container of the bench:

```sh
./dev.sh images stable bench
./dev.sh fetch
./dev.sh cargo build --release --locked --target x86_64-unknown-linux-musl --package splicefuzz-cli
./dev.sh bench bench/speed/measure.py --cpu 6 --output bench/speed/results/2026-12-27-executors.json
```

- splicefuzz is the code of 0.4.0 before its release, built as a static program with musl, which is how a release has it. A build with the C library of Debian was tried in persistent mode too, in turns with this one. On `return` it was 3 to 8 % faster in three pairs of runs, and on `parse` up to 5 %.
- The passes took turns: each case had its first pass before any had its second. So a change in the load of the machine reaches all the rows.
- The governor was `powersave`, and the kernel 7.3.9.
- **The machine was not idle.** The load average of the last minute was between 5.4 and 10.7 before the passes, on 16 threads. Other programs could run on CPU 6 and on CPU 14, which is the other thread of the same core. CPU 6 was chosen because this core was the least busy one just before: 12 % and 10 % in 20 seconds.
- The passes of one row differ by up to 13 % for AFL++ with the forkserver, 7 % for splicefuzz with the forkserver, 6 % for splicefuzz in persistent mode and for libFuzzer, and 3 % for the others. **A difference smaller than that between two rows means nothing.**
- The rate of AFL++ is `execs_per_sec` of its `fuzzer_stats`, and the one of libFuzzer is the average that it prints at the end. The one of splicefuzz is computed from the event `finished` of its [log](output-directory.md#the-log): `executions` divided by `elapsed_us`. All three count the runs of the seed and of the calibration.
- Each fuzzer has its default options, apart from the time, the seed of the random decisions and the ones that turn the screen off. So splicefuzz starts another process after 1000 inputs in persistent mode, and accepts inputs of up to 1 MiB.
- What the fuzzers write goes to memory and not to a disk.

[`bench/speed/results/2026-12-27-executors.json`](../bench/speed/results/2026-12-27-executors.json) has each pass with the load before it. [`2026-12-27.json`](../bench/speed/results/2026-12-27.json) is an earlier session, with AFL++ and libFuzzer only. Its medians are the same within the spread, except that AFL++ with the forkserver had 4 790 on `parse`, 13 % more than here.

Before splicefuzz was designed, the official image of AFL++ (5.04a, with clang 20) gave about 4 800 with the forkserver and 133 000 in persistent mode on a trivial target on this same machine. The version, the compiler and the load are others.

## What the sandbox costs

This is with [the sandbox](cli.md#sandbox) and with `--sandbox off`. "Before" is the code that had every layer, and "now" is the same after [the savings](#what-a-start-costs-and-what-was-saved). The targets do almost nothing: `exit-code` ends at once, `harness-nothing` is an empty harness, both of [`testing/programs`](../testing/programs), and `magic-bytes` is [a roadblock](roadblocks.md). Each cell is the median of five campaigns, in turns with the others, in microseconds for each execution.

Where Landlock is the only layer, in the container of `./dev.sh`:

| | `--sandbox off` | In the sandbox, before | Now | More than without it |
| --- | --- | --- | --- | --- |
| `exit-code`, `--blind`, 1 500 starts | 537 | 1 595 | 1 302 | 0.8 ms for each start |
| the same, with the static program of a release | 491 | 1 292 | 966 | 0.5 ms for each start |
| `harness-nothing`, `forkexec`, 1 500 starts | 566 | 1 641 | 1 340 | 0.8 ms for each start |
| `magic-bytes`, `forkexec`, 1 500 starts | 436 | 1 515 | 1 212 | 0.8 ms for each start |
| `harness-nothing`, `forkserver`, 20 000 inputs | 216 | 238 | 196 | nothing |
| `magic-bytes`, `forkserver`, 20 000 inputs | 155 | 179 | 141 | nothing |
| `harness-nothing`, `persistent`, 700 000 inputs | 11.2 | 11.2 | 10.9 | nothing |

Where every layer works, in the container of `./dev.sh userns`:

| | `--sandbox off` | In the sandbox, before | Now | More than without it |
| --- | --- | --- | --- | --- |
| `exit-code`, `--blind`, 1 500 starts | 531 | 2 885 | 2 979 | 2.4 ms for each start |
| the same, with the static program of a release | 479 | 2 443 | 2 494 | 2.0 ms for each start |
| `harness-nothing`, `forkexec`, 1 500 starts | 562 | 2 926 | 2 878 | 2.3 ms for each start |
| `magic-bytes`, `forkexec`, 1 500 starts | 425 | 2 755 | 2 981 | 2.6 ms for each start |
| `harness-nothing`, `forkserver`, 20 000 inputs | 208 | 225 | 227 | 9 % |
| `magic-bytes`, `forkserver`, 20 000 inputs | 152 | 171 | 171 | 12 % |
| `harness-nothing`, `persistent`, 700 000 inputs | 10.9 | 10.9 | 11.1 | the noise is larger |

- **A new process for each input pays all of it.** With the program of a release, a target that needs 20 ms, such as many with AddressSanitizer, takes 2 % longer where Landlock is the only layer, and 10 % longer with every layer. `exit-code`, which needs 0.5 ms, takes twice and five times as long.
- **A forkserver pays the start once.** With a PID namespace it also pays, for each input, the question about the processes that it left, which goes to the launcher and back.
- **With a forkserver and Landlock alone the sandbox is even faster than `--sandbox off`.** Without a sandbox splicefuzz looks for what an input left in lists that it opens again each time. With one, a single list that stays open answers. That was not changed for `--sandbox off`.
- **With every layer nothing was saved.** The differences between "before" and "now" in that table are noise.
- The crashes and the timeouts of a campaign are run again in a new process, and each of these pays a start.

Where Landlock is the only layer, each entry next to something hidden [gets a rule](cli.md#without-namespaces). The output directory is hidden, so what is next to it counts, unless it is in a temporary directory, which is hidden as a whole. These are 500 starts of `exit-code` with an output directory in the checkout, the median of three campaigns, without the wait for the disk at the end:

| Other entries next to the output directory | `--sandbox off` | Before | Now |
| --- | --- | --- | --- |
| 0 | 0.44 s | 1.45 s | 0.94 s |
| 200 | 0.34 s | 1.88 s | 1.59 s |
| 1 000 | 0.39 s | 3.93 s | 3.72 s |
| 4 000 | 0.35 s | 11.2 s | 11.3 s |

The places are kept from one start to the next up to 256 of them. With more, each start finds them again, as before. **So put the output in a directory with few other things**, if every input is a new process and namespaces are denied.

It was measured on 2026-12-29 on a Ryzen 7 5700G with Linux 7.3.11 (Landlock ABI 11), on four of its 16 threads, with the output of the first two tables on a tmpfs, one seed of two bytes, a fixed `--seed` and, except where the table says so, a release build with the C library of Debian. **The machine was not idle**: the load average was between 4 and 11, because of other programs on the other threads. The five campaigns of a cell differ by less than 5 % in the best rows and by up to 57 % in the worst one, where one campaign was slow. So a few percent mean nothing. An earlier session with a load of up to 14 had the same differences between "before" and "now", within 0.1 ms for a start.

`--sandbox-restart` adds a start of the target every so many inputs. The same campaigns with other values, with every layer but Landlock and the IPC namespace, which came later:

| `--sandbox-restart` | `persistent` | `forkserver` |
| --- | --- | --- |
| `none` | 17.2 s | 16.2 s |
| 50 000 | 17.4 s | |
| 10 000 | 18.2 s | 15.9 s |
| 1 000 | 24.4 s | 16.3 s |

One start again costs about 5 ms. **50 000 is the default because that is less than 1 % of the fastest campaign**, where it happens every half a second. What it buys is empty temporary directories, and no more: the processes of an input are ended before the next one in any case.

That table was measured on 2026-12-28 on the same machine with Linux 7.3.9, with a load average between 5 and 8, before the savings. A start takes less time now where Landlock is the only layer, and as much as then with the namespaces.

## What a start costs, and what was saved

One start of `exit-code` with a new process, where Landlock is the only layer, before the savings. The times were taken inside the processes in campaigns of 1 000 starts, with the program that is linked with the C library of Debian. The whole period was 2.4 ms in the sandbox, and 0.7 ms without it:

| Step | Time |
| --- | --- |
| The request to the auxiliary process, and its answer | 47 µs |
| The temporary directory of the target | 32 µs |
| `fork` and `execve` of the launcher | 456 µs |
| The dynamic loader and the runtime of the launcher, until its first line | 407 µs |
| Reading its order, and checking that it has one thread | 71 µs |
| Its capabilities, and staying with its parent | 32 µs |
| **Listing the directories next to what is hidden, and building the rules** | **470 µs** |
| `execve` of the target until it runs | 297 µs |
| The sweep, and removing the temporary directory | 72 µs |

What was built:

- **The auxiliary process keeps the places for the rules.** It opens them at the first start, and builds the rules of each start from them. Before each start it looks whether a directory that it listed, or a path that was named, has changed, and then finds everything again. The launcher adds what is only of this start: the temporary directory, the program and the descriptors. A start takes 0.3 ms less. **No target can reach more than before**: each one still has rules of its own, and one never gets a place of another. The tests are `what_is_kept_is_what_a_new_search_finds`, `a_change_is_seen_and_what_is_hidden_is_not_allowed_before_that` and `what_cannot_be_kept_is_left_to_the_launcher` in [`landlock.rs`](../crates/splicefuzz-os/src/sandbox/landlock.rs) of `splicefuzz-os`.
- **No sweep is asked for if nothing can be left.** The auxiliary process adopts every process that loses its parent. So if the kernel says that its only child is the target that is alive, there is nothing to sweep. The engine reads that in one file, and saves a message and an answer: about 40 µs for each input of a forkserver. If the file says anything else or cannot be read, it asks.

What was not, because a promise would be weaker:

- **One set of rules for all the starts.** The temporary directory of each input would have to be in it, so an input could read and write in the one of another.
- **One temporary directory for several inputs of `forkexec`.** The target of one input would find what another left. A session has that, and [says so](threat-model.md#what-the-sandbox-leaves-open), but with a new process for each input nothing is shared, and that is why somebody chooses it.
- **One user and network namespace for several starts.** The target of an input could leave a socket for the next one, and the launcher of the next one would enter a namespace that a target was in.
- **One sweep for several inputs.** What an input left would run while the next one does, and could change its verdict.
- **A launcher that is forked and not executed.** It would save about 0.2 ms with the static program and 0.5 ms with the other. But the launcher would have a copy of the memory of its parent, and [ADR 0015](adr/0015-launcher-of-the-target.md) decided against that.

**With every layer, most of the time is the kernel making and removing namespaces.** `unshare` of util-linux, which only makes the same ones and runs `true` in them, takes 1.3 ms more than `true` alone. About 0.5 ms of that is for the network namespace, and about as much for starting `unshare`. None of these can be taken away without taking its layer away.

**The gates of the roadblocks did not get slower because of the sandbox.** The job "Roadblocks" of CI took 41 minutes once, and 24 to 29 before. All its gates, on four threads of the machine above with a release build, took 18.4 minutes with the code of 0.7.0, and 21.4 with the code that had every layer and the checkpoints, on a disk that other programs used. Shorter campaigns of the same kinds, in turns, say how much of that is the code:

| Code | All the gates |
| --- | --- |
| 0.7.0 | 16.2 min |
| With the namespaces | 16.5 min |
| With Landlock for the target | 16.3 min |
| With the engine confined | 17.1 min |
| With the checkpoints | 17.3 min |
| The same, with `--checkpoint-every none` | 16.8 min |
| Now | 15.6 min |

So one minute was ours: the question after each input. It is gone. The rest is not in the code. It has to be the runner, where the same job took between 17 and 38 minutes on `main` before the checkpoints. The blind campaigns of these gates run with `--sandbox off`. They make 3.8 million starts, ten campaigns at a time on four threads, and the sandbox would add 7 to 12 minutes here, and more on a runner, which takes about one and a half times as long or more. So they stay without it. The test `a_roadblock_takes_the_same_executions_in_namespaces` shows that the sandbox changes no execution.

**The wait for the disk.** A campaign waits at its end, and at each checkpoint, until its files are on the disk, with one `syncfs` for the whole file system. That also writes what other programs have there. Waiting for each file alone was tried, on an SSD with ext4:

| Files | `syncfs` | `fsync` for each one | The same two, while another program writes |
| --- | --- | --- | --- |
| 6 | 4.4 ms | 12 ms | 0.8 s and 0.02 s |
| 60 | 7.7 ms | 133 ms | 0.9 s and 7.9 s |
| 600 | 31 ms | 1.4 s | 1.5 s and 70 s |

It is better only for a handful of files on a busy disk, so `syncfs` stays. Ten short campaigns on a disk that another program keeps busy can wait for several seconds each.

## What the confinement of the engine costs

Where Landlock works, splicefuzz [confines itself](cli.md#the-fuzzer-confines-itself), and another process starts the target. This is the same sandbox for the target in both columns, without that and with it, and `--sandbox off` next to them. Each cell is the median of three campaigns, in turns with the others. **These numbers are from before [the savings](#what-a-start-costs-and-what-was-saved)**, which took away what the `forkserver` pays in the first table.

Where Landlock is the only layer, in the container of `./dev.sh`:

| | `--sandbox off` | Target in the sandbox | Engine confined too | |
| --- | --- | --- | --- | --- |
| `harness-nothing`, 1 execution, the whole command | 2.7 ms | 9.2 ms | 10.5 ms | 1.3 ms more |
| `magic-bytes`, the same | 5.5 ms | 12.3 ms | 13.5 ms | 1.2 ms more |
| `harness-nothing`, `forkexec`, 2 000 executions | 1 480 per second | 535 | 532 | 0.01 ms more for each |
| `magic-bytes`, the same | 2 020 per second | 587 | 580 | 0.02 ms more for each |
| `harness-nothing`, `forkserver`, 30 000 executions | 4 180 per second | 4 150 | 3 900 | 6 % fewer |
| `magic-bytes`, the same | 5 990 per second | 5 940 | 5 310 | 11 % fewer |
| `harness-nothing`, `persistent`, 1 000 000 executions | 91 900 per second | 91 200 | 88 700 | 3 % fewer |

Where every layer works, in the container of `./dev.sh userns`:

| | `--sandbox off` | Target in the sandbox | Engine confined too | |
| --- | --- | --- | --- | --- |
| `harness-nothing`, 1 execution, the whole command | 2.5 ms | 17.8 ms | 18.5 ms | 0.7 ms more |
| `magic-bytes`, the same | 5.0 ms | 19.8 ms | 21.2 ms | 1.4 ms more |
| `harness-nothing`, `forkexec`, 2 000 executions | 1 460 per second | 273 | 272 | 0.01 ms more for each |
| `magic-bytes`, the same | 1 990 per second | 285 | 284 | 0.02 ms more for each |
| `harness-nothing`, `forkserver`, 30 000 executions | 4 200 per second | 3 870 | 3 890 | none |
| `magic-bytes`, the same | 5 980 per second | 5 360 | 5 350 | none |
| `harness-nothing`, `persistent`, 1 000 000 executions | 91 700 per second | 87 800 | 88 500 | none |

- **The start of a target pays almost nothing for the exchange of messages.** It is lost in the milliseconds that the sandbox takes.
- **A command takes about 1 ms more to its first execution.** The first row is a campaign with a budget of one execution, from the start of the process to its report, so it also has the end of the campaign.
- **Without a PID namespace the `forkserver` paid 15 to 20 µs for each input.** After each one somebody has to look for the processes that it left. That is the auxiliary process, and asking it cost a message and an answer. Now it is asked only if there can be one. With the PID namespace the question goes to the launcher, as before.
- `magic-bytes` is no harness, so it has no row with `persistent`.

It was measured on 2026-12-28 on the same machine, with a small program that calls the library with and without `SandboxOptions::confine_engine`, because the command always has both. The seed is of two bytes, `--seed` is 1, the build is a release with the C library of Debian, and the output is on a tmpfs. The load average was between 2.4 and 4.5, on 16 threads. The three campaigns of a cell differ by less than 3 % except in the rows with one execution, where they differ by up to 25 %.

## What the checkpoints cost

[A campaign writes down where it is](adr/0018-checkpoint-as-a-memento.md) every 100 000 executions, unless `--checkpoint-every` says something else. These are the same campaigns with that default and with `none`, in the sandbox where Landlock is the only layer. Each cell is a median, in microseconds for each execution:

| | Campaigns of each kind | `none` | Every 100 000 | | Fastest of each |
| --- | --- | --- | --- | --- | --- |
| `harness-nothing`, `persistent`, 1 500 000 executions, on a disk | 5 | 14.90 | 14.95 | 0.3 % more | 13.58, 13.85 |
| the same, on a tmpfs | 5 | 14.38 | 13.43 | 6.6 % less | 13.09, 13.33 |
| `harness-nothing`, `forkserver`, 60 000 executions, on a tmpfs | 3 | 277.3 | 278.5 | 0.4 % more | 277.2, 278.1 |
| `magic-bytes`, `forkserver`, 30 000 executions, on a tmpfs | 9 | 273.8 | 270.9 | 1.0 % less | 248.2, 246.1 |
| `harness-nothing`, `forkexec`, 2 000 executions, on a tmpfs | 3 | 1 982 | 2 035 | 2.6 % more | 1 840, 1 943 |
| `magic-bytes`, `forkexec`, 2 000 executions, on a tmpfs | 3 | 2 281 | 2 179 | 4.5 % less | 2 163, 1 959 |

**No difference in this table is one**: the campaigns of one cell differ by up to 68 %, and in one case by more, because the machine was busy. An earlier session of `magic-bytes` with the `forkserver`, with 60 000 executions and three campaigns, had 8 % more with checkpoints. It made four of them in 16 seconds, which cannot take a second, and the nine campaigns above do not show it.

So the price of one checkpoint was measured directly, with many more of them than anybody needs. `harness-nothing` with `persistent` made 50 000 executions on a disk, three times with a checkpoint every 500 and three times without: 25.5 µs against 12.5 µs for each execution. **One checkpoint takes 6.5 ms on that disk**, and 5 to 8 ms if the fastest or the slowest campaigns are compared. Almost all of it is waiting until the log, the file and the directory are on the disk. On a tmpfs, where there is nothing to wait for, 2 000 checkpoints were lost in the noise.

**100 000 is the default because that is 0.5 % of the fastest campaign**, which needs about 1.3 s for so many executions. A slower target pays less. On a slower disk, or one on which other programs write much, it can be more: then give `--checkpoint-every` a larger number.

The size, and the time in the engine without the disk, with a map of 65 536 positions of which 3 000 are reached by every input. An input has up to 200 bytes:

| Entries in the queue | Size | To make it | To read it, check it and restore it |
| --- | --- | --- | --- |
| 10 | 9 363 bytes | 0.15 ms | 0.2 ms |
| 1 000 | 22 889 bytes | 0.2 ms | 0.3 ms |
| 10 000 | 146 658 bytes | 0.5 ms | 1.8 ms |

Reading includes the hash of the whole queue, which was in memory. A resume also reads these files from the disk and starts the target, and that takes longer than all of this.

It was measured on 2026-12-29 on a Ryzen 7 5700G with a release build with the C library of Debian, every process of a campaign on CPU 6, one seed of two bytes and `--seed 1`, in turns. The disk is an SSD with ext4. The load average was between 8 and 21, on 16 threads. The command of a campaign, and the one of the last table:

```sh
./dev.sh taskset -c 6 target/release/splicefuzz fuzz -i seeds -o out --executor persistent --seed 1 \
    --budget 1500000x --quiet --checkpoint-every none -- target/harness-nothing
./dev.sh cargo nextest run --cargo-profile release --package splicefuzz-synthetic \
    --run-ignored only --success-output final -E 'test(how_large_a_checkpoint_is)'
```

## What `--cmp` costs a campaign

A target that is built with [`splicefuzz cc --cmp`](cli.md#what-a-target-compares) can say what it compares, and `fuzz --cmp --auto-dictionary` [asks once for each entry](architecture.md#input-to-state). Each cell is the median of five passes of 30 seconds, in executions per second of whole campaigns, next to AFL++ as [above](#the-goal). libxml2 is the one of the [bug bench](../bench/cves/README.md), with AddressSanitizer:

| Target | Mode | AFL++ 5.03c | Without `--cmp` | With it, never asked | With it, and both options |
| --- | --- | --- | --- | --- | --- |
| `return` | forkserver | 4 720 | 4 330 | 4 200 | 4 250 |
| `parse` | forkserver | 4 770 | 4 240 | 4 220 | 4 100 |
| libxml2 | forkserver | 356 | 275 | 282 | 277 |
| `return` | persistent | 138 000 | 83 000 | 83 300 | 83 300 |
| `parse` | persistent | 134 000 | 74 200 | 71 100 | 73 800 |
| libxml2 | persistent | 25 800 | 11 700 | 12 000 | 10 900 |

"Never asked" is a campaign without the two options, which is the default: the target could say what it compares.

**`--cmp` costs little.** With the forkserver it is up to 3 % on the small targets, in most of the rounds, and nothing that shows on libxml2. In persistent mode nothing shows on `return` and `parse`. On libxml2 the campaigns that ask had 7 % fewer executions, in four rounds of five, but the passes of that row differ by 56 %, so how much it is was not measured well. The inputs are other ones too: a campaign that asks makes other entries. [The executors alone](#the-comparison-log), with the same inputs for both builds, lost 7 % and 8 % on libxml2.

These are the medians as a part of the one of AFL++, for the goals of 80 % with the forkserver and 50 % in persistent mode. The goals are about a build without `--cmp`:

| Mode | Target | Goal | Without `--cmp` | In each of the five rounds | Met | With it, and both options |
| --- | --- | --- | --- | --- | --- | --- |
| Forkserver | `return` | 80 % | 92 % | 113 %, 87 %, 91 %, 92 %, 96 % | yes | 90 % |
| Forkserver | `parse` | 80 % | 89 % | 85 %, 85 %, 89 %, 89 %, 96 % | yes | 86 % |
| Forkserver | libxml2 | 80 % | 77 % | 73 %, 72 %, 85 %, 83 %, 77 % | **no** | 78 % |
| Persistent | `return` | 50 % | 60 % | 61 %, 60 %, 61 %, 58 %, 60 % | yes | 60 % |
| Persistent | `parse` | 50 % | 55 % | 57 %, 52 %, 55 %, 54 %, 57 % | yes | 55 % |
| Persistent | libxml2 | 50 % | 45 % | 45 %, 46 %, 42 %, 39 %, 42 % | **no** | 42 % |

**On the two small targets the goals are met, and a build with `--cmp` meets them too. On libxml2 neither build does.** This is the first time that a real library was measured for them. It is not `--cmp`, because the build without it is as far away. What it is was not looked for. Each fuzzer runs its own inputs, so on a library the difference is also in what they are: a campaign that gets deeper into the program has slower inputs.

The load average before the passes was between 2.5 and 7.6, with a median of 4.5, on 16 threads, and every process of a pass was on CPU 6. In the first round other programs of this project ran on other CPUs for a few minutes. That is the round in which AFL++ with the forkserver had its slowest pass on `return`. The passes of a row differ by up to 28 % on the small targets and up to 56 % on libxml2. Each one is in [`2026-12-27-campaign-comparisons.json`](../bench/speed/results/2026-12-27-campaign-comparisons.json). In the program that was measured both options were on by default, and the script gives them now, which makes the same campaigns:

```sh
./dev.sh bench bench/cves/bench.py build aflpp libxml2
./dev.sh bench bench/cves/bench.py build splicefuzz libxml2
./dev.sh bench bench/cves/bench.py build splicefuzz-cmp libxml2
./dev.sh bench bench/speed/measure.py \
    aflpp-forkserver splicefuzz-forkserver splicefuzz-forkserver-cmp-unused splicefuzz-forkserver-cmp \
    aflpp-persistent splicefuzz-persistent splicefuzz-persistent-cmp-unused splicefuzz-persistent-cmp \
    --targets return,parse,libxml2 --cpu 6 --passes 5 --seconds 30 \
    --output bench/speed/results/2026-12-27-campaign-comparisons.json
```

## The comparison log

These numbers are of the executors alone, without a campaign, for a target that is built with [`splicefuzz cc --cmp`](cli.md#what-a-target-compares) and for the same one without: each one gives the target the same inputs again and again, for 20 seconds. Each cell is the median of three passes in turns, in executions per second. `return` and `parse` run their seed. libxml2 runs the 841 inputs of the queue of a campaign, with AddressSanitizer.

| Target | Executor | Without `--cmp` | With it, never asked | Asked every time |
| --- | --- | --- | --- | --- |
| `return` | `forkserver` | 3 790 | 3 710 | 3 250 |
| `return` | `persistent` | 87 700 | 88 600 | 19 900 |
| `parse` | `forkserver` | 3 820 | 4 010 | 3 010 |
| `parse` | `persistent` | 89 200 | 88 500 | 19 300 |
| libxml2 | `forkserver` | 232 | 214 | 171 |
| libxml2 | `persistent` | 7 580 | 7 040 | 1 520 |

- **Without `--cmp` nothing changed.** The program that comes out for `return` and for `parse` is byte by byte the one of 0.5.0. Campaigns of both versions, in three turns of 20 seconds, are as fast within what the passes differ: 3 920 and 3 580 with the forkserver on `return`, 77 700 and 74 000 in persistent mode, and on `parse` 3 680 and 3 780, and 64 400 and 66 900, with the number of 0.5.0 first.
- **With it and never asked**, the two small targets are not measurably slower: they compare little. libxml2 lost 7 % and 8 %, which is about as much as its passes differ. The six functions are called there where clang would have compared in place, and each comparison of integers is a call.
- **Asked every time**, an input costs about 40 µs more, also if it compares nothing. That is the log: 384 KiB that the fuzzer clears, copies and reads. For the small targets it is most of the time in persistent mode. In libxml2 an input costs 0.5 ms more or longer, and most of that is in the target, which looks at each of its comparisons to see whether it is there already. So [a campaign](#what---cmp-costs-a-campaign) asks once for each entry of its queue, and not for every input.
- **The machine was busy.** The load average before the passes was between 5.0 and 33.1, on 16 threads, and the passes of a row differ by up to 56 %. The slowest pass of most rows is one with a high load. The median leaves it out.

Each pass, with the load before it, is in [`2026-12-27-comparisons.json`](../bench/speed/results/2026-12-27-comparisons.json):

```sh
./dev.sh bench bench/speed/comparisons.py speed --cpu 6 --output bench/speed/results/2026-12-27-comparisons.json
```

How many comparisons an input makes, and how many the log keeps, is in [ADR 0013](adr/0013-comparison-log.md#the-bounds).

## What the numbers say

- With a forkserver an execution takes about 220 µs, and almost all of it is making a process and ending it. That is the same for both fuzzers, and why they are close. The work of `parse` does not show.
- A new process for each input takes about 600 µs. So the forkserver of splicefuzz gives 2.5 times as many executions, on a dynamic program without a sanitizer. With AddressSanitizer the factor is [similar](architecture.md#the-executors-of-a-campaign), and everything is slower.
- In persistent mode an execution takes 7 µs with AFL++, and 12 to 14 µs with splicefuzz 0.5.0. Most of it is the fuzzer itself: choosing and changing the input, waking the target up and reading the map.
- libFuzzer has no second process to wake up, and gets below 1 µs. The price is that a crash ends the fuzzer too, and that the target can damage its memory.

## What they do not say

- **They are not a comparison of fuzzers.** Executions per second are what an executor costs. How many of them a fuzzer needs to find something is another question, and the [bug bench](../bench/cves/README.md) is about that. splicefuzz has not been compared with the others there yet.
- **They are an upper limit.** The targets do almost nothing. On a real library with AddressSanitizer the target takes most of the time: in the pilot of the bug bench, AFL++ made about 17 000 executions per second on libxml2 in persistent mode, and libFuzzer about 3 000 with longer inputs.
- The fuzzers did not run the same inputs. Each one makes its own, and [their lengths differ](#why-not-on-parse), which matters for `parse`.
- No input crashed. A campaign that finds crashes also runs each one in a new process.
- Nothing was measured with more than one CPU, or on another machine.

## Between 0.4.0 and 0.5.0

This is the persistent mode during the development of 0.5.0, after `fuzz` got [another scheduler](architecture.md#which-entry-has-a-turn) and [trimming](architecture.md#trimming), measured in the same way and on the same CPU as [above](#how-it-was-measured), with AFL++ again in turns:

| | `return` | `parse` |
| --- | --- | --- |
| splicefuzz, `persistent`: median | 69 700 | 68 500 |
| splicefuzz: the three passes | 69 200, 69 700, 75 800 | 70 400, 68 500, 59 300 |
| AFL++ 5.03c, persistent: median | 133 000 | 112 000 |
| AFL++: the three passes | 134 000, 133 000, 120 000 | 126 000, 88 600, 112 000 |
| Ratio of the medians | 52 % | 61 % |
| Ratio in each of the three rounds | 52 %, 52 %, 63 % | 56 %, 77 %, 53 % |

**The goal of 50 % is met on both targets, by little and on a busy machine.** The load average before the passes was between 6.4 and 24.8, and other programs were being compiled. The passes of one row differ by up to 42 %, far more than before, so [the session above](#the-goal) took its place. Each pass is in [`2026-12-27-scheduling.json`](../bench/speed/results/2026-12-27-scheduling.json).

```sh
./dev.sh bench bench/speed/measure.py splicefuzz-persistent aflpp-persistent \
    --cpu 6 --output bench/speed/results/2026-12-27-scheduling.json
```

**What changed it.** These are three campaigns of 8 seconds of each kind, in turns on CPU 6, with the seeds 1 to 3 and builds that are not static. Each cell is the median, in executions per second. The length is the mean of a million inputs of one campaign with the seed 1, on a copy of `parse` that writes it down:

| | `return` | `parse` | Mean length on `parse` |
| --- | --- | --- | --- |
| 0.4.0 | 79 400 | 37 800 | |
| `--schedule uniform --no-trim`, which makes the same inputs | 77 600 | 38 400 | 4 182 bytes |
| `--schedule uniform` | 83 700 | 65 600 | 735 bytes |
| `--no-trim`, which is the default now | 76 700 | 63 100 | 767 bytes |
| The default of that day, with trimming | 80 100 | 68 900 | 646 bytes |
| `--schedule fast` | 76 000 | 67 100 | 649 bytes |

- On `return`, nothing in this table is different from 0.4.0: the runs of one kind differ by up to 30 %. That its ratio is lower than in the first session is within what the load does.
- On `parse`, trimming alone or the scheduler alone gives most of the gain.
- **The inputs are still long, and that is the mutator.** They have about ten times the 59 bytes that AFL++ had [above](#why-not-on-parse). On `return` the queue has one entry of 6 bytes from the start to the end, and the inputs that are made from it have 630 bytes on average. A block that is inserted has up to 4096 bytes. In `afl-fuzz` the limit is 32 bytes at first, then up to 128 or 1500, and rarely 32 768 ([`config.h`](https://github.com/google/AFL/blob/master/config.h)). The limit was not changed here. After this measurement the blocks became shorter: [`architecture.md`](architecture.md#what-a-turn-does) has what that changes. The table above was not measured again.
