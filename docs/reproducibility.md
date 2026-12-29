# Repeating a campaign

**The same seed gives the same campaign.** Two runs of [`splicefuzz fuzz`](cli.md#splicefuzz-fuzz) with the same seed, the same files to start from, the same parameters, the same target and the same number of executions save the same inputs, with the same names, byte by byte. This document says what is compared, what it depends on, where it ends and how it is built. It describes version 0.6.0.

It holds with `--blind`, and with coverage if the campaign has `--deterministic` or `--schedule uniform`. By default a campaign with coverage gives [more turns to quick entries](#the-time-of-an-entry), and does not repeat. It holds with each [executor](#with-each-executor), if it is the same one. It does not hold if an execution reaches its deadline, or if the target depends on something other than its input. [Where it ends](#where-it-ends) has the details.

## What is equal

The **reproducible part** of the output directory: `queue/`, `crashes/`, `hangs/`, `not-reproduced/`, `splicefuzz/lineage/`, `splicefuzz/format`, `splicefuzz/seeds`, `splicefuzz/parameters` and, if the target gave words, `splicefuzz/auto-dictionary`. The files have the same names and the same bytes. What each one contains is specified in [`output-directory.md`](output-directory.md#the-part-that-repeats).

Three things are left out because they change in each run: `events.jsonl`, `splicefuzz/checkpoint` and `splicefuzz/diagnostics/`. [The last section](#what-does-not-repeat) says why.

## Check it by hand

The target is [`magic-bytes.c`](../targets/roadblocks/magic-bytes.c), the one of the [README](../README.md#try-it), compiled with the instrumentation. The only seed is `AAAAAAAA`. Everything runs in the development container and only needs Docker:

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh cargo build --release --package splicefuzz-cli
./dev.sh target/release/splicefuzz cc -- -O2 -o target/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh sh -c 'mkdir -p target/letters && printf AAAAAAAA > target/letters/a'
./dev.sh target/release/splicefuzz fuzz -i target/letters -o target/first --seed 7 --max-len 48 --budget 20000x --deterministic -- target/magic-bytes
./dev.sh target/release/splicefuzz fuzz -i target/letters -o target/second --seed 7 --max-len 48 --budget 20000x --deterministic -- target/magic-bytes
./dev.sh diff -r -x events.jsonl -x diagnostics -x checkpoint target/first target/second && echo equal
```

`diff` finds nothing to say, so the last command prints one word:

```text
equal
```

`target/first` and `target/second` must not exist before. A campaign that finds something ends with the exit code 1, and both of these do.

To compare with a directory that is on another machine, compute one checksum of all the saved inputs and their lineage:

```sh
./dev.sh sh -c 'for campaign in first second; do (cd target/$campaign && find queue crashes hangs splicefuzz/lineage -type f | LC_ALL=C sort | xargs sha256sum | sha256sum); done'
```

```text
556824fe1c41509c472b4fb9e359090f78d1bdad2016e6570a061009b552d9bf  -
556824fe1c41509c472b4fb9e359090f78d1bdad2016e6570a061009b552d9bf  -
```

The checksum covers the names too. With another build of clang the edges can have other numbers, and then the checksum can be another one, the same in both directories. `splicefuzz/parameters` is not in it because it has the version of splicefuzz and the path of the target.

Two tests do the same comparison in every change: `the_same_seed_leaves_the_same_tree_with_coverage`, in [`guided.rs`](../crates/splicefuzz-cli/tests/suite/guided.rs), and `the_same_seed_leaves_the_same_tree`, in [`fuzz.rs`](../crates/splicefuzz-cli/tests/suite/fuzz.rs), for blind campaigns on two targets. Both also check that another seed leaves other files. A third one, `every_executor_gives_the_same_campaign` in [`executors.rs`](../crates/splicefuzz-cli/tests/suite/executors.rs), does it with each executor, and compares them.

## What it depends on

- **The seed**, `--seed`. If none is given, the system gives one. It is in the first line on the standard error, in the log, in the summary and in `splicefuzz/parameters`.
- **The seed files**, with their names. The bytes of the names decide the order, and the order decides the number of each seed in the queue. Renaming a file can change the campaign. Their dates and permissions do not count, as long as they can be read.
- **The words of the dictionaries**, and not their files. Their order, their names, and a word that is there twice change nothing. `splicefuzz/parameters` has each word, as a line of a dictionary after `token`. So nobody has to keep the file. This makes one that gives the same campaign:

  ```sh
  sed -n 's/^token //p' out/splicefuzz/parameters > words.dict
  ```

  The test `a_campaign_repeats_with_the_words_of_its_own_parameters` does it.
- **The parameters** in `splicefuzz/parameters`: the longest input, the limits of the mutator, how many findings are saved, whether there is coverage and the most edges that the target may have, the table of the buckets, how many times an entry is calibrated, the schedule, what an entry costs, whether it is trimmed, how long the blocks of the random changes are, whether entries are joined, how many inputs a walk may make, whether what the target compares is used, the budget, the executor and how many inputs one process runs, the deadlines, the target as it was written, its arguments and its variables. **That file has the values given with `--env`.** Look at it before you share the directory.
- **A budget in executions.** A budget in time ends at a different execution in each run. What was done up to there still repeats, if the time of an entry does not count either: the line `repeat` of the summary gives the number of executions, and with it as the budget the campaign saves the same inputs. Only the line `budget-executions` of the parameters differs. The same is true of a campaign that was stopped with Ctrl-C.
- **The target.** What it does has to be a function of its input. A program that was compiled again with another compiler or another C library is another target.
- **With coverage, how it was compiled.** The compiler, its version, its options and the sanitizers decide which edges there are and which number each one has. So the same source gives another campaign when it is built in another way, also if the program does the same. A library that it loads counts too, if it is instrumented. To repeat a campaign on another machine, take the compiled program and not only the source.

`--deterministic` refuses a budget in time and makes the progress depend on the number of executions, so that the log has the same events too. An entry then costs what its trace says and not the time that it takes, so with coverage it makes other inputs than a campaign without it. It also keeps the deadline at 1 s if there is no `--timeout`. Without `--deterministic` the deadline comes from how long the seeds took, so another run has another one. That changes nothing in the inputs as long as no execution reaches it.

### A campaign that is cut and goes on

**A campaign with `--deterministic` that is cut at any moment and resumed, any number of times, leaves the same files as one that was never cut.** What is equal is the reproducible part, as above. How to do it is in [`cli.md`](cli.md#going-on-with-a-campaign), and how it works in [ADR 0018](adr/0018-checkpoint-as-a-memento.md). This is a campaign that is killed after a second and a half, and the same one without that:

```sh
./dev.sh sh -c 'timeout -s KILL 1.5 target/release/splicefuzz fuzz -i target/letters -o target/cut --seed 7 --max-len 48 --budget 20000x --deterministic --checkpoint-every 1000 -- target/magic-bytes'
./dev.sh target/release/splicefuzz fuzz --resume -o target/cut -- target/magic-bytes
./dev.sh diff -r -x events.jsonl -x diagnostics -x checkpoint target/first target/cut && echo equal
```

The tests are the ones of the chaos suite ([`main.rs`](../crates/splicefuzz-cli/tests/chaos/main.rs)). `a_hundred_cuts_change_nothing` kills campaigns a hundred times over the three executors, at moments that a fixed seed chooses, and compares every file with the ones of a campaign that ran in one go. `a_campaign_goes_on_from_every_place_as_if_it_had_not_been_cut`, in [`resuming.rs`](../testing/synthetic/tests/suite/resuming.rs), does it in the engine, and compares the events too.

It holds under the conditions of this whole document, and these can break it in particular:

- **A harness that keeps something from one input to the next**, with `persistent`. The process of the target is a new one after a resume, and has forgotten it. The borders between processes move too. The same is true of `forkserver` if the target reads the clock or random numbers before its `main`.
- **An execution that reaches its deadline**, as in any campaign.
- **Another limit or another sandbox than before.** They can change on a resume, and the target can then end in another way. splicefuzz warns if they did.
- **The earlier inputs of a crash that was not reproduced**, the files `before:`. They are what the same process had run, and after a resume that is less. Such a crash is a sign of the first point.
- **A library that the target loads.** Only the program itself is compared with the one of the start.

Without `--deterministic` a campaign goes on too, from the same state. It does not repeat, cut or not, if the time of an entry decides something.

With a budget that is a time, the time before the checkpoint counts, and the time while nothing ran does not.

### The time of an entry

With the schedules `explore` and `fast`, a campaign without `--deterministic` measures how long each entry takes, prefers the quick ones, and gives them more inputs. Two runs measure different times, so they make different inputs. The line `repeat` says so, and `cost` in the parameters is `time`. **To be able to repeat a campaign, start it with `--deterministic`.** `--cost work` alone is enough too: an entry then costs what its trace says, and the budget can still be a time. In 0.4.0 that was not necessary. The time stays the default because [the ablation](ablation.md#the-cost-of-an-entry) found it better on two libraries of four. An input that was saved can be [rebuilt](#rebuild-one-input) in any case.

## Where it ends

**The first execution that reaches its deadline.** Whether an execution reaches its deadline depends on how busy the machine is. splicefuzz says so instead of hiding it: the log has an event `reproducibility_lost` with the number of the execution, and the summary changes its line `repeat`. This is from a blind campaign on a target that sleeps when the input is not `hello`:

```text
seed       1
ended      the budget is spent
ran        30 executions in 35.1 s (0 per second)
findings   8 findings saved, 21 more not saved
  timeout: 8 saved, 0 repeated, 21 over the limit
executor   forkexec, with a deadline of 200 ms, and 29 inputs run again in a new process
repeat     not exactly: execution 2 reached its deadline, and what follows it may differ
```

What was saved before that execution repeats. What came after it may or may not. That is also so if the input was only slow. An execution that almost timed out leaves no sign: in another run it can go over the deadline. If a target is slow, give it a longer `--timeout`.

**What the target finds in [the sandbox](cli.md#sandbox).** A target that needs no hidden file, no network and no other process, and that writes only in its temporary directories, does the same in it and without it, and the campaign is the same, except for the lines about the sandbox in `splicefuzz/parameters` (`a_campaign_finds_the_same_in_namespaces` in `crates/splicefuzz-cli/tests/suite/namespaces.rs`, and `a_campaign_finds_the_same_with_landlock_alone` in `landlock.rs` next to it). Any other target can do something else on a machine that does not allow it. `--sandbox require` or `--sandbox off` make sure that two machines do the same.

**A target that is not a function of its input.** splicefuzz cannot detect one that looks at the time, at its addresses, at its process number or at files that change. With `--blind`, the inputs it is given are still the same in each run, because nothing that the target does decides what is made next, except for a seed that crashes, which is not mutated. Which of the inputs are findings can differ. With coverage, which is the default, more depends on the target: see [below](#with-coverage).

### With coverage

What the target reaches decides which inputs are kept, and so what is made next. **If the trace of an input is always the same, the campaign repeats**: the same entries, findings and events, in the same order. The test [`two_equal_campaigns_tell_the_same_story`](../testing/synthetic/tests/suite/coverage.rs) compares two whole campaigns of the engine, and `the_same_seed_leaves_the_same_tree_with_coverage` two output directories of the command, on compiled targets.

If some positions of the trace change between runs of one input, the campaign can differ from there on. Calibration looks for them: each entry is run 5 times when it enters, and the positions that were not the same are not judged any more. That makes the campaign depend less on them. It does not make it repeat, because a position counts until it is found out. The sign is the stability in the summary and in the log. With 100.0 % no such position was seen, and with less the campaign may not repeat.

The number of calibration runs is fixed and does not depend on the time that an execution takes. The runs count for the budget, so the number of executions in the line `repeat` has them. The same is true of the runs that [trim](architecture.md#trimming) an entry.

With `--deterministic`, all the schedules repeat, with every combination of the other switches: `--no-favored`, `--trim`, `--no-splice`, `--walk`, `--block-sizes`, `-x`, `--cmp` and `--auto-dictionary`. The test `every_combination_of_switches_repeats_and_rebuilds` runs 192 of them twice in the engine, each of the last two switches in half of them, with a clock that goes at another speed the second time. `every_switch_reaches_a_real_target_and_repeats` does it with seven of them on a compiled target.

### With what the target compares

With [`--cmp` or `--auto-dictionary`](cli.md#what-the-target-compares), and a target that was built for it, its comparisons decide which inputs are made and which words are kept. **If the comparisons of an input are always the same, the campaign repeats.** The execution that records them has a number like the others and counts for the budget, so `repeat` needs nothing special. Without the two options, or with a target that was built without `cc --cmp`, the campaign makes the same inputs as one that never heard of comparisons. The tests:

- `a_campaign_with_comparisons_is_the_same_through_every_executor`, in [`input_to_state.rs`](../crates/splicefuzz-cli/tests/suite/input_to_state.rs), compares the directories of the three executors, and of two runs of the same one, with `--deterministic`, `--cost work` and `--schedule uniform`.
- `a_campaign_that_does_not_use_the_comparisons_is_the_one_of_a_target_without_them`, in [`comparisons.rs`](../crates/splicefuzz-cli/tests/suite/comparisons.rs), compares builds of one harness with `--cmp` and without.

What can make the comparisons of an input change:

- **Addresses.** A program can compare a pointer as a number, and Linux puts programs in another place each time. A number that looks like an address [is not written](architecture.md#input-to-state). One that only a part of an address went into, such as an offset or a hash of it, can be.
- **More than one thread**, because the log has the comparisons in the order in which they came, and what has no room is dropped.
- **State between inputs**, with `persistent`. A harness that sets something up at its first input compares more in that one. On libxml2, a process that runs many inputs records fewer comparisons for the same one than a new process does.

### With each executor

[`--executor`](cli.md#how-an-input-is-run) says how an input is run. `auto` chooses by what the target is, and the choice is in the line `repeat` and in the parameters. A target that is a function of its input gives the same campaign with all three: the same files, except for the lines `executor` and `iterations` of the parameters. The tests check it on a target of the [roadblocks](roadblocks.md) and on a harness. What each one adds to the things that a campaign can depend on:

| Executor | What an input can depend on |
| --- | --- |
| `forkexec` | The input, and what the target reads from outside |
| `forkserver` | Also what the target did before its `main`, once for all the inputs. If it read the clock or random numbers there, every input of that forkserver has the same values. A shared file that a child changes is changed for the next ones |
| `persistent` | Also everything that the inputs before it, in the same process, left in the memory of the target: variables, the heap, open files |

**State that a harness keeps** does not make a campaign impossible to repeat by itself. The same inputs come in the same order, and each process takes the same number of them, so the state is the same too. A test does it with a harness that crashes at every tenth input of a process. But anything that ends a process at another moment moves the borders between processes, and then the results differ: a deadline that is reached, or a forkserver that somebody kills. A harness without state does not notice, and a test kills the forkserver of one during a campaign and compares the files.

**To find out whether a harness has state**, run the same campaign with `--iterations 1`, where each input has a process of its own, and compare:

```sh
splicefuzz fuzz -i seeds -o many --seed 3 --budget 10000x --deterministic -- ./harness
splicefuzz fuzz -i seeds -o one --seed 3 --budget 10000x --deterministic --iterations 1 -- ./harness
diff -r -x events.jsonl -x diagnostics -x checkpoint many one
```

Without state, only the line `iterations` differs. A stability below 100 % and files in `not-reproduced/` are other signs of it.

### With another version

This is what is promised:

| What | Across versions |
| --- | --- |
| The values of the random generator for a seed | They do not change. The test `pinned_values` in [`rng.rs`](../crates/splicefuzz-core/tests/suite/rng.rs) holds them |
| What an operation in a lineage record means | It does not change. A later version can add operations |
| Which inputs a seed gives | Not promised before 1.0, unless the changelog says so. The mutator can change, and so can the scheduler and what is kept with coverage. 0.5.0 has another default schedule and other blocks than 0.4.0; with `--schedule uniform --no-trim --block-sizes even`, and without `-x` and `--walk`, it saves the same inputs. 0.6.0 makes the same inputs as 0.5.0 for a target that was built without `--cmp`. Two tests hold a known result, so that a change is never an accident |
| The layout of the output directory | Not promised before 1.0. If it changes, so does the number in `splicefuzz/format` |

To repeat a campaign, use the version that is in its `splicefuzz/parameters`.

## How it is built

**One seed, and one stream for each consumer.** The generator is xoshiro256++. The scheduler, which chooses what is mutated, and the stages, which change it, each have their own stream, derived from the seed. A change that makes one of them draw one more number does not alter what the other gets.

**The engine cannot look at a clock or ask for randomness.** It is a crate without the standard library, so it has no function for either. What it needs comes through ports, which are traits that another crate implements. The CI builds it for a target that has no operating system, which fails if that changes. It does have a port for the clock: it uses it for the times in the events, and for decisions only if the budget or the pace of the progress is a time, the deadline comes from the seeds, or an entry costs the time that it takes.

**Mutations are data.** The mutator does not only change the bytes: it records each operation with all its parameters. Performing a recorded operation needs no random number, and the same function does it in the campaign and when an input is rebuilt.

More about each piece is in [`architecture.md`](architecture.md#how-an-input-is-repeated).

## Rebuild one input

Repeating a campaign takes as long as the campaign. To know how one input was made, that is not needed: each saved input has a record of where it comes from, in `splicefuzz/lineage/`. An example with one step comes from a target with a bug that is closer to its seed, [`planted-overflow.c`](../testing/programs/planted-overflow.c). It copies a line of any length into a block of 16 bytes. It needs no coverage, so this campaign is blind:

```sh
./dev.sh clang -O1 -g -fsanitize=address testing/programs/planted-overflow.c -o target/planted-overflow
./dev.sh sh -c 'mkdir -p target/words && echo hello > target/words/a'
./dev.sh target/release/splicefuzz fuzz --blind -i target/words -o target/overflow --seed 7 --budget 3000x --deterministic -- target/planted-overflow @@
./dev.sh cat target/overflow/splicefuzz/lineage/crashes/000005
```

The campaign saves 8 crashes. The last command shows the record of `crashes/id:000005,sig:06`:

```text
splicefuzz-lineage 1
parent 0
overwrite-run 0 1 68
flip-bit 4 4
insert-run 3 20 6c
add u64le 6 -16
add u64be 13 +18
set u16be 11 128
set u16le 5 4095
set u8 19 3
```

It says that the input was made from entry 0 of the queue by eight operations, in that order. The grammar is in the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs) of `splicefuzz-core`. [`splicefuzz lineage`](cli.md#splicefuzz-lineage) performs them again:

```sh
./dev.sh target/release/splicefuzz lineage target/overflow/crashes/id:000005,sig:06
```

```text
seed       queue/id:000000
input      crashes/id:000005,sig:06, after 8 operations
  overwrite-run 0 1 68
  flip-bit 4 4
  insert-run 3 20 6c
  add u64le 6 -16
  add u64be 13 +18
  set u16be 11 128
  set u16le 5 4095
  set u8 19 3
rebuilt    26 bytes, equal to the stored file
```

It starts from the seed in `queue/`, performs the operations of each step, and compares the result of each step with its stored file. An input that comes from an entry that the campaign added has more steps, one for each entry on the way: the [README](../README.md#try-it) shows one with four. It does not run the target.

**If they differ**, the exit code is 4 and the message names the input that does not agree. This is the same input with one byte added to its file:

```text
splicefuzz: cannot rebuild crashes/id:000005,sig:06: crashes/id:000005,sig:06 is not what its lineage gives
```

The file, its record or something that it comes from was changed or damaged after the campaign, or there is a bug in splicefuzz. The command cannot tell which. If they agree, the directory is consistent, and no more than that: somebody who changes a seed and everything that was made from it is not noticed.

## What does not repeat

- **`splicefuzz/diagnostics/`** has what the target wrote on its standard error. A report of AddressSanitizer has the number of the process and addresses, and both change in each execution.
- **`events.jsonl`** has times. In a campaign with `--deterministic` the rest of it repeats: the same events in the same order. One that was resumed also has the events `resumed`.
- **`splicefuzz/checkpoint`** has times too: how long the campaign took so far, and how long its quickest and slowest runs.
- **The number of executions per second**, and so where a campaign with a budget in time ends.

They are kept apart so that the rest can be compared without a filter that understands it.
