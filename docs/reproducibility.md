# Repeating a campaign

**The same seed gives the same campaign.** Two runs of [`splicefuzz fuzz`](cli.md#splicefuzz-fuzz) with the same seed, the same files to start from, the same parameters, the same target and the same number of executions save the same inputs, with the same names, byte by byte. This document says what is compared, what it depends on, where it ends and how it is built. It describes version 0.2.0 and what was added after it.

It does not hold if an execution times out, or if the target depends on something other than its input. [Where it ends](#where-it-ends) has the details.

## What is equal

The **reproducible part** of the output directory: `queue/`, `crashes/`, `hangs/`, `splicefuzz/lineage/`, `splicefuzz/format`, `splicefuzz/seeds` and `splicefuzz/parameters`. The files have the same names and the same bytes. What each one contains is specified in [`output-directory.md`](output-directory.md#the-part-that-repeats).

Two things are left out because they change in each run: `events.jsonl` and `splicefuzz/diagnostics/`. [The last section](#what-does-not-repeat) says why.

## Check it by hand

The target is [`planted-overflow.c`](../testing/programs/planted-overflow.c), which copies a line of any length into a block of 16 bytes. The only seed is the word `hello`. Everything runs in the development container and only needs Docker:

```sh
./dev.sh images stable
./dev.sh fetch
./dev.sh cargo build --release --package splicefuzz-cli
./dev.sh clang -O1 -g -fsanitize=address testing/programs/planted-overflow.c -o target/planted-overflow
./dev.sh sh -c 'mkdir -p target/seeds && echo hello > target/seeds/a'
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/first --seed 7 --budget 3000x --deterministic -- target/planted-overflow @@
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/second --seed 7 --budget 3000x --deterministic -- target/planted-overflow @@
./dev.sh diff -r -x events.jsonl -x diagnostics target/first target/second && echo equal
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
98194f0c44542c5251129b4f8d3c0dbe04e5c004efcc0ee1202296e63057e3bf  -
98194f0c44542c5251129b4f8d3c0dbe04e5c004efcc0ee1202296e63057e3bf  -
```

The checksum covers the names too. `splicefuzz/parameters` is not in it because it has the version of splicefuzz and the path of the target.

The test `the_same_seed_leaves_the_same_tree`, in [`crates/splicefuzz-cli/tests/suite/fuzz.rs`](../crates/splicefuzz-cli/tests/suite/fuzz.rs), does the same comparison on two targets in every change, and checks that another seed gives other crashes.

## What it depends on

- **The seed**, `--seed`. If none is given, the system gives one. It is in the first line on the standard error, in the log, in the summary and in `splicefuzz/parameters`.
- **The seed files**, with their names. The bytes of the names decide the order, and the order decides the number of each seed in the queue. Renaming a file can change the campaign. Their dates and permissions do not count, as long as they can be read.
- **The parameters** in `splicefuzz/parameters`: the longest input, the limits of the mutator, how many findings are saved, the table of the buckets, how many times an entry is calibrated, the budget, the deadline of an execution, the target as it was written, its arguments and its variables. **That file has the values given with `--env`.** Look at it before you share the directory.
- **A budget in executions.** A budget in time ends at a different execution in each run. What was done up to there still repeats: the line `repeat` of the summary gives the number of executions, and with it as the budget the campaign saves the same inputs. Only the line `budget-executions` of the parameters differs. The same is true of a campaign that was stopped with Ctrl-C.
- **The target.** What it does has to be a function of its input. A program that was compiled again with another compiler or another C library is another target.

`--deterministic` does not change which inputs are made. It refuses a budget in time and makes the progress depend on the number of executions, so that the log has the same events too.

## Where it ends

**The first timeout.** Whether an execution reaches its deadline depends on how busy the machine is. splicefuzz says so instead of hiding it: the log has an event `reproducibility_lost` with the number of the execution, and the summary changes its line `repeat`. This is from a target that sleeps when the input is not `hello`:

```text
seed       1
ended      the budget is spent
ran        30 executions in 7.0 s (4 per second)
findings   8 findings saved, 21 more not saved
  timeout: 8 saved, 0 repeated, 21 over the limit
repeat     not exactly: execution 2 timed out, and what follows it may differ
```

What was saved before that execution repeats. What came after it may or may not. An execution that almost timed out leaves no sign: in another run it can go over the deadline. If a target is slow, give it a longer `--timeout`.

**A target that is not a function of its input.** splicefuzz cannot detect one that looks at the time, at its addresses, at its process number or at files that change. The inputs it is given are still the same in each run, because `splicefuzz fuzz` has no coverage yet, and then nothing that the target does decides what is made next, except for a seed that crashes, which is not mutated. Which of the inputs are findings can differ. With coverage more depends on the target: see [below](#with-coverage).

### With coverage

The engine can use coverage, and the executor of `splicefuzz fuzz` reports none yet. This is what holds for an executor that does, such as the one of the tests.

What the target reaches decides which inputs are kept, and so what is made next. **If the trace of an input is always the same, the campaign repeats**: the same entries, findings and events, in the same order. The test `two_equal_campaigns_tell_the_same_story` compares two whole campaigns.

If some positions of the trace change between runs of one input, the campaign can differ from there on. Calibration looks for them: each entry is run 5 times when it enters, and the positions that were not the same are not judged any more. That makes the campaign depend less on them. It does not make it repeat, because a position counts until it is found out. The sign is the stability in the summary and in the log. With 100.0 % no such position was seen, and with less the campaign may not repeat.

The number of calibration runs is fixed and does not depend on the time that an execution takes. The runs count for the budget, so the number of executions in the line `repeat` has them.

**Another version of splicefuzz.** This is what is promised:

| What | Across versions |
| --- | --- |
| The values of the random generator for a seed | They do not change. The test `pinned_values` in [`rng.rs`](../crates/splicefuzz-core/tests/suite/rng.rs) holds them |
| What an operation in a lineage record means | It does not change. A later version can add operations |
| Which inputs a seed gives | Not promised before 1.0, unless the changelog says so. The mutator can change, and so can what is kept with coverage. Two tests hold a known result, so that a change is never an accident |
| The layout of the output directory | Not promised before 1.0. If it changes, so does the number in `splicefuzz/format` |

To repeat a campaign, use the version that is in its `splicefuzz/parameters`.

## How it is built

**One seed, and one stream for each consumer.** The generator is xoshiro256++. The scheduler, which chooses what is mutated, and the mutator, which changes it, each have their own stream, derived from the seed. A change that makes one of them draw one more number does not alter what the other gets.

**The engine cannot look at a clock or ask for randomness.** It is a crate without the standard library, so it has no function for either. What it needs comes through ports, which are traits that another crate implements. The CI builds it for a target that has no operating system, which fails if that changes. It does have a port for the clock: it uses it for the times in the events, and for decisions only if the budget or the pace of the progress is a time.

**Mutations are data.** The mutator does not only change the bytes: it records each operation with all its parameters. Performing a recorded operation needs no random number, and the same function does it in the campaign and when an input is rebuilt.

More about each piece is in [`architecture.md`](architecture.md#how-an-input-is-repeated).

## Rebuild one input

Repeating a campaign takes as long as the campaign. To know how one input was made, that is not needed: each saved input has a record of where it comes from, in `splicefuzz/lineage/`. This is the one of `crashes/id:000005,sig:06` in the campaign above, `splicefuzz/lineage/crashes/000005`:

```text
splicefuzz-lineage 1
parent 0
set u32le 0 2147483647
set u32le 2 2147483648
delete 3 1
add u32le 1 -16
xor-byte 0 cd
overwrite-copy 1 3 2
insert-run 2 52 6c
xor-byte 53 a5
```

It says that the input was made from entry 0 of the queue by eight operations, in that order. The grammar is in the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs) of `splicefuzz-core`. [`splicefuzz lineage`](cli.md#splicefuzz-lineage) performs them again:

```sh
./dev.sh target/release/splicefuzz lineage target/first/crashes/id:000005,sig:06
```

```text
seed       queue/id:000000
input      crashes/id:000005,sig:06, after 8 operations
  set u32le 0 2147483647
  set u32le 2 2147483648
  delete 3 1
  add u32le 1 -16
  xor-byte 0 cd
  overwrite-copy 1 3 2
  insert-run 2 52 6c
  xor-byte 53 a5
rebuilt    57 bytes, equal to the stored file
```

It starts from the seed in `queue/`, performs the operations of each step, and compares the result of each step with its stored file. An input that comes from an entry that the campaign added has more steps, one for each entry on the way. It does not run the target.

**If they differ**, the exit code is 4 and the message names the input that does not agree. This is the same input with one byte added to its file:

```text
splicefuzz: cannot rebuild crashes/id:000005,sig:06: crashes/id:000005,sig:06 is not what its lineage gives
```

The file, its record or something that it comes from was changed or damaged after the campaign, or there is a bug in splicefuzz. The command cannot tell which. If they agree, the directory is consistent, and no more than that: somebody who changes a seed and everything that was made from it is not noticed.

## What does not repeat

- **`splicefuzz/diagnostics/`** has what the target wrote on its standard error. A report of AddressSanitizer has the number of the process and addresses, and both change in each execution.
- **`events.jsonl`** has times. In a campaign with `--deterministic` the rest of it repeats: the same events in the same order.
- **The number of executions per second**, and so where a campaign with a budget in time ends.

They are kept apart so that the rest can be compared without a filter that understands it.
