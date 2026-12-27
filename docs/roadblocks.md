# Roadblocks

A roadblock is a place in a program that random changes of an input do not get through. Each one here is a small program with one obstacle and a bug behind it, in [`targets/`](../targets/README.md). A campaign has solved it when it finds the bug.

This table says what each configuration of splicefuzz solves, with a budget of executions. It has one row and two configurations now, and is meant to grow with the techniques that are planned.

| Roadblock | Budget of each campaign | `--blind` | Coverage |
| --- | --- | --- | --- |
| `magic-bytes`: a word of four bytes, compared one byte at a time | 750 000 executions with coverage, 200 000 with `--blind` | 0 of 10 | 10 of 10, median 74 344 executions, slowest 181 438 |

Each configuration has ten campaigns, with the seeds 1 to 10 for the random decisions. The compiler is clang 23. The [executor](cli.md#how-an-input-is-run) is the default one: the forkserver with coverage, and a new process for each input with `--blind`. It takes no part in the result: a new process for each input, which was the only way in 0.3.0, gave the same executions. With coverage, the executions until the first crash were 129 939, 13 267, 19 276, 115 283, 66 004, 114 317, 21 069, 82 683, 8 712 and 181 438. In 0.3.0 and 0.4.0 they were 8 340, 25 244, 7 442, 8 329, 2 682, 7 268, 8 981, 10 229, 35 204 and 6 715, and the budget was 150 000. [Below](#what-the-schedules-do) is what the change means and what it does not. These numbers do not depend on the machine, because a campaign with a budget in executions [can be repeated](reproducibility.md).

## Why coverage solves it

The input must start with `BOOM`, and the only seed is `AAAAAAAA`. A blind campaign has to change the four bytes in one input. There are 2³² values for them, and 200 000 attempts.

Each byte is compared in its own branch, so an input with the first byte right reaches an edge that no other reached. With coverage it is kept, and the next byte is searched from there. The obstacle becomes four small ones.

![Positions seen over the executions of one campaign: they go from 2 to 5 in the first 12 181 executions, and the first crash comes at execution 82 683](img/magic-bytes.svg)

The curve ends below the 8 edges because it only has what the inputs that completed reached. The last edges are behind the bug. The picture is of the campaign with the seed 8, and these commands draw it again:

```sh
./dev.sh cargo build --release --locked --package splicefuzz-cli
./dev.sh sh -c 'mkdir -p target/roadblock/seeds && printf AAAAAAAA > target/roadblock/seeds/a'
./dev.sh target/release/splicefuzz cc -- -O2 -static \
    -o target/roadblock/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh target/release/splicefuzz fuzz -i target/roadblock/seeds -o target/roadblock/campaign \
    --seed 8 --max-len 48 --budget 100000x --deterministic -- target/roadblock/magic-bytes
./dev.sh cargo xtask coverage-plot target/roadblock/campaign/events.jsonl docs/img/magic-bytes.svg
```

## What the schedules do

0.5.0 has [another default schedule](architecture.md#which-entry-has-a-turn), `explore`, and [trims](architecture.md#trimming) its entries. **With the ten seeds of the table it needs far more executions than 0.4.0.** The word, the seed file and `--max-len` had been chosen so that those ten seeds were quick, with the schedule of 0.4.0. With another schedule they are ten seeds like any others. So the schedules are compared with seeds that nobody chose.

These are 300 campaigns of each kind, with the seeds 1 to 300, on the synthetic target of the tests, which has the same obstacle. The numbers are executions until the crash:

| Schedule | Trimming | Half need less than | 95 % | 99 % | Slowest |
| --- | --- | --- | --- | --- | --- |
| `uniform` | no: this is 0.4.0 | 20 648 | 132 870 | 234 975 | 284 558 |
| `uniform` | yes | 28 359 | 166 832 | 279 322 | 299 292 |
| `explore` | no | 21 749 | 139 275 | 332 528 | 385 423 |
| `explore` | yes: the default | 19 229 | 167 211 | 247 198 | 338 689 |
| `fast` | no | 93 117 | 251 374 | 299 441 | 448 823 |
| `fast` | yes | 77 247 | 238 820 | 425 676 | 508 429 |

With the seeds 11 to 50 on the compiled program, `explore` has a median of 16 957 executions, and `uniform` without trimming one of 27 147.

- **These 300 campaigns do not show that `explore` is better or worse than `uniform` here.** Its median is a little lower and its slowest campaigns are slower.
- **`fast` needs about four times as many.** The queue has five entries. An entry that was just found gets few inputs until it had many turns, and in the meantime the others get up to 4096 in each one. AFLFast was made for queues with thousands of paths, and this says nothing about those.
- **A short entry is not an advantage here.** The mutator does up to 64 operations on one input. On an entry of 5 bytes most of the longer stacks destroy the part of the word that is right. That is an explanation, and was not measured by itself.

```sh
./dev.sh cargo nextest run --cargo-profile release --locked --package splicefuzz-synthetic \
    --run-ignored only --success-output final
```

## What these numbers do not say

- **Ten seeds are a small sample, and these are quick ones.** The word, the seed file and `--max-len` were chosen among about a hundred combinations, so that the test was short with 0.3.0. The budget is four times what the slowest of the ten needs now. It is no guarantee for another seed.
- The target reads at most 24 bytes and has no loop before the bug, so it does not show what trimming is for: executions that take less time.
- A word that is compared at once, with `memcmp` or as a number of 32 bits, gives no such steps. Coverage alone does not solve it.
- Executions are what is compared here, and not time. On this target, coverage costs about 8 % of the executions per second with a new process for each input: 1870 with it and 2030 without. Those are the medians of seven campaigns of each kind, one at a time and in turns, on one processor of a Ryzen 7 5700G in the development container. With the forkserver, which needs coverage, there are 5100, so a campaign with coverage is faster than a blind one.

The two gates of the table are tests, which CI runs in the job "Roadblocks": [`roadblocks.rs`](../crates/splicefuzz-cli/tests/suite/roadblocks.rs) reads the budgets from [`manifest.toml`](../targets/manifest.toml), and fails if a campaign with coverage needs more than a quarter of its budget, or more than the whole budget of a blind one. A blind campaign has a smaller one because it always spends all of it, with a new process for each input.
