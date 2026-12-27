# Roadblocks

A roadblock is a place in a program that random changes of an input do not get through. Each one here is a small program with one obstacle and a bug behind it, in [`targets/`](../targets/README.md). A campaign has solved it when it finds the bug.

This table says what each configuration of splicefuzz solves, with a budget of executions that is the same for all. It has one row and two configurations now, and is meant to grow with the techniques that are planned.

| Roadblock | Budget of each campaign | `--blind` | Coverage |
| --- | --- | --- | --- |
| `magic-bytes`: a word of four bytes, compared one byte at a time | 150 000 executions | 0 of 10 | 10 of 10, median 8 335 executions, slowest 35 204 |

Each configuration has ten campaigns, with the seeds 1 to 10 for the random decisions. The compiler is clang 23. The [executor](cli.md#how-an-input-is-run) is the default one: the forkserver with coverage, and a new process for each input with `--blind`. It takes no part in the result: a new process for each input, which was the only way in 0.3.0, gave the same executions. With coverage, the executions until the first crash were 8 340, 25 244, 7 442, 8 329, 2 682, 7 268, 8 981, 10 229, 35 204 and 6 715. These numbers do not depend on the machine, because a campaign with a budget in executions [can be repeated](reproducibility.md).

## Why coverage solves it

The input must start with `BOOM`, and the only seed is `AAAAAAAA`. A blind campaign has to change the four bytes in one input. There are 2³² values for them, and 150 000 attempts.

Each byte is compared in its own branch, so an input with the first byte right reaches an edge that no other reached. With coverage it is kept, and the next byte is searched from there. The obstacle becomes four small ones.

![Positions seen over the executions of one campaign: they go from 2 to 5 in the first 550 executions, and the first crash comes at execution 10 229](img/magic-bytes.svg)

The curve ends below the 8 edges because it only has what the inputs that completed reached. The last edges are behind the bug. The picture is of the campaign with the seed 8, and these commands draw it again:

```sh
./dev.sh cargo build --release --locked --package splicefuzz-cli
./dev.sh sh -c 'mkdir -p target/roadblock/seeds && printf AAAAAAAA > target/roadblock/seeds/a'
./dev.sh target/release/splicefuzz cc -- -O2 -static \
    -o target/roadblock/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh target/release/splicefuzz fuzz -i target/roadblock/seeds -o target/roadblock/campaign \
    --seed 8 --max-len 48 --budget 15000x --deterministic -- target/roadblock/magic-bytes
./dev.sh cargo xtask coverage-plot target/roadblock/campaign/events.jsonl docs/img/magic-bytes.svg
```

## What these numbers do not say

- **Ten seeds are a small sample, and these are quick ones.** The word, the seed file and `--max-len` were chosen among about a hundred combinations, so that the test is short and has a margin of four times. With 300 seeds on the synthetic target of the tests, which has the same obstacle, half of the campaigns needed less than 21 000 executions, 95 % less than 133 000, and 1 % more than 230 000. So some campaigns with another seed do not solve it within this budget.
- The slow campaigns are those in which an entry grew long: a change then rarely falls on the byte that matters. Nothing trims an entry yet. That is why the length of the input is bounded.
- A word that is compared at once, with `memcmp` or as a number of 32 bits, gives no such steps. Coverage alone does not solve it.
- Executions are what is compared here, and not time. On this target, coverage costs about 8 % of the executions per second with a new process for each input: 1870 with it and 2030 without. Those are the medians of seven campaigns of each kind, one at a time and in turns, on one processor of a Ryzen 7 5700G in the development container. With the forkserver, which needs coverage, there are 5100, so a campaign with coverage is faster than a blind one.

The two gates of the table are tests, which CI runs in the job "Roadblocks": [`roadblocks.rs`](../crates/splicefuzz-cli/tests/suite/roadblocks.rs) reads the budget from [`manifest.toml`](../targets/manifest.toml), and fails if a campaign with coverage needs more than a quarter of it.
