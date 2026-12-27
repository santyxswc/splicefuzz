# Roadblocks

A roadblock is a place in a program that random changes of an input do not get through. Each one here is a small program with one obstacle and a bug behind it, in [`targets/`](../targets/README.md). A campaign has solved it when it finds the bug.

This table says what each configuration of splicefuzz solves with a budget of executions, over **50 campaigns of each kind, with the seeds 1 to 50** for the random decisions. All the other options have their defaults, except for `--max-len 48`.

| Roadblock | `--blind` | Coverage | Coverage, `--no-splice` | Coverage and a dictionary |
| --- | --- | --- | --- | --- |
| `magic-bytes`: a word of four bytes, compared one byte at a time | 0 of 50 | **50 of 50** | 50 of 50 | has none |
| `whole-word`: a word of eight bytes, compared all at once | 0 of 50 | 0 of 50 | not tried | **50 of 50** |
| `two-halves`: two marks of eight bytes, each compared all at once, and each in another seed | 0 of 50 | **50 of 50** | 0 of 50 | has none |

These are the executions until the first crash, and the budget of the campaigns that did not find it:

| Roadblock and configuration | Budget | Half need less than | 45 of 50 | Slowest | The seeds 1 to 10 |
| --- | --- | --- | --- | --- | --- |
| `magic-bytes`, coverage | 750 000 | 28 960 | 84 971 | 207 737 | 86 929, 16 379, 180 923, 31 661, 51 973, 10 879, 18 250, 72 340, 5 286, 40 591 |
| `magic-bytes`, coverage, `--no-splice` | 750 000 | 19 175 | 90 278 | 182 424 | 90 278, 19 988, 2 711, 5 095, 5 964, 9 925, 2 655, 182 424, 39 856, 12 677 |
| `magic-bytes`, `--blind` | 200 000 | none | none | none | none |
| `whole-word`, coverage and a dictionary | 100 000 | 90 | 411 | 652 | 252, 72, 6, 76, 85, 39, 30, 13, 345, 198 |
| `whole-word`, coverage | 100 000 | none | none | none | none |
| `whole-word`, `--blind` | 50 000 | none | none | none | none |
| `two-halves`, coverage | 100 000 | 1 322 | 1 380 | 2 145 | 1 354, 1 349, 1 305, 1 329, 1 295, 1 334, 1 320, 1 296, 1 303, 1 296 |
| `two-halves`, coverage, `--no-splice` | 100 000 | none | none | none | none |
| `two-halves`, `--blind` | 50 000 | none | none | none | none |

A row with "none" says that no campaign got through in that budget, and not that none ever would. The compiler is clang 23. The [executor](cli.md#how-an-input-is-run) is the default one: the forkserver with coverage, and a new process for each input with `--blind`. It takes no part in the result. These numbers do not depend on the machine, because a campaign with a budget in executions [can be repeated](reproducibility.md). This prints them again, with the execution of each seed, and takes about an hour and a half:

```sh
./dev.sh cargo nextest run --cargo-profile release --locked --package splicefuzz-cli \
    --run-ignored only --success-output final -E 'test(/^roadblock_seeds::/)'
```

**The gates.** CI runs the first ten seeds of each cell with a number, in the job "Roadblocks", except for `magic-bytes` with `--no-splice`. A configuration that solves a roadblock has to do it in all of the ten, and one that does not in none. [`roadblocks.rs`](../crates/splicefuzz-cli/tests/suite/roadblocks.rs) reads the budgets from [`manifest.toml`](../targets/manifest.toml). It also fails if one of the campaigns that find the bug needs more than a quarter of its budget, or more than the whole budget of a blind one. A blind campaign has a smaller budget because it always spends all of it, with a new process for each input.

## Magic bytes: what coverage buys

The input must start with `BOOM`, and the only seed is `AAAAAAAA`. A blind campaign has to change the four bytes in one input. There are 2³² values for them, and 200 000 attempts.

Each byte is compared in its own branch, so an input with the first byte right reaches an edge that no other reached. With coverage it is kept, and the next byte is searched from there. The obstacle becomes four small ones.

![Positions seen over the executions of one campaign: they go from 2 to 5 in the first 32 155 executions, and the first crash comes at execution 40 591](img/magic-bytes.svg)

The curve ends below the 8 edges because it only has what the inputs that completed reached. The last edges are behind the bug. The picture is of the campaign with the seed 10, and these commands draw it again:

```sh
./dev.sh cargo build --release --locked --package splicefuzz-cli
./dev.sh sh -c 'mkdir -p target/roadblock/seeds && printf AAAAAAAA > target/roadblock/seeds/a'
./dev.sh target/release/splicefuzz cc -- -O2 -static \
    -o target/roadblock/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh target/release/splicefuzz fuzz -i target/roadblock/seeds -o target/roadblock/campaign \
    --seed 10 --max-len 48 --budget 100000x --deterministic -- target/roadblock/magic-bytes
./dev.sh cargo xtask coverage-plot target/roadblock/campaign/events.jsonl docs/img/magic-bytes.svg
```

## A whole word: what a dictionary buys

The input must start with `SPLICED!`, and the program compares the eight bytes as one number. Seven right bytes reach what none does, so coverage gives no steps, and there are 2⁶⁴ words. With coverage alone a campaign is as lost as without it.

[`whole-word.dict`](../targets/roadblocks/whole-word.dict) has the word among seven others, which are of no use. The random changes put a word of the dictionary over the input or into it, and one of eight words at the first of a few places is soon tried. **That says nothing about finding the word**: somebody has to know it. splicefuzz does not look at what a program compares its input with. It is planned.

## Two halves: what splicing buys

A record of 32 bytes needs a mark at its start and another one at its end. One seed has the first and the other seed has the second. Nothing that changes one entry at a time writes the eight bytes that are missing. The start of one entry joined with the end of the other has both, for any cut between the marks.

The campaigns need 1 300 executions because an entry is joined with others only after a cycle that added nothing. The record has one length, and the program refuses any other. That is on purpose: without it, `--trim` would cut the first seed after its mark, and move the mark of the second one. Then no cut has both in their places. **So the target shows what splicing does where it can work, and not how often that is.** A dictionary with the marks would also solve it.

On `magic-bytes`, splicing makes no difference that these campaigns show.

## What the switches do

These are the same 50 seeds on `magic-bytes`, with other options. All of the 50 campaigns of each kind find the bug:

| Options | Half need less than | 45 of 50 | Slowest |
| --- | --- | --- | --- |
| None: the defaults | 28 960 | 84 971 | 207 737 |
| `--no-splice` | 19 175 | 90 278 | 182 424 |
| `--block-sizes even` | 22 050 | 112 070 | 344 109 |
| `--block-sizes even --no-splice` | 28 802 | 106 305 | 214 702 |
| `--trim` | 38 068 | 154 503 | 326 195 |
| `--walk` | 3 977 | 3 977 | 3 977 |
| `--schedule uniform --no-trim --block-sizes even`: this is 0.4.0 | 21 852 | 108 302 | 234 975 |

- **`--walk` gets through in the same 3 977 executions with every seed.** It tries small sums on each byte in order, and no letter of the word is far from the `A` of the seed. So it draws nothing, and the target is made for it. A walk costs about 440 executions for each byte of an entry, which is much on a longer one. It is off by default, and [on other targets](ablation.md) it is worse than nothing.
- **No other switch makes a difference that 50 campaigns show.** The numbers of one kind go from about 2 000 to more than 200 000, so the medians of two kinds can be far apart by chance. With more campaigns, below, some of the differences are clearer. The [ablation](ablation.md) has the switches on six more targets.

## What the schedules do

These are 3000 campaigns of each kind, with the seeds 1 to 3000, on the synthetic target of the tests, which has the obstacle of `magic-bytes`. The numbers are executions until the crash:

| Schedule | Trimming | Blocks | Splicing | Half need less than | 95 % | 99 % | Slowest |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `uniform` | no | `even` | no: this is 0.4.0 | 21 461 | 138 857 | 253 702 | 690 207 |
| `uniform` | no | `small` | no | 21 351 | 130 183 | 224 685 | 523 016 |
| `explore` | no | `even` | no | 19 895 | 131 528 | 240 031 | 587 567 |
| `explore` | no | `even` | yes | 18 113 | 111 907 | 210 552 | 469 044 |
| `explore` | no | `small` | no | 19 079 | 124 813 | 199 077 | 533 045 |
| `explore` | no | `small` | yes: the default | 17 662 | 113 439 | 196 795 | 424 981 |
| `explore` | yes | `even` | no | 21 950 | 149 781 | 252 001 | 467 972 |
| `explore` | yes | `even` | yes | 24 090 | 171 142 | 301 278 | 840 095 |
| `explore` | yes | `small` | no | 22 696 | 145 205 | 265 151 | 452 036 |
| `explore` | yes | `small` | yes | 22 749 | 173 589 | 310 532 | 905 310 |
| `fast` | no | `even` | no | 16 500 | 101 186 | 189 333 | 348 497 |
| `fast` | no | `even` | yes | 15 722 | 68 389 | 133 707 | 422 431 |
| `fast` | no | `small` | no | 17 603 | 101 573 | 188 281 | 327 401 |
| `fast` | no | `small` | yes | 15 809 | 79 211 | 148 564 | 269 263 |
| `fast` | yes | `even` | no | 19 485 | 102 946 | 196 334 | 532 229 |
| `fast` | yes | `even` | yes | 18 819 | 91 874 | 213 230 | 545 441 |
| `fast` | yes | `small` | no | 20 157 | 105 135 | 206 669 | 422 774 |
| `fast` | yes | `small` | yes | 18 977 | 94 070 | 211 998 | 425 582 |

- **The defaults are a little better than 0.4.0 on this obstacle**: about a fifth fewer executions, for half of the campaigns and for the slow ones.
- **Trimming makes it worse.** With `--trim` and everything else at its default, half of the campaigns need 29 % more executions, and the slow ones half as many again. It is off by default, for [what it did on libraries](ablation.md#trimming).
- **Splicing saves a little without trimming**, less than a tenth, and with trimming and `explore` it costs more than it saves.
- **The length of the blocks changes nothing here.** Short ones are the default because they [make the inputs shorter and the executions quicker](architecture.md#what-a-turn-does).
- **`fast` is better than `explore` here**: a tenth fewer executions for half of the campaigns, and 30 % fewer for the slow ones. `explore` stays the default: in the [ablation](ablation.md#the-rule-for-the-defaults), `fast` is better on one target and worse on another.
- The slowest of the 3000 needs 424 981 executions with the defaults, so a budget of 750 000 is enough for all of them here.

### Why `fast` needed four times as many

All of this was measured with trimming. Before the change that is described here, `fast` needed 91 776 executions for half of the campaigns, and `explore` 25 259, with the seeds 1 to 300. The energy of `fast` doubles with each turn that an entry had. In this queue of five entries, one that was just found got 211 inputs in its first turn, and then 23, 29, 42 and 64 in the next cycles, while the old ones came to more than a thousand. Three experiments on the same 300 seeds say where that comes from:

| `fast`, before the change | Half need less than |
| --- | --- |
| As it was | 91 776 |
| No turn has more than 256 inputs | 31 369 |
| No turn has fewer than 256 inputs | 33 388 |
| The published formula alone, with the entries in order | 103 141 |
| The published formula alone, and the entry with the fewest turns first, as published | 14 620 |

So the difference between the entries was the cause, and it was not in the formula. **It was in this implementation**, which had the formula of AFLFast without the order that goes with it. An entry that is behind now [catches up](architecture.md#which-entry-has-a-turn), and half of the same 300 campaigns need less than 20 710. AFLFast was made for queues with thousands of paths, and this says nothing about those.

```sh
./dev.sh cargo nextest run --cargo-profile release --locked --package splicefuzz-synthetic \
    --run-ignored only --success-output final
```

The rows "before the change" and the first two experiments need the code before it.

## What these numbers do not say

- **These are three programs that were made for this.** Each one has one obstacle, with the shape that one technique needs. How often real programs have them is another question.
- The word and the seed file of `magic-bytes` were chosen among about a hundred combinations, so that the test was short with the seeds 1 to 10 and version 0.3.0. With the versions after it they are seeds like any others.
- The targets read few bytes and have no loop before the bug, so they do not show what `--trim` is for: executions that take less time.
- Executions are what is compared here, and not time. On `magic-bytes`, coverage costs about 8 % of the executions per second with a new process for each input: 1870 with it and 2030 without. Those are the medians of seven campaigns of each kind of 0.3.0, one at a time and in turns, on one processor of a Ryzen 7 5700G in the development container. With the forkserver, which needs coverage, there are 5100, so a campaign with coverage is faster than a blind one.
