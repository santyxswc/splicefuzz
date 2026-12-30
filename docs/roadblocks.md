# Roadblocks

A roadblock is a place in a program that random changes of an input do not get through. Each one here is a small program with one obstacle and a bug behind it, in [`targets/`](../targets/README.md). A campaign has solved it when it finds the bug.

This table says what each configuration solves with a budget of executions. **The first five columns are splicefuzz, over 50 campaigns of each kind, with the seeds 1 to 50** for the random decisions. All the other options have their defaults, except for `--max-len 48`. **The last five are AFL++ 5.05c and the libFuzzer of clang 23, over 10 campaigns of each kind, with the seeds 1 to 10.** What they show is [below](#next-to-afl-and-libfuzzer).

| Roadblock | `--blind` | Coverage | Coverage, `--no-splice` | Coverage and a dictionary | Coverage and comparisons | AFL++ | AFL++ with CmpLog | AFL++ with CmpLog at `-l 3AT` | libFuzzer | libFuzzer with a value profile |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `magic-bytes`: a word of four bytes, compared one byte at a time | 0 of 50 | **50 of 50** | 50 of 50 | has none | **50 of 50** | **10 of 10** | **10 of 10** | **10 of 10** | **10 of 10** | **10 of 10** |
| `whole-word`: a word of eight bytes, compared all at once | 0 of 50 | 0 of 50 | not tried | **50 of 50** | **50 of 50** | 0 of 10 | **10 of 10** | **10 of 10** | **10 of 10** | **10 of 10** |
| `two-halves`: two marks of eight bytes, each compared all at once, and each in another seed | 0 of 50 | **50 of 50** | 0 of 50 | has none | **50 of 50** | **10 of 10** | **10 of 10** | **10 of 10** | **10 of 10** | 0 of 10 |
| `magic-32`: a number of 32 bits, compared all at once | 0 of 50 | 0 of 50 | not tried | has none | **50 of 50** | 0 of 10 | **10 of 10** | **10 of 10** | **10 of 10** | **10 of 10** |
| `magic-64`: a number of 64 bits, most significant byte first | 0 of 50 | 0 of 50 | not tried | has none | **50 of 50** | 0 of 10 | **10 of 10** | **10 of 10** | **10 of 10** | **10 of 10** |
| `long-block`: 20 bytes, compared by `memcmp` | 0 of 50 | 0 of 50 | not tried | has none | **50 of 50** | 0 of 10 | **10 of 10** | **10 of 10** | **10 of 10** | **10 of 10** |
| `string`: a word of twelve letters, compared by `strcmp` | 0 of 50 | 0 of 50 | not tried | has none | **50 of 50** | 0 of 10 | **10 of 10** | **10 of 10** | **6 of 10** | **9 of 10** |
| `many-cases`: a `switch` with forty numbers of 32 bits, and one leads to the bug | 0 of 50 | 0 of 50 | not tried | has none | **50 of 50** | 0 of 10 | 0 of 10 | 0 of 10 | **1 of 10** | **2 of 10** |
| `checksum`: a checksum of the rest of the input | 0 of 50 | 0 of 50 | not tried | has none | **50 of 50** | 0 of 10 | 0 of 10 | **10 of 10** | 0 of 10 | 0 of 10 |
| `decimal`: a number that the input has in decimal | 0 of 50 | 0 of 50 | not tried | has none | **0 of 50** | 0 of 10 | 0 of 10 | **10 of 10** | 0 of 10 | 0 of 10 |
| `checksum-word`: a word of four bytes, in what a checksum protects | 0 of 50 | 0 of 50 | not tried | has none | **0 of 50** | 0 of 10 | 0 of 10 | 0 of 10 | 0 of 10 | 0 of 10 |

"Coverage and comparisons" is a target that was built with [`splicefuzz cc --cmp`](cli.md#what-a-target-compares) and a campaign with `--cmp --auto-dictionary`. They are off by default. **The last two rows are not solved by any configuration of splicefuzz**, and [below](#what-comparisons-do-not-buy) is why, and what to do. AFL++ solves one of them, `decimal`.

The fuzzers have no dictionary in these columns. With the one of `whole-word`, all five get through it in 10 of 10.

These are the executions until the first crash, and the budget of the campaigns that did not find it. The rows of AFL++ and libFuzzer are the last ones, and only the ones where a campaign got through. **[They do not count executions in the same way](#how-each-one-counts).** Ten campaigns are too few for the column "45 of 50".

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
| `magic-bytes`, coverage and comparisons | 750 000 | 803 | 803 | 803 | 803 with each one |
| `whole-word`, coverage and comparisons | 100 000 | 7 | 7 | 7 | 7 with each one |
| `two-halves`, coverage and comparisons | 100 000 | 14 | 14 | 14 | 14 with each one |
| `magic-32`, coverage and comparisons | 20 000 | 7 | 7 | 7 | 7 with each one |
| `magic-64`, coverage and comparisons | 20 000 | 8 | 8 | 8 | 8 with each one |
| `long-block`, coverage and comparisons | 20 000 | 7 | 7 | 7 | 7 with each one |
| `string`, coverage and comparisons | 20 000 | 366 | 1 100 | 2 754 | 942, 63, 497, 1 081, 60, 724, 327, 159, 835, 423 |
| `many-cases`, coverage and comparisons | 20 000 | 235 | 235 | 235 | 235 with each one |
| `checksum`, coverage and comparisons | 20 000 | 9 | 9 | 9 | 9 with each one |
| `decimal`, coverage and comparisons | 50 000 | none | none | none | none |
| `checksum-word`, coverage and comparisons | 50 000 | none | none | none | none |
| The six from `magic-32` to `checksum`, coverage | 20 000 | none | none | none | none |
| `decimal` and `checksum-word`, coverage | 50 000 | none | none | none | none |
| All these eight, `--blind` | 10 000 | none | none | none | none |
| `magic-bytes`, AFL++ | 750 000 | 11 572 | — | 63 445 | 12 943, 1 966, 12 274, 1 627, 5 607, 18 423, 25 654, 10 869, 3 890, 63 445 |
| `magic-bytes`, AFL++ with CmpLog | 750 000 | 8 542 | — | 41 808 | 2 467, 18 829, 2 923, 9 163, 7 922, 15 294, 12 550, 41 808, 2 064, 2 770 |
| `magic-bytes`, AFL++ with CmpLog at `-l 3AT` | 750 000 | 9 965 | — | 37 713 | 15 836, 9 248, 5 592, 2 670, 12 043, 11 188, 5 394, 9 409, 37 713, 10 521 |
| `magic-bytes`, libFuzzer | 750 000 | 46 902 | — | 159 175 | 4 281, 96 769, 98 605, 17 980, 32 026, 159 175, 7 640, 48 824, 62 934, 44 979 |
| `magic-bytes`, libFuzzer with a value profile | 750 000 | 29 931 | — | 55 739 | 32 835, 28 663, 31 199, 35 231, 23 431, 20 087, 7 078, 55 739, 17 305, 33 372 |
| `whole-word`, AFL++ with CmpLog | 100 000 | 88 | — | 251 | 75, 251, 173, 27, 136, 61, 101, 31, 44, 138 |
| `whole-word`, AFL++ with CmpLog at `-l 3AT` | 100 000 | 44 | — | 44 | 44, 44, 28, 44, 44, 44, 44, 28, 44, 44 |
| `whole-word`, libFuzzer | 100 000 | 3 150 | — | 15 361 | 1 346, 15 361, 578, 4 345, 1 629, 3 256, 418, 5 824, 3 045, 13 285 |
| `whole-word`, libFuzzer with a value profile | 100 000 | 1 490 | — | 9 260 | 1 799, 3 064, 541, 9 260, 1 181, 22, 590, 2 002, 787, 1 981 |
| `whole-word` and its dictionary, AFL++ | 100 000 | 415 | — | 3 350 | 3 350, 490, 367, 359, 76, 293, 652, 221, 463, 959 |
| `whole-word` and its dictionary, AFL++ with CmpLog | 100 000 | 516 | — | 1 355 | 1 355, 382, 1 153, 598, 248, 518, 330, 514, 106, 938 |
| `whole-word` and its dictionary, AFL++ with CmpLog at `-l 3AT` | 100 000 | 36 | — | 44 | 44, 28, 44, 44, 28, 44, 28, 44, 28, 28 |
| `whole-word` and its dictionary, libFuzzer | 100 000 | 674 | — | 1 523 | 366, 1 523, 761, 587, 1 204, 44, 389, 1 319, 492, 844 |
| `whole-word` and its dictionary, libFuzzer with a value profile | 100 000 | 352 | — | 820 | 632, 355, 348, 34, 500, 112, 316, 819, 820, 249 |
| `two-halves`, AFL++ | 100 000 | 20 122 | — | 72 989 | 8 481, 5 605, 72 989, 3 416, 31 762, 53 451, 63 190, 5 849, 56 835, 3 208 |
| `two-halves`, AFL++ with CmpLog | 100 000 | 88 | — | 98 | 77, 85, 88, 89, 92, 89, 98, 87, 84, 76 |
| `two-halves`, AFL++ with CmpLog at `-l 3AT` | 100 000 | 184 | — | 230 | 161, 217, 172, 173, 194, 221, 230, 171, 216, 160 |
| `two-halves`, libFuzzer | 100 000 | 15 740 | — | 69 992 | 15 077, 10 881, 42 948, 12 003, 55 346, 2 332, 16 403, 60 058, 2 022, 69 992 |
| `magic-32`, AFL++ with CmpLog | 20 000 | 8 | — | 8 | 8, 8, 8, 8, 8, 8, 8, 8, 8, 8 |
| `magic-32`, AFL++ with CmpLog at `-l 3AT` | 20 000 | 28 | — | 36 | 20, 20, 36, 36, 20, 36, 36, 20, 36, 20 |
| `magic-32`, libFuzzer | 20 000 | 757 | — | 1 754 | 1 575, 872, 642, 1 754, 485, 346, 1 568, 1 040, 65, 383 |
| `magic-32`, libFuzzer with a value profile | 20 000 | 1 008 | — | 3 174 | 3 174, 3 082, 878, 809, 1 138, 1 380, 2 074, 587, 766, 127 |
| `magic-64`, AFL++ with CmpLog | 20 000 | 90 | — | 191 | 155, 101, 155, 73, 55, 61, 144, 67, 79, 191 |
| `magic-64`, AFL++ with CmpLog at `-l 3AT` | 20 000 | 45 | — | 45 | 45, 29, 29, 45, 45, 45, 45, 45, 45, 45 |
| `magic-64`, libFuzzer | 20 000 | 4 889 | — | 10 907 | 6 905, 5 993, 4 441, 2 059, 10 907, 5 337, 4 112, 2 490, 969, 5 710 |
| `magic-64`, libFuzzer with a value profile | 20 000 | 1 564 | — | 7 282 | 1 334, 768, 1 118, 335, 1 060, 2 030, 1 793, 4 705, 4 074, 7 282 |
| `long-block`, AFL++ with CmpLog | 20 000 | 75 | — | 457 | 154, 29, 130, 79, 71, 247, 457, 61, 32, 57 |
| `long-block`, AFL++ with CmpLog at `-l 3AT` | 20 000 | 74 | — | 176 | 74, 26, 170, 74, 128, 176, 26, 176, 26, 26 |
| `long-block`, libFuzzer | 20 000 | 1 005 | — | 2 335 | 366, 1 059, 1 533, 951, 98, 1 799, 2 335, 791, 478, 1 827 |
| `long-block`, libFuzzer with a value profile | 20 000 | 1 773 | — | 6 040 | 241, 6 040, 480, 966, 1 733, 1 813, 2 416, 230, 3 060, 5 509 |
| `string`, AFL++ with CmpLog | 20 000 | 121 | — | 415 | 294, 415, 178, 30, 92, 64, 104, 282, 46, 138 |
| `string`, AFL++ with CmpLog at `-l 3AT` | 20 000 | 206 | — | 348 | 196, 327, 123, 215, 348, 187, 336, 101, 254, 134 |
| `string`, libFuzzer | 20 000 | 19 024 | — | none | 19 540, 707, 4 228, none, none, 2 443, none, 15 232, 18 509, none |
| `string`, libFuzzer with a value profile | 20 000 | 11 840 | — | none | 13 045, 10 764, 16 540, 8 928, 14 308, 8 606, 12 589, 7 093, 11 091, none |
| `many-cases`, libFuzzer | 20 000 | none | — | none | none, none, none, none, none, none, none, none, 8 082, none |
| `many-cases`, libFuzzer with a value profile | 20 000 | none | — | none | none, 2 374, none, none, none, none, none, none, none, 4 065 |
| `decimal`, AFL++ with CmpLog at `-l 3AT` | 50 000 | 10 | — | 12 | 7, 12, 7, 7, 12, 12, 7, 12, 12, 7 |
| `checksum`, AFL++ with CmpLog at `-l 3AT` | 20 000 | 144 | — | 202 | 144, 143, 191, 143, 140, 141, 191, 138, 202, 187 |

A row with "none" says that no campaign got through in that budget, and not that none ever would. The compiler is clang 23. The rest of this paragraph is about splicefuzz. The [executor](cli.md#how-an-input-is-run) is the default one: the forkserver with coverage, and a new process for each input with `--blind`. It takes no part in the result. These numbers do not depend on the machine, because a campaign with a budget in executions [can be repeated](reproducibility.md). This prints them again, with the execution of each seed, and takes about two hours:

```sh
./dev.sh cargo nextest run --cargo-profile release --locked --package splicefuzz-cli \
    --run-ignored only --success-output final -E 'test(/^roadblock_seeds::/)'
```

**The gates** are about splicefuzz only. CI runs the first ten seeds of each cell with a number, in the job "Roadblocks", except for `magic-bytes` with `--no-splice`, and `magic-bytes` and `two-halves` with comparisons. It also runs `whole-word` with only one of the two uses of the comparisons, and with none. A configuration that solves a roadblock has to do it in all of the ten, and one that does not in none. Also the two that are not solved have a gate, so that this table is changed when that changes. [`roadblocks.rs`](../crates/splicefuzz-cli/tests/suite/roadblocks.rs) reads the budgets from [`manifest.toml`](../targets/manifest.toml). It also fails if one of the campaigns that find the bug needs more than a quarter of its budget, or more than the whole budget of a blind one. A blind campaign has a smaller budget because it always spends all of it, with a new process for each input. In the gates it also has `--sandbox off`, because a start in the sandbox takes about twice as long and [changes none of these numbers](performance.md#what-a-start-costs-and-what-was-saved). All the gates took 21 minutes on twelve of the 16 threads of a Ryzen 7 5700G, and the other checks of the project ran for part of that time.

## Next to AFL++ and libFuzzer

**AFL++ solves `decimal`, and splicefuzz does not.** With `-l 3AT`, its CmpLog tries transformations: it takes a text without digits for the number 0, and writes the right number in its place, in decimal. Half of the campaigns need less than 10 executions. This is not on by default. With CmpLog as it is, and with the `-l 2AT` that its documentation advises for one of several instances, it gets through in none of ten. In this version the letters have an effect only at level 3.

**AFL++ is also sooner in some that both solve**, although [the counts are not the same](#how-each-one-counts). With CmpLog, half of its campaigns need 121 executions for `string`, and splicefuzz 366. It takes the word together with the zero that ends it, so putting it at the start is enough. On `magic-bytes`, half need less than 11 572 without comparisons, and 28 960 with splicefuzz. It adds up to 35 to a byte, and no letter of the word is further than that from the `A` of the seed. The numbers of both go so far apart that ten campaigns do not settle this one. splicefuzz with comparisons needs 803.

**`checksum-word` is solved by none of them, as the program is.** But the compiler of AFL++ always defines `FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION`, and this program has no checksum then. Whoever builds it with `afl-clang-fast` and nothing else gets through with CmpLog, in 12 executions with every seed. That is what is [advised below](#what-comparisons-do-not-buy) for splicefuzz, where it has to be asked for. What is found does not crash the program with its checksum. In the table AFL++ has the program with the checksum, like the others.

**What splicefuzz solves and the others do not, in these budgets:**

- **`many-cases`.** AFL++ with CmpLog gets through in none of ten. Its compiler splits the `switch` into comparisons of one byte before it adds the calls that log them. The program has 157 of those calls, and none has a whole number, so there is nothing to write. Five times the budget does not change it, nor does splitting the `switch` in the program that is fuzzed too. libFuzzer is told only the two cases next to the value of the input, and has to come near the right one first. **Ten times the budget is enough for it**: 10 of 10 then, and 9 of 10 with a value profile.
- **`checksum`.** The log of CmpLog has the right sum. But AFL++ trims an entry before it looks at its comparisons, here to a few bytes, and the sum belongs in the bytes 20 to 23. **Without trimming it gets through in 10 of 10**, and half of the campaigns need less than 25 executions. Level 3 does not trim, and gets through too. splicefuzz does not trim by default. libFuzzer has the same trouble, because it puts a shorter input that does the same in the place of an entry. With a million executions it gets through in 5 of 10, and in 10 of 10 with a value profile.
- **`string`, always.** libFuzzer gets through in 6 of 10, and half of the campaigns need nearly all of the budget. The word that it is told is only as long as the shorter of the two strings, so it has to make the first one longer before. With ten times the budget it is 10 of 10.
- **`two-halves`** is solved by all, except by libFuzzer with a value profile. That one keeps more than 200 inputs that are closer to a mark, and the two seeds that have one are seldom joined among them. This is what the size of its corpus suggests, and was not tried by itself. With ten times the budget it is 5 of 10.

**The budgets are the ones of splicefuzz**, and that decides some of these cells. They were chosen before this comparison, from what splicefuzz needs with comparisons. libFuzzer runs in one process and makes 100 000 executions in about half a second here. The 200 000 that `many-cases` takes are cheap for it. So a 0 in its columns says that it needs more executions than that, and nothing about time. `decimal` stays hard for it: with a million executions it is 0 of 10, and 3 of 10 with a value profile. `checksum-word` was not tried with more.

**AFL++ without CmpLog gets through the same as splicefuzz without comparisons.** Both see only edges. splicefuzz is sooner in `two-halves`, with 1 322 executions for half of the campaigns and not 20 122. It has a stage that joins two entries. The one of AFL++ is off by default, and its random changes copy a part of another entry, seldom to the right place. With the dictionary of `whole-word` it is 90 and 415.

### How each one counts

An execution is what each fuzzer calls one. **No number was corrected.**

| Fuzzer | What is in the number | What is not |
| --- | --- | --- |
| splicefuzz | Every run of the program: the seeds, five to see whether an entry is stable, and the one that asks what it compares | |
| AFL++ | `execs` in the name of the crash. Every run of the program that is fuzzed: the seeds, the calibration, trimming, and the search for the bytes that may change | The runs of the second program, which CmpLog has for the comparisons: two for each entry that it looks at. Here the queue has at most eight |
| libFuzzer | `number_of_executed_units`: every call of the function, with the empty input first and the seeds | |

- **The small numbers are the ones that this changes.** 7 and 8 executions for `magic-32` are the same result. So are 9 with splicefuzz and 25 with AFL++ for `checksum`.
- afl-fuzz looks at its limit from time to time, and went up to 0.5 % beyond it. A crash after the budget would count as none, and there was none.
- **An execution of libFuzzer is another thing.** It is a call in the same process and not a process. The roadblocks are programs with a `main`, so it gets them through [`harness.c`](../bench/roadblocks/harness.c), which calls that `main` with a file in memory as its standard input. It also resets the variable of `two-halves` that a new process would have empty.
- splicefuzz and libFuzzer do the same again with the same seed. afl-fuzz does not have to, because it also decides by how long an execution took. A seed is not the same thing in two fuzzers, and the columns cannot be compared seed by seed.

### What was expected

The expectations, the budgets, the versions and the command lines are in [`protocol.toml`](../bench/roadblocks/protocol.toml), and the expectations were written before the first campaign. Of 60 cells, 48 came out as expected. These did not:

| Roadblock and configuration | Expected | Came out |
| --- | --- | --- |
| `many-cases`, AFL++ with CmpLog, and at `-l 3AT` | 10 of 10 | 0 of 10, both |
| `many-cases`, libFuzzer | 3 to 9 of 10 | 1 of 10 |
| `many-cases`, libFuzzer with a value profile | 7 to 10 of 10 | 2 of 10 |
| `two-halves`, libFuzzer with a value profile | 7 to 10 of 10 | 0 of 10 |
| `checksum`, libFuzzer with a value profile | 1 to 5 of 10 | 0 of 10 |
| `string`, libFuzzer | 0 to 2 of 10 | 6 of 10 |
| `whole-word`, AFL++ with CmpLog | half in 100 to 2 000 | 88 |
| `magic-32`, AFL++ with CmpLog | half in 20 to 200 | 8 |
| `magic-64`, AFL++ with CmpLog | half in 100 to 2 000 | 90 |
| `long-block`, AFL++ with CmpLog | half in 100 to 2 000 | 75 |
| `decimal`, AFL++ with CmpLog at `-l 3AT` | half in 20 to 500 | 10 |

**The campaigns were started three times.** The first two starts ended early, after 33 and 56 campaigns with the seed 1, and were thrown away. In the first one, the handler of the sanitizer in libFuzzer crashed while it printed the crash of `long-block`, and no count was left. In the second one, the macro of the compiler of AFL++ had turned a checksum off. The protocol says what was changed. No expectation was, also where those campaigns had shown it to be wrong.

Every crash was tried again on the program without a fuzzer, and is the bug there too. The 600 campaigns took seven minutes on three CPUs of a Ryzen 7 5700G, with a load average between 1.5 and 8.4. That changes the times, and hardly the executions.

```sh
./dev.sh bench bench/roadblocks/roadblocks.py run --cpus 5,6,7 --output bench/roadblocks/results/DATE.json
./dev.sh bench bench/roadblocks/roadblocks.py table bench/roadblocks/results/DATE.json
./dev.sh bench bench/roadblocks/looks.py --cpus 5,6,7 --output bench/roadblocks/results/DATE-looks.json
```

The last one is where the numbers with another budget, without trimming, at `-l 2AT` and without the checksum come from. Those campaigns were chosen after the others were seen, to explain them. They have the seeds 301 to 310, and are not in the tables. [`results/`](../bench/roadblocks/results) has the numbers of all of them.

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

[`whole-word.dict`](../targets/roadblocks/whole-word.dict) has the word among seven others, which are of no use. The random changes put a word of the dictionary over the input or into it, and one of eight words at the first of a few places is soon tried. **That says nothing about finding the word**: somebody has to know it. The next section is about a program that says it.

## What comparisons buy

The columns "Coverage" and "Coverage and comparisons" are of the same source. For the second one, it was compiled with [`splicefuzz cc --cmp`](cli.md#what-a-target-compares), so that the program says what it compares, and `fuzz` has `--cmp --auto-dictionary`. It [writes one side of a comparison where it finds the other one](architecture.md#input-to-state), and learns the words of the program. Nobody has to know anything.

- **`whole-word`, `magic-32`, `magic-64` and `long-block`** compare what the input has with something that the program has, all at once. The seed is run five times to see whether it is stable, and once more to see what it compares. The next input, or one of the few after it, has the right value. Nothing is drawn at random up to there, so all the seeds need the same number. In `magic-64` the file has the number in the other byte order than the processor.
- **`string`** needs the words. The input of the seed has 8 bytes and the word has 12, and what is written over an entry never makes it longer. So the word goes into the dictionary of the campaign, and the random changes put it at the start of an input and end it there. That depends on chance, and the seeds differ. From a seed of 24 bytes the word would fit.
- **`many-cases`** has forty numbers in a `switch`, of which one leads to the bug. The target tells all of them. Each one that is tried is a new edge, is kept and is run five times, so the bug takes some hundred executions and not a few.
- **`checksum`** compares the last four of 24 bytes with the checksum of the others. The program computes the right one and compares it with what the input has. So it says what to write and where, and this obstacle that looks hard falls at once. It is only so easy because nothing else has to change.
- **`magic-bytes` and `two-halves`** did not need it. They have coverage and splicing for that, and still get through sooner: `magic-bytes` in the same 803 executions with every seed, and `two-halves` in 14.

**With only one of the two parts** a campaign gets through `whole-word` too. With `--auto-dictionary` alone, the word is one of a few in a dictionary, and the random changes have to put it in its place. With `--cmp` alone, it is written there at once. With neither, the program is as closed as if it had been built without `cc --cmp`. The [ablation](ablation.md#comparisons) has these rows for every roadblock and for four libraries.

`long-block` has 20 bytes and not more, because the log has at most [32 bytes of each operand](adr/0013-comparison-log.md#the-bounds). A longer constant is cut, and then the part that is known is written, which is not enough. Without `--cmp`, clang turns this `memcmp` into comparisons of wide registers. With it, the call stays a call.

## What comparisons do not buy

Two of the programs are here because nothing in this version of splicefuzz gets through them. All the campaigns spend their whole budget and find nothing, with comparisons, without them and blind.

**`decimal`: a value that is changed before it is compared.** The input has the ten digits of a number, and the program compares the number. The log has `3141592653` as four bytes, and those are nowhere in the input. REDQUEEN has *transformations* for this: it guesses how the value is written, and tries. AFL++ has them, and [gets through in about ten executions](#next-to-afl-and-libfuzzer) when they are turned on. splicefuzz does not have them. A number in hexadecimal, a sum of two fields and a length plus one are the same obstacle.

*What to do:* start from a seed that has such a value, or give it in a dictionary, as the file has it:

```sh
./dev.sh target/release/splicefuzz cc -- -O2 -o target/decimal targets/roadblocks/decimal.c
./dev.sh sh -c 'echo "\"3141592653\"" > target/decimal.dict'
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/decimal-campaign -x target/decimal.dict \
    --seed 1 --max-len 48 --budget 1000x --deterministic --quiet -- target/decimal
```

The crash comes at the execution 122. The directory `target/seeds` is the one of the [README](../README.md#try-it).

**`checksum-word`: a change that needs another checksum.** The word `SEAL` has to be in the 20 bytes that the checksum is about, and the checksum is looked at first. An input with the word and the old checksum is refused like any other, with nothing new, and is forgotten. An input with a right checksum and the wrong word is found, as in `checksum`, and there the two obstacles still have to be passed in one step. Comparisons tell what each one needs, and not both at once.

*What to do:* turn the check off in the build that is fuzzed. A checksum protects against accidents and not against an attacker, who computes it. The [documentation of libFuzzer](https://llvm.org/docs/LibFuzzer.html#fuzzer-friendly-build-mode) has a macro for this, which many projects know. `splicefuzz cc` does not define it, so it has to be given. `checksum-word.c` looks at it too, and then a campaign gets through:

```sh
./dev.sh target/release/splicefuzz cc --cmp -- -O2 -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
    -o target/unchecked targets/roadblocks/checksum-word.c
./dev.sh target/release/splicefuzz fuzz -i target/seeds -o target/unchecked-campaign --seed 1 \
    --max-len 48 --budget 1000x --deterministic --quiet --cmp --auto-dictionary -- target/unchecked
```

Here it comes at the execution 7. What is found that way has to be tried on the real program, with its checksum repaired. A signature is the same case.

`checksum-word` is not solved by the other fuzzers either, and `decimal` only by one, with an option that is not its default. They are here so that the table does not only have what works.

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

- **These are eleven programs that were made for this.** Each one has one obstacle, with the shape that one technique needs, or with one that splicefuzz cannot pass. The ones about comparisons compare the bytes of the input as they are, at a fixed place and right at the start. How often real programs have them is another question.
- The word and the seed file of `magic-bytes` were chosen among about a hundred combinations, so that the test was short with the seeds 1 to 10 and version 0.3.0. With the versions after it they are seeds like any others.
- The targets read few bytes and have no loop before the bug, so they do not show what `--trim` is for: executions that take less time.
- Executions are what is compared here, and not time. On `magic-bytes`, coverage costs about 8 % of the executions per second with a new process for each input: 1870 with it and 2030 without. Those are the medians of seven campaigns of each kind of 0.3.0, one at a time and in turns, on one processor of a Ryzen 7 5700G in the development container. With the forkserver, which needs coverage, there are 5100, so a campaign with coverage is faster than a blind one.
