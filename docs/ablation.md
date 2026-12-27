# Ablation

What each mechanism of `splicefuzz fuzz` is worth, measured by switching it off. This compares splicefuzz with itself: one thing changes at a time, on seven targets, with ten campaigns for each cell. It is the measurement of 0.5.0, and its defaults follow from it.

## What it says

"Better" and "worse" are about the first ten seeds, with p < 0.05 in at least one of the two measures. Everything that is not named in a row was not separated by ten campaigns.

| Configuration | Better than the base on | Worse than the base on |
| --- | --- | --- |
| `--schedule fast` | `two-halves` | `md4c` |
| `--schedule uniform` | nothing | `two-halves`, `md4c`, `oniguruma` |
| `--no-favored` | nothing | `md4c`, `oniguruma`, `libxml2` |
| `--no-trim` | `two-halves`, `md4c`, `oniguruma`, `libxml2` | nothing |
| `--no-splice` | nothing | `two-halves`, `c-ares` |
| `--walk` | `magic-bytes` | `two-halves`, `c-ares`, `md4c`, `oniguruma`, `libxml2` |
| `--block-sizes even` | nothing | `md4c`, `oniguruma`, `libxml2` |
| `--cost time` | `md4c`, `oniguruma` | nothing |
| `-x`, a dictionary, where there is one | `whole-word`, `libxml2` | nothing |
| All of 0.4.0 | `magic-bytes`, `md4c`, `oniguruma` | `two-halves`, `oniguruma` |

- **The favored entries and the short blocks are worth the most.** Without either of them, all three of the larger libraries are covered less in the same number of executions.
- **Trimming was worth less than nothing**, so [it is off by default now](#trimming).
- **Splicing is worth something where a campaign gets to it.** It waits for a cycle that finds nothing, and on `md4c`, `oniguruma` and `libxml2` the first cycle does not end within these budgets. There `--no-splice` is the same campaign, and its row says nothing about splicing. On `libxml2` the two rows still differ, because [it does not repeat](#what-it-does-not-say).
- **The walks are only good for the target that they fit.** They stay off.
- **An execution of 0.5.0 is not worth more than one of 0.4.0 everywhere.** On `md4c`, 0.4.0 reaches more positions with the same number of them. [Its executions take much longer](#next-to-040).

## The rule for the defaults

It was written before the first campaign:

- The schedule, the favored entries, trimming, splicing and the block sizes keep their default, unless another value is significantly better (p < 0.05) on at least one target and not significantly worse on any.
- `--cost work` becomes the default if it is not significantly worse than `--cost time` on any target, because then every campaign can be repeated.

| Default | Outcome |
| --- | --- |
| `--schedule explore` | Stays. `fast` is better on one target and worse on another |
| Favored entries | Stay. Without them nothing is better, and three targets are worse |
| Trimming | **Changes: it is off.** Without it four targets are better, and none is worse |
| Splicing | Stays. Without it nothing is better, and two targets are worse |
| `--block-sizes small` | Stays. With `even` nothing is better, and three targets are worse |
| `--cost time` | Stays. `work` is significantly worse on two targets |

### Trimming

Trimming spends up to 512 executions on each new entry, and these count. With a budget of 200 000, an entry that is found has to pay for that soon. So the largest three were measured again with [five times the budget and other seeds](#with-a-million-executions). There, `--no-trim` is ahead on the three in both measures, and **none of these differences is significant**. The rule holds with both tables, because nothing is worse in either. But what is certain is only the start of a campaign, and a longer one may turn it around. `--trim` turns it on.

The idea of trimming is to make executions quicker. That was not seen here: the campaigns without it had more executions per second on the three, although their entries are about three times as long.

### The cost of an entry

A campaign without `--deterministic` prefers the entries that take less time, and one with it the entries that pass fewer edges. The base has `--deterministic`, so the row `--cost time` is what the others do. Time is better on `md4c`, in both tables, and on `oniguruma` in the first one. On `oniguruma` with a million executions it is not: it is behind in positions, without significance.

So a campaign that has to be repeated [needs `--deterministic`](reproducibility.md#the-time-of-an-entry), and pays for it on some targets. **The cells with `--cost time` depend on the clock.** They cannot be repeated exactly, and the load of the machine takes part in them.

### Next to 0.4.0

`--schedule uniform --no-trim --block-sizes even` makes the same inputs as 0.4.0. On the three larger libraries its entries are 4 000 to 10 000 bytes long, and the ones of the base 80 to 230. By executions it is mixed: more positions on `md4c`, fewer on `oniguruma`, where it finds a crash much sooner, and no difference on `libxml2`.

By time it is not mixed. The medians are 562 executions per second against 19 942 on `md4c`, 215 against 4 882 on `oniguruma`, and 937 against 6 906 on `libxml2`. On `oniguruma`, those medians make about 76 seconds until the crash for 0.4.0, and 27 for the base. No campaign was made with a budget in time, so this is a division and not a measurement.

## How it was measured

- **The base** is what `--deterministic` did before this table: the schedule `explore`, favored entries, trimming, splicing, small blocks, no walks and no dictionary. Each other row changes one thing, except for the row of 0.4.0.
- **The targets** are the three [roadblocks](roadblocks.md), and four libraries of the [bug bench](../bench/cves/README.md), at the versions with known bugs, with its harnesses and seeds. `splicefuzz cc` compiles them with AddressSanitizer. The roadblocks run with the forkserver and `--max-len 48`, and the libraries in persistent mode.
- **Ten campaigns for each cell**, with the seeds 1 to 10, and a budget in executions. The budgets of the libraries were chosen after a few campaigns that are not in the table. Three of them began with 500 000 or a million: one campaign with the options of 0.4.0 then took more than half an hour. So the budget was lowered to 200 000 for all, and the 56 campaigns that these three had already were thrown away. They had been looked at.
- **Two measures decide**, and were chosen before: the positions of the map that were seen at the end, and the executions until the first crash. It is any crash, and not one bug in particular. A campaign without one counts as if it had come with the last execution of the budget. The entries, their mean length and the executions per second only describe.
- **The test** is the one of Mann and Whitney, on two sides and exact, also with equal values. **The effect** is the A12 of Vargha and Delaney: how often a campaign of the row beats one of the base, where 0.5 is no difference and 1 is always. It is turned so that more is better in both measures.
- The executors make the same inputs, so they are compared with each other, and with a twentieth of the budget.
- The cells have the median and, in brackets, the lowest and the highest.

It ran on 2026-12-27 on a Ryzen 7 5700G with the governor `powersave`, clang 23.1.9 and Linux 7.3.9, with four campaigns at a time, each on one of the CPUs 4 to 7. The first table took 3 hours and 34 minutes, with the campaigns that were thrown away. The second one took 1 hour and 14 minutes, with three at a time. **The machine was busy with other programs.** The load average of the last minute before a campaign was between 6 and 51 for the first table, with a median of 13, and between 8 and 61 for the second one, with a median of 15, on 16 threads. That matters for the executions per second and for `--cost time`, and for nothing else.

The statistics are [`stats.py`](../bench/ablation/stats.py), and [its tests](../bench/ablation/test_stats.py) compare them with values worked by hand and with a printed table. Each campaign is one line of [`2026-12-27.json`](../bench/ablation/results/2026-12-27.json) and [`2026-12-27-million.json`](../bench/ablation/results/2026-12-27-million.json). [`bench/README.md`](../bench/README.md#ablation) says how to build the targets first.

```sh
./dev.sh bench python3 -B bench/ablation/test_stats.py
./dev.sh bench bench/ablation/ablation.py run --cpus 4,5,6,7 \
    --output bench/ablation/results/2026-12-27.json
./dev.sh bench bench/ablation/ablation.py run md4c oniguruma libxml2 --cpus 4,5,7 \
    --seeds 11-20 --budget 1000000 --only base --only=--no-trim --only='--cost time' \
    --output bench/ablation/results/2026-12-27-million.json
./dev.sh bench bench/ablation/ablation.py table bench/ablation/results/2026-12-27.json
```

The program of the measurement trimmed by default. The script passes `--trim` now, which makes the same campaigns.

## The tables

### `magic-bytes`: 250 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 5 |  | 44 126 (3 097–91 003), 10 of 10 |  | 5 | 5 | 4 622 (3 545–5 097) |
| `--schedule fast` | 5 | 0.50, p 1.00 | 15 362 (4 710–73 553), 10 of 10 | 0.73, p 0.09 | 5 | 5 | 4 737 (3 423–5 365) |
| `--schedule uniform` | 5 | 0.50, p 1.00 | 45 014 (7 836–250 000), 9 of 10 | 0.42, p 0.58 | 5 | 4 | 4 583 (3 300–5 317) |
| `--no-favored` | 5 | 0.50, p 1.00 | 44 126 (3 097–91 003), 10 of 10 | 0.50, p 1.00 | 5 | 5 | 4 669 (3 696–5 237) |
| `--no-trim` | 5 | 0.50, p 1.00 | 36 126 (5 286–180 923), 10 of 10 | 0.54, p 0.80 | 4 | 10 | 4 708 (3 362–5 208) |
| `--no-splice` | 5 | 0.50, p 1.00 | 78 241 (18 655–239 074), 10 of 10 | 0.27, p 0.09 | 5 | 4 | 5 002 (3 382–5 343) |
| `--walk` | 5 | 0.50, p 1.00 | 2 206, 10 of 10 | **better**: 1.00, p < 0.001 | 5 | 5 | 4 734 (2 972–5 237) |
| `--block-sizes even` | 5 | 0.50, p 1.00 | 25 122 (15 330–205 862), 10 of 10 | 0.51, p 0.97 | 5 | 5 | 4 878 (2 932–5 176) |
| `--cost time` | 5 | 0.50, p 1.00 | 44 126 (3 097–91 003), 10 of 10 | 0.50, p 1.00 | 5 | 5 | 4 868 (1 758–5 163) |
| as 0.4.0 | 5 | 0.50, p 1.00 | 8 334 (2 682–35 204), 10 of 10 | **better**: 0.78, p 0.035 | 4 | 12 | 4 728 (1 828–5 081) |

### `whole-word`: 50 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 2 |  | none in 50 000 |  | 2 | 6 | 4 899 (1 611–5 252) |
| `--schedule fast` | 2 | 0.50, p 1.00 | none in 50 000 |  | 2 | 6 | 4 903 (2 028–5 117) |
| `--schedule uniform` | 2 | 0.50, p 1.00 | none in 50 000 |  | 2 | 6 | 4 702 (1 801–5 018) |
| `--no-favored` | 2 | 0.50, p 1.00 | none in 50 000 |  | 2 | 6 | 4 689 (1 761–5 091) |
| `--no-trim` | 2 | 0.50, p 1.00 | none in 50 000 |  | 1 | 8 | 4 753 (1 848–5 175) |
| `--no-splice` | 2 | 0.50, p 1.00 | none in 50 000 |  | 2 | 6 | 4 769 (1 939–5 185) |
| `--walk` | 2 | 0.50, p 1.00 | none in 50 000 |  | 2 | 6 | 4 870 (1 774–5 180) |
| `--block-sizes even` | 2 | 0.50, p 1.00 | none in 50 000 |  | 2 | 6 | 4 810 (2 104–5 040) |
| `--cost time` | 2 | 0.50, p 1.00 | none in 50 000 |  | 2 | 6 | 4 882 (1 908–5 239) |
| as 0.4.0 | 2 | 0.50, p 1.00 | none in 50 000 |  | 1 | 8 | 4 822 (2 107–5 228) |
| `-x` | 2 (2–4) | 0.55, p 1.00 | 380 (7–1 295), 10 of 10 | **better**: 1.00, p < 0.001 | 2 | 6 | 4 742 (2 732–5 173) |

### `two-halves`: 50 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 7 |  | 1 344 (1 324–1 375), 10 of 10 |  | 3 | 22 | 4 578 (2 566–4 841) |
| `--schedule fast` | 7 | 0.50, p 1.00 | 652 (639–1 025), 10 of 10 | **better**: 1.00, p < 0.001 | 3 | 22 | 4 736 (2 731–5 019) |
| `--schedule uniform` | 7 | 0.50, p 1.00 | none in 50 000 | **worse**: 0.00, p < 0.001 | 3 | 22 | 4 843 (2 642–5 033) |
| `--no-favored` | 7 | 0.50, p 1.00 | 1 344 (1 324–1 375), 10 of 10 | 0.50, p 1.00 | 3 | 22 | 4 673 (2 812–5 056) |
| `--no-trim` | 7 | 0.50, p 1.00 | 1 312 (1 295–1 354), 10 of 10 | **better**: 0.84, p 0.009 | 3 | 29 | 4 702 (3 196–5 156) |
| `--no-splice` | 7 | 0.50, p 1.00 | none in 50 000 | **worse**: 0.00, p < 0.001 | 3 | 22 | 4 712 (3 436–5 299) |
| `--walk` | 7 | 0.50, p 1.00 | 10 507 (10 419–11 325), 10 of 10 | **worse**: 0.00, p < 0.001 | 3 | 22 | 4 721 (3 692–5 259) |
| `--block-sizes even` | 7 | 0.50, p 1.00 | 1 337 (1 327–1 420), 10 of 10 | 0.53, p 0.84 | 3 | 22 | 4 846 (3 990–5 221) |
| `--cost time` | 7 | 0.50, p 1.00 | 1 344 (1 324–1 375), 10 of 10 | 0.50, p 1.00 | 3 | 22 | 4 746 (3 841–5 201) |
| as 0.4.0 | 7 | 0.50, p 1.00 | none in 50 000 | **worse**: 0.00, p < 0.001 | 3 | 28 | 4 795 (3 645–5 339) |

### `c-ares`: 200 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 29 |  | 42 748 (1 560–113 641), 10 of 10 |  | 28 | 66 | 49 964 (38 006–54 518) |
| `--schedule fast` | 29 | 0.50, p 1.00 | 20 391 (3 937–103 038), 10 of 10 | 0.64, p 0.31 | 27 | 65 | 50 378 (37 589–55 067) |
| `--schedule uniform` | 29 | 0.50, p 1.00 | 58 561 (8 526–200 000), 9 of 10 | 0.35, p 0.28 | 29 | 74 | 49 682 (38 958–54 918) |
| `--no-favored` | 29 | 0.50, p 1.00 | 21 022 (4 562–101 994), 10 of 10 | 0.72, p 0.11 | 28 | 68 | 47 673 (36 479–57 264) |
| `--no-trim` | 29 | 0.50, p 1.00 | 33 118 (7 243–145 925), 10 of 10 | 0.55, p 0.74 | 28 | 266 | 47 584 (28 605–55 503) |
| `--no-splice` | 29 | 0.50, p 1.00 | 96 252 (1 560–200 000), 9 of 10 | **worse**: 0.15, p 0.007 | 27 | 66 | 51 048 (33 224–59 522) |
| `--walk` | 29 | 0.50, p 1.00 | 196 025 (60 846–200 000), 7 of 10 | **worse**: 0.03, p < 0.001 | 26 | 61 | 56 663 (31 638–65 111) |
| `--block-sizes even` | 29 | 0.50, p 1.00 | 25 135 (11 603–79 912), 10 of 10 | 0.61, p 0.44 | 32 | 80 | 42 708 (28 640–48 124) |
| `--cost time` | 29 | 0.50, p 1.00 | 24 371 (2 682–101 862), 10 of 10 | 0.69, p 0.17 | 28 | 68 | 43 865 (30 303–57 390) |
| as 0.4.0 | 29 | 0.50, p 1.00 | 53 481 (13 716–134 862), 10 of 10 | 0.34, p 0.25 | 33 | 810 | 38 888 (24 141–44 585) |
| `--executor persistent`, 10 000 executions | 29 |  | 10 000 (1 560–10 000), 1 of 10 |  | 24 | 55 | 50 842 (20 636–56 887) |
| `--executor forkserver`, 10 000 executions | 29 | 0.50, p 1.00 | 10 000 (1 560–10 000), 1 of 10 | 0.50, p 1.00 | 24 | 55 | 434 (256–532) |

### `md4c`: 200 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 1 032 (1 021–1 070) |  | 34 613 (8 030–80 350), 10 of 10 |  | 1 113 | 160 | 19 942 (10 653–28 386) |
| `--schedule fast` | 1 044 (1 020–1 080) | 0.54, p 0.80 | 70 574 (34 242–166 618), 10 of 10 | **worse**: 0.23, p 0.043 | 1 162 | 158 | 19 485 (9 000–23 944) |
| `--schedule uniform` | 1 007 (979–1 047) | **worse**: 0.08, p < 0.001 | 107 480 (37 119–200 000), 8 of 10 | **worse**: 0.11, p 0.002 | 1 195 | 296 | 12 476 (7 931–16 728) |
| `--no-favored` | 978 (962–1 005) | **worse**: 0.00, p < 0.001 | 79 602 (12 601–200 000), 9 of 10 | 0.29, p 0.12 | 966 | 188 | 19 532 (11 747–23 923) |
| `--no-trim` | 1 140 (1 113–1 207) | **better**: 1.00, p < 0.001 | 32 100 (3 179–44 133), 10 of 10 | 0.65, p 0.28 | 1 444 | 449 | 31 355 (13 531–35 270) |
| `--no-splice` | 1 032 (1 021–1 070) | 0.50, p 1.00 | 34 613 (8 030–80 350), 10 of 10 | 0.50, p 1.00 | 1 113 | 160 | 22 195 (10 112–28 079) |
| `--walk` | 838 (811–874) | **worse**: 0.00, p < 0.001 | 78 093 (8 891–200 000), 7 of 10 | 0.27, p 0.09 | 611 | 122 | 32 460 (16 338–40 092) |
| `--block-sizes even` | 900 (859–917) | **worse**: 0.00, p < 0.001 | 135 924 (58 566–200 000), 8 of 10 | **worse**: 0.06, p < 0.001 | 757 | 510 | 12 328 (5 034–14 929) |
| `--cost time` | 1 102 (1 064–1 114) | **better**: 0.99, p < 0.001 | 62 330 (10 038–108 083), 10 of 10 | 0.39, p 0.44 | 1 358 | 157 | 20 223 (8 984–25 116) |
| as 0.4.0 | 1 158 (1 094–1 265) | **better**: 1.00, p < 0.001 | 28 348 (8 040–82 205), 10 of 10 | 0.60, p 0.48 | 2 162 | 9 868 | 562 (255–1 715) |
| `--executor persistent`, 10 000 executions | 519 (479–562) |  | 10 000 (8 030–10 000), 1 of 10 |  | 156 | 100 | 27 362 (14 765–36 284) |
| `--executor forkserver`, 10 000 executions | 519 (479–562) | 0.50, p 1.00 | 10 000 (8 030–10 000), 1 of 10 | 0.50, p 1.00 | 156 | 100 | 324 (254–526) |

### `oniguruma`: 200 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 1 125 (1 079–1 150) |  | 130 796 (60 610–183 306), 10 of 10 |  | 1 005 | 83 | 4 882 (2 193–8 262) |
| `--schedule fast` | 1 138 (1 084–1 201) | 0.66, p 0.24 | 122 674 (34 103–175 510), 10 of 10 | 0.65, p 0.28 | 1 082 | 75 | 6 810 (2 799–9 320) |
| `--schedule uniform` | 1 048 (1 002–1 114) | **worse**: 0.06, p < 0.001 | 104 882 (44 825–168 943), 10 of 10 | 0.63, p 0.35 | 1 216 | 218 | 2 874 (1 029–6 152) |
| `--no-favored` | 1 006 (991–1 027) | **worse**: 0.00, p < 0.001 | 200 000 (51 586–200 000), 4 of 10 | **worse**: 0.21, p 0.025 | 816 | 96 | 5 514 (3 028–7 473) |
| `--no-trim` | 1 168 (1 125–1 220) | **better**: 0.82, p 0.014 | 122 859 (73 255–187 655), 10 of 10 | 0.50, p 1.00 | 1 113 | 270 | 11 673 (8 288–14 220) |
| `--no-splice` | 1 125 (1 079–1 150) | 0.50, p 1.00 | 130 796 (60 610–183 306), 10 of 10 | 0.50, p 1.00 | 1 005 | 83 | 5 333 (1 529–7 630) |
| `--walk` | 977 (908–1 024) | **worse**: 0.00, p < 0.001 | 200 000 (27 562–200 000), 3 of 10 | **worse**: 0.13, p 0.003 | 633 | 61 | 12 011 (3 360–14 590) |
| `--block-sizes even` | 1 014 (990–1 052) | **worse**: 0.00, p < 0.001 | 174 631 (13 168–200 000), 6 of 10 | 0.34, p 0.24 | 885 | 240 | 1 108 (588–1 392) |
| `--cost time` | 1 146 (1 089–1 205) | 0.74, p 0.07 | 73 650 (35 393–127 593), 10 of 10 | **better**: 0.90, p 0.002 | 1 074 | 83 | 5 994 (2 301–7 855) |
| as 0.4.0 | 1 068 (1 052–1 143) | **worse**: 0.14, p 0.004 | 16 297 (5 342–25 371), 10 of 10 | **better**: 1.00, p < 0.001 | 1 477 | 8 280 | 215 (133–299) |
| `--executor persistent`, 10 000 executions | 574 (533–609) |  | none in 10 000 |  | 197 | 42 | 8 198 (7 043–10 882) |
| `--executor forkserver`, 10 000 executions | 568 (532–608) | 0.42, p 0.59 | none in 10 000 |  | 194 | 42 | 297 (256–362) |

### `libxml2`: 200 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 1 421 (1 354–1 523) |  | none in 200 000 |  | 902 | 231 | 6 906 (4 215–8 194) |
| `--schedule fast` | 1 408 (1 372–1 491) | 0.51, p 0.97 | none in 200 000 |  | 914 | 234 | 5 697 (3 670–9 563) |
| `--schedule uniform` | 1 370 (1 354–1 481) | 0.34, p 0.24 | none in 200 000 |  | 976 | 268 | 3 296 (1 534–6 661) |
| `--no-favored` | 1 340 (1 298–1 405) | **worse**: 0.12, p 0.003 | 200 000 (137 566–200 000), 1 of 10 | 0.55, p 1.00 | 780 | 191 | 6 427 (3 464–10 619) |
| `--no-trim` | 1 538 (1 427–1 583) | **better**: 0.92, p < 0.001 | none in 200 000 |  | 1 122 | 564 | 10 224 (4 860–11 924) |
| `--no-splice` | 1 410 (1 355–1 527) | 0.53, p 0.85 | 200 000 (140 504–200 000), 2 of 10 | 0.60, p 0.47 | 910 | 219 | 5 799 (3 437–8 058) |
| `--walk` | 1 228 (1 205–1 275) | **worse**: 0.00, p < 0.001 | 200 000 (119 262–200 000), 1 of 10 | 0.55, p 1.00 | 412 | 68 | 12 551 (1 081–14 942) |
| `--block-sizes even` | 1 350 (1 311–1 400) | **worse**: 0.10, p 0.002 | none in 200 000 |  | 758 | 675 | 3 939 (3 067–5 245) |
| `--cost time` | 1 404 (1 381–1 470) | 0.47, p 0.84 | 200 000 (18 223–200 000), 1 of 10 | 0.55, p 1.00 | 902 | 224 | 5 748 (2 996–9 464) |
| as 0.4.0 | 1 413 (1 401–1 516) | 0.48, p 0.90 | 200 000 (30 421–200 000), 1 of 10 | 0.55, p 1.00 | 1 214 | 3 613 | 937 (462–1 407) |
| `-x` | 2 048 (1 980–2 104) | **better**: 1.00, p < 0.001 | 200 000 (89 895–200 000), 1 of 10 | 0.55, p 1.00 | 1 118 | 179 | 8 323 (5 978–9 583) |
| `--executor persistent`, 10 000 executions | 941 (893–1 000) |  | none in 10 000 |  | 154 | 47 | 13 380 (8 840–14 294) |
| `--executor forkserver`, 10 000 executions | 936 (892–988) | 0.41, p 0.49 | none in 10 000 |  | 152 | 42 | 209 (163–255) |

### With a million executions

These are other seeds, 11 to 20, and only the two defaults that the first table put in doubt. It was planned after the first one was seen.

#### `md4c`, longer: 1 000 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 1 652 (1 521–1 764) |  | 63 535 (14 982–109 220), 10 of 10 |  | 2 916 | 168 | 16 393 (8 401–21 294) |
| `--no-trim` | 1 672 (1 543–1 800) | 0.64, p 0.31 | 43 682 (4 329–137 709), 10 of 10 | 0.61, p 0.44 | 3 170 | 414 | 18 422 (8 937–29 622) |
| `--cost time` | 1 736 (1 629–1 834) | **better**: 0.83, p 0.011 | 46 561 (8 655–93 194), 10 of 10 | 0.64, p 0.31 | 3 288 | 185 | 13 834 (7 863–23 071) |

#### `oniguruma`, longer: 1 000 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 1 867 (1 781–1 921) |  | 151 215 (11 699–206 071), 10 of 10 |  | 2 470 | 86 | 7 130 (3 615–11 280) |
| `--no-trim` | 1 893 (1 710–1 935) | 0.67, p 0.21 | 117 661 (6 700–224 865), 10 of 10 | 0.63, p 0.35 | 2 626 | 275 | 9 881 (5 320–13 791) |
| `--cost time` | 1 752 (1 704–1 970) | 0.30, p 0.14 | 110 217 (44 026–177 663), 10 of 10 | 0.65, p 0.28 | 2 244 | 86 | 6 434 (3 146–9 624) |

#### `libxml2`, longer: 1 000 000 executions

| Configuration | Positions | Against the base | Executions until the first crash | Against the base | Entries | Mean length | Executions per second |
| --- | --- | --- | --- | --- | --- | --- | --- |
| base | 1 668 (1 564–1 875) |  | none in 1 000 000 |  | 1 662 | 302 | 4 901 (2 024–7 582) |
| `--no-trim` | 1 698 (1 651–1 868) | 0.74, p 0.07 | 1 000 000 (142 160–1 000 000), 2 of 10 | 0.60, p 0.47 | 1 692 | 706 | 5 563 (2 993–9 349) |
| `--cost time` | 1 655 (1 629–1 777) | 0.47, p 0.81 | 1 000 000 (220 987–1 000 000), 3 of 10 | 0.65, p 0.21 | 1 611 | 285 | 5 501 (2 757–6 491) |

## The significant ones

There are 123 comparisons in the first table. If nothing made any difference, about six of them would still be below 0.05 by chance, or fewer, because many cells are all equal. The last column is corrected for that with the method of Holm: what is below 0.05 there holds with all the comparisons taken together. **The rule above uses the values without the correction.** With it, trimming would still change, because of `md4c`, and `work` would still be worse than `time` there. The schedule would change too: `fast` is still better on `two-halves`, and its loss on `md4c` is not significant any more.

| Target | Configuration | Measure | Better or worse | Effect | p | Corrected p |
| --- | --- | --- | --- | --- | --- | --- |
| `magic-bytes` | `--walk` | crash | better | 1.00 | 0.00001 | 0.0013 |
| `magic-bytes` | `as 0.4.0` | crash | better | 0.78 | 0.03546 | 1.0000 |
| `whole-word` | `-x` | crash | better | 1.00 | 0.00001 | 0.0013 |
| `two-halves` | `--schedule fast` | crash | better | 1.00 | 0.00001 | 0.0013 |
| `two-halves` | `--schedule uniform` | crash | worse | 0.00 | 0.00001 | 0.0013 |
| `two-halves` | `--no-trim` | crash | better | 0.84 | 0.00869 | 0.7997 |
| `two-halves` | `--no-splice` | crash | worse | 0.00 | 0.00001 | 0.0013 |
| `two-halves` | `--walk` | crash | worse | 0.00 | 0.00001 | 0.0013 |
| `two-halves` | `as 0.4.0` | crash | worse | 0.00 | 0.00001 | 0.0013 |
| `c-ares` | `--no-splice` | crash | worse | 0.15 | 0.00696 | 0.6473 |
| `c-ares` | `--walk` | crash | worse | 0.03 | 0.00008 | 0.0079 |
| `md4c` | `--schedule fast` | crash | worse | 0.23 | 0.04326 | 1.0000 |
| `md4c` | `--schedule uniform` | positions | worse | 0.08 | 0.00073 | 0.0733 |
| `md4c` | `--schedule uniform` | crash | worse | 0.11 | 0.00207 | 0.2006 |
| `md4c` | `--no-favored` | positions | worse | 0.00 | 0.00001 | 0.0013 |
| `md4c` | `--no-trim` | positions | better | 1.00 | 0.00001 | 0.0013 |
| `md4c` | `--walk` | positions | worse | 0.00 | 0.00001 | 0.0013 |
| `md4c` | `--block-sizes even` | positions | worse | 0.00 | 0.00001 | 0.0013 |
| `md4c` | `--block-sizes even` | crash | worse | 0.06 | 0.00032 | 0.0331 |
| `md4c` | `--cost time` | positions | better | 0.99 | 0.00002 | 0.0023 |
| `md4c` | `as 0.4.0` | positions | better | 1.00 | 0.00001 | 0.0013 |
| `oniguruma` | `--schedule uniform` | positions | worse | 0.06 | 0.00031 | 0.0323 |
| `oniguruma` | `--no-favored` | positions | worse | 0.00 | 0.00001 | 0.0013 |
| `oniguruma` | `--no-favored` | crash | worse | 0.21 | 0.02496 | 1.0000 |
| `oniguruma` | `--no-trim` | positions | better | 0.82 | 0.01389 | 1.0000 |
| `oniguruma` | `--walk` | positions | worse | 0.00 | 0.00001 | 0.0013 |
| `oniguruma` | `--walk` | crash | worse | 0.13 | 0.00330 | 0.3137 |
| `oniguruma` | `--block-sizes even` | positions | worse | 0.00 | 0.00001 | 0.0013 |
| `oniguruma` | `--cost time` | crash | better | 0.90 | 0.00150 | 0.1490 |
| `oniguruma` | `as 0.4.0` | positions | worse | 0.14 | 0.00408 | 0.3836 |
| `oniguruma` | `as 0.4.0` | crash | better | 1.00 | 0.00001 | 0.0013 |
| `libxml2` | `--no-favored` | positions | worse | 0.12 | 0.00280 | 0.2692 |
| `libxml2` | `--no-trim` | positions | better | 0.92 | 0.00073 | 0.0733 |
| `libxml2` | `--walk` | positions | worse | 0.00 | 0.00001 | 0.0013 |
| `libxml2` | `--block-sizes even` | positions | worse | 0.10 | 0.00161 | 0.1581 |
| `libxml2` | `-x` | positions | better | 1.00 | 0.00001 | 0.0013 |

Of the 12 comparisons with a million executions, one is below 0.05:

| Target | Configuration | Measure | Better or worse | Effect | p | Corrected p |
| --- | --- | --- | --- | --- | --- | --- |
| `md4c` | `--cost time` | positions | better | 0.83 | 0.01150 | 0.1380 |

## What it does not say

- **These campaigns are short.** Most took between a few seconds and a minute. What is worth something in the first 200 000 executions can be worth nothing after a day, and the other way round.
- **Not significant is not equal.** Ten campaigns only show large differences.
- **One thing at a time.** The defaults of 0.5.0 are the base without trimming, and with the time as the cost if there is no `--deterministic`. Those two together were not measured.
- **Seven targets are few**, and three of them were made for this project. The four libraries read text, and nothing here is about large binary formats.
- **More positions are not more bugs.** The positions are the edges of the map of splicefuzz itself.
- **`libxml2` does not repeat exactly.** Two campaigns with the same seed and `--deterministic` gave different inputs, and in a campaign up to 7 % of the positions changed between runs of the same input. The cause was not looked for. Its numbers are a sample, like the ones of `--cost time`. `c-ares`, `md4c` and `oniguruma` gave the same files twice.
- With the options of 0.4.0, `md4c` takes more than a second for some inputs, and 7 of those 10 campaigns had one that reached the deadline. They cannot be repeated exactly either.
- There is no AFL++ or libFuzzer here. The two tables of buckets, `--buckets classic` and `v5`, were not compared.
