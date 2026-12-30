# Targets

Small C programs with a bug on purpose. The roadblocks are the reference for what splicefuzz can and cannot do, and their measurements are in [`docs/roadblocks.md`](../docs/roadblocks.md).

- `roadblocks/`: one program for each roadblock. Each has one obstacle, and one bug behind it.
- `harnesses/`: a harness for libFuzzer, with a bug that only AddressSanitizer sees and no obstacle in front of it. The [README](../README.md#try-it) fuzzes it in persistent mode.
- `bugs/`: one program for each planted bug, and one with two bugs in one function. They are for the [triage](../docs/triage.md), and nothing hides them.
- `manifest.toml`: for each planted bug, what the triage has to say about it and the inputs that reach it. For each roadblock, what the obstacle and the bug are, the seeds, the dictionary if it has one, the longest input, and the executions that a campaign may use.

There are only sources here. The tests compile them with the function behind `splicefuzz cc`, and no binary is committed. By hand, from the root of the repository:

```sh
mkdir -p targets/out/seeds
printf AAAAAAAA > targets/out/seeds/a
splicefuzz cc -- -O2 targets/roadblocks/magic-bytes.c -o targets/out/magic-bytes
splicefuzz fuzz -i targets/out/seeds -o targets/out/campaign --seed 1 --max-len 48 --budget 150000x --deterministic -- targets/out/magic-bytes
```

These programs have bugs on purpose. Do not use their code for anything else.

`whole-word.c` needs its dictionary, `-x targets/roadblocks/whole-word.dict`, or a build with `splicefuzz cc --cmp` and a campaign with `--cmp` or `--auto-dictionary`. So do `magic-32.c`, `magic-64.c`, `long-block.c`, `string.c`, `many-cases.c` and `checksum.c`, without a dictionary of their own. splicefuzz does not get through `decimal.c` and `checksum-word.c`. `two-halves.c` needs two files in the directory of seeds, with the `seed` and the `second-seed` of the manifest.

## What a roadblock needs

- The bug must still be there when the compiler optimizes: what it damages is used afterwards.
- It must end the program with a signal without a sanitizer, or the manifest has to say which one it needs.
- In all of these a pointer to a function is overwritten by the input, and calling it is SIGSEGV. **The exception is a static program:** its code is at low addresses, so the bytes `41 41 41` followed by zeros are a place inside it, and what is executed there can end with another signal, such as SIGILL. It is the same bug. The tests that use the static builds accept both.
- What the program does depends only on its input, so that a campaign can be repeated.

## Planted bugs

| Bug | Sanitizer | Kind | Class | CWE |
| --- | --- | --- | --- | --- |
| `stack-write` | ASan | `stack-buffer-overflow write` | `memory-corruption` | 121, 787 |
| `heap-write` | ASan | `heap-buffer-overflow write` | `memory-corruption` | 122, 787 |
| `heap-read` | ASan | `heap-buffer-overflow read` | `invalid-read` | 125 |
| `use-after-free` | ASan | `heap-use-after-free read` | `memory-corruption` | 416 |
| `double-free` | ASan | `double-free` | `memory-corruption` | 415 |
| `null-dereference` | ASan | `SEGV read` | `stop` | 476 |
| `division-by-zero` | ASan | `FPE` | `stop` | 369 |
| `signed-overflow` | UBSan | `signed-integer-overflow` | `undefined-behavior` | 190 |
| `recursion` | ASan | `stack-overflow` | `stop` | 674 |
| `neighbour-read` | ASan | `heap-buffer-overflow read` | `invalid-read` | 125 |
| `neighbour-write` | ASan | `heap-buffer-overflow write` | `memory-corruption` | 122, 787 |

The last two are in one function of `neighbours.c`, two lines apart. They are told apart because one reads and the other writes. Two writes there would be [one group](../docs/triage.md#what-this-does-not-tell).

**The truth does not come from the sanitizer.** Right before the statement with the bug, `mark.h` writes `bug-mark reached <name>`, and `bug-mark triggered <name>` if the statement is an error this time. Each is one `write` to the standard error, so nothing is lost when the next instruction ends the program. The idea is the one of the canaries of [Magma](https://hexhive.epfl.ch/magma/); no code of it is used.

A new one needs an entry in the manifest with two inputs that reach it by different branches and one that reaches it without an error, and a line in `testing/e2e/build.rs`. The bug has to survive `-O2`, and what a program does has to depend only on its input. By hand:

```sh
splicefuzz cc --asan -- -O2 targets/bugs/heap-read.c -o targets/out/heap-read
printf '#5' > targets/out/input
splicefuzz repro --no-core targets/out/input -- targets/out/heap-read
```
