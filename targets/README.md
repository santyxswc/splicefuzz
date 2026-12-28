# Targets

Small C programs with a bug on purpose. The roadblocks are the reference for what splicefuzz can and cannot do, and their measurements are in [`docs/roadblocks.md`](../docs/roadblocks.md).

- `roadblocks/`: one program for each roadblock. Each has one obstacle, and one bug behind it.
- `harnesses/`: a harness for libFuzzer, with a bug that only AddressSanitizer sees and no obstacle in front of it. The [README](../README.md#try-it) fuzzes it in persistent mode.
- `manifest.toml`: for each roadblock, what the obstacle and the bug are, the seeds, the dictionary if it has one, the longest input, and the executions that a campaign may use.

There are only sources here. The tests compile them with the function behind `splicefuzz cc`, and no binary is committed. By hand, from the root of the repository:

```sh
mkdir -p targets/out/seeds
printf AAAAAAAA > targets/out/seeds/a
splicefuzz cc -- -O2 targets/roadblocks/magic-bytes.c -o targets/out/magic-bytes
splicefuzz fuzz -i targets/out/seeds -o targets/out/campaign --seed 1 --max-len 48 --budget 150000x --deterministic -- targets/out/magic-bytes
```

These programs have bugs on purpose. Do not use their code for anything else.

`whole-word.c` needs its dictionary, `-x targets/roadblocks/whole-word.dict`, or a build with `splicefuzz cc --cmp` and a campaign with `--cmp` or `--auto-dictionary`. So do `magic-32.c`, `magic-64.c`, `long-block.c`, `string.c`, `many-cases.c` and `checksum.c`, without a dictionary of their own. Nothing here gets through `decimal.c` and `checksum-word.c`. `two-halves.c` needs two files in the directory of seeds, with the `seed` and the `second-seed` of the manifest.

## What a roadblock needs

- The bug must still be there when the compiler optimizes: what it damages is used afterwards.
- It must end the program with a signal without a sanitizer, or the manifest has to say which one it needs.
- In all of these a pointer to a function is overwritten by the input, and calling it is SIGSEGV. **The exception is a static program:** its code is at low addresses, so the bytes `41 41 41` followed by zeros are a place inside it, and what is executed there can end with another signal, such as SIGILL. It is the same bug. The tests that use the static builds accept both.
- What the program does depends only on its input, so that a campaign can be repeated.
