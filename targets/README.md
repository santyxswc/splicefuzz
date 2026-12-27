# Targets

Small C programs that a fuzzer has to get through. They are the reference for what splicefuzz can and cannot do, and the measurements are in [`docs/roadblocks.md`](../docs/roadblocks.md).

- `roadblocks/`: one program for each roadblock. Each has one obstacle, and one bug behind it.
- `manifest.toml`: what the obstacle and the bug are, the seed, the longest input, and the executions that a campaign may use.

There are only sources here. The tests compile them with the function behind `splicefuzz cc`, and no binary is committed. By hand, from the root of the repository:

```sh
mkdir -p targets/out/seeds
printf AAAAAAAA > targets/out/seeds/a
splicefuzz cc -- -O2 targets/roadblocks/magic-bytes.c -o targets/out/magic-bytes
splicefuzz fuzz -i targets/out/seeds -o targets/out/campaign --seed 1 --max-len 48 --budget 150000x -- targets/out/magic-bytes
```

These programs have bugs on purpose. Do not use their code for anything else.

## What a roadblock needs

- The bug must still be there when the compiler optimizes: what it damages is used afterwards.
- It must end the program with a signal without a sanitizer, or the manifest has to say which one it needs.
- What the program does depends only on its input, so that a campaign can be repeated.
