# Performance

How many inputs per second a fuzzer gives to a target. This page has the baseline: AFL++ and libFuzzer on two small targets, on the machine where splicefuzz is developed. splicefuzz is not in the table. It starts a new process for each input today, which is measured in [the architecture](architecture.md#what-a-campaign-costs), and its forkserver and its persistent mode, which are planned for 0.4.0, will be measured here with the same targets and the same script.

| How the target runs | `return` | `parse` |
| --- | --- | --- |
| AFL++ 5.03c, forkserver, a program that reads the standard input | 4 600 | 4 800 |
| AFL++ 5.03c, persistent, the input in shared memory | 139 000 | 134 000 |
| libFuzzer of clang 23.1.9, in the same process | 3 540 000 | 1 230 000 |

Executions per second, the median of three passes of 50 seconds. `return` is a harness that returns at once, so what is measured is the fuzzer. `parse` reads lines of the form `key=number` and adds them up. Both are in [`bench/speed/`](../bench/speed), without a sanitizer, compiled with `-O2`.

## How it was measured

On 2026-12-27, with every process of a pass on CPU 6 of a Ryzen 7 5700G, in the container of the bench:

```sh
./dev.sh images stable bench
./dev.sh bench bench/speed/measure.py --cpu 6 --output bench/speed/results/2026-12-27.json
```

- The governor was `powersave`, and the kernel 7.3.9.
- **The machine was not idle.** Its load average went from 10.7 at the first pass to 3.6 at the last, on 16 threads. Other programs could run on CPU 6 and on CPU 14, which is the other thread of the same core. Before the first pass, CPU 6 was busy about a quarter of the time.
- The passes of one row differ by up to 14 % with the forkserver, 4 % in persistent mode and 3 % with libFuzzer. The rows were measured one after another, with a load that went down, so a difference smaller than that between two of them means nothing. That includes the one between `return` and `parse` with the forkserver.
- The rate of AFL++ is `execs_per_sec` of its `fuzzer_stats`, and the one of libFuzzer is the average that it prints at the end.
- What the fuzzers write goes to memory and not to a disk.

[`bench/speed/results/2026-12-27.json`](../bench/speed/results/2026-12-27.json) has each pass with the load before it.

Before splicefuzz was designed, the official image of AFL++ (5.04a, with clang 20) gave about 4 800 with the forkserver and 133 000 in persistent mode on a trivial target on this same machine. The version, the compiler and the load are others, and the figures agree within the spread of the passes.

## What the numbers say

- With the forkserver an execution takes about 210 µs, and almost all of it is making a process and ending it. The work of `parse` does not show.
- In persistent mode it takes about 7 µs, 30 times less. Most of it is AFL++ itself: choosing and changing the input, waking the target up and reading the map.
- libFuzzer has no second process to wake up, and gets below 1 µs. The price is that a crash ends the fuzzer too, and that the target can damage its memory.

## What they do not say

- **They are not a comparison of fuzzers.** Executions per second are what an executor costs. How many of them a fuzzer needs to find something is another question, and the [bug bench](../bench/cves/README.md) is about that.
- **They are an upper limit.** The targets do almost nothing. On a real library with AddressSanitizer the target takes most of the time: in the pilot of the bug bench, AFL++ made about 17 000 executions per second on libxml2 in persistent mode, and libFuzzer about 3 000 with longer inputs.
- The fuzzers did not run the same inputs. Each one makes its own, and their lengths differ, which matters for `parse`.
- Nothing was measured with more than one CPU, or on another machine.
