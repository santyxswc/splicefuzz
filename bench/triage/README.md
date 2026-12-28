# Triage bench

How often [`splicefuzz triage`](../../docs/cli.md#splicefuzz-triage) puts two bugs in one group, or one bug in several, on bugs whose truth is known. The results and what they do not show are in [`docs/triage.md`](../../docs/triage.md#how-good-the-grouping-is).

- [`protocol.toml`](protocol.toml): what is claimed, and every number that decides something: the seeds, the executions, the options, the policies and the size of the samples. It was written before the first campaign and not edited after it. Both reached the repository in one change, so its history does not show the order.
- `triage.py`: makes the inputs, labels them, groups them and prints the tables.
- `agreement.py`: compares two ways of grouping, and `test_agreement.py` checks it against values worked by hand.
- `personality.c`: lets CASR run in the container, which refuses one thing that it asks for.
- [`results/`](results): labels, signatures, frames and counts, as JSON. **There is no input that crashes in them.** The scripts make the inputs again from the seeds.

## How to run it

It needs the image of the bench, splicefuzz, and the libraries of the bug bench built in two ways:

```sh
./dev.sh images stable bench
./dev.sh cargo build --release --locked --target x86_64-unknown-linux-musl --package splicefuzz-cli
./dev.sh bench-fetch
./dev.sh bench bench/cves/bench.py build splicefuzz
./dev.sh bench bench/cves/bench.py build splicefuzz-fixed
```

Then:

```sh
./dev.sh bench python3 -B bench/triage/test_agreement.py
./dev.sh bench bench/triage/triage.py campaigns --cpus 4,5,6,7
./dev.sh bench bench/triage/triage.py measure --cpus 4,5,6,7 --output bench/triage/results/DATE.json
./dev.sh bench bench/triage/triage.py tables bench/triage/results/DATE.json
```

On four CPUs of a Ryzen 7 5700G that was busy with other work, `campaigns` took 96 minutes and `measure` 62. 27 minutes of the second were `tmin` on libplist, whose inputs are large. The load average was 6.7 when the campaigns started and about 20 at their end.

A campaign on libxml2 or OpenSSL does not repeat exactly, so their inputs will be others. `measure` says for each target whether its first campaign did.

`campaigns` keeps what is there, so the same command goes on after a stop. To begin again, remove `/bench/triage/result` in the volume. Names of targets after the command do a part of it. With `--trial`, both commands use other seeds and a twentieth of the executions, in a directory of their own. That takes about three minutes, and is no result.

**Core dumps.** A target that crashes would start the program that the host gives core dumps to. splicefuzz prevents that by itself, and everything else that runs a target here is started with `prlimit --core=1:1`. A limit of 0 would not be enough.

## What is done with each target

1. **The inputs** are all the files of `crashes/` and `hangs/` of all the campaigns. The same bytes from two campaigns count once.
2. **The truth.** Each input is run by hand. For a planted bug, the label is the mark that the program writes. For a library, it is the CVE whose rule in [`cve.toml`](../cves/README.md) the report meets, and otherwise the error and the function on top.
3. **The groups** are the ones of `splicefuzz triage`, once for each policy. It gets all the inputs of a target in one directory, with the layout of a campaign.
4. **The clusters** are the ones of CASR: `casr-san -o REPORT --stdin INPUT -- TARGET` for each input, or `casr-ubsan -i DIRECTORY -o DIRECTORY -- TARGET` with one input in the directory, and then `casr-cluster -c REPORTS CLUSTERS`.
5. **`tmin`** makes a sample of the inputs of each known bug smaller. The results are labelled and grouped again, by the steps 2 and 3.
6. **The other builds** of the planted bugs get the same inputs.

**CASR gets the same code at a fixed address.** It asks the kernel for addresses that are not random, which the container refuses, and it compares the address of a frame that has a function and no line. So its programs are linked with `-no-pie`, and `personality.c` tells it that its wish was granted. Without `-no-pie`, a trial had each input of `signed-overflow` in a cluster of its own, which was the fault of the bench and not of CASR.
