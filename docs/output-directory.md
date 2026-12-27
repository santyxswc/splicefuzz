# The output directory of a campaign

This is the specification of the directory in which splicefuzz keeps what a campaign finds. The crate [`splicefuzz-store`](../crates/splicefuzz-store) writes and reads it, and its tests check what is said here. [`splicefuzz fuzz`](cli.md#splicefuzz-fuzz) creates one, and [`splicefuzz lineage`](cli.md#splicefuzz-lineage) reads it.

```text
<out>/
  queue/id:000000              an input that others are made from: the seeds, and what a campaign with coverage adds
  crashes/id:000000,sig:06     an input that made the target crash, with the number of the signal
  hangs/id:000000              an input that timed out
  events.jsonl                 what happened, as JSON Lines
  splicefuzz/                  what only splicefuzz reads
    format                     the version of this layout
    seeds                      which file each seed was
    parameters                 what decides the campaign
    lineage/queue/000000       where each input comes from
    lineage/crashes/000000
    lineage/hangs/000000
    diagnostics/crashes/000000 what the target wrote on its standard error
    diagnostics/hangs/000000
```

The three directories at the top follow the layout of AFL, which other tools already read.

## Names

- A number is decimal and has at least six digits, with zeros on the left. From 1000000 on it has more, without zeros. It fits in 32 bits.
- The queue, the crashes and the hangs are counted apart, each from 0. The numbers of the queue have no gaps: the seeds come first, and each entry that is added has the next one. In the other two a number is missing if storing that finding failed.
- `sig:` is followed by the number of the signal, from 01 to 64, with two digits.
- An input has exactly one name. A reader refuses any other form, such as `id:0` or `id:000000,sig:6`.
- No part of a name comes from the target or from the name of a seed, and none is a time.
- A name that starts with `.splicefuzz-tmp-` is a file that is being written, or that a killed process left. Its contents mean nothing, and readers ignore it.

A colon is not allowed in file names on Windows, so the directory has to be packed in an archive before it is copied there.

## Contents

**Inputs** are the bytes that the target received, and nothing else.

**`splicefuzz/format`** is the line `splicefuzz-output 1`. It is the last file that is written when a campaign is created, after everything else is on the disk. A directory without it is not opened: the campaign was killed or failed before it started, and no file in it means anything. The number changes when a reader of version 1 could no longer read the directory correctly.

**`splicefuzz/seeds`** has a line for each seed: its number in the queue, its length in bytes, and the name that its file had, separated by one space. The name goes up to the end of the line. In it a backslash is written `\\`, and every byte that is not printable ASCII is written `\xNN`. It is there for people, and splicefuzz does not read it.

**`splicefuzz/parameters`** has what decides the campaign, apart from the seeds: with the same values and the same version, it can be run again. Each line is a word, a space and a value up to the end of the line, escaped like the names in `splicefuzz/seeds`. It is there for people, and splicefuzz does not read it.

```text
splicefuzz-parameters 1
version 0.2.0
seed 7
max-len 1048576
max-block 4096
max-stack 64
max-findings 4
coverage blind
max-edges none
buckets classic
calibration-runs 5
budget-executions 2000
timeout-us 1000000
target target/planted-overflow
argument @@
```

`max-block` and `max-stack` are limits of the mutator that no option changes. `coverage` is `edges`, or `blind` with [`--blind`](cli.md#splicefuzz-fuzz), and `max-edges` is the most edges that the target may have, or `none` if it is blind. `buckets` is the table of [`--buckets`](cli.md#splicefuzz-fuzz), and `calibration-runs` says how many times an entry is run when it enters, which no option changes. Both decide nothing in a blind campaign. `budget-executions` is `none` if the campaign has no budget or a time for one, and then the log says how many executions there were. There is a line `argument` for each argument and a line `env` for each variable, as `NAME=VALUE`. **The values of the variables can be secrets**: look at this file before you share the directory. The path of the output directory is not in it, so that two campaigns that repeat each other have the same file.

**`splicefuzz/lineage/`** has a text record for each input. It says that the input is a seed, or names an entry of the queue and the operations that were done to it. The format is specified in the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs) of `splicefuzz-core`. An entry of the queue only comes from one with a smaller number, so the records of an input form a **chain** that ends in a seed: a finding can come from entry 40, that one from entry 12, and that one from the seed 3. A reader refuses a record that names a later entry or the entry itself, a parent that is not there, and a finding that ends the chain itself. A finding always names a parent: a seed that is itself a finding comes from its own entry, with no operations. A record that says that a finding is a seed is refused.

**`splicefuzz/diagnostics/`** has the start of what the target wrote on its standard error, up to a limit that is 1 MiB by default. The target controls these bytes: they can have escape sequences for the terminal.

## The log

`events.jsonl` tells the campaign while it runs. Each line is a JSON object ([JSON Lines](https://jsonlines.org)) with the fields `schema`, which is `splicefuzz.event/1`, and `event`:

| `event` | When | Other fields |
| --- | --- | --- |
| `started` | First | `seed`, `entries` (seeds in the queue), `budget`, `progress` (how often there is a `progress` event), `max_findings`, `deterministic`, `coverage` |
| `seed_skipped` | After `started`, for each entry of the directory of seeds that is not used | `name`, `reason` |
| `seed_run` | A seed was run for the first time | `entry` (its number in the queue), `verdict` |
| `reproducibility_lost` | The first timeout. From there on the campaign may not repeat | `execution` |
| `finding_saved` | A finding is in the output directory | `verdict`, `execution`, `parent` (an entry of the queue), `operations` (how many were done to it; 0 if the finding is the entry itself) |
| `entry_added` | An input reached something new and is in the queue. Only with coverage | `entry`, `parent`, `operations`, `execution`, `novelty`, `positions` |
| `entry_calibrated` | A seed that completed, or a new entry, was run several times. Only with coverage | `entry`, `execution` (of its last run), `runs`, `reached`, `unstable`, `outcome`, `verdict`, `positions` |
| `progress` | Every second, or every 1000 executions with `--deterministic` | `executions`, `findings`, `coverage`, `elapsed_us` |
| `finished` | Last, if the campaign ended without an error | `executions`, `findings`, `stop`, `first_timeout`, `coverage`, `elapsed_us` |

```json
{"schema":"splicefuzz.event/1","event":"finding_saved","verdict":{"kind":"crashed","signal":6,"signal_name":"SIGABRT"},"execution":2,"parent":0,"operations":64}
```

- `budget` and `progress` are `{"executions":N}` or `{"duration_us":N}`. `budget` is `null` if there is none.
- `verdict` has the form that it has in [`repro`](cli.md#json), and `findings`, `stop` and `first_timeout` the one that they have in [`fuzz`](cli.md#summary-as-json).
- Executions are counted from 1, and the runs of the seeds and of the calibration count.
- **Without coverage, which is with `--blind`, there is no field `coverage` and no event `entry_added` or `entry_calibrated`.**
- `coverage` in `started` has `map_len` (positions of the map), `buckets` (`classic` or `v5`) and `calibration_runs`. In `progress` and `finished` it has the form that it has in [`fuzz`](cli.md#summary-as-json).
- `novelty` is `new_position` if the input reached a position that no input that completed had, and `new_bucket` if it only reached a known one another number of times. `positions` is how many were reached up to there, by all the inputs that completed.
- `reached` is how many positions some run of the entry reached, and `unstable` how many of them were not the same in all the runs. `outcome` is `stable`, `unstable`, `finding` if the last run crashed or timed out, or `unfinished` if the campaign ended before. Only with `finding` there is a `verdict`. The entry stays in the queue in every case.
- The first `finding_saved` with a crash is about `crashes/id:000000`, the second about `crashes/id:000001`, and so on. The timeouts and `hangs/` are the same. The seeds are the first entries of `queue/`, and each `entry_added` has the number of its file.
- Every string is printable ASCII, also after a JSON reader has undone its own escapes. Nothing that the target wrote is in the log.

A line is written whole, in one call and after what it tells. If the program is killed, the last line can be cut: **a reader has to ignore a last line without a line feed**. If the log cannot be written, for example because the disk is full, the campaign goes on and writes nothing more to it, and at the end there is a warning and the exit code is 4. The log is not synced, so its end can be lost if the power fails.

It is created once the directory is complete, only if there is nothing with that name, and it is not opened through a link.

## The part that repeats

`queue/`, `crashes/`, `hangs/`, `splicefuzz/lineage/`, `splicefuzz/format`, `splicefuzz/seeds` and `splicefuzz/parameters` are the **reproducible part**. They depend only on the files of the seeds, with their names, on the parameters, and on what the campaign decided. When the same version of splicefuzz stores the same inputs in the same order, these files are equal byte by byte, names included. The names of the seeds are in this part because they already decide the order of the queue.

`splicefuzz/diagnostics/` is not in it: a report has process numbers and addresses, which change in each execution. Neither is `events.jsonl`, which has times, nor are temporary files.

## How it is written

- The path must not exist, or be an empty directory. A link is refused. Nothing is ever overwritten, and a campaign cannot be resumed in this version.
- Directories have the mode 0700 and files 0600, because an input can show a bug that is not fixed yet. An empty directory that already existed keeps its own permissions, so choose one in which other users cannot write.
- A file is written under a temporary name and renamed without replacing. Whoever sees a final name sees all of the contents, also if the process was killed.
- The files of a finding, those of an entry that is added to the queue, and `format`, are also synced before they are renamed, and their directory after it. They are on the disk before the campaign goes on.
- The other files of a new campaign, which are the seeds, their lineage, the list of their names and the parameters, are not synced one by one. The whole file system is synced once when all of them are written, and `format` is created after that. If the power fails before, they can be lost or incomplete, and there is no `format`.
- An input is written after its lineage and its diagnostics. Whoever sees an input finds both. An entry of the queue has no diagnostics. There can be a lineage without its input, if the process was killed between the two.
- Before each file, its directory is opened again without following links, and compared with the one that the campaign created. If it is a link or another directory, nothing is written.

The file system has to support renaming without replacing (`RENAME_NOREPLACE`). Where it does not, creating the campaign fails.

## How it is read

A directory can have been edited, or come from somebody else, so nothing in it is trusted. Only regular files are read, without following links and up to a limit. A lineage record is decoded strictly.

The limits are not part of the format. The library reads inputs of up to 1 MiB by default, and a larger limit gives the same bytes: the limit only says when an operation is refused, and none of the recorded ones was. `splicefuzz lineage` reads with 256 MiB, which is the most that `--max-len` accepts.

**Rebuilding** an input follows its parents to a seed, and performs the operations from there. After each step the result is compared with the stored file, and the first difference is an error that names the input. This shows that the record and the files agree. It does not show that the seed is the original one: whoever changes a seed and everything that was made from it is not noticed.

## What is stable

Until 1.0 the layout can change between versions, and then the number in `format` changes too. Tools of others should rely only on `queue/`, `crashes/` and `hangs/` and their names, and accept more fields after a comma, because later versions can add them.
