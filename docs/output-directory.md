# The output directory of a campaign

This is the specification of the directory in which splicefuzz keeps what a campaign finds. The crate [`splicefuzz-store`](../crates/splicefuzz-store) writes and reads it, and its tests check what is said here. No command creates one yet.

```text
<out>/
  queue/id:000000              an input that others are made from: the seeds, in this version
  crashes/id:000000,sig:06     an input that made the target crash, with the number of the signal
  hangs/id:000000              an input that timed out
  splicefuzz/                  what only splicefuzz reads
    format                     the version of this layout
    seeds                      which file each seed was
    lineage/queue/000000       where each input comes from
    lineage/crashes/000000
    lineage/hangs/000000
    diagnostics/crashes/000000 what the target wrote on its standard error
    diagnostics/hangs/000000
```

The three directories at the top follow the layout of AFL, which other tools already read.

## Names

- A number is decimal and has at least six digits, with zeros on the left. From 1000000 on it has more, without zeros. It fits in 32 bits.
- The queue, the crashes and the hangs are counted apart, each from 0. The numbers of the queue have no gaps. In the other two a number is missing if storing that finding failed.
- `sig:` is followed by the number of the signal, from 01 to 64, with two digits.
- An input has exactly one name. A reader refuses any other form, such as `id:0` or `id:000000,sig:6`.
- No part of a name comes from the target or from the name of a seed, and none is a time.
- A name that starts with `.splicefuzz-tmp-` is a file that is being written, or that a killed process left. Its contents mean nothing, and readers ignore it.

A colon is not allowed in file names on Windows, so the directory has to be packed in an archive before it is copied there.

## Contents

**Inputs** are the bytes that the target received, and nothing else.

**`splicefuzz/format`** is the line `splicefuzz-output 1`. It is the last file that is written when a campaign is created, after everything else is on the disk. A directory without it is not opened: the campaign was killed or failed before it started, and no file in it means anything. The number changes when a reader of version 1 could no longer read the directory correctly.

**`splicefuzz/seeds`** has a line for each seed: its number in the queue, its length in bytes, and the name that its file had, separated by one space. The name goes up to the end of the line. In it a backslash is written `\\`, and every byte that is not printable ASCII is written `\xNN`. It is there for people, and splicefuzz does not read it.

**`splicefuzz/lineage/`** has a text record for each input. It says that the input is a seed, or names an entry of the queue and the operations that were done to it. The format is specified in the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs) of `splicefuzz-core`. An entry of the queue only comes from one with a smaller number. A finding always names a parent: a seed that is itself a finding comes from its own entry, with no operations. A record that says that a finding is a seed is refused.

**`splicefuzz/diagnostics/`** has the start of what the target wrote on its standard error, up to a limit that is 1 MiB by default. The target controls these bytes: they can have escape sequences for the terminal.

## The part that repeats

`queue/`, `crashes/`, `hangs/`, `splicefuzz/lineage/`, `splicefuzz/format` and `splicefuzz/seeds` are the **reproducible part**. They depend only on the files of the seeds, with their names, and on what the campaign decided. When the same version of splicefuzz stores the same inputs in the same order, these files are equal byte by byte, names included. The names of the seeds are in this part because they already decide the order of the queue.

`splicefuzz/diagnostics/` is not in it: a report has process numbers and addresses, which change in each execution. Neither are temporary files.

## How it is written

- The path must not exist, or be an empty directory. A link is refused. Nothing is ever overwritten, and a campaign cannot be resumed in this version.
- Directories have the mode 0700 and files 0600, because an input can show a bug that is not fixed yet. An empty directory that already existed keeps its own permissions, so choose one in which other users cannot write.
- A file is written under a temporary name and renamed without replacing. Whoever sees a final name sees all of the contents, also if the process was killed.
- The files of a finding, and `format`, are also synced before they are renamed, and their directory after it. They are on the disk before the campaign goes on.
- The other files of a new campaign, which are the seeds, their lineage and the list of their names, are not synced one by one. The whole file system is synced once when all of them are written, and `format` is created after that. If the power fails before, they can be lost or incomplete, and there is no `format`.
- An input is written after its lineage and its diagnostics. Whoever sees an input finds both. There can be a lineage without its input, if the process was killed between the two.
- Before each file, its directory is opened again without following links, and compared with the one that the campaign created. If it is a link or another directory, nothing is written.

The file system has to support renaming without replacing (`RENAME_NOREPLACE`). Where it does not, creating the campaign fails.

## How it is read

A directory can have been edited, or come from somebody else, so nothing in it is trusted. Only regular files are read, without following links and up to a limit. A lineage record is decoded strictly.

The limits are not stored. A campaign with inputs longer than the default of 1 MiB has to be read with the limit that it was written with.

**Rebuilding** an input follows its parents to a seed, and performs the operations from there. After each step the result is compared with the stored file, and the first difference is an error that names the input. This shows that the record and the files agree. It does not show that the seed is the original one: whoever changes a seed and everything that was made from it is not noticed.

## What is stable

Until 1.0 the layout can change between versions, and then the number in `format` changes too. Tools of others should rely only on `queue/`, `crashes/` and `hangs/` and their names, and accept more fields after a comma, because later versions can add them.
