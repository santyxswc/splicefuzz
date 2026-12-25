# The command line

There are two commands. `splicefuzz repro` runs a target once on an input, and `splicefuzz doctor` describes the host. There is no command that fuzzes yet.

```text
splicefuzz repro <INPUT> [--timeout 5s] [--max-len 1MiB] [--env NAME=VALUE]...
                 [--no-symbolize] [--no-core] [--format text|json]
                 -- <TARGET> [ARGUMENTS... @@]
splicefuzz doctor [--format text|json]
```

**The target is not confined.** It gets a deadline, a process group and a clean environment, and otherwise it can do what you can. Until v0.8.0, run what you do not trust in a disposable virtual machine or container ([threat model](threat-model.md)).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command finished. For `repro`, the target ended by itself, with any exit code, and that is not a finding. It does not mean that the target has no bugs |
| 1 | `repro` has a finding: the target crashed or did not end in time |
| 2 | The arguments or the input were refused |
| 3 | The target is missing or cannot be executed |
| 4 | The system failed, the output could not be written, or the verdict cannot be trusted: the target completed and left a sanitizer report |

`doctor` ends with 0 whatever it finds. A reader that closes the pipe early, as in `splicefuzz doctor | head -1`, does not change the exit code.

An error is one line on the standard error that starts with `splicefuzz: `, in both formats.

## `splicefuzz repro`

`INPUT` has to be a regular file. A symbolic link, a directory, a FIFO or a device is refused, and so is a file that is larger than `--max-len`. Links in the directories of the path are followed.

`TARGET` is what follows `--`. A name without a slash is looked up in `PATH`, where relative directories are skipped. Anything else is a path. The report shows the absolute path of what was executed.

The target reads the input from its standard input. If one of its arguments is `@@`, that argument becomes the path of a file with the input, and the standard input is empty. Only a whole argument is replaced: `--file=@@` is refused, because the target would receive it unchanged.

| Option | Default | Meaning |
| --- | --- | --- |
| `--timeout TIME` | `5s` | How long the target may run. A whole number followed by `s` or `ms`, or alone for seconds |
| `--max-len SIZE` | `1MiB` | Largest input. A whole number followed by `KiB`, `MiB` or `GiB`, or alone for bytes |
| `--env NAME=VALUE` | none | Sets a variable of the target. Can be repeated |
| `--no-symbolize` | off | Leaves addresses in the report instead of names |
| `--no-core` | off | Suppresses the core dump. Without it your own limits apply, because the dump is useful to whoever looks for the bug |
| `--format FORMAT` | `text` | `text` or `json` |

**Environment.** The target inherits no variable. It gets those of `--env`, and `ASAN_OPTIONS` and `UBSAN_OPTIONS` with the values that make an error end with a signal. Options given with `--env` are joined with them. One that contradicts them, such as `halt_on_error=0`, is refused.

**Names.** If `PATH` has `llvm-symbolizer`, the sanitizer uses it. Names with a version, such as `llvm-symbolizer-20`, are not looked for. The symbolizer has the environment of the target, so a `DEBUGINFOD_URLS` of yours does not reach it and it asks no server. If you pass that variable with `--env`, it does.

**Core dumps.** AddressSanitizer has a limit of its own: by default it disables the core dump of a program built with it (its option `disable_coredump`). `--env ASAN_OPTIONS=disable_coredump=0` leaves the decision to your limits.

**What the report is worth.** The report is text that the target wrote. `repro` warns when it does not add up:

- The target completed and there is a report. The exit code is then 4.
- The report names another process than the one that was started. A child wrote it, or it is forged.
- There are several reports. Only the last one is read.
- Some process that the target left could not be ended.

A target that knows this can still forge a report without any warning. Only the verdict comes from the operating system.

**What is printed.** Bytes of the target outside printable ASCII are written as `\xNN`, and a backslash as `\\`. In the text, each line that the target wrote starts with `|`. Colour is used only if the output is a terminal and `NO_COLOR` is not set. At most 1 MiB of the standard error is kept, and the text shows the first 16 KiB. The standard output of the target is discarded.

### Example

The program is [`testing/programs/heap-overflow.c`](../testing/programs/heap-overflow.c), which writes one byte past the end of a block of 16. It ignores its input, so any file will do:

```sh
./dev.sh clang -g -fsanitize=address testing/programs/heap-overflow.c -o target/heap-overflow
./dev.sh cargo run --quiet --package splicefuzz-cli -- repro --no-core README.md -- target/heap-overflow
```

The output, without the memory map at the end of the report:

```text
verdict    crashed with SIGABRT (signal 6)
elapsed    22.4 ms
input      README.md (6670 bytes)
target     /work/target/heap-overflow
report     AddressSanitizer: heap-buffer-overflow
access     write of 1 byte at 0x7bd1527e0020
stack
  #0   main /work/testing/programs/heap-overflow.c:18:22
  #1   /lib/x86_64-linux-gnu/libc.so.6+0x29ca7
  #2   __libc_start_main /lib/x86_64-linux-gnu/libc.so.6+0x29d64
  #3   _start /work/target/heap-overflow+0x2d350
standard error: 2631 bytes
  | =================================================================
  | ==14==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7bd1527e0020 at pc 0x55be948c8728 bp 0x7ffde6be8850 sp 0x7ffde6be8848
  | WRITE of size 1 at 0x7bd1527e0020 thread T0
  |     #0 0x55be948c8727 in main /work/testing/programs/heap-overflow.c:18:22
  |     #1 0x7fb153577ca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7) (BuildId: e907bd205d03af51e2d0b55c81ba97353bd2e3f5)
  |     #2 0x7fb153577d64 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d64) (BuildId: e907bd205d03af51e2d0b55c81ba97353bd2e3f5)
  |     #3 0x55be947d5350 in _start (/work/target/heap-overflow+0x2d350) (BuildId: 0f7a78c7e868e464cf91ab2eed6416e614a32462)
  |
  | 0x7bd1527e0020 is located 0 bytes after 16-byte region [0x7bd1527e0010,0x7bd1527e0020)
  | allocated by thread T0 here:
  |     #0 0x55be948854d8 in malloc (/work/target/heap-overflow+0xdd4d8) (BuildId: 0f7a78c7e868e464cf91ab2eed6416e614a32462)
  |     #1 0x55be948c86cf in main /work/testing/programs/heap-overflow.c:14:28
  |     #2 0x7fb153577ca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7) (BuildId: e907bd205d03af51e2d0b55c81ba97353bd2e3f5)
  |
  | SUMMARY: AddressSanitizer: heap-buffer-overflow /work/testing/programs/heap-overflow.c:18:22 in main
```

### JSON

With `--format json` the output is one object. This is the same run, with only the first frame of the first stack and the beginning of `diagnostics.text`:

```json
{
  "schema": "splicefuzz.repro/1",
  "verdict": {
    "kind": "crashed",
    "signal": 6,
    "signal_name": "SIGABRT"
  },
  "finding": true,
  "contradictory": false,
  "elapsed_us": 24608,
  "input": {
    "path": "README.md",
    "size": 6670
  },
  "target": "/work/target/heap-overflow",
  "pid": 14,
  "cleanup_complete": true,
  "sanitizer": {
    "status": "asan",
    "report": {
      "pid": 14,
      "reports_seen": 1,
      "kind": "heap-buffer-overflow",
      "access": "write",
      "access_size": 1,
      "address": "0x7c19e71e0020",
      "pc": "0x55c9c8518728",
      "thread": 0,
      "hints": {
        "address_in_zero_page": false,
        "pc_in_zero_page": false,
        "high_address": false
      },
      "summary": "heap-buffer-overflow /work/testing/programs/heap-overflow.c:18:22 in main",
      "stacks": [
        {
          "role": "error",
          "frames": [
            {
              "index": 0,
              "pc": "0x55c9c8518727",
              "function": "main",
              "file": "/work/testing/programs/heap-overflow.c",
              "line": 18,
              "column": 22,
              "module": null,
              "module_offset": null,
              "build_id": null
            }
          ],
          "omitted_frames": 0
        }
      ],
      "omitted_stacks": 0,
      "omitted_lines": 0,
      "truncated": false
    }
  },
  "report_pid_matches": true,
  "symbolization": {
    "symbolizer": "program",
    "path": "/usr/lib/llvm-23/bin/llvm-symbolizer",
    "symbolized": true,
    "reason": null
  },
  "warnings": [],
  "diagnostics": {
    "size": 2631,
    "near_limit": false,
    "text": "============================================================..."
  }
}
```

- `verdict.kind` is `completed`, with `exit_code`; `crashed`, with `signal` and `signal_name`; or `timed_out`.
- `finding` is `true` for a crash and a timeout. `contradictory` is `true` for the case with the exit code 4.
- `sanitizer.status` is `none`; `asan`, with `report`; or `malformed`, with `error`. Reports of UndefinedBehaviorSanitizer are not read yet and count as `none`.
- `report_pid_matches` and `symbolization.symbolized` are `null` if there is nothing to say.
- `symbolization.symbolizer` is `program`, with `path`; `not_found`; or `disabled`. `reason` says why there are no names.
- The role of a stack is `error`, `freed_by`, `allocated_by` or `other`.
- Addresses are strings, because many readers of JSON round large numbers.
- `diagnostics.near_limit` says that less than 64 KiB of the capture were left, so the end may be missing. A write that does not fit is lost whole, and a single one of more than 64 KiB can be lost without this sign.
- `warnings` has sentences for people. Programs should read the other fields.

Every string is printable ASCII, also after a JSON reader has undone its own escapes. A name that is too long ends in `\[N bytes omitted]`, which the target cannot write.

## `splicefuzz doctor`

It looks at the kernel, the limits and the tools, and says what splicefuzz does about each one in this version. It changes nothing. The only program it runs is `clang`, with a deadline, to ask for its version and its libraries.

The status is `ok`; `warning`, if there is a limitation; `missing`; or `unknown`, if it could not be found out. The layers of confinement are reported and **not used yet**.

This is the output in the development container (`./dev.sh cargo run --quiet --package splicefuzz-cli -- doctor`), which denies namespaces. With `./dev.sh userns` in place of `./dev.sh` the four of them are `available`.

```text
ok       kernel: 7.3.9-arch1-1
         Running a target needs Linux 5.11 or newer.
ok       container: probably: /.dockerenv exists
         This is a guess. A container often denies namespaces that its host allows, and the core pattern below is the one of the host.
ok       cpus: 4
         This version runs one target, once, and needs only one.
warning  cpu_governor: powersave
         It makes measurements of speed vary unless it is `performance`. It does not change a verdict, and splicefuzz does not touch it.
ok       pidfd: available
         It is used to wait for the target with a deadline.
ok       child_subreaper: available
         It is used to find and kill the processes that a target leaves behind.
ok       core_pattern: |/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F %I
         The kernel starts this program for each crash. By default `repro` leaves the limits of the user, so a crash may leave a dump. With `--no-core` splicefuzz limits the dump to 1 byte, which the kernel treats as an order not to start the program. A limit of 0 would not stop it.
missing  namespace_user: denied: Operation not permitted (os error 1)
         It is what lets a normal user create the others. This version only reports it: the target is not confined yet.
missing  namespace_user_pid: denied: Operation not permitted (os error 1)
         It would end every process of a target at once. This version only reports it: the target is not confined yet.
missing  namespace_user_net: denied: Operation not permitted (os error 1)
         It would leave a target without network. This version only reports it: the target is not confined yet.
missing  namespace_user_mount: denied: Operation not permitted (os error 1)
         It would hide the files of the user from a target. This version only reports it: the target is not confined yet.
ok       landlock: ABI 11
         It would limit which files a target can open. This version only reports it: the target is not confined yet.
missing  memory_cgroup: not delegated to this process
         It would limit the memory of a target. This version only reports it: the target is not confined yet.
ok       clang: Debian clang version 23.1.9 (++20261222104032+e3402e4cd501-1~exp1~20261222104045.109) in /usr/lib/llvm-23/bin/clang
         It is what compiles a target with the sanitizers. splicefuzz does not compile anything yet.
ok       asan_runtime: /usr/lib/llvm-23/lib/clang/23/lib/linux/libclang_rt.asan-x86_64.a
         A target cannot be linked with -fsanitize=address without it.
ok       ubsan_runtime: /usr/lib/llvm-23/lib/clang/23/lib/linux/libclang_rt.ubsan_standalone-x86_64.a
         A target cannot be linked with -fsanitize=undefined without it.
ok       llvm_symbolizer: /usr/lib/llvm-23/bin/llvm-symbolizer
         `repro` gives it to the sanitizer, so that reports have functions and lines.
```

With `--format json` there is an object for each check, always the same ones in the same order. This is the first:

```json
{
  "schema": "splicefuzz.doctor/1",
  "checks": [
    {
      "name": "kernel",
      "status": "ok",
      "value": "7.3.9-arch1-1",
      "note": "Running a target needs Linux 5.11 or newer."
    }
  ]
}
```
