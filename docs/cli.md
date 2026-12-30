# The command line

There are ten commands. `splicefuzz cc` and `splicefuzz c++` compile a target. `splicefuzz fuzz` runs a target on random changes of some seeds, keeps the inputs that reach new edges of it, and saves those that make it crash or hang. `splicefuzz showmap` lists the edges that one input reaches, or with `--cmp` what the target compares. `splicefuzz cmin` copies the few files of a corpus that reach what all of them do. `splicefuzz lineage` rebuilds one of those inputs from its seed. `splicefuzz repro` runs a target once on an input. `splicefuzz triage` runs the findings of a campaign again and puts them in groups, and `splicefuzz tmin` makes one of them smaller. `splicefuzz doctor` describes the host.

**A target has to be compiled with `splicefuzz cc`** for `fuzz`, `showmap`, `cmin` and `tmin --keep edges`. `fuzz --blind` takes any program, and only finds the bugs that are close to the seeds.

```text
splicefuzz cc [--asan] [--ubsan] [--driver] [--cmp] -- <ARGUMENTS OF clang...>
splicefuzz c++ [--asan] [--ubsan] [--driver] [--cmp] -- <ARGUMENTS OF clang++...>
splicefuzz fuzz -i <SEEDS> -o <OUTPUT> [--seed N] [--budget 1000000x|30m]
                [--deterministic] [--max-findings 8] [--buckets classic|v5]
                [--max-edges 1048576 | --blind]
                [--schedule explore|fast|uniform] [--no-favored] [--trim]
                [--cost time|work] [-x <DICTIONARY>]... [--no-splice] [--walk]
                [--block-sizes small|even] [--cmp] [--auto-dictionary]
                [--executor auto|forkexec|forkserver|persistent] [--iterations 1000]
                [--quiet] [--timeout TIME] [--hang-timeout TIME] [--max-len 1MiB]
                [--env NAME=VALUE]...
                [--file-size-limit 1GiB] [--memory-limit 2GiB] [--oom-is-bug]
                [SANDBOX] [--sandbox-restart 50000]
                [--format text|json]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz showmap <INPUT> [--cmp] [--max-edges 1048576] [--timeout 5s]
                   [--max-len 1MiB] [--env NAME=VALUE]... [--no-symbolize]
                   [--no-core]
                   [--file-size-limit 1GiB] [--memory-limit 2GiB] [--oom-is-bug]
                   [SANDBOX]
                   [--format text|json]
                   -- <TARGET> [ARGUMENTS... @@]
splicefuzz cmin -i <CORPUS> -o <REDUCED> [--timeout 5s] [--max-len 1MiB]
                [--max-edges 1048576] [--buckets classic|v5] [--no-check]
                [--env NAME=VALUE]... [--format text|json]
                [--file-size-limit 1GiB] [--memory-limit 2GiB] [--oom-is-bug]
                [SANDBOX]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz lineage <INPUT> [-o <FILE>] [--format text|json]
splicefuzz repro <INPUT> [--timeout 5s] [--max-len 1MiB] [--env NAME=VALUE]...
                 [--no-symbolize] [--no-core] [--format text|json]
                 [--file-size-limit 1GiB] [--memory-limit 2GiB] [--oom-is-bug]
                 [SANDBOX]
                 -- <TARGET> [ARGUMENTS... @@]
splicefuzz triage <DIRECTORY> [--report <REPORT>] [--source-root <SOURCE>]
                  [--signature-frames 3] [--signature-by function|line]
                  [--max-findings 10000] [--max-groups 1000]
                  [--timeout 5s] [--hang-timeout TIME] [--max-len 1MiB]
                  [--env NAME=VALUE]... [--no-symbolize] [--no-core]
                  [--file-size-limit 1GiB] [--memory-limit 2GiB] [--oom-is-bug]
                  [SANDBOX]
                  [--format text|md|json|sarif]
                  -- <TARGET> [ARGUMENTS... @@]
splicefuzz tmin <INPUT> -o <MINIMAL> [--keep signature|edges] [--budget 10000]
                [--signature-frames 3] [--signature-by function|line]
                [--max-edges 1048576] [--timeout 5s] [--max-len 1MiB]
                [--env NAME=VALUE]... [--no-symbolize] [--format text|json]
                [--file-size-limit 1GiB] [--memory-limit 2GiB] [--oom-is-bug]
                [SANDBOX]
                -- <TARGET> [ARGUMENTS... @@]
splicefuzz doctor [--format text|json]
```

`[SANDBOX]` stands for the options of [the sandbox](#sandbox): `[--sandbox auto|require|off] [--sandbox-hide PATH]... [--sandbox-show PATH]... [--sandbox-write PATH]... [--sandbox-tmp-size 64MiB] [--process-limit 256]`.

**The target runs in [a sandbox](#sandbox) where the system allows it.** It also gets a deadline, a clean environment and [limits on what it uses](#limits). Where namespaces are denied it has less of the sandbox, and with `--sandbox off` it can do what you can. Run what you do not trust in a disposable virtual machine or container ([threat model](threat-model.md)).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command finished. For `repro`, `showmap`, `fuzz` and `cmin`, the target ended by itself in every run, with any exit code, and that is not a finding. It does not mean that the target has no bugs. For `lineage`, the rebuilt bytes are the stored ones. For `triage`, no input made the target fail again. For `tmin`, the result was written |
| 1 | `repro`, `showmap`, `fuzz` or `cmin` has a finding: the target crashed or did not end in time. For `fuzz`, also if a new process did not do it again. For `cmin`, with at least one file, and the reduced corpus is complete. For `triage`, there is at least one group |
| 2 | The arguments, the input, the seeds, the output directory or a path of `--sandbox-hide`, `--sandbox-show` or `--sandbox-write` were refused. For `tmin`, also an input that does not do the same each time, or with nothing to keep |
| 3 | The target is missing or cannot be executed. Also that it needs something that [the sandbox](#sandbox) hides, or that `--sandbox require` finds a layer missing or splicefuzz cannot confine itself. For `showmap`, `cmin` and `tmin --keep edges`, and for `fuzz` without `--blind`, also that it was not compiled with `splicefuzz cc`, that it has more edges than `--max-edges`, or that its coverage cannot be read for another reason. For `showmap --cmp`, also that it was compiled without `--cmp`. For `fuzz`, also that it cannot do what [`--executor`](#how-an-input-is-run) needs |
| 4 | The system failed, a process of splicefuzz was killed, or the output or a file of the campaign could not be written. For `fuzz`, also that a target that worked cannot be started again. For `repro`, also that the verdict cannot be trusted: the target completed and left a sanitizer report. For `triage`, also that this happened and there is no group. For `lineage`, also that the output directory contradicts itself |
| 5 | For `repro` and `showmap`: the target went over [a limit](#limits) of splicefuzz. It did not fail, and it did not end by itself. The other commands count or list such an input, and it does not change their code |

A campaign that is interrupted with Ctrl-C ends with 0 or 1, like one whose budget is spent. If its log could not be written, it ends with 4, also if there are findings.

**Links.** The path of the seeds, of the output directory and of the input of `repro`, `showmap` and `tmin` must not end in a symbolic link: it is refused, with the code 2. The directories on the way to it can be links. For `lineage`, the input, the directory it is in and the output directory must not be links. Inside a directory that splicefuzz reads, no link is followed. The target can be a link, like any program.

`cc` and `c++` end with the code of the compiler, which can be any of these with another meaning. [Their section](#splicefuzz-cc) says which codes are of the wrapper.

`doctor` ends with 0 whatever it finds. A reader that closes the pipe early, as in `splicefuzz doctor | head -1`, does not change the exit code.

An error is one line on the standard error that starts with `splicefuzz: `, in both formats.

## Sandbox

Every command that runs a target (`fuzz`, `repro`, `showmap`, `cmin`, `triage` and `tmin`) puts it in namespaces of its own and denies it files with [Landlock](https://docs.kernel.org/userspace-api/landlock.html), as far as the system allows that to a normal user. All of it came with v0.8.0:

| Option | Default | Meaning |
| --- | --- | --- |
| `--sandbox MODE` | `auto` | `auto` uses the layers that work here. `require` refuses to run the target if one is missing. `off` uses none |
| `--sandbox-hide PATH` | | Hides one more file or directory. Can be repeated |
| `--sandbox-show PATH` | | Shows a file or a directory that is hidden, read-only. Can be repeated. It must have no other mount in it |
| `--sandbox-write PATH` | | Lets the target write in a file or a directory, and puts it back if it is hidden. Can be repeated. It cannot be `/`, nor the output of the command, something in it or a directory above it, nor have something in it that is hidden |
| `--sandbox-tmp-size SIZE` | `64MiB` | How much fits in the temporary directories together, with the layer `mount`. They can have one file for each 1024 bytes of it, and never fewer than 1024 |
| `--process-limit N` | `256` | How many processes and threads the target can have at the same time, or `none`. Without the sandbox there is no such limit, because the kernel would count every process of yours |
| `--sandbox-restart N` | `50000` | Only in `fuzz`: after how many inputs a target that stays alive is started again in a new sandbox, or `none` |

There are eight layers, and the output names the ones that are in place:

| Layer | What the target gets |
| --- | --- |
| `user` | Your own user number, and no privilege. All the others but `landlock` need it |
| `pid` | It sees no process but its own, and **nothing that it starts outlives it** |
| `network` | No network. Not even the machine itself can be reached |
| `mount` | **Hidden, as empty directories:** your home, `/root`, `/run`, `/mnt`, `/media`, `/dev/mqueue`, the output directory of the command and what `--sandbox-hide` names. **New and empty:** `/tmp`, `/var/tmp` and `/dev/shm`, with a maximum size. `TMPDIR` is the first of them, unless `--env` says something else |
| `proc` | A `/proc` with its own processes |
| `process_limit` | At most `--process-limit` processes and threads |
| `ipc` | It finds none of the System V objects and message queues of the machine |
| `landlock` | **It writes nowhere but in its temporary directories, in five devices and in what `--sandbox-write` names.** What else it is denied depends on [the kernel](#what-landlock-denies). Where the layer `mount` is missing, it [hides files too](#without-namespaces) |

**The program is always there**, also if it is in a hidden directory. What it needs from there is not: a library, a configuration, a file among its arguments. The file that takes the place of `@@` needs nothing.

**It is not a boundary for everything.** The target can still read every file that is not hidden and that you can read. Its memory is only limited by [`--memory-limit`](#memory), for each process. [The threat model](threat-model.md#what-the-sandbox-leaves-open) has the list.

### What Landlock denies

Each version of its interface, the ABI, can deny more than the one before. splicefuzz asks the kernel and uses all of this that it has. **The output names what was denied in that run, and nothing else.** If the kernel is older than the last row that splicefuzz uses, the output also names what was left open, after `too old to deny`: with ABI 8 that is `unix_sockets, udp`.

| ABI | Linux | What splicefuzz denies since then | Name in the output |
| --- | --- | --- | --- |
| 1 | 5.13 | Writing, creating and removing files, directories, links, sockets, fifos and devices | |
| 2 | 5.19 | Linking and renaming from one directory to another, which ABI 1 denies always | |
| 3 | 6.2 | Truncating a file. **This is the oldest one that is used**: before it, a target could empty every file that you can write | `writes` |
| 4 | 6.7 | Taking a TCP port and connecting to one | `tcp` |
| 5 | 6.10 | Commands (`ioctl`) for a device that the target opens itself | `device_ioctl` |
| 6 | 6.12 | Abstract Unix sockets of other processes, and signals to them | `abstract_sockets`, `signals` |
| 7, 8 | 6.15, 7.0 | Nothing. They are about the log and about programs with threads | |
| 9 | 7.1 | Connecting to a Unix socket with a path that another process created | `unix_sockets` |
| 10 | 7.2 | Taking a UDP port and sending to one | `udp` |

ABI 11 and 12 add nothing that splicefuzz uses. `--sandbox require` needs the layer, and not the newest ABI.

**What the target can write:**

- `/tmp`, `/var/tmp` and `/dev/shm`, which are its own, or [one directory](#without-namespaces) without the layer `mount`.
- The devices `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random` and `/dev/urandom`.
- What `--sandbox-write` names. If the program itself is in there, the target can change it for the next run.
- What it was given open: the standard streams and what it shares with splicefuzz. A file that it opens again through `/proc/self/fd` is checked as any other.

It cannot write in `/proc`, so a program cannot give a name to another of its threads (`pthread_setname_np` works for the thread that calls it). It cannot write in `/dev/tty`. With ABI 5 `isatty` on a device that it opened fails with `EACCES` and not with `ENOTTY`, and the answer is still no. The sanitizers need nothing more than this.

### Without namespaces

Most containers deny them. Landlock then does what it can of the work of the others:

- **What is hidden cannot be read, listed or executed**, and neither can the `/tmp`, `/var/tmp` and `/dev/shm` of the machine. The target can find out that something is there, with its size and its dates, if it knows the name.
- Landlock can only allow. So everything next to what is hidden is allowed one by one, when the target starts. **A file that appears there later cannot be read**, and the directories above what is hidden cannot be listed: `ls /` fails. If one of them has more than 4096 entries, the target does not start, and the error names it. Choose another output directory then, or `--sandbox off`.
- **It gets one temporary directory of its own**, and `TMPDIR` names it. It is in the one of the system, with a random name and for your user only, and it is removed when the target has ended. **Nothing limits its size.** A program that writes in `/tmp` by its name gets an error, and so do `shm_open` and `sem_open`: give it `--sandbox-write PATH`, or `--sandbox off`. Its name starts with `splicefuzz-target-`. If splicefuzz is killed, it is removed all the same. If its [auxiliary process](#the-fuzzer-confines-itself) is killed too, it stays.
- The network, the signals and the sockets are denied as far as the table above says.
- Nothing hides the other processes, and nothing limits how many the target has. What it leaves is looked for and ended, as without a sandbox. A program that creates processes faster than they are ended can leave one.

### The fuzzer confines itself

A target chooses every byte that splicefuzz reads from it. If one of them ever found an error in splicefuzz, whoever chose it could do what you can. So where the layer `landlock` works, splicefuzz also gives up its own rights, before the target runs for the first time:

- **It writes only in its output and reads only its output and what is in this table.** What else it needs, it reads before.
- **It executes nothing.** Another process of splicefuzz, the *auxiliary process*, starts the target. It can start that one and nothing else, and reads nothing that a target writes.
- It has no network, and reaches no other process with a signal, as far as [the kernel can deny it](#what-landlock-denies). It cannot trace one either.

| Command | Writes in | Reads |
| --- | --- | --- |
| `fuzz`, `cmin` | the output directory | the output directory. The seeds, the corpus and the dictionaries were read before |
| `triage` | the directory of `--report`, if there is one | that one, and the directory of the campaign |
| `tmin` | the file of `-o`, which it opened before | nothing |
| `repro` | nothing | nothing |
| `showmap` | *not confined* | It starts a symbolizer on files that the target names, and that cannot be fixed before |

`--sandbox off` turns it off too. `--sandbox require` refuses to run if it does not work, except in `showmap`. With `auto` the output says why it is missing. If the auxiliary process is killed, the command ends with the code 4, and there is no verdict about the input that was running. What a campaign wrote until then can be used.

In a list of processes the auxiliary process is `/proc/self/exe __splicefuzz-auxiliary`. It ends with splicefuzz, also if that is killed, and it removes the temporary directory of the target then. The file of `tmin -o` is there while the command runs, empty and without permissions, and goes away if there is no result.

### What the output says

A line `sandbox` in the text of every command, and in `fuzz` also one on the standard error before the campaign starts:

```text
sandbox    user, pid, network, mount, proc, process_limit, ipc, landlock; no process outlives it; denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by mounts; the engine writes only /work/target/campaign, reads only /work/target/campaign, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
```

Where the system denies the namespaces, as in the default container of Docker, Landlock is what is left, and the line says why:

```text
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/campaign, reads only /work/target/campaign, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
```

The last part is about [the fuzzer itself](#the-fuzzer-confines-itself).

The JSON of every command has it in the object `sandbox`. The state of a layer is `in_place`, `missing`, with a reason, or `off`. This one is of the container of `./dev.sh userns`, where the home is `/tmp`. **The examples of JSON in the rest of this document leave this object out.**

```json
"sandbox": {
  "mode": "auto",
  "layers": [
    {
      "name": "user",
      "state": "in_place",
      "reason": null
    },
    {
      "name": "pid",
      "state": "in_place",
      "reason": null
    },
    {
      "name": "network",
      "state": "in_place",
      "reason": null
    },
    {
      "name": "mount",
      "state": "in_place",
      "reason": null
    },
    {
      "name": "proc",
      "state": "in_place",
      "reason": null
    },
    {
      "name": "process_limit",
      "state": "in_place",
      "reason": null
    },
    {
      "name": "ipc",
      "state": "in_place",
      "reason": null
    },
    {
      "name": "landlock",
      "state": "in_place",
      "reason": null
    }
  ],
  "landlock": {
    "abi": 11,
    "denied": [
      "writes",
      "tcp",
      "device_ioctl",
      "abstract_sockets",
      "signals",
      "unix_sockets",
      "udp"
    ],
    "not_denied": []
  },
  "hidden_by": "mounts",
  "hidden": [
    "/tmp",
    "/root",
    "/run",
    "/mnt",
    "/media",
    "/dev/mqueue"
  ],
  "writable": [],
  "tmp_size": 67108864,
  "process_limit": 256,
  "engine": {
    "state": "in_place",
    "reason": null,
    "landlock": {
      "abi": 11,
      "denied": [
        "writes",
        "tcp",
        "device_ioctl",
        "abstract_sockets",
        "signals",
        "unix_sockets",
        "udp"
      ],
      "not_denied": []
    },
    "readable": [],
    "writable": []
  }
}
```

`landlock` is `null` if the layer is not in place. Its `not_denied` has the names that a newer kernel would deny and this one left open. `hidden_by` is `mounts`, `landlock` or `null`, and `writable` has the paths of `--sandbox-write`. `tmp_size` is `null` without the layer `mount`. `engine` is about [the fuzzer itself](#the-fuzzer-confines-itself), and this one is of `repro`, which reads and writes no file after its start. Its `state` is one of the three of a layer, `readable` and `writable` are the directories and files that it could still open, and `landlock` has the same form as the other one, or is `null`.

`splicefuzz/parameters`, in the output directory of a campaign, has it too, and `triage` puts the options of the sandbox in the command of each package and the object in `report.json`.

### When a target does not work in it

- **It cannot find a library, or the interpreter of a script.** The first run ends with an error, with the code 3, that lists what is hidden. Show it with `--sandbox-show`.

```text
splicefuzz: /work/target/app/reader cannot start in the sandbox: a shared library was not found. These are hidden: /tmp, /root, /run, /mnt, /media, /dev/mqueue, /work/target/app, /var/tmp, /dev/shm. Show what it needs with `--sandbox-show PATH`, or run it with `--sandbox off`
```

- **It completes at once with an error of its own**, because a file that it needs is hidden. splicefuzz cannot tell that from any other exit code. Look at what it writes with `repro`.
- **Its arguments have relative paths and you are in your home.** The working directory is hidden then, and the target starts in its empty temporary directory. A warning says so. Give absolute paths, and show them.
- **It has to write somewhere**, and gets the error `Permission denied`. `--sandbox-write` is for that. Do not give it a directory with something that you want to keep.
- **It needs the network or a service.** There is no way to give it only that. Use `--sandbox off`.
- **A sanitizer gives no names**, because its symbolizer is in your home. A warning says which path to show.

If a step fails that worked at the start, the run stops with an error. The target never runs with less than what was announced. If somebody kills the launcher, which is the process between splicefuzz and the target, that is an error too, and no verdict.

### What it costs

Each start of the target takes longer: by about 0.5 ms where Landlock is the only layer and 2 ms with every layer, on the machine where it was measured, with the static program of a release. `elapsed` in the output of `repro` has that time. The process that starts the target takes [about a millisecond more](performance.md#what-the-confinement-of-the-engine-costs), once for each command. A campaign with `--executor forkexec` pays a start for every input, and the other two only when the target starts again. Where namespaces are denied, it also grows with the number of files next to the output directory and next to everything else that is hidden. Up to 256 of them are looked for once and kept, and with more each start looks for them again. [`docs/performance.md`](performance.md#what-the-sandbox-costs) has the numbers.

`--sandbox-restart` is about what a target leaves in its temporary directories. The processes of an input are ended before the next one in any case, but a file in `/tmp` stays for the inputs after it, until there is no room.

### Where it works

These are places where somebody ran `splicefuzz doctor`, or the tests of the sandbox. The first seven layers need user namespaces, so they work together or not at all:

| Place | `user`, `pid`, `network`, `mount`, `proc`, `process_limit`, `ipc` | `landlock`, and with it the fuzzer confines itself |
| --- | --- | --- |
| The development container, `./dev.sh`, with the default seccomp profile of Docker | denied: `cannot create the namespaces: Operation not permitted` | works, ABI 11 |
| The same with `./dev.sh userns` | work | works, ABI 11 |
| A hosted runner of GitHub (Ubuntu, Linux 7.0.0-1018-aws), outside of a container | denied as it comes: `cannot map the user: Permission denied` | works, ABI 8 |
| The same runner, in the plain container | denied: `cannot create the namespaces: Operation not permitted` | works, ABI 8 |
| The same runner, in the container of `./dev.sh userns` | denied as it comes: `cannot map the user: Permission denied` | works, ABI 8 |
| That container, and the runner itself, after `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`, which is how CI runs the tests of the sandbox | work | works, ABI 8 |
| The development machine (Arch Linux, Linux 7.3.11), outside of a container | work | works, ABI 11 |

The last row is from a static program, built in the container and run outside of it. CI keeps the answer of `doctor` of each run in the artifact `doctor`. **On a hosted runner, as it comes, Landlock is the only layer.**

**Ubuntu** lets a program without an AppArmor profile of its own create a user namespace and then gives it no capability there, so nothing can be done in it. `doctor` and the line `sandbox` then say `cannot map the user: Permission denied`. The setting `kernel.apparmor_restrict_unprivileged_userns=0` turns that off for the whole machine, which is a decision about the machine and not about splicefuzz. `doctor` names the setting that denies it on your machine, if it finds one: this one, `kernel.unprivileged_userns_clone` of Debian and others, or `user.max_user_namespaces`.

## Limits

Every command that runs a target (`fuzz`, `repro`, `showmap`, `cmin`, `triage` and `tmin`) limits what it can use:

| Option | Default | Meaning |
| --- | --- | --- |
| `--file-size-limit SIZE` | `1GiB` | How large a file can be that the target writes. A whole number followed by `KiB`, `MiB` or `GiB`, or alone for bytes, or `none`. It has to be more than 1 MiB, which is what is kept of the standard error |
| `--memory-limit SIZE` | `2GiB` | How much memory the target can have, in the same form. What it means depends on [the sanitizers of the target](#memory) |
| `--oom-is-bug` | off | An allocation that a sanitizer refuses ends the target with a report, and is a finding. Without it, `malloc` gives a null pointer |

The limits are set in the new process before it executes the target, and it cannot raise them. The one for a single allocation with a sanitizer is different: the sanitizer keeps it, inside the target. Its children have the same ones, and so have the copies that a forkserver makes. If one cannot be set, the target is not started and that is an error. If the hard limit of the shell where splicefuzz runs is lower, it is the one that is in place, and the output says so. The line `limits` of `fuzz`, `repro` and `triage`, and the object `limits` in the JSON of every command, have what was in place.

**They are not confinement.** Each file has its own limit, so a target that writes many files can still fill a disk. How many processes there are is limited by [the sandbox](#sandbox), and by nothing without it.

### The size of a file

A target that writes past the limit gets a signal from the kernel, SIGXFSZ, and ends. Its verdict is `ended at the limit on the size of a file`, and that is **no finding**: splicefuzz stopped it, and it says nothing about a bug. `repro` and `showmap` end with the code 5.

- `fuzz` counts these inputs in the line `over limit` of the summary, and goes on. They are not saved and do not enter the queue. There is a warning if they are more than half of the executions: such a target needs a higher limit or other seeds.
- `cmin` does not keep them and lists them. `triage` lists them under `not again`. `tmin` never accepts one as smaller, and refuses one as its input.
- A target that ignores the signal gets an error from `write`, and what it does then is its own verdict. The file is not larger in any case.
- A target can send this signal to itself. That looks the same, and hides nothing that ending with the code 0 would not hide. With `--file-size-limit none` it is a crash like any other signal.
- If a shell script starts the program, the shell sees the signal and the script completes with the code 153.

The memory that splicefuzz shares with the target is not a file of the target, so the limit does not cut its coverage.

### Memory

**Without a sanitizer** the limit is the address space of each process (`RLIMIT_AS`). `malloc` gives a null pointer when it is spent.

**AddressSanitizer, MemorySanitizer, ThreadSanitizer and HWAddressSanitizer** reserve terabytes of addresses when they start, and cannot work under such a limit. For a target with one of them, the limit is the size of one allocation (`max_allocation_size_mb`), rounded up to a MiB. **All the allocations together have no limit then**: a target that asks for many small blocks can use all the memory of the machine. UndefinedBehaviorSanitizer alone does not need this.

splicefuzz finds the sanitizer by its names in the file of the target. It is a guess that can fail in two ways:

- **A program that has such a name only as a text** gets the weaker of the two limits.
- **A program that starts another one**, such as a script, does not show the sanitizer of that one. The address space is limited then, and the sanitizer cannot start. The message says so. Use `--memory-limit none`.

**There is no verdict for memory yet.** A target that gets a null pointer and uses it crashes, and that is a finding. If it checks the pointer, it completes. With `--oom-is-bug`, a sanitizer ends the target at an allocation over the limit, and the report says `allocation-size-too-big` or `out-of-memory`. Without a sanitizer that option changes nothing, and there is a warning.

The limits are given to the sanitizers in their variables, so `--env ASAN_OPTIONS=max_allocation_size_mb=100` contradicts `--memory-limit` and is refused.

### Example

The program is [`testing/programs/resources.c`](../testing/programs/resources.c), which writes to a file without end if its input starts with `w`, and asks for a terabyte if it starts with `m`:

```sh
./dev.sh sh -c 'printf w > target/w && printf m > target/m'
./dev.sh clang -O2 -o target/resources testing/programs/resources.c
./dev.sh clang -O2 -g -fsanitize=address -o target/resources-asan testing/programs/resources.c
./dev.sh target/release/splicefuzz repro --no-core --file-size-limit 2MiB target/w -- target/resources
```

```text
verdict    ended at the limit on the size of a file
elapsed    4.1 ms
input      target/w (1 byte)
target     /work/target/resources
limits     2MiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     no AddressSanitizer or UndefinedBehaviorSanitizer report
standard error: empty
```

With the other input the program gets a null pointer, says so and completes. With AddressSanitizer and `--oom-is-bug` it is a finding:

```sh
./dev.sh target/release/splicefuzz repro --no-core --oom-is-bug target/m -- target/resources-asan
```

```text
verdict    crashed with SIGABRT (signal 6)
elapsed    33.2 ms
input      target/m (1 byte)
target     /work/target/resources-asan
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     AddressSanitizer: allocation-size-too-big
stack
  #0   malloc /work/target/resources-asan+0xde518
  #1   main /work/testing/programs/resources.c:68:32
```

The standard error of the target, which comes after that, is left out.

## `splicefuzz cc`

It needs clang 14 or newer in `PATH`, and does not come with one. It runs clang with what the coverage of a target needs. `splicefuzz c++` is the same with `clang++`. Everything after `--` goes to the compiler as it is and in its order, except for [libFuzzer](#a-harness-for-libfuzzer).

```sh
splicefuzz cc --asan -- -O1 -o parser parser.c
```

The program that comes out has the [runtime of splicefuzz](protocol.md) in it. Without a fuzzer it does the same as before, only slower.

| Option | Meaning |
| --- | --- |
| `--asan` | Adds AddressSanitizer |
| `--ubsan` | Adds UndefinedBehaviorSanitizer, and ends the program at the first error |
| `--driver` | Links a `main` that calls `LLVMFuzzerTestOneInput` |
| `--cmp` | Lets the target say [what it compares](#what-a-target-compares) |

### A harness for libFuzzer

A program that has `LLVMFuzzerTestOneInput` and no `main` gets one, the *driver*, if the command that links it has `--driver` or `-fsanitize=fuzzer`:

```sh
splicefuzz cc -- -fsanitize=fuzzer,address -O1 -o harness harness.c
splicefuzz fuzz -i seeds -o out -- ./harness
```

libFuzzer itself is not linked. `fuzzer` and `fuzzer-no-link` are taken out of every `-fsanitize=`, and the other names stay. As with clang, `-fno-sanitize=fuzzer` or `-fno-sanitize=all` after it takes the request back. `fuzzer-no-link` asks for nothing more than the coverage that is always added.

The driver calls `LLVMFuzzerInitialize`, if the program has it, and then the harness. It runs each file of its arguments once, or the standard input if there is none:

```sh
./harness out/crashes/*
```

It ignores arguments that start with `-`, which are options for libFuzzer, with a line for each one. It gives the harness a private copy of the input with exactly its length. What the harness returns has no effect. The details are in [the protocol](protocol.md#the-driver).

A program that has a `main` and asks for the driver does not link, because it has two.

With such a program, `splicefuzz fuzz` runs many inputs in one process, one after the other, unless [`--executor`](#how-an-input-is-run) says something else. `repro` and `showmap` start a new process, as for any other target.

### What a target compares

With `--cmp` the target can also record the operands of its comparisons, if the fuzzer asks: integers, the cases of each `switch`, and the arguments of `memcmp`, `bcmp`, `strcmp`, `strncmp`, `strcasecmp` and `strncasecmp`.

```sh
splicefuzz cc --cmp -- -O2 -o parser parser.c
splicefuzz showmap --cmp input -- ./parser
```

[`fuzz --cmp`](#what-the-target-compares) then gets through values that are compared all at once, and [`showmap --cmp`](#comparisons) shows what one input is compared with. It is not on by default, because it makes the target slower ([how much](performance.md#what---cmp-costs-a-campaign)).

- Give it to every file of the program and to its link. A library that was compiled with `--cmp` needs a program that was linked with it: the functions that it calls are there.
- The six functions are always called, also where clang would have compared in place. So a program that uses them can have other edges than without `--cmp`.
- What is compared inside a shared library is only recorded if that library was compiled with `--cmp`. The C library and the C++ library are not.
- A target that was compiled with `--cmp` needs splicefuzz 0.6.0. An earlier one refuses it, and says that the target sets flags that it does not know.

[The protocol](protocol.md#the-comparison-log) says what is recorded and what is left out.

### In a build system

Under the name `splicefuzz-cc` or `splicefuzz-c++`, the program takes every argument as one of the compiler. So it can be what a build system has in `CC` and `CXX`:

```sh
CC=splicefuzz-cc CXX=splicefuzz-c++ ./configure
SPLICEFUZZ_ASAN=1 make CC=splicefuzz-cc CXX=splicefuzz-c++
```

If the names are not in `PATH`, an absolute path does the same, as in `CC=/opt/splicefuzz/splicefuzz-cc`.

**Where the names come from.** From 0.3.0 on, the archive of a [release](../README.md#install-and-verify) has both next to `splicefuzz`, as relative links to it. Keep the three together, or link to them from somewhere else. `cargo install` gives one program, `splicefuzz`, and the names are made by hand, in its directory:

```sh
ln -s splicefuzz ~/.cargo/bin/splicefuzz-cc
ln -s splicefuzz ~/.cargo/bin/splicefuzz-c++
```

Any other link with one of the two names works too.

| Variable | Meaning |
| --- | --- |
| `SPLICEFUZZ_ASAN`, `SPLICEFUZZ_UBSAN`, `SPLICEFUZZ_DRIVER`, `SPLICEFUZZ_CMP` | `1` is the same as `--asan`, `--ubsan`, `--driver` and `--cmp`. `0`, empty or absent is off, and any other value is refused. They are only looked at under these two names |
| `SPLICEFUZZ_CLANG`, `SPLICEFUZZ_CLANGXX` | The compiler for C and for C++: a path, or a name that is looked up in `PATH`. Without them, `clang` and `clang++`. They also apply to `splicefuzz cc` and `splicefuzz c++` |

The compiler is a program that you trust. It gets your environment, your terminal and no deadline.

### What it adds

It goes before your arguments, so where two options contradict each other, yours wins. Only the runtime goes after them, each file with `-Xlinker`: [its forkserver](protocol.md#where-the-forkserver-starts) has to start after the constructors of the program. If you have a `--`, the runtime goes before it.

| When | What |
| --- | --- |
| Always | `-fsanitize-coverage=trace-pc-guard,pc-table` and `-fno-omit-frame-pointer` |
| Your arguments choose no level of debug information | `-gline-tables-only` |
| `--asan` | `-fsanitize=address` |
| `--ubsan` | `-fsanitize=undefined -fno-sanitize-recover=all` |
| `--cmp` | `-fsanitize-coverage=trace-cmp`, and `-fno-builtin-` with the name of each of the six functions, so that they are called, and `-Wl,--wrap=` with each name, so that the calls go to the runtime |
| `--cmp`, and the command links a program | One more file of the runtime, and `-Wl,--export-dynamic-symbol=__wrap_*`, for the libraries that are loaded with `dlopen` |
| The command links a program | The runtime, and `-Wl,--export-dynamic-symbol=__sanitizer_cov_*`, so that a library that is loaded with `dlopen` finds it |
| It links a program, and no sanitizer is on | `-fno-sanitize-link-runtime`. Without it, clang links the runtime of UndefinedBehaviorSanitizer because of the coverage. That runtime handles SIGSEGV, and a crash would look like an exit code |

They are between `--start-no-unused-arguments` and `--end-no-unused-arguments`, so that `-Werror` does not fail because a command has no use for one. If the first argument is `-cc1` or `-cc1as`, nothing is added.

**The runtime is compiled each time a program is linked**, by the same compiler, in a private directory under `TMPDIR` that is removed at the end. If the command is killed with SIGKILL or SIGHUP, or interrupted twice, the directory `splicefuzz-cc-*` stays.

These arguments of yours are used for the runtime too, because they choose the machine or where its files are: `--target=`, `-target`, everything that starts with `-m` except `-mllvm`, `--sysroot`, `-isysroot`, `--gcc-toolchain=`, `--gcc-install-dir=`, `--gcc-triple=`, `-B`, `-resource-dir`, `--config`, `--no-default-config` and `-fcf-protection`.

**No runtime is linked** when the command makes no program:

- it stops before the link: `-c`, `-S`, `-E`, `-M`, `-MM`, `-fsyntax-only` and the like;
- it only asks something: `--version`, `-dumpmachine`, `-print-*` and the like;
- it has no inputs, or only headers;
- it makes a shared library or an object: `-shared` or `-r`, also inside `-Wl,` or after `-Xlinker`.

The edges of a shared library are counted by the runtime of the program that loads it. So the program has to be linked with `splicefuzz cc` too.

### Exit codes of the wrapper

| Code | Meaning |
| --- | --- |
| 2 | The arguments of `splicefuzz`, or `SPLICEFUZZ_ASAN`, `SPLICEFUZZ_UBSAN`, `SPLICEFUZZ_DRIVER` or `SPLICEFUZZ_CMP`, were refused |
| 3 | There is no compiler, it cannot be executed, or it does not compile the runtime |
| 4 | The private directory cannot be written |

Any other code, and also these after a message of the compiler, is the one of the compiler. If a signal ended it, the code is 128 and the number of the signal. A first Ctrl-C ends the compiler with SIGTERM and removes the directory.

### Limits

- **An option inside a response file (`@file`) is not seen.** The file goes to the compiler as it is, and counts as an input. A `-c` or `-shared` in it has to be on the command line, or the runtime is linked where it should not be. The same holds for a `-fsanitize=`, or the link fails because the runtime of that sanitizer is missing; `-fsanitize-link-runtime` in your arguments also solves that.
- Options in a configuration file of clang are not seen either.
- A program that is linked with `ld` directly, and not through the compiler, has no runtime.
- `--cmp` was not tested with link-time optimization (`-flto`). A linker that does not know `--wrap` cannot link such a program.
- `-nostdlib` and a program without the C library do not work: the runtime needs it.
- **The oldest supported clang is 14**, and the newest that is tested is 23, both on x86-64. All the tests run with clang 23. With clang 14, CI compiles one target, lists its edges and fuzzes it, and compiles another one with `--cmp` and lists its comparisons. The versions between them and other machines are not tested.

## `splicefuzz fuzz`

`-i`, or `--input`, is a directory with the seeds. Only the regular files directly in it are used. A link, a FIFO, a directory or a file longer than `--max-len` is skipped with a warning. If nothing is left, the campaign is refused. The seeds are run first, and one that makes the target crash or hang is saved as a finding and not mutated. One that ends, but later than its deadline, is not mutated either. If none is left, the command ends with the code 2, and they stay in the output directory.

`-o`, or `--output`, is the directory for the results. It must not exist, or be empty, except with [`--resume`](#going-on-with-a-campaign). What is written there is described in [`output-directory.md`](output-directory.md). It is created only after the arguments, the seeds and the target were checked.

`TARGET`, `@@` and the standard input work as in [`repro`](#splicefuzz-repro).

| Option | Default | Meaning |
| --- | --- | --- |
| `--seed N` | from the system | The seed of every random decision: a number of 64 bits, in decimal, or in hexadecimal after `0x` |
| `--budget BUDGET` | none | When the campaign ends by itself: after a number of executions, as `1000000x`, or after a time, as `90s`, `30m` or `2h`. The runs of the seeds count. Without it, the campaign runs until it is interrupted |
| `--deterministic` | off | Nothing depends on the clock: a budget that is a time is refused, the progress is reported every 1000 executions, and the time that an entry takes is not looked at |
| `--max-findings K` | `8` | How many inputs are saved for each way of ending, which is a timeout, a crash with a given signal, or a crash with a given signal that a new process did not repeat. The others are counted |
| `--executor EXECUTOR` | `auto` | [How an input is run](#how-an-input-is-run): `forkexec`, `forkserver`, `persistent`, or `auto` |
| `--iterations N` | `1000` | With `persistent`, how many inputs one process runs before another one takes its place |
| `--max-edges N` | `1048576` | The most edges that the target may have. The map has a byte for each edge that the target really has, so the option costs nothing by itself. It is a limit for what a hostile target can ask for: reading a map of the default maximum takes about 0.1 ms, which is a small part of starting a process |
| `--blind` | off | Does not look at the coverage. The target can be any program |
| `--buckets TABLE` | `classic` | Which numbers of passes through one place of the target are the same behaviour. `classic`: 1, 2, 3, 4–7, 8–15, 16–31, 32–127, 128 or more. `v5`: 1, 2–3, 4–7, 8–15, 16–31, 32–63, 64–127, 128 or more. It changes nothing with `--blind` |
| `--schedule SCHEDULE` | `explore` | [Which entry is changed next](#which-entry-is-changed-next), and how often: `explore`, `fast` or `uniform`. With `--blind` it is always `uniform` |
| `--no-favored` | off | Gives every entry one turn in each cycle, and not first the cheapest one for each edge. It changes nothing with `uniform` |
| `--trim` | off | [Looks for a shorter form](#which-entry-is-changed-next) of each new entry that reaches the same. It changes nothing with `--blind` |
| `--no-trim` | on | Keeps a new entry as it is, which is what happens without either of the two. The last one that is given counts |
| `--cost COST` | `time`, or `work` with `--deterministic` | What makes an entry cheap, besides being short: how long the target takes with it, or how many edges it passes. With `time` the campaign cannot be repeated, so `--deterministic` refuses it. It changes nothing with `uniform` |
| `-x FILE`, `--dictionary FILE` | none | [A dictionary](#dictionaries): words that the target may compare its input with. Can be repeated |
| `--cmp` | off | Writes in the inputs [what the target compares](#what-the-target-compares). It changes nothing if the target was built without `cc --cmp`, or with `--blind` |
| `--no-cmp` | on | Does not, which is what happens without either of the two. The last one that is given counts |
| `--auto-dictionary` | off | Takes [words from what the target compares](#what-the-target-compares). It changes nothing in the same cases |
| `--no-auto-dictionary` | on | Does not, which is what happens without either of the two. The last one that is given counts |
| `--no-splice` | off | Does not [join an entry with others](#how-an-entry-is-changed). It changes nothing with `uniform`, which never does |
| `--walk` | off | Makes every small change of a new entry once, in order. It is [not `--deterministic`](#how-an-entry-is-changed) |
| `--block-sizes SIZES` | `small` | How long the blocks are that a random change inserts, removes or overwrites. `small`: up to 31 bytes in most of them. `even`: every power of two up to 4096 as often, as in 0.4.0 |
| `--resume` | off | [Goes on with the campaign](#going-on-with-a-campaign) that is in the output directory. There is no `-i` then |
| `--checkpoint-every N` | `100000` | After how many executions the campaign writes down where it is, so that `--resume` can go on from there. It also does so before the first one, after the seeds and at its end. With `none` it never does. It changes nothing in what is found |
| `--quiet` | off | Writes no progress on the standard error. Warnings are still written |
| `--timeout TIME` | from the seeds | How long one execution may take. A whole number followed by `s` or `ms`, or alone for seconds. [Below](#deadlines) is what happens without it |
| `--hang-timeout TIME` | 3 times the deadline, at least `1s` | How long an input that was running at its deadline may take in a new process. If it does not end either, it is a hang. It cannot be shorter than the deadline |
| `--max-len SIZE` | `1MiB` | No longer input is made, and no longer seed is used. A whole number followed by `KiB` or `MiB`, or alone for bytes, up to `256MiB` |
| `--env NAME=VALUE` | none | Sets a variable of the target. Can be repeated |
| `--file-size-limit`, `--memory-limit`, `--oom-is-bug` | `1GiB`, `2GiB`, off | [What the target may use](#limits) |
| `--format FORMAT` | `text` | Format of the summary: `text` or `json` |

**The seed is always reported**: in the first line on the standard error, in the log and in the summary. With the same seed, seeds, options, target and version of splicefuzz, a campaign with the same number of executions saves the same inputs under the same names. That holds if what the target does depends only on its input, no execution reaches its deadline, and the campaign has `--deterministic`, `--cost work`, `--schedule uniform` or `--blind`. Without any of them, how long an entry takes decides how often it is changed. The line `repeat` of the summary has the options for it, with the executor that ran, or says why the campaign does not repeat. [`reproducibility.md`](reproducibility.md) says how to check it, what it depends on and where it ends.

**Coverage.** Before the campaign, the target is started to ask how many edges it has, and once more to see whether it can stay alive. It ends before its `main`, but the constructors of its libraries run, and in the second case all of its constructors can. If it does not answer, `fuzz` ends with the code 3, names `splicefuzz cc` and `--blind`, and creates nothing. An input with which the target completes is kept in `queue/` if it reached an edge that none had reached, or one another number of times, and it is mutated from then on. An entry is run 5 times when it enters, to find what changes between runs, and with `--trim` up to 512 times more to make it shorter. The [protocol](protocol.md) says what the target and the fuzzer share.

There is one warning if the target loaded an instrumented library after its start, with `dlopen`, because its edges are not told apart, and one if it has more instrumented modules than the runtime has room for.

**Ending a campaign.** Ctrl-C (SIGINT) or SIGTERM asks for a clean end: the execution that is running finishes, at the latest at its deadline, and the summary is written. The same signal again ends the program at once. What was saved is complete in both cases, and the campaign [can go on](#going-on-with-a-campaign), but the second leaves no summary, and descendants of the target can stay alive, as when the program is killed ([threat model](threat-model.md)).

**Processes.** After each execution, everything that the target left running is ended, also if it changed its session. With `persistent` that is done when a process ends and every 100 inputs. A target that creates processes faster than they are ended is a gap that stays open. If something could not be ended, there is a warning.

**Core dumps** are always suppressed, unlike in `repro`: a fuzzer can make a target crash thousands of times. splicefuzz limits a dump to 1 byte, which also stops a kernel that gives the dumps to a program (`/proc/sys/kernel/core_pattern` starts with `|`).

**It cannot do that if its own hard limit is 0**, as after `ulimit -c 0`: the kernel then ignores the limit and starts that program for each crash. The campaign warns once at its start, also with `--quiet`, and `doctor` says the same. Start splicefuzz with a hard limit that is not 0, which `ulimit -Hc` shows. `ulimit -Sc 0` only lowers the soft one, and does no harm.

**Names.** The reports that are saved have addresses and not names, because the symbolizer costs another process for each crash. `repro` on a saved input gives the names.

**Environment.** As in `repro`, the target only gets the variables of `--env` and the options of the sanitizers. The variables are written in the output directory, in `splicefuzz/parameters`, so do not give a secret to the target that others may not find there.

**What is printed.** The summary goes to the standard output. The progress, at most once per second without `--deterministic`, and the warnings go to the standard error. At most 10 seeds that are not used have a warning of their own, and the log names them all. Nothing that the target writes is printed. The names of files are escaped, as in `repro`.

### Going on with a campaign

A campaign that ended or was killed goes on with the same output directory and the same target:

```sh
splicefuzz fuzz -i seeds -o out --budget 1000000x --deterministic -- ./target @@
splicefuzz fuzz --resume -o out -- ./target @@
```

It goes on from its last checkpoint. **What came after that is removed and done again**, and the first line and the summary say how many inputs that were. With `--deterministic` the result is the one of [a campaign that was never cut](reproducibility.md#a-campaign-that-is-cut-and-goes-on). Every other campaign goes on too, from the same state.

```text
resumed    --seed 7, from execution 3005, 1 resume so far, 2 entries in the queue, forkserver executor
```

**The target, its arguments and every `--env` have to be given again**, and be the same. They are not taken from the directory, which can come from somebody else. The values of the variables are not in the message if one is different. A target that was compiled again is another program, and is refused.

**The options that the campaign began with are kept.** They do not have to be repeated. One that says something else is refused, with the exit code 2:

```text
splicefuzz: `--seed` cannot change when a campaign goes on: it began with `seed 7`, and the options say `seed 8`
```

These can be other ones:

| Option | Why it can change |
| --- | --- |
| `--budget` | It only says when the campaign ends. It is for the whole campaign, with what it did before the resume. Without the option it is the one of the last time. So a campaign whose budget is spent goes on with a larger one, and without it ends at once |
| `--file-size-limit`, `--memory-limit`, `--process-limit` | They protect this machine, now |
| `--sandbox` and all the options of [the sandbox](#sandbox), and `--sandbox-restart` | The same. Another machine can allow other layers. `--sandbox off` is possible too: the directory does not decide it |
| `--checkpoint-every`, `--quiet`, `--format` | They change nothing in what the campaign does |

If a limit or the sandbox is not as it was, there is a warning: the target may do something else now, and then the result is not the one of a campaign that was never cut. The limits and the sandbox are not remembered. If they are not given, they have their defaults. `--oom-is-bug` decides which inputs are findings. It cannot change, and has to be given again if the campaign began with it.

It is also refused, before anything is changed, if:

- the campaign has no checkpoint. It was started with `--checkpoint-every none`, or killed before its first execution. The message says how to start again;
- another version of splicefuzz began it;
- another process works in the directory. A process that was killed leaves no lock behind;
- `splicefuzz/parameters`, the queue or the findings were changed, or the checkpoint is damaged.

After a kill, wait until the processes of the old campaign are gone, which takes [a moment](#the-fuzzer-confines-itself).

### Which entry is changed next

| Schedule | What it does |
| --- | --- |
| `explore` | Goes through the queue in cycles. The cheapest entry for each edge has a turn in every cycle, and the others in some. A turn is from 16 to 4096 inputs: more for an entry that is quick, reaches much, is new or is far from a seed |
| `fast` | The same, with more inputs for the entries whose path few inputs take, and more each time. A new entry gets its first turns one after another |
| `uniform` | Takes any entry with the same probability, and makes one input from it. With `--block-sizes even` and without `--trim`, this is what 0.4.0 did |

With `--trim`, a new entry is **trimmed**: blocks are removed from it as long as the target reaches exactly the same edges, with the same ranges of counts. A shorter form of a seed is a new entry, and the seed is not changed any more. It is off because the executions that it takes were not worth it in [the ablation](ablation.md#trimming). How both work, and where the ideas come from, is in [`architecture.md`](architecture.md#which-entry-has-a-turn). The [ablation](ablation.md) compares the three schedules on seven targets. It does not say which one is the best for yours.

### How an entry is changed

In a turn, an entry goes through up to four stages, in this order:

1. **What the target compares**, only with `--cmp`, only if the target was [built with it](#what-a-target-compares), and only in the first turn of the entry. [Below](#what-the-target-compares) is what it does.
2. **The walk**, only with `--walk` and only in the first turn of the entry. It makes every small change once: each bit flipped, small numbers added, boundary values written, and each word of the dictionaries at each place. It makes at most 65536 inputs for an entry. A kind of change that does not fit in what is left of them is left out whole. An entry of more than 1024 bytes is not walked.
3. **The random changes**, always. Each input has a random number of them, up to 64.
4. **Splicing**, unless there is `--no-splice`. The start of the entry is joined with the end of another one, and the result is changed at random. It only happens after a whole cycle that added nothing to the queue.

**`--walk` and `--deterministic` are two things.** AFL calls its walks "the deterministic stages", because they draw no random numbers, and its option `-D` is about them. Here `--deterministic` says that the campaign can be repeated, whatever its stages are. A campaign can have any of the two, both or none.

With `--blind`, or `--schedule uniform`, there are no cycles, so nothing is joined.

### What the target compares

A target that was built with [`splicefuzz cc --cmp`](#what-a-target-compares) can say what it compares. `fuzz` has two uses for it, each with an option of its own:

- **`--cmp` writes in the input what the target compared it with.** In its first turn, an entry is run once more, and the target says what it compares. Where one of the two operands is found in the entry, the other one is written over it. So a number, a word or a block that is compared all at once is found with a few dozen executions, or fewer, if the program compares the bytes of the input as they are. An entry gets at most 128 inputs of this kind.
- **`--auto-dictionary` learns words.** The constants of the program, and the strings and blocks that it compares and the input does not have, are used by the random changes like [the ones of `-x`](#dictionaries). There are at most 256. At the end they are in [`splicefuzz/auto-dictionary`](output-directory.md#contents), which `-x` takes.

**Try both on a program that checks its input against values of its own.** Neither is on by default, and without them the target is never asked. That is what [the ablation](ablation.md#comparisons) says with the rule that it had from the start: each one was better on more targets than it was worse on, but each was worse on one library.

**What it does not find** is a value that the program changes before it compares it, such as a number that is written in decimal, and a change that has to come together with its checksum. [`roadblocks.md`](roadblocks.md#what-comparisons-do-not-buy) has one of each, and what to do then. How it works is in [`architecture.md`](architecture.md#input-to-state).

The line `compared` of the summary says what it came to. It is `nothing: the target was built without --cmp` if there was nothing to ask, also with the two options, and that is no error. It is `nothing: neither --cmp nor --auto-dictionary was given` if the target could have said it.

### Dictionaries

The file is a dictionary in the form of AFL and libFuzzer: a word in quotes on each line, with a name before it or not.

```text
# a comment
magic="SPLICED!"
end_of_line="\x0d\x0a"
"a quote \" and a backslash \\"
```

The words are put over the input or into it, among the other random changes, and by the walk if there is one. They are what gets a campaign through a word that the target compares all at once ([`roadblocks.md`](roadblocks.md)).

- A file that is not a dictionary is refused with the number of its line, the code 2, and nothing is created. So is a link, a FIFO, and a file of more than 1 MiB.
- All the files together can have 16384 words, each one of up to 128 bytes.
- AFL gives a level to a word with `name@2="word"`, and uses it with `-x file@2`. splicefuzz uses the words of level 0, which is that of a word without one. A warning says how many were left out. No option changes the level.
- **A directory with one file for each word, which AFL also takes, is refused.**
- The words are written in `splicefuzz/parameters`, so the campaign [can be repeated](reproducibility.md#what-it-depends-on) without the file.

### How an input is run

| Executor | What it does | Which targets |
| --- | --- | --- |
| `forkexec` | A new process for each input | All of them. The only one with `--blind` |
| `forkserver` | The target is started once, and makes a copy of itself for each input, just before its `main` | What was compiled with `splicefuzz cc` |
| `persistent` | One copy runs many inputs, one after the other | A harness of libFuzzer with the [driver](#a-harness-for-libfuzzer) |

`auto` is `persistent` for a harness, `forkserver` for any other target, and `forkexec` with `--blind`. The first line on the standard error, the log, the summary and `splicefuzz/parameters` say which one it was. Their speed [was measured](performance.md): on small targets without a sanitizer, a forkserver runs about 2.5 times as many inputs per second as new processes do, and a persistent process 30 to 50 times as many.

An executor that the target cannot use is refused before anything is created. With the code 2, that is `--blind` with another one than `forkexec`. With the code 3, that is `persistent` without a driver, and both of the fast ones for a target that does not answer as a forkserver, for example because it was compiled with an older `splicefuzz cc`. The message says what to do.

**A crash has to happen again in a new process.** With `forkserver` and `persistent` a process of the target says how an input ended, and with `persistent` an input can crash because of the ones before it. So each crash and each timeout is run once more in a new process. If it crashes there too, it is a finding, with the report of that process. If not, it goes to [`not-reproduced/`](output-directory.md), with up to 8 inputs that the same process had run before. The exit code is 1 in both cases.

If a harness keeps something in its memory between inputs, `persistent` gives results that depend on it. **`--iterations 1`** gives each input a process of its own. To see whether a harness has such state, [compare](reproducibility.md#with-each-executor) a campaign with it and one without.

**If the target stops working**, for example because an input made it kill its own parent, it is started again, and a new process runs the input that it had. The summary warns. If it cannot be started 3 times in a row, the campaign ends with the code 4, and what was saved stays.

`persistent` ends a process without its destructors and its `atexit` handlers, so a bug in them is only found with the other two. LeakSanitizer is off with every executor.

### Deadlines

Without `--timeout`, the deadline is 1 s while the seeds are run for the first time and calibrated. Then it is 10 times the longest of those runs, rounded up to 10 ms, and at least 100 ms and at most 1 s. The log has the measured time and the deadline, and the summary has the deadline. It depends on how busy the machine is, so **with `--deterministic` it is not measured, and stays at 1 s**.

An input that is still running at the deadline is run once more, in a new process, with the time of `--hang-timeout`. If it ends, it was slow. It is counted, and not saved or mutated. If not, it is a hang, and it goes to `hangs/`.

### Example

The program is [`testing/programs/planted-overflow.c`](../testing/programs/planted-overflow.c), which copies a line of any length into a block of 16 bytes. It is so simple that it needs no coverage, and it is compiled without `splicefuzz cc`, so the campaign is blind. The directory of seeds has a file `a` with the word `hello`, and a directory `old`.

```sh
./dev.sh sh -c 'mkdir -p target/greetings/old && echo hello > target/greetings/a'
./dev.sh clang -g -fsanitize=address testing/programs/planted-overflow.c -o target/planted-overflow
./dev.sh cargo run --quiet --package splicefuzz-cli -- fuzz --blind -i target/greetings -o target/campaign \
    --seed 7 --budget 2000x --deterministic --max-findings 4 -- target/planted-overflow @@
```

The standard error:

```text
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/campaign, reads only /work/target/campaign, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
started    --seed 7, 1 seed in the queue, forkexec executor
progress   1000 executions in 6.9 s (144 per second), 4 findings saved, 176 more not saved
progress   2000 executions in 12.4 s (160 per second), 4 findings saved, 364 more not saved
splicefuzz: warning: the seed old is not used: it is not a regular file
```

The standard output, from a build without optimizations. The exit code is 1.

```text
seed       7
ended      the budget is spent
ran        2000 executions in 9.2 s (216 per second)
findings   4 findings saved, 364 more not saved
  SIGABRT (signal 6): 4 saved, 0 repeated, 364 over the limit
executor   forkexec, with a deadline of 1000 ms
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/campaign, reads only /work/target/campaign, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
repeat     --seed 7 --budget 2000x --deterministic --executor forkexec
seeds      1 used, 1 skipped
target     /work/target/planted-overflow
output     target/campaign
```

"Repeated" are the findings whose input was already saved, and "over the limit" those that came when `--max-findings` were. Different inputs can reach the same bug, so the counts are not numbers of bugs.

**With coverage** there are four lines more, five with `--trim`, and each way of ending also says how many findings had nothing new:

```text
  SIGSEGV (signal 11): 1 saved, 0 repeated, 0 over the limit, 2 with nothing new
guards     8 in the target
coverage   4 entries, 5 of 9 positions seen, 100.0% stable
queue      explore, in cycle 129, 4 favored
compared   nothing: the target was built without --cmp
```

This is the campaign of the picture in [`roadblocks.md`](roadblocks.md). The guards are the edges of the target. The entries are those of the queue, with the seeds. The positions are the edges and one more, for guards without a position of their own, and those that were seen are the ones that an input that completed has reached. The stable ones are those that did not change when an input was run again. The queue has the schedule, the cycle in which it ended and how many entries are favored, and with `--trim` a line says what trimming removed. The line `compared` is about [what the target compares](#what-the-target-compares). The lines of progress have the same, without the trimming. With a dictionary there is a line `dictionary` with the number of its words, also in a blind campaign.

### Summary as JSON

The same campaign with `--format json`, in another output directory:

```json
{
  "schema": "splicefuzz.fuzz/1",
  "seed": "7",
  "deterministic": true,
  "schedule": "uniform",
  "favored": false,
  "trim_executions": null,
  "mutations": {
    "block_sizes": "small",
    "splice": false,
    "walk_inputs": null,
    "dictionary_tokens": 0,
    "comparisons": false,
    "auto_dictionary": false
  },
  "executor": "forkexec",
  "iterations": null,
  "timeout_us": 1000000,
  "executions": 2000,
  "elapsed_us": 12239567,
  "stop": "budget_spent",
  "first_timeout": null,
  "findings": [
    {
      "kind": "crashed",
      "signal": 6,
      "signal_name": "SIGABRT",
      "saved": 4,
      "duplicates": 0,
      "over_limit": 364
    }
  ],
  "slow": 0,
  "limited": 0,
  "confirmations": 0,
  "suspicious": 0,
  "target": "/work/target/planted-overflow",
  "limits": {
    "file_size": 1073741824,
    "memory": {
      "kind": "single_allocation",
      "bytes": 2147483648
    },
    "oom_is_bug": false
  },
  "output": "target/again",
  "seeds": {
    "used": 1,
    "skipped": 1
  },
  "resumed": null,
  "incomplete_sweeps": 0,
  "sandbox_restart": null,
  "cleanup_complete": true,
  "log": {
    "path": "target/again/events.jsonl",
    "complete": true
  },
  "warnings": [
    "the seed old is not used: it is not a regular file"
  ]
}
```

- `seed` is a string, because many readers of JSON round a number of 64 bits.
- `schedule` is the one of `--schedule`, and `uniform` in a blind campaign. `favored` says whether the cheapest entries came first. `cost` is `time` or `work`, which is what an entry costs, and is not there with `uniform`. With `time` the campaign cannot be repeated. `trim_executions` is the most executions to trim an entry, or `null` without trimming.
- `mutations` is [how an entry was changed](#how-an-entry-is-changed). `splice` is `false` in a blind campaign and with `uniform`. `walk_inputs` is the most inputs of a walk, or `null` without `--walk`. `dictionary_tokens` is how many different words the dictionaries have together. `comparisons` says whether [what the target compares](#what-the-target-compares) is written in the inputs, and `auto_dictionary` whether it gives words. Both are `false` if the target cannot say it.
- `comparisons`, outside of `mutations`, is only there if the target was asked: `entries` whose comparisons were read, those that were `refused` because the target gave something else, the `inputs` that came from them, and the `words` that were learned.
- `executor` is `forkexec`, `forkserver` or `persistent`. `iterations` is the most inputs of one process, or `null` if each input had its own. `timeout_us` is the deadline at the end of the campaign.
- `slow` counts the inputs that were running at the deadline and ended in a new process. `confirmations` counts those that a new process ran once more, for any reason; they are not in `executions`. `suspicious` counts those of them with which the target stopped working.
- `limited` counts the inputs that ended at [a limit](#limits), and `limits` is as in [`repro`](#json).
- `stop` is `budget_spent` or `stop_requested`.
- `resumed` is `null`, or for [a campaign that went on](#going-on-with-a-campaign) an object with `times` (how often it did), `executions` (how many there were before the last time), and `entries_taken_back` and `findings_taken_back` (what was removed then and done again). `executions`, `elapsed_us` and the findings are those of the whole campaign.
- `first_timeout` is the number of the first execution that was running at its deadline, counted from 1, or `null`. It can have been slow or a hang. From it on, the campaign may not repeat.
- `findings` has an object for each way of ending that was seen: the crashes by the number of their signal, then `timed_out`, which has no `signal`, and then `not_reproduced`, by the signal of the process that died. `signal_name` is `null` for a signal without a name.
- With coverage, there is an object `guards` with `announced` (the edges of the target), `late` (those of libraries that came after the start) and `all_placed` (whether every guard has a position), an object `coverage` with `entries`, `map_len`, `positions` (those that were seen), `unstable` and `stability_permille`, and each object of `findings` has `known_trace`, the findings that reached nothing new. With `--blind`, all of them are left out.
- `incomplete_sweeps` counts the executions after which some process of the target could not be ended at once. `cleanup_complete` is `false` if that was still so after the last one.
- `log.complete` is `false` if the log could not be written up to the end. The exit code is then 4.
- `warnings` has sentences for people. Programs should read the other fields.

## `splicefuzz lineage`

`INPUT` is an input that a campaign saved, at its place in the output directory: `target/campaign/crashes/id:000004,sig:06`, or one in `queue/` or `hangs/`. The command follows its lineage to a seed, performs the recorded operations again, and compares the result of each step with its file. It runs nothing.

| Option | Default | Meaning |
| --- | --- | --- |
| `-o FILE`, `--output FILE` | none | Writes the rebuilt bytes to a new file. It is never overwritten, and a link is refused |
| `--format FORMAT` | `text` | `text` or `json` |

If the input, its record or something it comes from was changed or is missing, the exit code is 4, the message names it, and no file is written. A seed that was changed together with everything that was made from it is not noticed. A path that is not one of a saved input is refused with the code 2.

This is an input that a campaign on [`testing/programs/planted-signal.c`](../testing/programs/planted-signal.c) saved:

```text
seed       queue/id:000000
input      crashes/id:000004,sig:06, after 4 operations
  add u16le 1 -3
  set u16le 3 32768
  set-byte 0 86
  set-byte 4 ad
rebuilt    5 bytes, equal to the stored file
```

An input that was made from an entry that the campaign added has more steps. All of them are listed, from the seed down, each with its operations: a line `input` for each one in the text, and an object of `steps` in the JSON. Blind campaigns add no entries.

Each operation has the text that it has in the record, whose grammar is in the module [`lineage`](../crates/splicefuzz-core/src/lineage.rs) of `splicefuzz-core`. The exception is an operation that brings its own bytes, `insert-bytes` or `overwrite-bytes`: the record has all of them in hexadecimal, and here there is how many they are and the first 32, with everything that is not printable ASCII escaped:

```text
  insert-bytes 8 (4 bytes) IHDR
  overwrite-bytes 0 (8 bytes) \x89PNG\x0d\x0a\x1a\x0a
```

They come from the words of a dictionary and from joining two entries. With `--format json` the strings are the same:

```json
{
  "schema": "splicefuzz.lineage/1",
  "input": "crashes/id:000004,sig:06",
  "size": 5,
  "steps": [
    {
      "input": "queue/id:000000",
      "operations": []
    },
    {
      "input": "crashes/id:000004,sig:06",
      "operations": [
        "add u16le 1 -3",
        "set u16le 3 32768",
        "set-byte 0 86",
        "set-byte 4 ad"
      ]
    }
  ]
}
```

## `splicefuzz cmin`

It finds a few files of a corpus that together reach what all of them do, and copies them to a new directory: to start a campaign with few seeds, or to keep the queue of an old one. The target has to be compiled with `splicefuzz cc`.

"What they reach" is the set of pairs of an edge and a bucket of its count, as in [`fuzz`](#splicefuzz-fuzz). **The result has exactly the pairs of all the files that complete**, not one less, and none of its files can be left out without losing one. So `cmin` on its own result keeps every file. It is not always the smallest set that there is, because to find that one takes too long.

| Option | Default | Meaning |
| --- | --- | --- |
| `-i DIR`, `--input DIR` | required | The corpus. It is read like the [seeds](#splicefuzz-fuzz) of a campaign: only the regular files directly in it, without following links, and the others are skipped with a warning. It is not changed. It can be the `queue/` of a campaign |
| `-o DIR`, `--output DIR` | required | The directory for the result. It must not exist, or be empty |
| `--timeout TIME` | `5s` | How long the target may run with one file |
| `--max-len SIZE` | `1MiB` | A larger file is skipped, up to `256MiB` |
| `--max-edges N` | `1048576` | As in `fuzz` |
| `--buckets TABLE` | `classic` | As in `fuzz`. It should be the one of the campaigns that the corpus is for |
| `--no-check` | off | Runs each file once and not twice |
| `--env NAME=VALUE` | none | Sets a variable of the target. Can be repeated |
| `--format FORMAT` | `text` | `text` or `json` |

`TARGET`, `@@`, the standard input and the environment are as in [`repro`](#splicefuzz-repro). Core dumps are always suppressed, and nothing that the target writes is kept.

This is the queue of the campaign on a harness of libFuzzer in the [README](../README.md#try-it):

```sh
./dev.sh target/release/splicefuzz cmin -i target/persistent/queue -o target/reduced -- target/echo-records
```

```text
kept       16 of 27 files (15148 of 19456 bytes)
reached    8 positions with 35 buckets, the same as the whole corpus
findings   0 files: 0 crashed and 0 timed out
ran        54 executions
target     /work/target/echo-records
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/reduced, reads only /work/target/reduced, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
output     target/reduced
```

**How it chooses.** For each pair, the smallest file that reaches it is a candidate, and of two of the same size the first one by name. The candidate that adds most is taken until nothing is missing, and then the ones that became unnecessary are left out, the largest first. The order in which the system lists the directory changes nothing.

**Every file gets a new process**, also if the target could stay alive. In a process that ran others before, what a file reaches can depend on them, and here one count decides whether a file stays. It is slower than a campaign.

**Files that crash the target or time out are not kept**, and what they reached does not count. They are listed by name, the exit code is 1, and they stay where they were: `cmin` does not copy them anywhere. `repro` says what each one does.

**A file that does not reach the same in its two runs** has a warning, because then the promise above only holds for the runs that were made: the first one counts. A file that crashes or times out only in the second is not kept. `--no-check` takes half the time, and nobody notices either of them.

**Names.** A file keeps its name if it has at most 128 bytes, starts with a letter or a digit, and has only those and `.` `_` `-` `+` `,` `:` `=` `@`, all of ASCII. The names of `queue/` do. Any other one could mean something to a shell or a terminal, so its file is called `renamed-000000`, with a number that is free. A line of the output says which file it was. That is not written in the directory, because whoever reads a directory of seeds takes every file for a seed.

**What is written.** The directory has the inputs and nothing else, with the mode 0600, and 0700 for a new directory. It is created before the first run, and the files are written after the last one. Each appears whole, and all of them are synced to the disk before the command ends. If it is killed while it writes, some files are missing, and **nothing in the directory says so**: only a result that was printed is complete.

**What it needs.** The whole corpus is in memory, as the seeds of a campaign are and with the same limits. So is the list of pairs of each candidate.

### Reduced corpus as JSON

```json
{
  "schema": "splicefuzz.cmin/1",
  "input": {
    "path": "corpus",
    "files": 5,
    "size": 6
  },
  "output": {
    "path": "reduced",
    "files": 2,
    "size": 2
  },
  "target": "/work/target/parser",
  "limits": {
    "file_size": 1073741824,
    "memory": {
      "kind": "address_space",
      "bytes": 2147483648
    },
    "oom_is_bug": false
  },
  "guards": {
    "announced": 29,
    "late": 0,
    "all_placed": true
  },
  "buckets": "classic",
  "positions": 3,
  "pairs": 3,
  "executions": 8,
  "kept": [
    {
      "name": "renamed-000000",
      "from": "\\x1b[31m",
      "size": 1
    },
    {
      "name": "b",
      "from": "b",
      "size": 1
    }
  ],
  "not_completed": [
    {
      "name": "crash",
      "verdict": {
        "kind": "crashed",
        "signal": 11,
        "signal_name": "SIGSEGV"
      }
    },
    {
      "name": "hang",
      "verdict": {
        "kind": "timed_out"
      }
    }
  ],
  "unstable": [],
  "skipped": [
    {
      "name": "link",
      "reason": "it is a symbolic link, which is not followed"
    }
  ],
  "cleanup_complete": true,
  "warnings": [
    "the file link is not used: it is a symbolic link, which is not followed"
  ]
}
```

- `input` has the files that were run, without the skipped ones, and `output` the ones that were kept. `size` is in bytes.
- `guards` is as in [`fuzz`](#summary-as-json), and `verdict` and `limits` as in [`repro`](#json).
- `positions` is how many edges the files that completed reach, and `pairs` how many pairs of an edge and a bucket.
- `kept` is in the order of `from`, the names in the corpus. `not_completed` has the crashes first. `unstable` has the names of the files whose two runs differ, kept or not.
- At most 10 files of each kind have a warning of their own. The lists have them all.
- There is no time in it, so the same corpus and the same target give the same object, if the target depends only on its input.

## `splicefuzz showmap`

It runs a target once on an input, and lists the edges that the input reached, or with `--cmp` [what the target compared](#comparisons). The target has to be compiled with `splicefuzz cc`.

`INPUT`, `TARGET`, `@@`, the standard input, the environment, the core dumps and what is printed are as in [`repro`](#splicefuzz-repro), and so are `--timeout`, `--max-len`, `--env`, `--no-core` and `--format`. `--max-edges` is as in [`fuzz`](#splicefuzz-fuzz). `--no-symbolize` leaves out the names.

```sh
./dev.sh sh -c 'mkdir -p target/roadblock && printf BOXX > target/roadblock/word'
./dev.sh cargo run --quiet --package splicefuzz-cli -- cc -- \
    -O2 -o target/roadblock/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh cargo run --quiet --package splicefuzz-cli -- showmap target/roadblock/word -- target/roadblock/magic-bytes
```

```text
verdict    completed with exit code 0
input      target/roadblock/word (4 bytes)
target     /work/target/roadblock/magic-bytes
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine is not confined: this command starts a symbolizer on files that the target names
reached    2 of 8 edges
position  count  place
       1      1  /work/target/roadblock/magic-bytes+0x1250 main /work/targets/roadblocks/magic-bytes.c:44
       5      1  /work/target/roadblock/magic-bytes+0x131c main /work/targets/roadblocks/magic-bytes.c:58:17
```

- **Each line is an edge**: its position in the map, how many times it was passed, from 1 to 255, the module and the offset in it, and the function, the file, the line and the column. They are sorted by position. A count does not go past 255.
- The offset is the address in the file of the module. It does not change with the address where the module is loaded, so **the same input gives the same output** if the target depends only on it.
- Clang leaves out the edges that others imply, so not every line of the source is there.
- Position 0 is for the guards without a position, those of a library that was loaded after the start. It is one line, `guards without a position`, and there is a warning. A place that the target does not know, because a file was compiled without `pc-table`, is `unknown address`.
- `showmap` does not look for a sanitizer report. `repro` does.

**Names** come from `llvm-symbolizer`: the program that the variable `SPLICEFUZZ_SYMBOLIZER` names, or the one in `PATH`. Names with a version, such as `llvm-symbolizer-14`, are only found through the variable. If there is none, a warning says so once, and the lines end at the offset. It runs with an empty environment, so it asks no server, also if `--env` has `DEBUGINFOD_URLS`. It has 60 seconds for all the modules. If it fails for a module, there is a warning and the offsets of that module have no names.

The exit code is 1 if the target crashed or timed out, and the edges up to there are listed. It is 0 if it ended by itself, with any exit code, and 5 if it ended at [a limit](#limits). The others are in the [table](#exit-codes).

### Edges as JSON

The same run with `--format json`, with only the last position:

```json
{
  "schema": "splicefuzz.showmap/1",
  "verdict": {
    "kind": "completed",
    "exit_code": 0
  },
  "finding": false,
  "input": {
    "path": "target/roadblock/word",
    "size": 4
  },
  "target": "/work/target/roadblock/magic-bytes",
  "limits": {
    "file_size": 1073741824,
    "memory": {
      "kind": "address_space",
      "bytes": 2147483648
    },
    "oom_is_bug": false
  },
  "guards": {
    "announced": 8,
    "late": 0,
    "all_placed": true
  },
  "cleanup_complete": true,
  "symbolizer": {
    "status": "program",
    "path": "/usr/lib/llvm-23/bin/llvm-symbolizer"
  },
  "positions": [
    {
      "position": 5,
      "count": 1,
      "module": "/work/target/roadblock/magic-bytes",
      "offset": "0x131c",
      "function_start": false,
      "function": "main",
      "file": "/work/targets/roadblocks/magic-bytes.c",
      "line": 58,
      "column": 17
    }
  ],
  "warnings": []
}
```

- `verdict` and `limits` have the form that they have in [`repro`](#json), and `guards` the one of [`fuzz`](#summary-as-json).
- `symbolizer.status` is `program`, `not_found` or `disabled`. `path` is `null` without a program.
- What is not known of a position is `null`. For position 0 that is everything except the count.
- `function_start` says that the edge is the entry of a function.

### Comparisons

`--cmp` lists what the target compared instead of the edges that it reached. The target has to be compiled with [`splicefuzz cc --cmp`](#what-a-target-compares). Everything else is as above: the input, the names, the other options and the exit codes.

```sh
./dev.sh cargo run --quiet --package splicefuzz-cli -- cc --cmp -- \
    -O2 -o target/roadblock/magic-bytes targets/roadblocks/magic-bytes.c
./dev.sh cargo run --quiet --package splicefuzz-cli -- showmap --cmp target/roadblock/word \
    -- target/roadblock/magic-bytes
```

```text
verdict    completed with exit code 0
input      target/roadblock/word (4 bytes)
target     /work/target/roadblock/magic-bytes
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine is not confined: this command starts a symbolizer on files that the target names
compared   4 at 4 places, and 0 again
dropped    0
kind        size  operands, place
integer        8  constant 0x0 0x4
                  /work/target/roadblock/magic-bytes+0x2300 main /work/targets/roadblocks/magic-bytes.c:46:47
integer        1  constant 0x42 0x42
                  /work/target/roadblock/magic-bytes+0x2319 main /work/targets/roadblocks/magic-bytes.c:50:17
integer        1  constant 0x4f 0x4f
                  /work/target/roadblock/magic-bytes+0x233c main /work/targets/roadblocks/magic-bytes.c:54:17
integer        1  constant 0x4f 0x58
                  /work/target/roadblock/magic-bytes+0x235f main /work/targets/roadblocks/magic-bytes.c:58:17
```

The last one is why this input goes no further: the program wants `0x4f`, which is `O`, and got an `X`.

- **Each comparison has two lines**: its kind, its size and its two operands, and then its place. They are in the order in which each one came for the first time. An equal one at the same place is only counted, after `again`.
- **The kinds** are `integer`; `case`, one for each case of a `switch`; `memory`, for `memcmp` and `bcmp`; `text`, for `strcmp` and `strncmp`; and `text-case`, for the two that ignore upper and lower case.
- **The size** is the bytes of the numbers or of the memory, or the limit of `strncmp`. `-` is no limit.
- Numbers are in hexadecimal. `constant` says that the compiler knew the first one. Memory and strings are in quotes, with their bytes escaped. They have at most 32 bytes, and `..` follows one that is longer.
- `dropped` is how many comparisons are missing, because [there is a maximum](protocol.md#what-is-not-recorded) for each place and for all, or because they are in a library that was loaded later. The JSON has a number for each reason.
- What the program compares before it reads its input is not in the list.
- **The same input gives the same output**, if the target has one thread and one process and depends only on its input. A pointer that the program compares as a number is another one in each run. UndefinedBehaviorSanitizer adds comparisons of that kind.
- The target can write anything in its log. If the log makes no sense, there is a warning, and the list has what could be read or nothing.

As JSON, with only the last comparison:

```json
{
  "schema": "splicefuzz.comparisons/1",
  "verdict": {
    "kind": "completed",
    "exit_code": 0
  },
  "finding": false,
  "input": {
    "path": "target/roadblock/word",
    "size": 4
  },
  "target": "/work/target/roadblock/magic-bytes",
  "limits": {
    "file_size": 1073741824,
    "memory": {
      "kind": "address_space",
      "bytes": 2147483648
    },
    "oom_is_bug": false
  },
  "cleanup_complete": true,
  "symbolizer": {
    "status": "program",
    "path": "/usr/lib/llvm-23/bin/llvm-symbolizer"
  },
  "refused": null,
  "sites": 4,
  "repeated": 0,
  "dropped": {
    "full_site": 0,
    "full_sites": 0,
    "full_log": 0,
    "unplaced": 0,
    "contended": 0,
    "malformed": 0
  },
  "comparisons": [
    {
      "kind": "integer",
      "size": 1,
      "first_is_constant": true,
      "ignores_case": false,
      "first": {
        "bytes": "O",
        "number": "0x4f",
        "cut": false
      },
      "second": {
        "bytes": "X",
        "number": "0x58",
        "cut": false
      },
      "module": "/work/target/roadblock/magic-bytes",
      "offset": "0x235f",
      "function": "main",
      "file": "/work/targets/roadblocks/magic-bytes.c",
      "line": 58,
      "column": 17
    }
  ],
  "warnings": []
}
```

- `kind` is `integer`, `case`, `memory` or `text`. `text` with `ignores_case` is `text-case` above. `size` is `null` for strings without a limit.
- `bytes` are escaped, and those of a number are in the order of the memory. `number` is `null` for memory and strings. `cut` says that the operand was longer.
- `dropped` has the reasons: the place had enough, there were too many places, the log was full, the code was loaded after the start, another comparison was being recorded, or the record made no sense.
- `refused` says why the log could not be used, and is `null` if it could. If it is not `null`, the list is empty.
- `module` is `null` if the target named one that it does not have.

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
| `--file-size-limit`, `--memory-limit`, `--oom-is-bug` | `1GiB`, `2GiB`, off | [What the target may use](#limits) |
| `--format FORMAT` | `text` | `text` or `json` |

**Environment.** The target inherits no variable. It gets those of `--env`, and `ASAN_OPTIONS` and `UBSAN_OPTIONS` with the values that make an error end with a signal. Options given with `--env` are joined with them. One that contradicts them, such as `halt_on_error=0`, is refused.

**Names.** If `PATH` has `llvm-symbolizer`, the sanitizer uses it. Names with a version, such as `llvm-symbolizer-20`, are not looked for. The symbolizer has the environment of the target, so a `DEBUGINFOD_URLS` of yours does not reach it and it asks no server. If you pass that variable with `--env`, it does.

**Core dumps.** AddressSanitizer has a limit of its own: by default it disables the core dump of a program built with it (its option `disable_coredump`). `--env ASAN_OPTIONS=disable_coredump=0` leaves the decision to your limits.

**Reports.** `repro` reads the reports of AddressSanitizer and UndefinedBehaviorSanitizer. If there are both, it shows the one that starts last. [`triage.md`](triage.md#what-happened) says how it decides, and which forms are not read.

**What the report is worth.** The report is text that the target wrote. `repro` warns when it does not add up:

- The target completed and there is a report. The exit code is then 4.
- The target ended with another signal than SIGABRT. The sanitizers end a program with that one, so the report is not the reason.
- The report names another process than the one that was started. A child wrote it, or it is forged. The report of a check of UndefinedBehaviorSanitizer names no process.
- There are several reports. Only the last one is read.
- Some process that the target left could not be ended.

A target that knows this can still forge a report without any warning. Only the verdict comes from the operating system.

**What is printed.** Bytes of the target outside printable ASCII are written as `\xNN`, and a backslash as `\\`. In the text, each line that the target wrote starts with `|`. Colour is used only if the output is a terminal and `NO_COLOR` is not set. At most 1 MiB of the standard error is kept, and the text shows the first 16 KiB. The standard output of the target is discarded.

### Example

The program is [`testing/programs/heap-overflow.c`](../testing/programs/heap-overflow.c), which writes one byte past the end of a block of 16. It ignores its input, so any file will do:

```sh
./dev.sh clang -g -fsanitize=address testing/programs/heap-overflow.c -o target/heap-overflow
./dev.sh cargo run --quiet --package splicefuzz-cli -- repro --no-core LICENSE -- target/heap-overflow
```

The output, without the memory map at the end of the report:

```text
verdict    crashed with SIGABRT (signal 6)
elapsed    26.6 ms
input      LICENSE (11358 bytes)
target     /work/target/heap-overflow
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     AddressSanitizer: heap-buffer-overflow
access     write of 1 byte at 0x7b8e8a7e0020
stack
  #0   main /work/testing/programs/heap-overflow.c:18:22
  #1   /lib/x86_64-linux-gnu/libc.so.6+0x29ca7
  #2   __libc_start_main /lib/x86_64-linux-gnu/libc.so.6+0x29d64
  #3   _start /work/target/heap-overflow+0x2d350
standard error: 2631 bytes
  | =================================================================
  | ==24==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x7b8e8a7e0020 at pc 0x556492972728 bp 0x7ffea576bcd0 sp 0x7ffea576bcc8
  | WRITE of size 1 at 0x7b8e8a7e0020 thread T0
  |     #0 0x556492972727 in main /work/testing/programs/heap-overflow.c:18:22
  |     #1 0x7f6e8b4e1ca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7) (BuildId: e907bd205d03af51e2d0b55c81ba97353bd2e3f5)
  |     #2 0x7f6e8b4e1d64 in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d64) (BuildId: e907bd205d03af51e2d0b55c81ba97353bd2e3f5)
  |     #3 0x55649287f350 in _start (/work/target/heap-overflow+0x2d350) (BuildId: 0f7a78c7e868e464cf91ab2eed6416e614a32462)
  |
  | 0x7b8e8a7e0020 is located 0 bytes after 16-byte region [0x7b8e8a7e0010,0x7b8e8a7e0020)
  | allocated by thread T0 here:
  |     #0 0x55649292f4d8 in malloc (/work/target/heap-overflow+0xdd4d8) (BuildId: 0f7a78c7e868e464cf91ab2eed6416e614a32462)
  |     #1 0x5564929726cf in main /work/testing/programs/heap-overflow.c:14:28
  |     #2 0x7f6e8b4e1ca7  (/lib/x86_64-linux-gnu/libc.so.6+0x29ca7) (BuildId: e907bd205d03af51e2d0b55c81ba97353bd2e3f5)
  |
  | SUMMARY: AddressSanitizer: heap-buffer-overflow /work/testing/programs/heap-overflow.c:18:22 in main
```

For undefined behavior the report has a sentence and a place, which are there without a symbolizer too:

```text
report     UndefinedBehaviorSanitizer: signed-integer-overflow
message    signed integer overflow: 2147483647 + 1 cannot be represented in type 'int'
place      testing/programs/signed-overflow.c:15:15
stack
  #0   main /work/testing/programs/signed-overflow.c:15:15
```

### JSON

With `--format json` the output is one object. This is another run of the same command, with only the first frame of the first stack and the beginning of `diagnostics.text`:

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
  "elapsed_us": 21665,
  "input": {
    "path": "LICENSE",
    "size": 11358
  },
  "target": "/work/target/heap-overflow",
  "limits": {
    "file_size": 1073741824,
    "memory": {
      "kind": "single_allocation",
      "bytes": 2147483648
    },
    "oom_is_bug": false
  },
  "pid": 406,
  "cleanup_complete": true,
  "sanitizer": {
    "status": "asan",
    "report": {
      "pid": 406,
      "reports_seen": 1,
      "kind": "heap-buffer-overflow",
      "access": "write",
      "access_size": 1,
      "address": "0x7c0c519e0020",
      "pc": "0x55651cdac728",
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
              "pc": "0x55651cdac727",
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
    "size": 2633,
    "near_limit": false,
    "text": "============================================================..."
  }
}
```

- `verdict.kind` is `completed`, with `exit_code`; `crashed`, with `signal` and `signal_name`; `timed_out`; or `limit_reached`, with `resource`, which is `file_size`.
- `limits` has [what the target could use](#limits): `file_size` in bytes or `null`; `memory`, which is `null` or has `bytes` and `kind`, `address_space` or `single_allocation`; and `oom_is_bug`.
- `finding` is `true` for a crash and a timeout. `contradictory` is `true` for the case with the exit code 4.
- `sanitizer.status` is `none`; `asan` or `ubsan`, with `report`; or `malformed`, with `error`.
- The `report` of `ubsan` has the same fields, and besides `message`, `file`, `line` and `column`: the sentence and the place of the error. Its `pid` is `null`, unless the runtime caught a signal. Then the four others are `null`.
- `pid` is the number of the target as it sees it. In [the sandbox](#sandbox) that is almost always 2.
- `report_pid_matches` and `symbolization.symbolized` are `null` if there is nothing to say.
- `symbolization.symbolizer` is `program`, with `path`; `not_found`; or `disabled`. `reason` says why there are no names.
- The role of a stack is `error`, `freed_by`, `allocated_by` or `other`.
- Addresses are strings, because many readers of JSON round large numbers.
- `diagnostics.near_limit` says that less than 64 KiB of the capture were left, so the end may be missing. A write that does not fit is lost whole, and a single one of more than 64 KiB can be lost without this sign.
- `warnings` has sentences for people. Programs should read the other fields.

Every string is printable ASCII, also after a JSON reader has undone its own escapes. A name that is too long ends in `\[N bytes omitted]`, which the target cannot write.

## `splicefuzz triage`

It runs the crashes and the hangs of a campaign again, each one once and in a new process, and puts together the ones that are probably the same bug. `DIRECTORY` is the [output directory](output-directory.md) of the campaign. Nothing in it is changed. How the groups are made, and what they do not tell, is in [`triage.md`](triage.md).

**The target need not be the one of the campaign.** It can be another build of the same program: a campaign without a sanitizer is faster, and a triage with `--asan` says more. An input that does not make that build fail is listed as such.

| Option | Default | Meaning |
| --- | --- | --- |
| `--report DIR` | none | Writes the report in its three forms, and a [package](#the-report-directory) for each group. The directory must not exist, or be empty |
| `--source-root DIR` | none | The directory with the source code, as the compiler saw it. Without it, SARIF only has the paths that are relative already |
| `--signature-frames N` | `3` | How many frames are part of a [signature](triage.md#signatures), from 0 to 64 |
| `--signature-by WHAT` | `function` | `function`, or `line` for the function and the line |
| `--max-findings N` | `10000` | Inputs over it are counted and not looked at |
| `--max-groups N` | `1000` | A finding that would need one more group is listed without one |
| `--timeout TIME` | `5s` | How long the target may run with one input |
| `--hang-timeout TIME` | the other one | The same for the inputs of `hangs/`. It cannot be shorter |
| `--max-len SIZE` | `1MiB` | A larger input is not run, and is listed. Up to `256MiB` |
| `--env NAME=VALUE` | none | Sets a variable of the target. Can be repeated |
| `--no-symbolize` | off | Does not look for names. It is faster, and the signatures are then made of offsets |
| `--no-core` | off | Suppresses the core dumps. Without it your own limits apply, and there can be one for each input |
| `--file-size-limit`, `--memory-limit`, `--oom-is-bug` | `1GiB`, `2GiB`, off | [What the target may use](#limits) |
| `--format FORMAT` | `text` | `text`, `md`, `json` or `sarif`: what is printed. It does not change what `--report` writes |

`TARGET`, `@@`, the standard input and the environment are as in [`repro`](#splicefuzz-repro).

**What is run.** First `crashes/` and then `hangs/`, in each one the smallest input first. So the first input of a group is its smallest crash, and it is the example of the group. Only a regular file with the name of a saved input is run. A link, a directory, a FIFO, a device or another name is listed with the reason and never opened. A file that grows while it is read is read up to `--max-len`. A directory of findings with more than 65,536 entries is refused.

**What counts.** An input of `crashes/` is a finding if the target crashes, with any signal: a build with a sanitizer ends with SIGABRT where another one ends with SIGSEGV. An input of `hangs/` is one if the target reaches its deadline. Any other ending, also at [a limit](#limits), is listed under `not again`, with what happened. A crash that depends on chance can be there, because each input is run once.

**`not-reproduced/` is not run.** The campaign already ran those inputs alone in a new process, and they did not crash. They are listed.

### Example

These are the crashes of the harness in the [README](../README.md#try-it), which has one bug:

```sh
./dev.sh target/release/splicefuzz triage target/persistent --no-core --source-root /work --report target/triage -- target/echo-records
```

```text
found      8 findings in 1 group
  d0da7d2c5722990f invalid-read: heap-buffer-overflow read in answer at /work/targets/harnesses/echo-records.c:31:5 (8 inputs, such as crashes/id:000004,sig:06)
signature  3-functions
names      from /usr/lib/llvm-23/bin/llvm-symbolizer
campaign   target/persistent
target     /work/target/echo-records
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/triage, reads only /work/target/persistent, /work/target/triage, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
report     target/triage
```

Without a sanitizer only the signal is known. This is the crash of the first example of the README:

```text
found      1 finding in 1 group
  3fe1147e1005d67a unknown: signal 11 (1 input, such as crashes/id:000000,sig:11)
signature  3-functions
names      from /usr/lib/llvm-23/bin/llvm-symbolizer
campaign   target/guided
target     /work/target/magic-bytes
limits     1GiB for a file, 2GiB of address space
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads only /work/target/guided, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
```

Without `llvm-symbolizer` in `PATH`, or with `--no-symbolize`, a frame is a module and an offset. There is a warning, because another build has other offsets and with them other signatures:

```text
splicefuzz: warning: runs: 8 have a stack without names (symbolization was turned off): their signatures are made of modules and offsets, and change with each build
found      8 findings in 1 group
  9829ebb13567f4a5 invalid-read: heap-buffer-overflow read (8 inputs, such as crashes/id:000004,sig:06)
signature  3-functions
names      none: symbolization was turned off
campaign   target/persistent
target     /work/target/echo-records
limits     1GiB for a file, 2GiB for one allocation and none for all together, because of a sanitizer
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes nothing, reads only /work/target/persistent, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
```

The text shows at most 50 groups, and 10 inputs of each kind that has no group. The other forms have them all.

**Warnings** count the runs whose report is odd: the target completed and left one, a child may have written it, there are several, the standard error is almost full, or the stack has no names.

**The exit code** is 1 if there is a group and 0 if there is none. It is 4 if there is none and the target completed with an input and left a sanitizer report, because then "no finding" cannot be trusted. It is 2 if the directory is not the output directory of a campaign, and 4 if the report could not be written.

### The report directory

```text
target/triage/
  report.md          for people
  report.json        everything
  report.sarif       for code scanning
  groups/
    d0da7d2c5722990f/
      README.md      what it is, and the command that runs it again
      input          the smallest input of the group
      stderr         what the target wrote with it
```

The name of a group is its signature. If two signatures have the same 16 digits, the second one is called `<digits>-2`. Nothing of the target is part of a name.

`README.md` has the whole command, to be used in the directory of the package:

```text
    splicefuzz repro --timeout 5000ms --no-core input -- /work/target/echo-records
```

- The program is named by its absolute path. Its arguments are the ones you gave, so a relative path among them is one of the directory where the triage was started.
- **The values of `--env` are in that command.** Look at it before you share a package.
- **`stderr` has the bytes of the target as they came**, with any control sequence. Do not show it in a terminal without escaping it. All the other files are escaped.
- **`input` is the reproducer of a bug.** If the bug is not fixed, whoever has the directory has it.
- The modes are 0600, and 0700 for directories. Each package is written when its group is found, and the three reports at the end. A directory without `report.json` is of a triage that did not end.

The fields of the JSON and what the SARIF has are in [`triage.md`](triage.md#the-three-forms).

## `splicefuzz tmin`

It makes one input smaller, and simpler, while it does the same as before. `-o` names the file for the result, which must not exist. The input is not changed.

| Option | Default | Meaning |
| --- | --- | --- |
| `-o FILE`, `--output FILE` | required | The file for the result |
| `--keep WHAT` | `signature` | `signature`: the crash or the hang has the same [signature](triage.md#signatures). `edges`: the target completes and reaches the same edges |
| `--budget N` | `10000`, or `200` for a hang | At most so many smaller inputs are run. A hang takes its whole deadline each time |
| `--signature-frames N`, `--signature-by WHAT` | `3`, `function` | As in [`triage`](#splicefuzz-triage) |
| `--max-edges N` | `1048576` | As in `fuzz`, for `--keep edges` |
| `--timeout TIME` | `5s` | How long the target may run each time |
| `--max-len SIZE` | `1MiB` | A larger input is refused |
| `--env NAME=VALUE` | none | Sets a variable of the target. Can be repeated |
| `--no-symbolize` | off | Does not look for names. Each run of a crash is faster |
| `--format FORMAT` | `text` | `text` or `json` |

`TARGET`, `@@`, the standard input and the environment are as in [`repro`](#splicefuzz-repro). Every run has a new process, and core dumps are always suppressed.

```sh
./dev.sh target/release/splicefuzz tmin target/persistent/crashes/id:000001,sig:06 -o target/small -- target/echo-records
```

```text
size       2 of 27 bytes
kept       signature d0da7d2c5722990f (3-functions): heap-buffer-overflow read in answer
verdict    crashed with SIGABRT (signal 6)
ran        3 executions of the input and 16 smaller or simpler ones: 6 did the same, and 0 failed in another way
stopped    at a fixed point
input      target/persistent/crashes/id:000001,sig:06
target     /work/target/echo-records
sandbox    landlock; no user, pid, network, mount, proc, process_limit, ipc: cannot create the namespaces: Operation not permitted (os error 1); denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp; files hidden by Landlock; the engine writes only /work/target/small, reads nothing, executes nothing, and is denied by Landlock (ABI 11): writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
output     target/small
```

**It keeps the bug and not only the crash.** With "it still crashes" as the rule, an input with a bug can become the input of another one, which is shorter to reach. A smaller input that crashes with another signature is refused and counted as "failed in another way".

**First the input is run three times.** If one run does not do the same as the first, the input is refused with the code 2: a result would be chance. A crash that happens almost always can pass these runs. With `--keep edges`, an edge that is not in all the runs does not count, and there is a warning.

**How it goes.** It tries the empty input. Then it leaves out blocks, from half of the input down to one byte, from the end to the start. Then it writes `0` over what is left, all at once and then by blocks. It repeats this until a whole round changes nothing, which is the fixed point: no byte can be left out alone. It is not always the smallest input that there is. There is no chance in it, so the same input and the same target give the same result, if the target depends only on its input.

**Weak rules.** The signature of a hang, or of a crash without a sanitizer, has no frame. All hangs, or all crashes with that signal, are then the same, and there is a warning. Build the target with `--asan` or `--ubsan`. `--keep edges` does not look at how often an edge is reached.

**The exit code** is 0 if the result was written, also if it is as large as the input and whatever it does to the target. The file appears whole or not at all, with the mode 0600. The code is 2 if the input is refused: it does not do the same each time, or there is nothing to keep, because the target completes with `--keep signature` or does not with `--keep edges`.

### Result as JSON

```json
{
  "schema": "splicefuzz.tmin/1",
  "input": {
    "path": "target/persistent/crashes/id:000001,sig:06",
    "size": 27
  },
  "output": {
    "path": "target/small",
    "size": 2
  },
  "target": "/work/target/echo-records",
  "limits": {
    "file_size": 1073741824,
    "memory": {
      "kind": "single_allocation",
      "bytes": 2147483648
    },
    "oom_is_bug": false
  },
  "verdict": {
    "kind": "crashed",
    "signal": 6,
    "signal_name": "SIGABRT"
  },
  "kept": {
    "what": "signature",
    "signature": "d0da7d2c5722990f",
    "policy": "3-functions",
    "kind": "heap-buffer-overflow read",
    "frames": [
      "answer",
      "LLVMFuzzerTestOneInput"
    ]
  },
  "checks": 3,
  "candidates": 16,
  "accepted": 6,
  "others": 0,
  "budget": 10000,
  "fixed_point": true,
  "cleanup_complete": true,
  "warnings": []
}
```

- With `--keep edges`, `kept` has `what`, which is `edges`, how many `edges` count, and how many are `unstable` and do not.
- `checks` is how often the input was run first, and `candidates` how many others were run. Of these, `accepted` did the same, and `others` failed in another way.
- `fixed_point` is `false` if the budget ended first.

## `splicefuzz doctor`

It looks at the kernel, the limits and the tools, and says what splicefuzz does about each one in this version, and what to do about what is missing. It changes nothing: for the check `resume` it creates a directory in the working directory, `splicefuzz-doctor-` and a number, and removes it. The only program it runs is `clang`, with a deadline, to ask for its version, its libraries and whether it has the instrumentation.

The status is `ok`; `warning`, if there is a limitation; `missing`; or `unknown`, if it could not be found out. The lines of the namespaces and of Landlock come from a trial: a process that is thrown away writes the maps, mounts and takes the limit, as [the sandbox](#sandbox) does, and another one denies itself every write and tries one. Run it in the directory where the output of a campaign will be, because `resume` is about that file system. The memory cgroup is reported and **not used yet**.

This is the output in the development container (`./dev.sh cargo run --quiet --package splicefuzz-cli -- doctor`), which denies namespaces. With `./dev.sh userns` in place of `./dev.sh` the seven lines that are missing here are `ok`, with the value `works`.

```text
ok       kernel: 7.3.11-arch1-2
         Running a target needs Linux 5.11 or newer.
ok       container: probably: /.dockerenv exists
         This is a guess. A container often denies namespaces that its host allows, and the core pattern below is the one of the host.
ok       cpus: 4
         This version runs one target at a time, and needs only one.
warning  cpu_governor: powersave
         It makes measurements of speed vary unless it is `performance`. It does not change a verdict, and splicefuzz does not touch it.
ok       pidfd: available
         It is used to wait for the target with a deadline.
ok       child_subreaper: available
         It is used to find and kill the processes that a target leaves behind.
ok       core_pattern: |/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F %I
         The kernel starts this program for each crash. By default `repro` leaves the limits of the user, so a crash may leave a dump. With `--no-core` splicefuzz limits the dump to 1 byte, which the kernel treats as an order not to start the program. A limit of 0 would not stop it.
ok       file_size_limit: 1GiB
         A target that writes a larger file is ended, and it is no finding. `--file-size-limit` changes it.
ok       memory_limit: 2GiB
         It is the address space of a target. One with AddressSanitizer, or another sanitizer that needs much, has this limit for each allocation and none for all of them together. `--memory-limit` changes it.
missing  namespace_user: cannot create the namespaces: Operation not permitted (os error 1)
         A target has no capability in it, and every other layer but `landlock` needs it. It is used if it is there, unless `--sandbox off` is given. This looks like a container, whose engine has to allow namespaces. Docker does with a seccomp profile that has `unshare` and `mount`, and with `--security-opt systempaths=unconfined`. Outside of the container it can work as it is.
missing  namespace_user_pid: cannot create the namespaces: Operation not permitted (os error 1)
         A target reaches only its own processes, and all of them end with it. It is used if it is there, unless `--sandbox off` is given. It needs `namespace_user`.
missing  namespace_user_net: cannot create the namespaces: Operation not permitted (os error 1)
         A target has no network. It is used if it is there, unless `--sandbox off` is given. It needs `namespace_user`.
missing  namespace_user_mount: cannot create the namespaces: Operation not permitted (os error 1)
         The home of the user is hidden from a target, and it gets temporary directories of its own. It is used if it is there, unless `--sandbox off` is given. It needs `namespace_user`.
missing  namespace_proc: cannot create the namespaces: Operation not permitted (os error 1)
         A target sees only its own processes in /proc. It is used if it is there, unless `--sandbox off` is given. It needs `namespace_user`.
missing  process_limit: cannot create the namespaces: Operation not permitted (os error 1)
         A target has a limit on the number of its processes, which counts no other. It is used if it is there, unless `--sandbox off` is given. It needs `namespace_user`.
missing  namespace_user_ipc: cannot create the namespaces: Operation not permitted (os error 1)
         A target does not find the System V objects and message queues of the host. It is used if it is there, unless `--sandbox off` is given. It needs `namespace_user`.
ok       landlock: works, ABI 11: denies writes, tcp, device_ioctl, abstract_sockets, signals, unix_sockets, udp
         A target writes only in its temporary directories and in what `--sandbox-write` names, and where nothing can be mounted it hides files too. It is used if it is there, unless `--sandbox off` is given.
ok       engine_confinement: possible
         The fuzzer writes only in its output, reads only its inputs and its output, and executes nothing, while another process starts the target. `showmap` does without it, and so does every command with `--sandbox off`.
ok       resume: possible
         A campaign needs it from the file system of its output directory, to be cut at any moment and to go on with `fuzz --resume`. What was tried is the working directory.
missing  memory_cgroup: not delegated to this process
         It would limit the memory of a target. This version only reports it, and does not use it.
ok       clang: Debian clang version 23.1.9 (++20261222104032+e3402e4cd501-1~exp1~20261222104045.109) in /usr/lib/llvm-23/bin/clang
         It is what splicefuzz cc runs to compile a target, unless SPLICEFUZZ_CLANG names another one.
ok       coverage_options: accepted
         splicefuzz cc compiles every target with -fsanitize-coverage=trace-pc-guard,pc-table.
ok       asan_runtime: /usr/lib/llvm-23/lib/clang/23/lib/linux/libclang_rt.asan-x86_64.a
         A target cannot be linked with -fsanitize=address without it.
ok       ubsan_runtime: /usr/lib/llvm-23/lib/clang/23/lib/linux/libclang_rt.ubsan_standalone-x86_64.a
         A target cannot be linked with -fsanitize=undefined without it.
ok       llvm_symbolizer: /usr/lib/llvm-23/bin/llvm-symbolizer
         `repro` gives it to the sanitizer and `showmap` asks it, so that both have functions and lines.
```

With `--format json` there is an object for each check, always the same ones in the same order. This is the first:

```json
{
  "schema": "splicefuzz.doctor/1",
  "checks": [
    {
      "name": "kernel",
      "status": "ok",
      "value": "7.3.11-arch1-2",
      "note": "Running a target needs Linux 5.11 or newer."
    }
  ]
}
```
