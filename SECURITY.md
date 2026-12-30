# Security policy

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub with the [report form](https://github.com/santyxswc/splicefuzz/security/advisories/new) (the repository's **Security** tab, **Report a vulnerability**). Do not open a public issue or pull request for a security problem.

Include the splicefuzz version or commit, the command line, the kernel version, which layers of confinement were active, and the smallest target and input that reproduce the problem. If the target is third-party software with a bug that is not public, describe the behavior and do not attach the input until we have agreed on how to share it.

This is a personal project maintained on a best-effort basis. You will get an acknowledgement within 7 days. Fix timelines depend on severity and complexity, and I will keep you informed in the private advisory.

## Supported versions

Only the latest release, and the current `main` branch, receive security fixes. Reports about the design are welcome too.

## Scope

splicefuzz is designed to run programs with memory errors and to read what they write. The target is assumed to be compromised in every execution, and seeds, dictionaries and output directories are assumed to be hostile. The [threat model](docs/threat-model.md) lists what is defended, with the test of each defence, and what is not. A defence that has not been released yet is missing work and not a vulnerability.

Since 0.8.0 the target runs in a sandbox, and the process that reads what it writes confines itself:

- **What you get:** a target that writes only in its temporary directories, does not find your home directory, reaches no network and no other process, and leaves none behind; and limits on memory, on the size of a file and on the number of processes.
- **What stays open:** more of it where namespaces are denied, as in most containers; files outside of your home; resident memory; and the kernel itself. The lists are [here for the target](docs/threat-model.md#what-the-sandbox-leaves-open) and [here for the fuzzer](docs/threat-model.md#what-the-confinement-of-the-engine-leaves-open). What is in them is known and not a vulnerability.
- The line `sandbox` of every command says which layers were in place. Please put it in a report.

In scope:

- A target that escapes from its confinement: it writes outside its working directory, reads files or variables it was denied, reaches the network or a local service, or acts on processes outside its own.
- A target that leaves processes alive after the fuzzer has killed it, or after the fuzzer has died.
- Memory corruption, a panic, a crash or a hang of the fuzzer caused by data the target controls: the shared map, the messages of the control channel, its output or its sanitizer reports.
- A target that corrupts the corpus, the findings or the checkpoints of a campaign.
- Escape-sequence or control-character injection into the terminal, or injection of structure into a report, through anything the target controls.
- A target that uses more memory, disk or processes than the limits it was given, where the host offers what is needed to enforce them.
- Seeds, dictionaries or a restored corpus that make the fuzzer read or write outside the directories it was given.
- splicefuzz sending data to the network without being asked.
- A problem in the release process or in the GitHub action that lets altered code reach a user.

Out of scope:

- Bugs that splicefuzz finds in other software. Report them to the maintainers of that software.
- Anything that happens with the confinement disabled by `--sandbox off`, or that a layer reported as missing would have prevented.
- A target that lies about its own coverage, hides its own crash from the executors that keep it alive, uses the processor time it was given, or avoids being fuzzed well. These are limitations or ordinary bugs; please open a normal issue.
- A severity class that is wrong. It is a heuristic.
- The build of the target, which runs with the permissions of the user, also through `splicefuzz cc`.
- Vulnerabilities in the Linux kernel, in clang, in `llvm-symbolizer` or in the sanitizers.
