---
status: accepted
date: 2026-12-25
---

# Run every development tool in a container without network access

## Context and Problem Statement

Building a Rust project runs code that its author did not write. A dependency can ship a build script or a procedural macro, and both run with the permissions of whoever types `cargo build`. A fuzzer adds a second reason: it runs programs with inputs chosen to break them. The project also needs the same compilers on every machine and in CI. The instrumentation comes from clang, so another version of clang gives other coverage, and two measurements could not be compared.

Where do the compilers and the tools run, and what can they reach?

## Decision Drivers

* A build must not be able to reach the network, the user's files outside the repository, or the user's credentials.
* The versions of the compilers and of each tool are fixed, and the same on every machine and in CI.
* A downloaded tool is verified before it is used.
* Nothing is installed on the host apart from a container engine.
* Tests of the sandbox need user namespaces, which a container refuses by default.
* The disk the environment takes is known and can be given back.

## Considered Options

1. Pinned images, and containers without network for everything except one download step
2. Tools installed on the host with `rustup`, `cargo install` and the system's package manager
3. A Nix flake

## Decision Outcome

Chosen option: "Pinned images, and containers without network for everything except one download step".

* **Two images.** One has the stable compiler, clang with its sanitizers, and the tools. A second stage adds the pinned nightly compiler that `cargo fuzz` and Miri need. The base image is pinned by digest.
* **clang from the LLVM project's repository.** Debian 13 ships LLVM 19 and the design was measured with 23. The signing key is accepted only if it has the fingerprint written in the Dockerfile. The repository keeps only the latest build of each major version, so the major version is pinned and the minor one is not. The smoke test prints the version and checks the major.
* **One list of tools.** `builder/tools.lock` gives the version, the SHA-256 and the address of each tool. `builder/install-tool.sh` downloads, verifies and installs. The images and the CI workflows call the same script, so they cannot drift apart.
* **One entry point.** `./dev.sh` runs a command in a container with no network, as the calling user, with every capability dropped, a read-only root file system, and limits on processors, memory and processes.
* **One step with network.** `./dev.sh fetch` downloads the dependencies named in the lock file. Cargo does not run build scripts while it fetches. Everything after that runs offline.
* **User namespaces only on request.** `./dev.sh userns` runs a command with Docker's default seccomp profile plus five system calls (`builder/seccomp-userns.json`), without the masks that Docker puts over parts of `/proc`, and without the AppArmor profile of Docker. All three are needed to mount a new `/proc` inside a namespace. The container still has no capability, and `--privileged` is never used.
* **The repository is mounted writable and its git metadata read-only.** Formatters and lock files have to write to the repository, and what a build writes there shows up in `git status`. A hook written into `.git` would not show up, and it would run on the host at the next commit.
* **The disk is budgeted.** Images and volumes carry a label. `./dev.sh disk` adds them up and fails above the budget, and `./dev.sh clean` removes only what carries the label.

### Consequences

* Good, because a build script of a dependency runs without network, without the user's home directory and without privileges.
* Good, because the compilers and the tools are the same everywhere, and updating one is a reviewed change to one file.
* Good, because the host needs nothing but a container engine.
* Bad, because the images take a few gigabytes of disk and a container adds a little time to every command.
* Bad, because the container shares the kernel of the host. This is a reduction of what a build can reach and not a security boundary against a kernel exploit. `./dev.sh userns` exposes more of the kernel than the other commands, so it is for the sandbox tests only.
* Bad, because two images built on different days can have different builds of the same clang major. A published measurement states the full version.
* Bad, because an editor that runs the compiler on the host is outside this protection. The reference result is the one from the container.
* Bad, because the step that downloads dependencies still trusts the registry and the network. The lock file and the waiting period for new versions cover part of that.

### Confirmation

A smoke test, run in CI whenever the environment changes, builds the images and checks through `dev.sh` that a connection attempt fails, that the root file system and the git metadata cannot be written, that the user inside is the calling user, that user namespaces are refused except under `userns`, that the sanitizers of clang report an error with its function and line, and that the toolchains, the fuzzer and Miri work offline.

## Pros and Cons of the Options

### Pinned images and containers without network

* Good, because isolation and reproducibility come from the same mechanism.
* Bad, because of the disk and the dependence on a container engine.

### Tools on the host

* Good, because it is what most Rust projects do, and it is fast.
* Bad, because every build script runs with the user's permissions and with network access.
* Bad, because the versions of the tools, and of clang above all, differ between machines unless each contributor keeps them in step by hand.

### A Nix flake

* Good, because it pins the whole environment precisely, including the minor version of clang.
* Bad, because it does not isolate the build from the network or from the user's files by itself, and it asks every contributor to install and learn Nix.

## More Information

* Cargo book, build scripts: <https://doc.rust-lang.org/cargo/reference/build-scripts.html>
* LLVM packages for Debian: <https://apt.llvm.org/>
* Docker's default seccomp profile: <https://github.com/moby/profiles/tree/seccomp/v0.3.0/seccomp>

## Notes

**Note of 0.4.0 (2026-12-27).** There are three images. The third one, `splicefuzz-bench`, starts from the stable one and adds AFL++ and a few build tools, for the measurements ([`bench/README.md`](../../bench/README.md)). It is not built by default and never published. Since 0.7.0 it also has CASR.

* There is a second step with network, `./dev.sh bench-fetch`. It downloads the libraries of the bug bench into a volume of their own. Each one is named by its commit and has a SHA-256 that is checked before it is unpacked.
* The build tools that this image takes from Debian are not pinned.
* splicefuzz is not in the image. The measurements use the program that the checkout built.
