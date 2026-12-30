# Contributing

splicefuzz can fuzz a program, guided by its coverage, in a process that stays alive between inputs, with a queue that prefers some inputs to others. The [README](README.md#try-it) has a session to try. This file says how to report a bug, how to build and test, and what a change needs. It grows together with the code it describes.

## Reporting bugs

Open an issue in the [issue tracker](https://github.com/santyxswc/splicefuzz/issues). Questions and feature requests go there too. For a bug, include:

- the output of `splicefuzz --version`, or the commit you built;
- the exact command line and its output, and what `splicefuzz doctor` prints;
- the smallest target and input that reproduce the problem. If the target is third-party software with a bug that is not public, describe the behavior and do not attach the input.

A security problem is not reported in an issue. [`SECURITY.md`](SECURITY.md#scope) says what counts as one and how to report it privately.

This is a personal project maintained on a best-effort basis. Expect an answer within about a week.

## Before writing code

Read the [decision records](docs/adr/README.md), at least [the scope of 1.0](docs/adr/0001-scope-of-1-0.md), and the [threat model](docs/threat-model.md). A change that contradicts a decision starts with a new record, and it is better to open an issue first.

## Commits and pull requests

- Work on a branch and open a pull request against `main`. Nothing is pushed to `main` directly.
- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat:`, `fix:`, `docs:`, `ci:`, `test:`, ...), with the part of the project as scope when there is one: `core`, `proto`, `engine`, `mutators`, `os`, `exec`, `triage`, `store`, `monitor`, `runtime`, `cli`, `bench` or `ci`. For example, `feat(core): derive one random stream per component`.
- Pull requests are merged by squash, so the title of the pull request becomes the commit in `main` and follows the same format. Write it in the imperative, saying what the change does.
- Sign your commits.
- CI must be green before merging.
- Keep a pull request focused on one change and include tests for it.
- A change that a user would notice gets an entry under `Unreleased` in [`CHANGELOG.md`](CHANGELOG.md). A release takes its notes from there: before the tag, the entries move under a heading for the version, or the release workflow fails.
- A design decision that changes gets a new [decision record](docs/adr/README.md) that supersedes the old one.

## Documentation in the code

Code in every language uses the same tags. The full convention, with examples in Rust and in C, is in [ADR 0008](docs/adr/0008-documentation-tags-inside-rustdoc.md). In short:

- Every code file starts with a block comment that has `@file`, `@brief`, `@author`, `@date`, `@since` and `@copyright`, and `@details` when there is something to add. GitHub workflows count as code. Markdown, configuration and data files do not carry it.
- In Rust, items are documented in `///` comments that begin with `@brief`. Each tag is its own paragraph. There is one `@param` per parameter, without a direction in brackets, a `@return` when something is returned, and a `@retval` for each error a function can return.
- In C, the tags are those of Doxygen, with `@param[in]` and `@param[out]`.
- Comments and documents are written in English. `README.es.md` is the only translation, and a change to `README.md` updates both.

## Development environment

Nothing is installed on your machine except Docker. The compilers and every tool run in containers built from pinned images, without network access. The reasons are in [ADR 0011](docs/adr/0011-development-tools-in-containers-without-network.md).

```sh
./dev.sh images                 # build the images once
./dev.sh fetch                  # download dependencies: the only step with network
./dev.sh cargo test             # any command runs offline, as your user
./dev.sh clang ...              # the same container has clang and its sanitizers
./dev.sh nightly cargo fuzz ... # the pinned nightly toolchain, also for cargo miri
./dev.sh userns CMD...          # the same, where user namespaces are allowed
./dev.sh disk                   # what the environment takes on disk
./dev.sh clean                  # give the build volume back; --all removes everything
```

Use `userns` only for the tests of the sandbox: it relaxes the seccomp profile of the container. Those tests have `namespaces` in their names. Without `SPLICEFUZZ_TEST_NAMESPACES=available` they are skipped and say so, and in the plain container the others check what happens where only Landlock works. With `SPLICEFUZZ_TEST_LANDLOCK=available`, as in CI, a test that needs Landlock fails if the kernel has none, and otherwise it is skipped. The tests about the process that confines itself have `engine` in their names. A test that needs a target without a sandbox passes `--sandbox off`, so that it does the same in both.

Tool versions and their checksums live in `builder/tools.lock`. CI installs from the same file. After changing anything in `builder/` or `dev.sh`, rebuild the images and run `builder/smoke.sh`.

A test that makes a target crash with `repro` passes `--no-core`. One that uses `ForkExec` leaves its default, and `fuzz` always suppresses the dump. A container shares the setting for core dumps with its host, and the host would store the dump.

A third image, `splicefuzz-bench`, has AFL++ and what the measurements need. Only the [bench](bench/README.md) uses it, and it is not built by default:

```sh
./dev.sh images bench           # on top of the stable image
./dev.sh bench-fetch            # download the libraries of the bug bench, by checksum
./dev.sh bench-fetch --eval     # and what the evaluation needs
./dev.sh bench CMD...           # a command in that image, offline
```

After changing it or something in `bench/`, run `builder/smoke-bench.sh`. It also compiles splicefuzz, which the measurements of speed take from the checkout and not from the image.

Each checkout, including a git worktree, builds into its own volume, so two of them never share compiled output.

## Checks before a pull request

CI runs these, and a pull request is merged only when they pass. Run them first:

```sh
./dev.sh fetch                                      # after a change in Cargo.lock
./dev.sh cargo fmt --all --check
./dev.sh cargo clippy --workspace --all-targets --locked -- -D warnings
./dev.sh cargo test --workspace --locked            # unit, integration and doc tests
./dev.sh userns env SPLICEFUZZ_TEST_NAMESPACES=available \
    cargo nextest run --locked -p splicefuzz-cli -p splicefuzz-e2e namespaces
./dev.sh env RUSTDOCFLAGS='-D warnings' cargo doc --workspace --no-deps --locked
./dev.sh cargo xtask layers                         # which crate may depend on which
./dev.sh cargo xtask doc-style                      # file headers and documentation tags
./dev.sh cargo xtask binaries                       # no compiled program is committed
./dev.sh cargo xtask unsafe-ledger --check          # docs/unsafe.md is up to date
./dev.sh cargo xtask proto-header --check           # the C header of the protocol is up to date
./dev.sh cargo xtask runtime                        # strict warnings and static analysis of the C runtime
```

The last six are the project's own, and [`docs/architecture.md`](docs/architecture.md) explains what they check. When unsafe code changes, `./dev.sh cargo xtask unsafe-ledger` writes `docs/unsafe.md` again, and when a layout of the protocol changes, `./dev.sh cargo xtask proto-header` writes the C header; commit them with the change.

A new crate needs an entry in `[workspace.metadata.layers]` of the root `Cargo.toml`. If its layer is `pure`, build it for a target without a standard library too:

```sh
./dev.sh cargo build --locked --target x86_64-unknown-none -p splicefuzz-core
```

The gates of the [roadblocks](docs/roadblocks.md) take minutes, so `cargo test` ignores them. CI runs them in a job of their own, and so can you, after a change in the engine, in the mutator or in the runtime:

```sh
./dev.sh cargo nextest run --cargo-profile release --locked --package splicefuzz-cli \
    --run-ignored only --success-output final -E 'test(/^roadblocks::/)'
```

The chaos suite kills campaigns, resumes them and compares what is left. A few cuts are part of the tests above. The rest takes some minutes, is ignored by `cargo test` and has a job of its own in CI. Run it after a change in what a campaign remembers, in the store, or in how processes end:

```sh
./dev.sh env SPLICEFUZZ_TEST_NAMESPACES=denied SPLICEFUZZ_TEST_LANDLOCK=available \
    cargo nextest run --locked --package splicefuzz-cli --run-ignored all --success-output final \
    -E 'binary(chaos) & !test(namespaces)'
./dev.sh userns env SPLICEFUZZ_TEST_NAMESPACES=available SPLICEFUZZ_TEST_LANDLOCK=available \
    cargo nextest run --locked --package splicefuzz-cli --run-ignored all --success-output final \
    -E 'binary(chaos) & test(namespaces)'
```

It needs a build with debug assertions, which is the default. The moments of the cuts come from a fixed number that each test prints, but not what the campaign is doing then: that depends on the machine. If one fails, keep its output. **New state in the engine, in a scheduler or in a stage has to be in its `Resumable`**, or a campaign that goes on is another one. The tests in `testing/synthetic/tests/suite/resuming.rs` find most of that in seconds.

Another job compiles and fuzzes a target with clang 14, the oldest supported one. The development image only has the newest.

CI also fails when the tests cover less than 95% of the lines of the crates that ship.

In the code that decides what is new, what is mutated next, what is accepted from a target and which crashes are the same bug, CI also changes the lines of a pull request one at a time, and fails if no test notices. After a change there, run it with the lines that you changed:

```sh
git diff main > mutants.diff
./dev.sh cargo xtask mutants --in-diff mutants.diff
./dev.sh cargo xtask mutants                        # all of them: about 20 minutes
```

A mutant that is missed needs a test that states what the program promises, and not one that repeats the line. If the mutant is the same program, it is excluded in `.cargo/mutants.toml`, with the reason next to it. [`docs/mutation-testing.md`](docs/mutation-testing.md) has the files, the results and what they do not say.

A change in `builder/release.sh`, or in the code that starts processes, is also tried on the static binary that a release publishes. The build also checks that the unpacked archive works as a compiler. The variable makes the tests of the command use the binary:

```sh
./dev.sh env SOURCE_DATE_EPOCH="$(git log -1 --pretty=%ct)" \
    builder/release.sh build x86_64-unknown-linux-musl dist
./dev.sh env SPLICEFUZZ_TEST_BINARY=/work/dist/splicefuzz-x86_64-unknown-linux-musl \
    cargo nextest run --locked --package splicefuzz-cli
```

## Dependencies

A third-party crate is admitted, not just added. CI refuses a change unless:

- its license is on the allow-list in `deny.toml`, it comes from crates.io, and no advisory is open against it (`cargo deny check`);
- it has an audit, imported from one of the organizations listed in `supply-chain/config.toml` or written here, or an exemption recorded with the change (`cargo vet`);
- the version is at least a week old, which `.cargo/config.toml` makes cargo enforce when it resolves versions.

The pure crates take no third-party dependency without a decision record.

```sh
./dev.sh fetch                          # also downloads the advisory database
./dev.sh cargo deny --frozen check      # the admission rules, offline
./dev.sh cargo vet --locked             # every dependency is vetted
./dev.sh fetch --audits                 # refresh the imported audit sets
./dev.sh fetch --exempt                 # record an exemption for what no audit covers
./dev.sh cargo deny --frozen --manifest-path fuzz/Cargo.toml check advisories licenses sources
```

The last one is for the fuzz targets, a workspace of their own. It needs `./dev.sh fetch fuzz` first.

## Fuzzing

The code that reads hostile input, such as what the target writes, a lineage record or a checkpoint, is fuzzed with libFuzzer, and so are the mutations. The targets are in `fuzz/fuzz_targets/`, and each one asserts properties of the result, not only that there is no crash. Run them for a number of seconds each:

```sh
./dev.sh fetch fuzz
./dev.sh nightly sh fuzz/run.sh 60
```

The accesses to the memory that a target shares are also run in Miri, on ordinary memory:

```sh
./dev.sh nightly cargo miri test --locked --package splicefuzz-os --lib shared
```

`fuzz/run.sh` copies the fixtures of the parsers into `fuzz/corpus/` as seeds. The names of targets after the seconds run only those. A failing input is written to `fuzz/artifacts/<target>/`. CI runs the targets on every change to them or to the code they test, for 45 seconds each. Once a week, and on request, it runs each one for ten minutes in a job of its own, and fails if one did not get its time. The reproducers are attached to the run.

The weekly run starts from the corpus of the one before. It keeps the smallest set of inputs that reaches the same, as the artifact `fuzz-corpus-<target>`. To go on from one here, unpack it in `fuzz/kept/<target>/`:

```sh
./dev.sh nightly sh fuzz/run.sh --kept fuzz/kept 600 <target>
```

An input of such a corpus is data without trust. The script takes only files with a hash for a name, and only the target reads them.

To turn a reproducer into a regression test, replay it and make it smaller:

```sh
./dev.sh nightly cargo fuzz run --target x86_64-unknown-linux-gnu <target> fuzz/artifacts/<target>/<file>
./dev.sh nightly cargo fuzz tmin --target x86_64-unknown-linux-gnu <target> fuzz/artifacts/<target>/<file>
```

Then write a test in the suite of the crate with the same bytes that asserts the property that failed, see it fail, fix the parser and see it pass.

## Code from other fuzzers

AFL++ is a design reference and not a source of code. Do not copy or translate code from it, whatever the license of the file, and say in the pull request when an idea comes from it or from another fuzzer. The reasons are in [ADR 0003](docs/adr/0003-aflpp-as-design-reference.md).

## Targets, crashes and binaries

- No compiled binary is committed, and `cargo xtask binaries` checks it. Test targets are kept as source and built when they are needed.
- No source code of third-party targets is committed either. `./dev.sh bench-fetch` downloads it. A fuzzing harness of another project may be copied if its license allows it, with its header and a line in [`bench/cves/THIRD-PARTY.md`](bench/cves/THIRD-PARTY.md).
- An input that crashes third-party software does not enter this repository, an issue or a pull request before its maintainers have published a fix or agreed to disclose it. Report it to them first.

Report security problems in splicefuzz privately, as described in [`SECURITY.md`](SECURITY.md).
