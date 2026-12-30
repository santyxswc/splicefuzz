# Supply chain

splicefuzz runs programs with memory errors and reads what they write. The tool itself should not be one more thing to take on trust. This document says how to check a release, which controls stand behind it and where each one lives, and what they do not cover.

## Verify a release

Each release has four files: an archive with the binary for Linux on x86-64, its bill of materials (`.cdx.json`), its signature (`.sigstore.json`), and `SHA256SUMS`, which covers the archive and the bill of materials. The commands need the [GitHub CLI](https://cli.github.com), logged in to any account.

```sh
tag=v0.8.0
archive=splicefuzz-0.8.0-x86_64-unknown-linux-musl.tar.gz
gh release download "$tag" --repo santyxswc/splicefuzz
sha256sum --check SHA256SUMS
```

The checksums show that the download is complete. They say nothing about who made the files, because whoever could replace an archive could replace `SHA256SUMS` too. The next commands are the ones that answer that. The signature is not in `SHA256SUMS` because it needs no checksum: a signature that was altered, or that belongs to another archive, does not verify.

**Who built it, and from what.** This passes only if the archive was built by the release workflow of this repository, from that tag, on a machine of GitHub:

```sh
gh attestation verify "$archive" --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners
```

The same check works without a connection, with the signature that comes next to the archive. On a machine with network, save the keys that signatures are checked against with `gh attestation trusted-root > trusted_root.jsonl`. Then, on the isolated one:

```sh
gh attestation verify "$archive" --bundle "$archive.sigstore.json" \
  --custom-trusted-root trusted_root.jsonl --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners
```

**What is inside.** The bill of materials is signed as well, by the same workflow. This checks the signature and that the file next to the archive is the one that was signed. It prints `true`:

```sh
gh attestation verify "$archive" --repo santyxswc/splicefuzz \
  --signer-workflow santyxswc/splicefuzz/.github/workflows/build-release.yml \
  --source-ref "refs/tags/$tag" --deny-self-hosted-runners \
  --predicate-type https://cyclonedx.org/bom --format json |
  jq --slurpfile sbom "${archive%.tar.gz}.cdx.json" \
    'any(.[]; .verificationResult.statement.predicate == $sbom[0])'
```

**That the release has not changed since it was published:**

```sh
gh release verify "$tag" --repo santyxswc/splicefuzz
gh release verify-asset "$tag" "$archive" --repo santyxswc/splicefuzz
```

The release workflow makes these checks on the published files after every release, except for `verify-asset` and the use of saved keys. If its last job is red, do not use that release.

### Build it yourself

Signatures say who built a binary. Building it again says whether it matches the source, without trusting the builder. With Docker:

```sh
git clone --branch v0.8.0 https://github.com/santyxswc/splicefuzz && cd splicefuzz
./dev.sh images stable && ./dev.sh fetch
./dev.sh builder/release.sh build x86_64-unknown-linux-musl dist
sha256sum dist/*.tar.gz
```

The result should be the line of that archive in `SHA256SUMS`. If only the archive differs, compare the `splicefuzz` binary inside: another version of `gzip` can compress the same content differently.

One thing outside the sources takes part in the result: the path of `cargo-auditable`. Cargo mixes the path of a program that wraps the compiler into the symbol names of the crates of the workspace, so the same sources give a slightly different binary when the tool is installed somewhere else. The script refuses to build unless it is at `/usr/local/bin/cargo-auditable`, which is where the development image and the release workflow have it.

From 0.3.0 on, the archive has two symbolic links, `splicefuzz-cc` and `splicefuzz-c++`. They are relative, they lead to the binary next to them, and they are in the bytes that the checksum and the signature cover. The script unpacks what it built and checks that both take the arguments of a compiler. Where there is a clang, it also compiles a program through `splicefuzz-cc` and reads its coverage.

The archive also has a `licenses/` directory, with the license files of every third-party crate that takes part in building the binary. The script stops if a crate has none. The notices of the Rust standard library and of musl, which are linked in too, are not there yet.

The binary carries the list of the crates it was compiled from, so tools such as `cargo audit bin` can check it for known vulnerabilities long after the release.

## How a dependency is admitted

A third-party crate enters `Cargo.lock` only through a pull request, and the job `Dependencies` of the CI has to accept it:

1. **It is at least a week old.** `.cargo/config.toml` makes cargo ignore younger versions when it resolves, and Dependabot waits the same time before it proposes one. A version that is withdrawn in its first days is never picked up.
2. **It follows the rules of `deny.toml`.** `cargo deny` checks that it has a permissive license from a list, that it comes from crates.io, that no advisory is open against it, that it is not yanked or unmaintained, and that there are not two versions of it. The crate that compiles C code and two common wrappers of C libraries are banned by name.
3. **It is vetted.** `cargo vet` asks for an audit, written here or imported from an organization that `supply-chain/config.toml` names, or for an exemption recorded in that file.
4. **It is declared.** The root `Cargo.toml` lists the crates that each member may use directly, and `cargo xtask layers` refuses any other ([architecture](architecture.md#layers)). The crates without an operating system use none. The tests of `splicefuzz-core` use `rand_xoshiro`, the reference for its random generator, and no build that ships has it.

The advisories are checked again every week, because one can be published against a version that has not changed.

## What stands behind it

| Control | What it does | Where it lives |
| --- | --- | --- |
| Pinned actions | Every third-party action is named by its full commit SHA | `.github/workflows/` |
| Pinned tools and images | The compiler has a fixed version, base images a digest, and each downloaded tool a SHA-256 that is checked before it is installed | `rust-toolchain.toml`, `builder/` |
| Schema of SARIF | An unmodified copy of the file of OASIS, with its notice, its origin and its SHA-256, which the test checks before it uses it. It takes no part in a release | [`testing/schemas/`](../testing/schemas/THIRD-PARTY.md) |
| Third-party code of the bench | AFL++ and the vulnerable libraries that the [bench](../bench/README.md) uses are named by their full commit, and each download has a SHA-256 that is checked before it is unpacked. CASR is the program that its project releases, by its version and its SHA-256. They are built and run without network, and take no part in a release | `builder/bench.Dockerfile`, `bench/cves/*/cve.toml` |
| Waiting period | A new version of a dependency or an action is not proposed or resolved until a week after it was published | `.cargo/config.toml`, `.github/dependabot.yml` |
| Admission of dependencies | Allowed licenses, one registry, no C code, no open advisories, and an audit or a recorded exemption for each crate | `deny.toml`, `supply-chain/` |
| Builds without network | On a developer's machine, build scripts and macros of dependencies run in a container with no network and no access to the user's files | `dev.sh`, [ADR 0011](adr/0011-development-tools-in-containers-without-network.md) |
| Signed commits | `main` only accepts signed commits, through a pull request with its checks green | Branch protection |
| Workflow permissions | Tokens start with read access or none. Only the job that publishes can write to the repository, and it runs no code from it. Workflows are linted by actionlint and zizmor | `.github/workflows/` |
| Reproducible build | The binary is compiled twice, from different directories and with different registry paths, and one different byte stops the release. The linker is the one of the pinned toolchain and the tools are at fixed paths, so the machine does not take part | `builder/release.sh` |
| Publication on crates.io | A workflow started by hand and approved in a protected environment. The crates are packaged and built in a job without credentials, the job that publishes compiles nothing and checks that its packages are the ones that were built, and a last job compares the checksums that the registry serves with them. The first publication of a name needs a token, which was used once, for 0.5.0. Since then the registry accepts new versions of every crate only from the identity of that workflow, and refuses tokens | `.github/workflows/publish-crates.yml`, `builder/publish.sh` |
| Bill of materials | CycloneDX, read from the crate list inside the binary: what was compiled and not what the manifests allow. Crates that only run during the build, such as macros, are not in it | `builder/release.sh` |
| Signed provenance | A record of the commit, the workflow and the run that produced each archive, signed with a short-lived certificate issued to the workflow. There is no signing key to steal | `.github/workflows/build-release.yml` |
| Isolated signing | The job that compiles cannot sign. Another one, which runs no code of the project, checks the files and signs them | `.github/workflows/build-release.yml` |
| Immutable releases | Once published, the files cannot be replaced and the tag cannot be moved | Repository settings, `.github/workflows/release.yml` |

### The dependencies in numbers

`Cargo.lock` names 28 third-party crates. `cargo vet` compares them with the audits published by six organizations: Bytecode Alliance, Embark Studios, Google, ISRG, Mozilla and Zcash.

| State | Crates |
| --- | --- |
| Fully audited | 5 (`errno`, `heck`, `quote`, `rand_core` and `windows-link`) |
| Audited from an exempted version onward | 1 (`serde_json`) |
| Exempted | 22 |

That makes 23 exemptions in `supply-chain/config.toml`. **An exemption is not an audit:** it records that the crate was accepted without one. Of the 28 crates, 16 end up in the binary, and `errno` is the only one of those that is fully audited. The other four audited crates run only during the build or in the tests, or are only for Windows.

## Against known frameworks

These are the author's own readings and not certifications.

### SLSA

The releases are built to meet **Build Level 2** of [SLSA](https://slsa.dev/spec/v1.2/build-track-basics): a hosted platform builds them, and it generates and signs the provenance.

Building and signing are separate jobs because compiling runs code of the dependencies, in build scripts and macros, and in a shared job that code could ask for the signing identity and sign anything. The job that compiles has no permission to sign, and the one that signs executes nothing it receives.

**Level 3 is not claimed.** It asks for strong isolation between builds and for provenance that the project's own build cannot falsify. The separation above goes in that direction, but the workflow that builds and signs lives in this same repository, so whoever can change the project can change it too. A claim would need a build workflow kept outside the project's control, and somebody other than the author to assess it.

### NIST SSDF

Practices of [SP 800-218](https://csrc.nist.gov/pubs/sp/800/218/final) version 1.1 that these controls address, in whole or in part:

| Practice | Here |
| --- | --- |
| PO.3 Implement supporting toolchains | Pinned compiler, tools and actions |
| PO.5 Secure environments for development | Containers without network, short-lived runners |
| PS.1 Protect code from unauthorized access and tampering | Signed commits, protected branch |
| PS.2 Verify the integrity of releases | Checksums, signed provenance, immutable releases, the commands above |
| PS.3 Archive and protect each release | Bill of materials and provenance kept with each release |
| PW.4 Reuse well-secured software | Admission rules, audits, waiting period |
| PW.6 Configure the build to improve security | `unsafe` forbidden outside one crate, overflow checks in release builds, position-independent static binary |
| PW.7 and PW.8 Review and test the code | CodeQL, clippy, tests with a coverage threshold, [mutation testing](mutation-testing.md) of the code that decides without a crash, fuzzing, static analysis of the C runtime, tests against hostile programs, and a [list of the unsafe code](unsafe.md) with its reasons |
| RV.1 Identify vulnerabilities on an ongoing basis | Weekly check of advisories, [private reports](../SECURITY.md) |

### OpenSSF Scorecard

The [published result](https://scorecard.dev/viewer/?uri=github.com/santyxswc/splicefuzz) is recalculated every week. How the checks relate to this project:

| Checks | State |
| --- | --- |
| Binary-Artifacts, Dangerous-Workflow, Dependency-Update-Tool, License, Pinned-Dependencies, SAST, Security-Policy, Token-Permissions, Vulnerabilities, CI-Tests | Covered by the controls above or by the CI |
| SBOM, Signed-Releases | Covered by the files of each release. Scorecard looks for signature files and does not verify them |
| Fuzzing | The parsers of sanitizer reports and of the answers of the symbolizer, the decoders of lineage records, of the shared memory and of the messages of the target, the comparison of coverage and the mutations are fuzzed in CI with cargo-fuzz (`fuzz/`) |
| Branch-Protection | `main` is protected. Scorecard cannot read every setting with the token of a workflow, so its score can be lower than the settings deserve |
| Code-Review, Contributors | Low, and accurate: one person maintains the project, and nobody else approves the changes |
| Maintained | Low until the repository is 90 days old |
| CII-Best-Practices | The project has the passing badge of [OpenSSF Best Practices](https://www.bestpractices.dev/projects/18888). The answers that the maintainer gives there are kept in `.bestpractices.json`, so a change to them is reviewed like any other |
| Pinned-Dependencies, on the image of the bench | Scorecard reports that `FROM splicefuzz-dev:stable` in [`builder/bench.Dockerfile`](../builder/bench.Dockerfile) is not pinned by its digest. That image is a local one, which `./dev.sh images` builds from the pinned one, and it is on no registry. So there is no digest to pin |
| Packaging | The crates are on crates.io from 0.5.0 on. Scorecard looks in the workflows for a way of publishing that it knows, and may not see this one |

## What is not covered

- **Most dependencies are unaudited.** See the numbers above.
- **The fuzz targets are outside part of the admission rules.** They are a workspace of their own, `fuzz/`. Its lock file is checked for advisories, licenses and sources, but `cargo vet` does not read it, and the ban on C code does not apply there, because libFuzzer is C++. Nothing in it reaches a release.
- **Outgoing connections of the CI are recorded and not blocked.** harden-runner is in audit mode: it would show a strange connection afterwards.
- **The compiler of the test programs is pinned by its major version only.** clang comes from the repository of the LLVM project, which keeps just the last build of each one. It takes no part in the released binary, which is linked with the linker of the Rust toolchain. The binary carries the C runtime as source, and `splicefuzz cc` compiles it on the machine of the user, with the clang of the user.
- **The bench runs old code with known bugs.** That is its purpose. It runs in a container without network and without privileges, which shares the kernel of the host. The build tools that its image takes from Debian are not pinned.
- **The crates on crates.io have no signed provenance.** The workflow that publishes them checks that the registry serves the packages that it built, and the registry takes new versions only from that workflow. Whoever downloads a crate has the checksum of the registry and nothing else. The archive on the GitHub releases page is the form that can be verified, and the one that the reproducible build covers. 0.5.0 is the first version on the registry: the older ones are only on GitHub.
- **GitHub is trusted.** It hosts the source, runs the build and signs the result. The reproducible build is the only check that does not depend on it.
- **Two builds on one machine share its flaws.** They find differences caused by paths and by chance, and not a compiler that is itself compromised.
- **One person can change anything.** No second person has to approve a change to the code or to this pipeline.

How the project handles the programs it runs is in the [threat model](threat-model.md).
