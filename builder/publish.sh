#!/bin/sh
# @file publish.sh
# @brief Publishes the crates of a release on crates.io, holds the names of
#        the crates that are planned, and sets the registry so that only this
#        repository can publish new versions. The publication workflow runs it.
# @author Santiago Caicedo
# @date 2026-12-25
# @since 0.2.0
# @copyright Apache-2.0
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)

# Sorting and the messages of the tools do not depend on the machine, and
# neither do the permissions of the files created here.
export LC_ALL=C
umask 022

registry=https://crates.io
index=https://index.crates.io
# crates.io asks every client to say who it is.
agent='splicefuzz-publish (https://github.com/santyxswc/splicefuzz)'

# The identity that the registry will accept instead of a token: this
# repository, the workflow that calls this script and its environment.
# Renaming any of them breaks publication until the registry is told.
trusted_owner=santyxswc
trusted_repository=splicefuzz
trusted_workflow=publish-crates.yml
trusted_environment=crates-io

# The first release that can be published. In v0.1.0 a crate has the name
# splicefuzz-sys, which must never exist on the registry: a name that ends in
# -sys says that the crate binds a native library.
first_version=0.2.0

# A new crate can be created every ten minutes once the first five are used.
new_crate_wait=630
attempts=10

# Prints the usage text.
usage() {
    cat <<'USAGE'
usage: builder/publish.sh <command> [arguments]

  check-tag TAG              fail unless TAG is a version tag, like v0.2.0, of a
                             release that can be published
  crates SRC                 print the name and version of each crate of the
                             workspace in SRC that can be published, each one
                             after the crates it depends on
  package SRC OUT [--quick]  package those crates, build each package unless
                             --quick is given, and write the packages and
                             their SHA256SUMS to OUT
  publish SRC                publish the crates of SRC that the registry does
                             not have yet
  reserve LIST               publish an empty version 0.0.0 of each name of
                             LIST that the registry does not have yet
  trust SRC LIST             tell the registry to accept this repository's
                             publication workflow for every crate
  require SRC LIST           make the registry refuse tokens for new versions
                             of every crate
  check SUMS                 fail unless the registry serves, for each package
                             of SUMS, a file with that checksum

publish and reserve read the token from CARGO_REGISTRY_TOKEN, as cargo does,
and so do trust and require. With PUBLISH_DRY_RUN=1, publish and reserve only
package, and nothing asks the registry.
USAGE
}

# Prints an error and stops.
die() {
    echo "publish: $*" >&2
    exit 1
}

# Refuses what is not a version tag, and the releases that must not be
# published. The first pattern also refuses a tag of several lines, of which
# grep would accept one.
check_tag() {
    case $1 in *[!v0-9.]*) die "the tag is not a version like v$first_version" ;; esac
    printf '%s\n' "$1" |
        grep -Eqx 'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)' ||
        die "the tag '$1' is not a version like v$first_version"
    oldest=$(printf '%s\n' "$first_version" "${1#v}" | sort -V | head -n 1)
    [ "$oldest" = "$first_version" ] ||
        die "$1 is older than v$first_version, the first release that can be published: before it a crate has the name splicefuzz-sys, which must not exist on the registry"
}

# Writes the description of a workspace to $tmp/metadata. Each step is a
# command of its own: in a pipeline only the last one can fail the script.
read_metadata() {
    cargo metadata --no-deps --format-version 1 --locked \
        --manifest-path "$1/Cargo.toml" >"$tmp/metadata" ||
        die "cannot read the workspace in $1"
}

# Prints "name version" for each crate of a workspace that can be published.
# A crate comes after the ones it depends on, and otherwise the order is that
# of the names. A development dependency without a version does not count:
# cargo leaves it out of the package.
crates() {
    read_metadata "$1"
    jq -r '
        def ordered($done):
            if length > 0 then
                map(select(.needs - $done == [])) as $ready
                | if $ready == [] then error("the crates depend on each other") else . end
                | $ready[], (. - $ready | ordered($done + ($ready | map(.name))))
            else empty end;
        [.packages[] | select(.publish == null or (.publish | length) > 0)]
        | sort_by(.name)
        | map(.name) as $names
        | map({name, version, needs: [.dependencies[]
            | select(.kind != "dev" or .req != "*")
            | .name | select(IN($names[]))]})
        | ordered([])
        | "\(.name) \(.version)"' "$tmp/metadata" >"$tmp/ordered" ||
        die "cannot list the crates of $1"
    [ -s "$tmp/ordered" ] || die "$1 has no crate to publish"
    cat "$tmp/ordered"
}

# Prints the names of a list of planned crates.
planned() {
    while IFS='|' read -r name _; do
        case $name in '' | '#'*) continue ;; esac
        echo "$name"
    done <"$1"
}

# Prints every name that belongs to the project: published and planned.
all_names() {
    crates "$1" >"$tmp/crates"
    planned "$2" >"$tmp/planned"
    cut -d' ' -f1 "$tmp/crates" | sort -u - "$tmp/planned"
}

# Prints the path of a crate in the sparse index.
index_path() {
    case ${#1} in
        1) echo "1/$1" ;;
        2) echo "2/$1" ;;
        3) echo "3/$(printf %.1s "$1")/$1" ;;
        *) echo "$(printf %.2s "$1")/$(printf %s "$1" | cut -c3-4)/$1" ;;
    esac
}

# Downloads the index entry of a crate to $tmp/index. Fails if the crate does
# not exist, and stops if the index cannot be read.
fetch_index() {
    [ -z "${PUBLISH_DRY_RUN:-}" ] || return 1
    status=$(curl --silent --show-error --location --user-agent "$agent" \
        --output "$tmp/index" --write-out '%{http_code}' \
        "$index/$(index_path "$1")") || die "cannot read the index entry of $1"
    case $status in
        200) return 0 ;;
        404 | 410 | 451) return 1 ;;
        *) die "the index answered $status for $1" ;;
    esac
}

# Prints the checksum that the registry has for a version, or nothing.
published() {
    fetch_index "$1" || return 0
    jq -r --arg version "$2" 'select(.vers == $version) | .cksum' "$tmp/index"
}

# Runs cargo on what is left to publish until it works. The arguments are a
# directory and a cargo command line. Publication is not atomic and the
# registry limits how often an account creates crates, so a failure that only
# asks to wait is waited for.
publish_with_patience() {
    directory=$1
    shift
    attempt=1
    while :; do
        if (cd "$directory" && "$@") >"$tmp/log" 2>&1; then
            cat "$tmp/log"
            return 0
        fi
        cat "$tmp/log"
        [ "$attempt" -lt "$attempts" ] || die "gave up after $attempts attempts"
        attempt=$((attempt + 1))
        if grep -q 'too many new crates' "$tmp/log"; then
            echo "publish: the registry asks to wait, trying again in $new_crate_wait seconds"
            sleep "$new_crate_wait"
        else
            return 1
        fi
    done
}

# Packages the crates of a workspace and writes them with their checksums.
package() {
    src=$1
    out=$2
    quick=${3:-}
    crates "$src" >"$tmp/crates"
    set -- cargo package --locked
    [ -z "$quick" ] || set -- "$@" --no-verify
    while read -r name _; do
        set -- "$@" -p "$name"
    done <"$tmp/crates"
    (cd "$src" && "$@")
    target=$(jq -r .target_directory "$tmp/metadata")
    mkdir -p "$out"
    while read -r name version; do
        cp "$target/package/$name-$version.crate" "$out/"
    done <"$tmp/crates"
    (cd "$out" && sha256sum -- *.crate >SHA256SUMS && cat SHA256SUMS)
}

# Publishes the crates of a workspace that the registry does not have. When
# some of them are published and the registry then asks to wait, cargo has to
# be called again with only the ones that are left, so the rounds are counted
# from the last one that published something.
publish() {
    src=$1
    crates "$src" >"$tmp/crates"
    round=1
    left=0
    while :; do
        set --
        while read -r name version; do
            # An assignment, so that a failure to read the index stops here.
            served=$(published "$name" "$version")
            if [ -n "$served" ]; then
                echo "publish: $name $version is on the registry"
            else
                set -- "$@" -p "$name"
            fi
        done <"$tmp/crates"
        [ $# -gt 0 ] || return 0
        if [ -n "${PUBLISH_DRY_RUN:-}" ]; then
            (cd "$src" && cargo package --locked --no-verify "$@")
            return 0
        fi
        # The crates were built from these sources by a job that has no
        # token. Here nothing is compiled, so no code of a dependency runs
        # next to the token. The crates published in an earlier round are
        # minutes old, and the waiting period of .cargo/config.toml would
        # refuse them as dependencies of the rest. Those of third parties stay
        # at the versions of Cargo.lock, and the packages are compared with the
        # ones that were built once they are on the registry.
        if publish_with_patience "$src" \
            env CARGO_RESOLVER_INCOMPATIBLE_PUBLISH_AGE=allow \
            cargo publish --locked --no-verify "$@"; then
            return 0
        fi
        # A crate of the set may have been published before the failure, and
        # the index may take a moment to show it.
        [ $# -ge "$left" ] || round=1
        left=$#
        [ "$round" -lt 3 ] || die "cargo publish keeps failing"
        round=$((round + 1))
        sleep 60
    done
}

# Writes the sources of an empty crate that holds a name.
write_placeholder() {
    directory=$1
    name=$2
    planned=$3
    role=$4
    mkdir -p "$directory/src"
    cp "$root/LICENSE" "$directory/LICENSE"
    cat >"$directory/Cargo.toml" <<MANIFEST
[package]
name = "$name"
version = "0.0.0"
edition = "2024"
license = "Apache-2.0"
repository = "https://github.com/$trusted_owner/$trusted_repository"
authors = ["Santiago Caicedo"]
description = "Part of splicefuzz, not written yet: $role"
readme = "README.md"

[workspace]
MANIFEST
    cat >"$directory/README.md" <<README
# $name

This crate is part of [splicefuzz](https://github.com/$trusted_owner/$trusted_repository), a coverage-guided fuzzer for C and C++ programs on Linux, written in Rust.

Version 0.0.0 has no code. It holds the name of a crate that is being written:

> $role

The first version with code is planned for splicefuzz $planned. Progress is in the repository.
README
    cat >"$directory/src/lib.rs" <<SOURCE
//! Part of splicefuzz, not written yet: $role
//!
//! Version 0.0.0 has no code. See <https://github.com/$trusted_owner/$trusted_repository>.
#![no_std]
SOURCE
}

# Publishes an empty crate for each planned name that nobody has taken.
reserve() {
    list=$1
    # The placeholders are built outside the checkout, where no toolchain
    # file applies, so the pinned one is named.
    if command -v rustup >/dev/null 2>&1; then
        RUSTUP_TOOLCHAIN=$(cd "$root" && rustup show active-toolchain | cut -d' ' -f1)
        export RUSTUP_TOOLCHAIN
    fi
    while IFS='|' read -r name planned role; do
        case $name in '' | '#'*) continue ;; esac
        if fetch_index "$name"; then
            echo "publish: $name exists on the registry"
            continue
        fi
        directory=$tmp/reserved/$name
        write_placeholder "$directory" "$name" "$planned" "$role"
        if [ -n "${PUBLISH_DRY_RUN:-}" ]; then
            (cd "$directory" && cargo package)
            continue
        fi
        publish_with_patience "$directory" cargo publish --no-verify ||
            die "cannot publish $name"
    done <"$list"
}

# Calls the API of the registry with the token. The arguments are the method,
# the path and optionally a file with the body. Prints the status and leaves
# the answer in $tmp/answer. The token goes to curl through its standard
# input and not as an argument, which any process of the machine can read.
api() {
    [ -n "${CARGO_REGISTRY_TOKEN:-}" ] || die "CARGO_REGISTRY_TOKEN is not set"
    method=$1
    path=$2
    body=${3:-}
    set -- --config - --silent --show-error --user-agent "$agent" \
        --request "$method" --output "$tmp/answer" --write-out '%{http_code}'
    [ -z "$body" ] || set -- "$@" --header 'Content-Type: application/json' --data "@$body"
    printf 'header = "Authorization: %s"\n' "$CARGO_REGISTRY_TOKEN" |
        curl "$@" "$registry$path" || die "cannot reach $registry$path"
}

# Tells the registry which workflow may publish each crate without a token.
trust() {
    all_names "$1" "$2" >"$tmp/names"
    while read -r name; do
        status=$(api GET "/api/v1/trusted_publishing/github_configs?crate=$name")
        if [ "$status" = 200 ] && jq -e \
            --arg owner "$trusted_owner" --arg repository "$trusted_repository" \
            --arg workflow "$trusted_workflow" --arg environment "$trusted_environment" \
            'any(.github_configs[]?;
                (.repository_owner | ascii_downcase) == $owner
                and (.repository_name | ascii_downcase) == $repository
                and .workflow_filename == $workflow
                and .environment == $environment)' "$tmp/answer" >/dev/null; then
            echo "publish: $name already trusts the workflow"
            continue
        fi
        jq -n --arg crate "$name" \
            --arg owner "$trusted_owner" --arg repository "$trusted_repository" \
            --arg workflow "$trusted_workflow" --arg environment "$trusted_environment" \
            '{github_config: {crate: $crate, repository_owner: $owner,
                repository_name: $repository, workflow_filename: $workflow,
                environment: $environment}}' >"$tmp/body"
        status=$(api POST /api/v1/trusted_publishing/github_configs "$tmp/body")
        [ "$status" = 200 ] || {
            cat "$tmp/answer" >&2
            die "the registry answered $status when $name was told to trust the workflow"
        }
        echo "publish: $name trusts the workflow"
    done <"$tmp/names"
}

# Makes the registry refuse a token for new versions of each crate.
require() {
    all_names "$1" "$2" >"$tmp/names"
    echo '{"crate": {"trustpub_only": true}}' >"$tmp/body"
    while read -r name; do
        status=$(api PATCH "/api/v1/crates/$name" "$tmp/body")
        [ "$status" = 200 ] || {
            cat "$tmp/answer" >&2
            die "the registry answered $status when $name was set to refuse tokens"
        }
        jq -e '.crate.trustpub_only == true' "$tmp/answer" >/dev/null ||
            die "$name still accepts tokens"
        echo "publish: $name only accepts the workflow"
    done <"$tmp/names"
}

# Compares the checksums of the packages that were built and verified with
# the ones the registry serves.
check() {
    while read -r sum file; do
        base=${file%.crate}
        name=${base%-*}
        version=${base##*-}
        attempt=1
        while :; do
            served=$(published "$name" "$version")
            [ -z "$served" ] || break
            [ "$attempt" -lt "$attempts" ] || die "$name $version is not on the registry"
            attempt=$((attempt + 1))
            sleep 30
        done
        [ "$served" = "$sum" ] ||
            die "$name $version: the registry serves $served and the verified package is $sum"
        echo "publish: $name $version on the registry is the verified package"
    done <"$1"
}

command=${1:-help}
[ $# -eq 0 ] || shift
case $command:$# in
    help:0 | -h:0 | --help:0)
        usage
        exit 0
        ;;
    check-tag:1 | crates:1 | package:2 | package:3 | publish:1 | reserve:1 | trust:2 | require:2 | check:1) ;;
    *)
        usage >&2
        exit 2
        ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

case $command in
    check-tag) check_tag "$@" ;;
    crates) crates "$@" ;;
    package)
        case ${3:-} in '' | --quick) ;; *) die "unknown option $3" ;; esac
        package "$@"
        ;;
    publish) publish "$@" ;;
    reserve) reserve "$@" ;;
    trust) trust "$@" ;;
    require) require "$@" ;;
    check) check "$@" ;;
esac
