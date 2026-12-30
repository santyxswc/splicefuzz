#!/bin/sh
# @file dev.sh
# @brief Single entry point of the containerized development environment:
#        builds the images and runs commands inside them.
# @author Santiago Caicedo
# @date 2026-12-25
# @since 0.1.0
# @copyright Apache-2.0
set -eu

root=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)

label=project=splicefuzz
stable_image=splicefuzz-dev:stable
nightly_image=splicefuzz-dev:nightly
bench_image=splicefuzz-bench:latest
# Each checkout builds into its own volume. Every checkout is mounted at the
# same path inside the container, and cargo decides what is up to date by path
# and time: two checkouts sharing one build directory could each run what the
# other compiled.
target_prefix=splicefuzz-target-
target_volume=$target_prefix$(printf '%s' "$root" | sha256sum | cut -c1-12)
cargo_volume=splicefuzz-cargo
# Third-party sources that bench-fetch downloads, and what is built and
# measured with them. Every checkout shares it.
bench_volume=splicefuzz-bench
budget_gb=14

# Prints the usage text.
usage() {
    cat <<'USAGE'
usage: ./dev.sh <command> [arguments]

  images [NAME...]       build the images; stable and nightly, or only those
                         named (stable, nightly, bench)
  fetch [--unlocked] [DIR | --manifest-path FILE]
                         download dependencies and, for the workspace itself,
                         the advisory database (the only command with network);
                         --unlocked allows Cargo.lock to be created or updated
  fetch --audits         download the audit sets that cargo-vet imports and
                         rewrite supply-chain/imports.lock
  fetch --exempt         record as exemptions, in supply-chain/config.toml,
                         the dependencies that no audit covers, and drop the
                         exemptions that are no longer needed
  run CMD...             run a command in the stable image, without network
  CMD...                 same as run
  nightly CMD...         run a command in the nightly image, without network
  userns CMD...          same as run, in a container where an unprivileged
                         process may create user namespaces (sandbox tests)
  bench CMD...           run a command in the bench image, without network,
                         with the volume of the bench at /bench
  bench-fetch [--eval] [NAME...]
                         download the sources of the bug bench into that
                         volume, with network: all, or only those named; with
                         --eval what the evaluation needs, which is the release
                         of splicefuzz, its targets and the bug bench
  disk                   show the disk used by images and volumes
  clean [--all | --bench]
                         remove the build volume of this checkout; with --all
                         the build volumes of every checkout, the registry
                         volume and the images, but not the volume of the
                         bench; with --bench that volume and the bench image
  help                   show this text

SPLICEFUZZ_CPUS (default 4) and SPLICEFUZZ_MEMORY (default 6g) limit each container.
SPLICEFUZZ_TMP (default 1g) is the size of its /tmp, which is in that memory.
USAGE
}

# Prints an error and stops.
die() {
    echo "dev.sh: $*" >&2
    exit 1
}

# Stops with a hint when an image has not been built yet.
require_image() {
    docker image inspect "$1" >/dev/null 2>&1 || die "$1 is missing, run ./dev.sh images"
}

# Creates a labelled volume on first use and hands it to the calling user.
ensure_volume() {
    docker volume inspect "$1" >/dev/null 2>&1 && return 0
    docker volume create --label "$label" "$1" >/dev/null
    # A new volume belongs to root. This one-off root container only runs chown,
    # with no network and no other capability.
    if ! docker run --rm --pull=never --network=none --read-only --user 0:0 \
        --cap-drop=ALL --cap-add=CHOWN --security-opt=no-new-privileges \
        -v "$1:/volume" "$stable_image" chown "$(id -u):$(id -g)" /volume; then
        docker volume rm "$1" >/dev/null
        die "could not prepare volume $1"
    fi
}

# Runs docker run with the hardening shared by every container and with the
# build and registry volumes. The first argument is the image; the rest are
# further options, the image again and the command.
sandbox() {
    require_image "$1"
    shift
    ensure_volume "$target_volume"
    ensure_volume "$cargo_volume"
    # Created here so that Docker does not create the mount point as root.
    mkdir -p "$root/target"
    tty=
    if [ -t 0 ] && [ -t 1 ]; then
        tty=--tty
    fi
    # The repository is writable, because formatters and lock files need it, and
    # what a build writes there shows up in git status. The git metadata does
    # not: a build script that could write a hook or change the configuration
    # would run code on the host at the next commit. It is mounted read-only.
    git_dir=
    if [ -e "$root/.git" ]; then
        git_dir="$root/.git:/work/.git:ro"
    fi
    docker run --rm --init --interactive ${tty:+"$tty"} --pull=never \
        --user "$(id -u):$(id -g)" --read-only --cap-drop=ALL \
        --security-opt=no-new-privileges --pids-limit 4096 \
        --tmpfs /tmp:rw,exec,nosuid,nodev,size="${SPLICEFUZZ_TMP:-1g}",mode=1777 \
        --cpus "${SPLICEFUZZ_CPUS:-4}" --memory "${SPLICEFUZZ_MEMORY:-6g}" \
        --volume "$root:/work" ${git_dir:+--volume "$git_dir"} --workdir /work \
        --volume "$target_volume:/work/target" --volume "$cargo_volume:/cargo" \
        --env CARGO_TARGET_DIR=/work/target "$@"
}

# Runs a command in a development image without network; first argument is the image.
offline() {
    image=$1
    shift
    [ $# -gt 0 ] || die "no command given"
    sandbox "$image" --network=none --env CARGO_NET_OFFLINE=true "$image" "$@"
}

# Runs a command in the stable image, without network, where an unprivileged
# process may create user namespaces. Everything else stays as in offline: no
# capability on the host, no new privileges, never --privileged.
#
# Observed with Docker 29.10.2 on Linux 7.3, as a normal user, running
#   unshare --user --pid --mount --net --fork --mount-proc true
#   default options         unshare failed: Operation not permitted
#   seccomp profile alone   the namespaces are created, and then
#                           mount /proc failed: Operation not permitted
#   and systempaths         succeeds
# The second failure is the kernel refusing a new /proc while Docker masks
# parts of the current one. seccomp=unconfined fails at the same point, so the
# narrower profile costs nothing. AppArmor, where the host has it, also denies
# mount in its Docker profile.
userns() {
    [ $# -gt 0 ] || die "no command given"
    sandbox "$stable_image" --network=none --env CARGO_NET_OFFLINE=true \
        --security-opt "seccomp=$root/builder/seccomp-userns.json" \
        --security-opt systempaths=unconfined --security-opt apparmor=unconfined \
        "$stable_image" "$@"
}

# Runs a command in the bench image without network.
bench() {
    [ $# -gt 0 ] || die "no command given"
    bench_sandbox --network=none "$bench_image" "$@"
}

# Downloads the sources of the bug bench, or with --eval what the evaluation needs.
# Each one is named by its commit or its version, and checked against the checksum
# in its description before it is kept.
bench_fetch() {
    if [ "${1:-}" = --eval ]; then
        shift
        bench_sandbox "$bench_image" bench/eval/eval.py fetch "$@"
        return
    fi
    bench_sandbox "$bench_image" bench/cves/bench.py fetch "$@"
}

# Runs docker run as sandbox does, with the volume of the bench. The arguments
# are further options, the image and the command.
bench_sandbox() {
    require_image "$stable_image"
    docker image inspect "$bench_image" >/dev/null 2>&1 ||
        die "$bench_image is missing, run ./dev.sh images bench"
    ensure_volume "$bench_volume"
    sandbox "$bench_image" --volume "$bench_volume:/bench" "$@"
}

# Builds one image; the argument is stable, nightly or bench.
build_image() {
    case $1 in
        stable)
            docker build --label "$label" --target stable --tag "$stable_image" \
                --file "$root/builder/dev.Dockerfile" "$root/builder"
            ;;
        nightly)
            docker build --label "$label" --target nightly --tag "$nightly_image" \
                --file "$root/builder/dev.Dockerfile" "$root/builder"
            ;;
        bench)
            # It starts from the stable image of this machine.
            require_image "$stable_image"
            docker build --label "$label" --tag "$bench_image" \
                --file "$root/builder/bench.Dockerfile" "$root/builder"
            ;;
        *) die "unknown image $1 (stable, nightly or bench)" ;;
    esac
}

# Builds the images named, or the two that development needs.
build_images() {
    [ $# -gt 0 ] || set -- stable nightly
    for name in "$@"; do
        build_image "$name"
    done
}

# Downloads the dependencies of one manifest, with network.
fetch() {
    if [ "${1:-}" = --audits ]; then
        [ $# -eq 1 ] || die "usage: fetch --audits"
        sandbox "$stable_image" "$stable_image" cargo vet regenerate imports
        return
    fi
    # An exemption admits a crate that nobody trusted has audited. It is
    # written to a reviewed file, so the pull request shows each one.
    if [ "${1:-}" = --exempt ]; then
        [ $# -eq 1 ] || die "usage: fetch --exempt"
        sandbox "$stable_image" "$stable_image" cargo vet regenerate exemptions
        return
    fi
    locked=--locked
    if [ "${1:-}" = --unlocked ]; then
        locked=
        shift
    fi
    case $# in
        0) manifest=Cargo.toml ;;
        1) manifest=${1%/}/Cargo.toml ;;
        2)
            [ "$1" = --manifest-path ] || die "usage: fetch [--unlocked] [DIR | --manifest-path FILE]"
            manifest=$2
            ;;
        *) die "usage: fetch [--unlocked] [DIR | --manifest-path FILE]" ;;
    esac
    sandbox "$stable_image" "$stable_image" \
        cargo fetch ${locked:+"$locked"} --manifest-path "$manifest"
    # cargo-deny reads the advisory database from the registry volume, so that
    # the check itself runs without network like everything else.
    if [ "$manifest" = Cargo.toml ] && [ -f "$root/deny.toml" ]; then
        sandbox "$stable_image" "$stable_image" cargo deny fetch db
    fi
}

# Prints every labelled image and volume with its size, and fails above the budget.
disk() {
    images=$(docker image ls --no-trunc --filter "label=$label" \
        --format 'image {{.Repository}}:{{.Tag}} {{.Size}}')
    volumes=$(docker system df --verbose \
        --format '{{range .Volumes}}volume {{.Name}} {{.Size}} {{.Labels}}{{println}}{{end}}' |
        awk -v label="$label" 'index("," $4 ",", "," label ",")')
    printf '%s\n%s\n' "$images" "$volumes" |
        awk -v base="$stable_image" -v budget="$budget_gb" '
            # Converts a Docker size such as 1.5GB to bytes.
            function bytes(size, unit) {
                unit = size
                sub(/^[0-9.]+/, "", unit)
                if (unit == "kB") return size * 1e3
                if (unit == "MB") return size * 1e6
                if (unit == "GB") return size * 1e9
                if (unit == "TB") return size * 1e12
                return size + 0
            }
            NF == 0 { next }
            {
                total += bytes($3)
                if ($1 == "image" && $2 == base) shared = bytes($3)
                else if ($1 == "image") derived++
                kind[NR] = $1; name[NR] = $2; size[NR] = $3
            }
            END {
                # The other images contain all the layers of the stable one,
                # which are on the disk once.
                total -= derived * shared
                for (i = 1; i <= NR; i++) {
                    if (!(i in kind)) continue
                    note = ""
                    if (kind[i] == "image" && name[i] != base && shared)
                        note = sprintf("  (%.2f GB besides %s)", (bytes(size[i]) - shared) / 1e9, base)
                    printf "%-7s %-34s %10s%s\n", kind[i], name[i], size[i], note
                }
                printf "total %.2f GB, budget %d GB\n", total / 1e9, budget
                if (total > budget * 1e9) {
                    print "dev.sh: over the disk budget, see ./dev.sh clean" > "/dev/stderr"
                    exit 1
                }
            }'
}

# Removes the build volume of this checkout; with --all the build volumes of
# every checkout, the registry volume and the images; with --bench the volume
# and the image of the bench. The volume of the bench holds measurements and
# sources that may be gone from the network, so --all says that it stays.
clean() {
    case ${1:-} in
        '' | --all) ;;
        --bench)
            remove_volume "$bench_volume"
            remove_image "$bench_image"
            return
            ;;
        *) die "usage: clean [--all | --bench]" ;;
    esac
    remove_volume "$target_volume"
    [ "${1:-}" = --all ] || return 0
    # Only volumes that carry the project label and the project prefix.
    docker volume ls --quiet --filter "label=$label" --filter "name=$target_prefix" |
        while read -r volume; do
            case $volume in
                "$target_prefix"*) remove_volume "$volume" ;;
            esac
        done
    remove_volume "$cargo_volume"
    for image in "$bench_image" "$nightly_image" "$stable_image"; do
        remove_image "$image"
    done
    if docker volume inspect "$bench_volume" >/dev/null 2>&1; then
        echo "dev.sh: kept $bench_volume, the sources and results of the bench;" \
            "./dev.sh clean --bench removes it"
    fi
}

# Removes one image if it exists.
remove_image() {
    if docker image inspect "$1" >/dev/null 2>&1; then
        docker image rm "$1"
    fi
}

# Removes one volume if it exists.
remove_volume() {
    if docker volume inspect "$1" >/dev/null 2>&1; then
        docker volume rm "$1"
    fi
}

command=${1:-help}
case $command in
    images | fetch | run | nightly | userns | bench | bench-fetch | disk | clean | help) [ $# -eq 0 ] || shift ;;
    -h | --help) command=help ;;
    -*) die "unknown option $command" ;;
    *) command=run ;;
esac

case $command in
    images) build_images "$@" ;;
    fetch) fetch "$@" ;;
    run) offline "$stable_image" "$@" ;;
    nightly) offline "$nightly_image" "$@" ;;
    userns) userns "$@" ;;
    bench) bench "$@" ;;
    bench-fetch) bench_fetch "$@" ;;
    disk) disk ;;
    clean) clean "$@" ;;
    help) usage ;;
esac
