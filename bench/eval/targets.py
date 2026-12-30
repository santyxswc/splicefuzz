#!/usr/bin/env python3
# @file targets.py
# @brief Fetches and builds the targets of the evaluation, for each fuzzer and for
#        the neutral program.
# @details Runs in the bench image, through eval.py.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Fetches and builds the targets of the evaluation."""

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent / "cves")]

import bench as cves  # noqa: E402
import machine  # noqa: E402

# In the volume of the bench. The sources and the builds are the same for every protocol
# that names them the same, and a stamp says what each build was made of.
VOLUME = Path("/bench/eval")
SOURCES = VOLUME / "sources"
BUILDS = VOLUME / "build"
BUG_BUILDS = VOLUME / "bugs"
UNINFORMED = VOLUME / "uninformed"
# Objects that are linked into a target.
OBJECTS = Path("/tmp/eval-objects")

RELEASE = SOURCES / "splicefuzz" / "release"
SPLICEFUZZ = RELEASE / "splicefuzz"
LONGEST_SEED = 1 << 20


def fetch(protocol, names):
    """Downloads the release and the sources of the targets, by checksum."""
    if not names:
        names = [*protocol["target"], *protocol["cves"]]
    cves.fetch("splicefuzz", {"source": [protocol["release"]]}, SOURCES)
    described = cves.descriptions()
    for name in names:
        if name in protocol["target"]:
            cves.fetch(name, protocol["target"][name], SOURCES)
        else:
            cves.fetch(protocol["cves"][name], described[protocol["cves"][name]])


def sha256(data):
    """Returns the SHA-256 of some bytes, in hexadecimal."""
    return hashlib.sha256(data).hexdigest()


def set_of_seeds(directory):
    """Returns how many seeds there are, their bytes, and the hash of the set."""
    contents = [path.read_bytes() for path in directory.iterdir()]
    listed = "".join(f"{digest}\n" for digest in sorted(sha256(one) for one in contents))
    return {"files": len(contents), "bytes": sum(len(one) for one in contents),
            "sha256": sha256(listed.encode())}


def keep_seeds(raw, kept):
    """Copies the seeds that every fuzzer takes, each content once, named by its hash.
    The order of the names is the order in which some fuzzers run them."""
    kept.mkdir(parents=True)
    for path in raw.rglob("*"):
        if path.is_file() and 0 < path.stat().st_size <= LONGEST_SEED:
            data = path.read_bytes()
            (kept / sha256(data)).write_bytes(data)


def recipe(protocol, name, compiler):
    """Returns everything that decides a build, as a hash."""
    parts = {
        "target": protocol["target"][name],
        "script": (HERE / "targets" / name / "build.sh").read_text(),
        "compiler": protocol["build"]["compiler"][compiler],
        "flags": flags(protocol, compiler),
        "release": protocol["release"]["sha256"],
        "neutral": (HERE / "neutral.c").read_text() if compiler == "neutral" else None,
        "tools": protocol["tools"],
    }
    return sha256(json.dumps(parts, sort_keys=True, default=str).encode())


def flags(protocol, compiler):
    """Returns the flags of a build."""
    shared = protocol["build"]["flags"]
    if compiler == "neutral":
        return [*shared, *protocol["coverage"]["flags"]]
    return [*shared, protocol["build"]["optimization"],
            *protocol["build"]["compiler"][compiler]["flags"]]


def compile_objects(protocol):
    """Compiles what is linked into the targets. Returns the names for the links."""
    OBJECTS.mkdir(exist_ok=True)
    subprocess.run(["clang", "-O2", "-c", HERE.parent / "cves/no-core.c", "-o",
                    OBJECTS / "no-core.o"], check=True)
    subprocess.run(["clang", *protocol["coverage"]["flags"], "-Wall", "-Wextra", "-Werror", "-c",
                    HERE / "neutral.c", "-o", OBJECTS / "neutral.o"], check=True)
    return {"no_core": OBJECTS / "no-core.o", "neutral": OBJECTS / "neutral.o"}


def check_tools(protocol):
    """Ends if the image does not have the versions of the protocol."""
    found = machine.describe([0])
    for tool, wanted in protocol["tools"].items():
        if found[tool] != wanted:
            sys.exit(f"eval: the image has {tool} {found[tool]} and the protocol {wanted}")
    if not SPLICEFUZZ.exists():
        sys.exit("eval: no release of splicefuzz, run ./dev.sh bench-fetch --eval")
    said = machine.output(SPLICEFUZZ, "--version").split()
    if protocol["release"]["version"] not in said:
        sys.exit(f"eval: the release says {' '.join(said)}")


def compilers_of(protocol, target):
    """Returns the builds that a target needs, for all the fuzzers that run on it."""
    needed = ["neutral"]
    for level in protocol["level"].values():
        if level["kind"] == "coverage" and target in level["targets"]:
            for name in level["fuzzers"]:
                fuzzer = protocol["fuzzer"][name]
                needed += [fuzzer["build"], *([fuzzer["second"]] if "second" in fuzzer else [])]
    return list(dict.fromkeys(needed))


def is_built(protocol, name, compiler):
    """Tells whether a build is there and made of what the protocol says."""
    stamp = BUILDS / name / compiler / "stamp"
    return stamp.exists() and stamp.read_text() == recipe(protocol, name, compiler)


def build(protocol, name, compiler, links, jobs):
    """Builds a target of coverage in one way, from a copy of its sources."""
    target = protocol["target"][name]
    settings = protocol["build"]["compiler"][compiler]
    directory = BUILDS / name / compiler
    cves.remove(directory)
    # The coverage of clang has these paths inside, and coverage.py knows them.
    work, out, raw = directory / "work", directory / "out", directory / "seeds"
    out.mkdir(parents=True)
    raw.mkdir()
    if not (SOURCES / name).is_dir():
        sys.exit(f"{name}: no sources, run ./dev.sh bench-fetch --eval")
    # The time of each file is kept: a newer Makefile.am would start autotools.
    shutil.copytree(SOURCES / name, work, symlinks=True)
    joined = " ".join(flags(protocol, compiler))
    environment = dict(
        os.environ, PATH=f"{RELEASE}:{os.environ['PATH']}", CC=settings["CC"],
        CXX=settings["CXX"], CFLAGS=joined, CXXFLAGS=joined,
        LINK=settings["link"].format(**links), OUT=str(out), SEEDS=str(raw), JOBS=str(jobs),
        # What a configure script runs would leave the counters of the neutral build.
        LLVM_PROFILE_FILE="/dev/null", **settings.get("environment", {}),
    )
    log = directory / "build.log"
    with open(log, "wb") as file:
        done = subprocess.run(["sh", "-eux", HERE / "targets" / name / "build.sh"], cwd=work,
                              env=environment, stdout=file, stderr=subprocess.STDOUT, check=False)
    if done.returncode != 0 or not (out / "target").exists():
        sys.stderr.write(log.read_text(errors="replace")[-3000:])
        sys.exit(f"{name}: the build {compiler} failed, see {log} in the volume")
    keep_seeds(raw, out / "seeds")
    found = set_of_seeds(out / "seeds")
    if found != target["seeds"]:
        sys.exit(f"{name}: the seeds are {found}, and the protocol has {target['seeds']}")
    if "dictionary" in target:
        shutil.copy(work / target["dictionary"], out / "dictionary")
    cves.remove(work)
    cves.remove(raw)
    (directory / "stamp").write_text(recipe(protocol, name, compiler))
    print(f"{name}: built {compiler}", flush=True)


def build_all(protocol, names, jobs):
    """Builds what is missing: the targets of coverage in every way that a level needs,
    and the libraries of the bug bench for each fuzzer of that level."""
    check_tools(protocol)
    links = compile_objects(protocol)
    UNINFORMED.mkdir(exist_ok=True)
    (UNINFORMED / "default_seed").write_bytes(b"hi")
    planned = {name for level in protocol["level"].values() for name in level["targets"]}
    described = cves.descriptions()
    for name in names or sorted(planned):
        if name in protocol["target"]:
            for compiler in compilers_of(protocol, name):
                if is_built(protocol, name, compiler):
                    print(f"{name}: {compiler} is there")
                else:
                    build(protocol, name, compiler, links, jobs)
        else:
            library = protocol["cves"][name]
            for engine in bug_engines(protocol):
                stamp = BUG_BUILDS / library / engine / "stamp"
                wanted = bug_recipe(protocol, library, engine)
                if stamp.exists() and stamp.read_text() == wanted:
                    print(f"{name}: {engine} is there")
                    continue
                cves.build(library, described[library], engine, BUG_BUILDS, SPLICEFUZZ)
                stamp.write_text(wanted)


def bug_engines(protocol):
    """Returns the builds of the bug bench that a level needs. The first two are also the
    ones that say which bug an input shows."""
    used = [protocol["fuzzer"][name]["build"] for level in protocol["level"].values()
            if level["kind"] == "bugs" for name in level["fuzzers"]]
    return list(dict.fromkeys(["libfuzzer", "aflpp", *used]))


def bug_recipe(protocol, library, engine):
    """Returns everything that decides a build of the bug bench, as a hash."""
    place = cves.HERE / library
    parts = [json.dumps(cves.ENGINES[engine], sort_keys=True), protocol["release"]["sha256"],
             json.dumps(protocol["tools"], sort_keys=True),
             *(path.read_text() for path in sorted(place.iterdir()) if path.is_file())]
    return sha256("\0".join(parts).encode())


def harness_digest():
    """Returns a hash of everything here that decides what a record says: the scripts, the
    neutral program, how the targets are built, and the descriptions of the bugs. What only
    makes tables of the records, and the tests, are not in it."""
    left_out = {"report.py", "figures.py", "test_eval.py"}
    paths = [path for path in HERE.rglob("*")
             if path.suffix in (".py", ".c", ".sh") and path.name not in left_out]
    paths += [path for path in cves.HERE.rglob("*")
              if path.suffix in (".py", ".c", ".cc", ".sh", ".toml")]
    paths.append(HERE.parent / "machine.py")
    listed = "".join(f"{sha256(path.read_bytes())} {path.relative_to(HERE.parent)}\n"
                     for path in sorted(paths))
    return sha256(listed.encode())


def recipes(protocol, level, target, fuzzer):
    """Returns the hash of how each program was built that a run uses, from the stamp that
    was written then. The files that it was made of can be others by now."""
    settings = protocol["fuzzer"][fuzzer]
    if protocol["level"][level]["kind"] == "coverage":
        used = [settings["build"], *([settings["second"]] if "second" in settings else [])]
        return {name: (BUILDS / target / name / "stamp").read_text() for name in used}
    # The first two say which bug an input shows.
    used = dict.fromkeys([settings["build"], "libfuzzer", "aflpp"])
    library = protocol["cves"][target]
    return {name: (BUG_BUILDS / library / name / "stamp").read_text() for name in used}
