#!/usr/bin/env python3
# @file bench.py
# @brief Fetches, builds and runs the targets of the bug bench.
# @details Runs in the bench image. bench/README.md has the commands.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0

"""Fetches, builds and runs the targets of the bug bench."""

import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import machine  # noqa: E402

# The volume of the bench. Nothing of what is in it enters the repository.
VOLUME = Path("/bench")
SOURCES = VOLUME / "sources"
BUILDS = VOLUME / "build"
RUNS = VOLUME / "runs"
# The name of a run that is not a result.
TRIAL = "trial"

# Old C code: what these warnings say was allowed when it was written, and is
# an error for a current clang.
OLD_C = [
    "-w",
    "-Wno-error=implicit-function-declaration",
    "-Wno-error=implicit-int",
    "-Wno-error=int-conversion",
    "-Wno-error=incompatible-pointer-types",
    "-Wno-error=incompatible-function-pointer-types",
]
COMMON = ["-O2", "-gline-tables-only", "-fno-omit-frame-pointer", *OLD_C]

# splicefuzz as a release has it. It is built before, as bench/README.md says.
SPLICEFUZZ = HERE.parents[1] / "target/x86_64-unknown-linux-musl/release/splicefuzz"
# The names under which it is a compiler for a build system. They are links that
# build() makes, because cargo does not.
COMPILERS = Path("/tmp/splicefuzz-compilers")

# How each engine compiles the library and links the harness, both with
# AddressSanitizer. splicefuzz is built here for the ablation and for the
# evaluation, and has no function in RUNNERS: bench/eval runs it next to the others.
ENGINES = {
    "libfuzzer": {
        "CC": "clang",
        "CXX": "clang++",
        "flags": [*COMMON, "-fsanitize=address,fuzzer-no-link"],
        "link": "-fsanitize=address,fuzzer",
    },
    "aflpp": {
        "CC": "afl-cc",
        "CXX": "afl-c++",
        "flags": [*COMMON, "-fsanitize=address"],
        "link": f"{HERE}/no-core.c /opt/aflpp/lib/afl/libAFLDriver.a",
        "environment": {"AFL_USE_ASAN": "1", "AFL_QUIET": "1"},
    },
    "splicefuzz": {
        "CC": str(COMPILERS / "splicefuzz-cc"),
        "CXX": str(COMPILERS / "splicefuzz-c++"),
        "flags": [*COMMON, "-fsanitize=address"],
        "link": "-fsanitize=address,fuzzer",
        "environment": {"SPLICEFUZZ_CMP": "0"},
    },
}
# The same, and it can tell what it compares.
ENGINES["splicefuzz-cmp"] = {
    **ENGINES["splicefuzz"],
    "environment": {"SPLICEFUZZ_CMP": "1"},
}
# The same, linked to run at a fixed address, for bench/triage: CASR compares the
# addresses of the frames that have no line, and the container keeps it from asking for
# addresses that are not random.
ENGINES["splicefuzz-fixed"] = {
    **ENGINES["splicefuzz"],
    "link": ENGINES["splicefuzz"]["link"] + " -no-pie",
}

# An input that needs more than this is not what the bench looks for, and it must
# not stop the machine.
TIMEOUT_SECONDS = 25
MEMORY_MB = 2560


def descriptions():
    """Returns the description of every target, by name."""
    return {
        path.parent.name: tomllib.loads(path.read_text())
        for path in sorted(HERE.glob("*/cve.toml"))
    }


def fetch(name, target, sources=SOURCES):
    """Downloads the sources of a target and unpacks them."""
    for source in target["source"]:
        place = sources / name / source["name"]
        stamp = sources / name / f".{source['name']}.sha256"
        if place.exists() and stamp.exists() and stamp.read_text() == source["sha256"]:
            print(f"{name}: {source['name']} is there")
            continue
        partial = sources / name / ".partial"
        shutil.rmtree(sources / name / ".unpacked", ignore_errors=True)
        partial.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["curl", "--proto", "=https", "--tlsv1.2", "-fsSL", "--retry", "5",
             "-o", partial, source["url"]],
            check=True,
        )
        found = hashlib.sha256(partial.read_bytes()).hexdigest()
        if found != source["sha256"]:
            partial.unlink()
            sys.exit(f"{name}: {source['url']} has the sha256 {found}, not {source['sha256']}")
        remove(place)
        if source["url"].endswith(".tar.gz"):
            unpacked = sources / name / ".unpacked"
            with tarfile.open(partial) as archive:
                archive.extractall(unpacked, filter="data")
            (top,) = unpacked.iterdir()
            top.rename(place)
            unpacked.rmdir()
            partial.unlink()
        else:
            partial.rename(place)
        stamp.write_text(source["sha256"])
        print(f"{name}: {source['name']} fetched")


def remove(path):
    """Removes a file or a directory if it is there."""
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def name_compilers(splicefuzz):
    """Gives splicefuzz the two names under which it takes the place of a
    compiler."""
    if not splicefuzz.exists():
        sys.exit("bench: splicefuzz is not built, see bench/README.md")
    COMPILERS.mkdir(exist_ok=True)
    for link in ("splicefuzz-cc", "splicefuzz-c++"):
        remove(COMPILERS / link)
        (COMPILERS / link).symlink_to(splicefuzz)


def build(name, target, engine, builds=BUILDS, splicefuzz=SPLICEFUZZ):
    """Builds a target for an engine, from a copy of its sources. The evaluation has
    its own place for the builds, and the splicefuzz of a release."""
    settings = ENGINES[engine]
    if engine.startswith("splicefuzz"):
        name_compilers(splicefuzz)
    directory = builds / name / engine
    remove(directory)
    work = directory / "work"
    out = directory / "out"
    (out / "seeds").mkdir(parents=True)
    if not (SOURCES / name).is_dir():
        sys.exit(f"{name}: no sources, run ./dev.sh bench-fetch {name}")
    # The time of each file is kept: a newer Makefile.am would start autotools.
    shutil.copytree(SOURCES / name, work, symlinks=True)
    flags = " ".join(settings["flags"])
    environment = dict(
        os.environ,
        CC=settings["CC"],
        CXX=settings["CXX"],
        CFLAGS=flags,
        CXXFLAGS=flags,
        CPPFLAGS="-DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION",
        LINK=settings["link"],
        HARNESS=str(HERE / name),
        OUT=str(out),
        JOBS=str(len(os.sched_getaffinity(0)) if len(os.sched_getaffinity(0)) < 4 else 4),
        # The programs that a configure script runs may leak.
        ASAN_OPTIONS="detect_leaks=0",
        **settings.get("environment", {}),
    )
    log = directory / "build.log"
    with open(log, "wb") as file:
        done = subprocess.run(["sh", "-eux", HERE / name / "build.sh"], cwd=work,
                              env=environment, stdout=file, stderr=subprocess.STDOUT, check=False)
    if done.returncode != 0 or not (out / "target").exists():
        sys.stderr.write(log.read_text(errors="replace")[-3000:])
        sys.exit(f"{name}: the build for {engine} failed, see {log} in the volume")
    run = target["run"]
    if "seed_hex" in run:
        (out / "seeds/seed").write_bytes(bytes.fromhex(run["seed_hex"]))
    elif "seed" in run:
        (out / "seeds/seed").write_bytes(run["seed"].encode())
    for path in sorted(work.glob(run.get("seed_files", "none"))):
        shutil.copy(path, out / "seeds")
    if not any((out / "seeds").iterdir()):
        sys.exit(f"{name}: no seeds")
    if "dictionary" in run:
        shutil.copy(work / run["dictionary"], out / "dictionary")
    remove(work)
    print(f"{name}: built for {engine}", flush=True)


def frames(report):
    """Returns the error of a sanitizer report and its first functions, without
    the ones of the sanitizer."""
    kind = machine.first_match(r"ERROR: (?:AddressSanitizer|libFuzzer): ([\w-]+)", report)
    access = machine.first_match(r"^(READ|WRITE) of size", report)
    names = []
    started = False
    for line in report.splitlines():
        match = re.match(r"\s+#(\d+) 0x[0-9a-f]+ in (.+?)(?: /|\s+\(|$| [\w.+-]+:\d+)", line)
        if match:
            started = True
            name = match.group(2)
            if name.startswith("LLVMFuzzerTestOneInput"):
                break
            if not re.match(r"_*(asan|interceptor|sanitizer)|mem(cpy|move|set|cmp|chr)|str\w+$", name):
                names.append(name)
        elif started:
            break
    return {"error": kind, "access": access, "frames": names[:6]}


def identify(target, crash):
    """Returns the CVE that a crash is, or None if it is another bug: the error
    is an expected one, and so are the functions, the first of them on top."""
    for bug in target["bug"]:
        rest = iter(crash["frames"])
        if (crash["error"] in bug["errors"]
                and bug.get("access", crash["access"]) == crash["access"]
                and crash["frames"][:1] == bug["frames"][:1]
                and all(name in rest for name in bug["frames"])):
            return bug["cve"]
    return None


def replay(name, path, builds=BUILDS):
    """Runs an input alone, and returns what the sanitizer said. The build of
    libFuzzer copies the input to memory of its exact length, so a read after
    the end is seen as such; the driver of AFL++ is the second attempt."""
    crash = {"error": None, "access": None, "frames": []}
    for engine in ("libfuzzer", "aflpp"):
        out = builds / name / engine / "out"
        if not (out / "target").exists():
            continue
        try:
            done = subprocess.run(
                [out / "target", path], cwd=out, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0:symbolize=1"),
                timeout=2 * TIMEOUT_SECONDS, check=False,
            )
        except subprocess.TimeoutExpired:
            return {"error": "timeout", "access": None, "frames": []}
        crash = frames(done.stderr.decode(errors="replace"))
        if crash["error"]:
            break
    return crash


class Log:
    """The crashes of a run: the first of all, and the first of each bug."""

    def __init__(self, name, target):
        self.name = name
        self.target = target
        self.crashes = 0
        self.first = {}

    def add(self, seconds, executions, crash):
        """Takes a crash. Returns whether it is one of the CVE."""
        self.crashes += 1
        cve = identify(self.target, crash)
        entry = {"seconds": round(seconds, 2), "execs": executions, "cve": cve, **crash}
        key = cve or f"{crash['error']} in {(crash['frames'] or ['?'])[0]}"
        if key not in self.first:
            self.first[key] = entry
            print(f"{self.name}: {key} after {seconds:.1f} s, {executions} executions", flush=True)
        return cve is not None

    def complete(self):
        """Tells whether every CVE of the target was seen."""
        return all(bug["cve"] in self.first for bug in self.target["bug"])


def run_libfuzzer(name, target, options, directory):
    """Runs libFuzzer until the bug is found or the time ends. It stops at each
    crash, so it is started again with the corpus that it has."""
    out = BUILDS / name / "libfuzzer/out"
    corpus = directory / "corpus"
    shutil.copytree(out / "seeds", corpus)
    log = Log(name, target)
    executions = 0
    attempt = 0
    begin = time.monotonic()
    while not log.complete():
        spent = time.monotonic() - begin
        left = int(options.limit - spent)
        if left < 1:
            break
        attempt += 1
        artifacts = directory / f"artifacts-{attempt}"
        artifacts.mkdir()
        command = [out / "target", f"-max_total_time={left}",
                   f"-seed={attempt}", "-detect_leaks=0", f"-timeout={TIMEOUT_SECONDS}",
                   f"-rss_limit_mb={MEMORY_MB}", "-print_final_stats=1",
                   f"-artifact_prefix={artifacts}/"]
        if (out / "dictionary").exists():
            command.append(f"-dict={out / 'dictionary'}")
        if options.max_len:
            command.append(f"-max_len={options.max_len}")
        done = subprocess.run([*command, corpus], cwd=out, stdout=subprocess.DEVNULL,
                              stderr=subprocess.PIPE, check=False)
        text = done.stderr.decode(errors="replace")
        (directory / "last.log").write_text(text[-200000:])
        units = machine.first_match(r"^stat::number_of_executed_units:\s*(\d+)", text)
        executions += int(units or 0)
        if done.returncode != 0:
            if not units:
                sys.exit(f"{name}: libFuzzer did not start:\n{text[-2000:]}")
            log.add(time.monotonic() - begin, executions, frames(text))
    return log, executions, time.monotonic() - begin


def run_aflpp(name, target, options, directory):
    """Runs AFL++ until the bug is found or the time ends. The time and the
    executions of a crash are the ones that AFL++ writes in its file name."""
    out = BUILDS / name / "aflpp/out"
    findings = directory / "findings"
    command = ["afl-fuzz", "-V", str(options.limit), "-s", "1", "-m", "none",
               "-i", out / "seeds", "-o", findings]
    if (out / "dictionary").exists():
        command += ["-x", out / "dictionary"]
    if options.max_len:
        command += ["-G", str(options.max_len)]
    environment = dict(
        os.environ,
        AFL_NO_UI="1",
        AFL_NO_AFFINITY="1",
        AFL_SKIP_CPUFREQ="1",
        AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES="1",
    )
    log = Log(name, target)
    seen = set()
    begin = time.monotonic()
    with open(directory / "last.log", "wb") as file:
        fuzzer = subprocess.Popen([*command, "--", out / "target"], cwd=out, env=environment,
                                  stdout=file, stderr=subprocess.STDOUT)
        try:
            ended = False
            while not ended and not log.complete():
                try:
                    fuzzer.wait(timeout=1)
                    ended = True
                except subprocess.TimeoutExpired:
                    pass
                for path in sorted((findings / "default/crashes").glob("id:*")):
                    if path.name in seen or log.complete():
                        continue
                    seen.add(path.name)
                    fields = dict(part.partition(":")[::2] for part in path.name.split(","))
                    log.add(int(fields["time"]) / 1000, int(fields["execs"]), replay(name, path))
        finally:
            if fuzzer.poll() is None:
                fuzzer.terminate()
            fuzzer.wait()
    stats = findings / "default/fuzzer_stats"
    if not stats.exists():
        sys.exit(f"{name}: AFL++ did not start:\n{(directory / 'last.log').read_text()[-2000:]}")
    executions = machine.first_match(r"^execs_done\s*:\s*(\d+)", stats.read_text())
    return log, int(executions), time.monotonic() - begin


RUNNERS = {"libfuzzer": run_libfuzzer, "aflpp": run_aflpp}


def run(name, target, options):
    """Runs an engine on a target and leaves result.json in the volume. Returns
    whether every bug was found."""
    # The fuzzer and everything else that this starts stay on one CPU.
    os.sched_setaffinity(0, {options.cpu})
    suffix = f"-{options.max_len}" if options.max_len else ""
    directory = RUNS / (TRIAL if options.trial else f"{name}-{options.engine}{suffix}")
    remove(directory)
    directory.mkdir(parents=True)
    where = machine.describe([options.cpu])
    log, executions, seconds = RUNNERS[options.engine](name, target, options, directory)
    result = {
        "target": name,
        "engine": options.engine,
        "limit_seconds": options.limit,
        "max_len": options.max_len,
        "seconds": round(seconds, 1),
        "execs": executions,
        "crashes_seen": log.crashes,
        "not_found": [bug["cve"] for bug in target["bug"] if bug["cve"] not in log.first],
        "first_of_each_bug": list(log.first.values()),
        "machine": where,
    }
    (directory / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    print(f"{name}: {options.engine} ended after {seconds:.0f} s, {executions} executions, "
          f"not found: {', '.join(result['not_found']) or 'nothing'}")
    return log.complete()


def main():
    """Reads the arguments and does what they say."""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("fetch", help="download the sources (needs network)")
    command.add_argument("names", nargs="*", metavar="TARGET")
    command = commands.add_parser("build", help="build targets for an engine")
    command.add_argument("engine", choices=ENGINES)
    command.add_argument("names", nargs="*", metavar="TARGET")
    command = commands.add_parser("run", help="run an engine on targets, one after another")
    command.add_argument("engine", choices=RUNNERS)
    command.add_argument("names", nargs="*", metavar="TARGET")
    command.add_argument("--cpu", type=int, required=True, help="the CPU that the run uses")
    command.add_argument("--limit", type=int, default=1800, help="seconds for each target")
    command.add_argument("--max-len", type=int, help="longest input, by default what the engine has")
    command.add_argument("--trial", action="store_true", help="do not keep this as a result")
    command.add_argument("--require-all", action="store_true", help="fail if a bug is not found")
    command = commands.add_parser("replay", help="say which bug an input shows")
    command.add_argument("name", metavar="TARGET")
    command.add_argument("input", type=Path)
    command = commands.add_parser("collect", help="write the results of all runs as one JSON file")
    command.add_argument("output", type=Path)
    options = parser.parse_args()

    known = descriptions()
    names = getattr(options, "names", None) or list(known)
    for name in [*names, getattr(options, "name", names[0])]:
        if name not in known:
            parser.error(f"unknown target {name}, there are: {', '.join(known)}")
    if options.command == "fetch":
        for name in names:
            fetch(name, known[name])
    elif options.command == "build":
        for name in names:
            build(name, known[name], options.engine)
    elif options.command == "run":
        found = [run(name, known[name], options) for name in names]
        if options.require_all and not all(found):
            sys.exit("a bug was not found")
    elif options.command == "replay":
        crash = replay(options.name, options.input.resolve())
        print(json.dumps({"cve": identify(known[options.name], crash), **crash}))
    else:
        results = [json.loads(path.read_text()) for path in sorted(RUNS.glob("*/result.json"))
                   if path.parent.name != TRIAL]
        text = json.dumps({"schema": "splicefuzz.bench.cves/1", "runs": results}, indent=2)
        options.output.write_text(text + "\n")


if __name__ == "__main__":
    main()
