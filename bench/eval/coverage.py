#!/usr/bin/env python3
# @file coverage.py
# @brief Runs what the fuzzers saved on the neutral program, and writes how much of the
#        library each state reaches.
# @details Runs in the bench image, through eval.py. It needs nothing of a run but its
#          states, so it can be done later, on other cores, and again.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Runs what the fuzzers saved on the neutral program."""

import json
import os
import shutil
import subprocess
import sys
import tarfile
import threading
from pathlib import Path

import targets
from campaign import write_json

SCHEMA = "splicefuzz.bench.eval.coverage/1"
WORK = Path("/tmp/eval-replay")
MEASURES = ("branches", "regions", "lines")


def run_inputs(program, paths, place, core, timeout):
    """Runs inputs in one process after another, each one going on after the input that
    ended the one before. Returns the files with their counters, and how many inputs
    crashed and how many were stopped by their deadline."""
    listed = place / "list"
    listed.write_text("".join(f"{path}\n" for path in paths))
    profiles, crashed, stopped = [], 0, 0
    first = 0
    while first < len(paths):
        profile = place / f"{len(profiles)}.profraw"
        # %c turns on the continuous mode, which without it is off even with the flag.
        done = subprocess.run(
            ["taskset", "-c", str(core), "prlimit", "--core=1:1", program, listed, str(first),
             str(timeout)],
            cwd=program.parent, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=dict(os.environ, LLVM_PROFILE_FILE=f"{profile}%c"),
            check=False)
        profiles.append(profile)
        said = done.stdout.split()
        last = int(said[-1]) if said else None
        if done.returncode == 0 and last == len(paths) - 1:
            break
        if last is None or last < first:
            raise RuntimeError(f"{program}: it ended with {done.returncode} before an input")
        if done.returncode == -14:
            stopped += 1
        else:
            crashed += 1
        first = last + 1
    return profiles, crashed, stopped


def count(report, library, outside):
    """Adds up what llvm-cov says about the files of the library. Returns how many of each
    measure were reached, and how many there are."""
    reached = dict.fromkeys(MEASURES, 0)
    whole = dict.fromkeys(MEASURES, 0)
    (data,) = report["data"]
    for file in data["files"]:
        # A harness that is compiled as ../file.cc from inside the library is not in it.
        name = os.path.normpath(file["filename"])
        if not name.startswith(library) or name[len(library):].startswith(tuple(outside)):
            continue
        for measure in MEASURES:
            reached[measure] += file["summary"][measure]["covered"]
            whole[measure] += file["summary"][measure]["count"]
    return reached, whole


class Target:
    """The neutral program of a target."""

    def __init__(self, protocol, name):
        self.program = targets.BUILDS / name / "neutral/out/target"
        # A path that leaves the directory of the library again is not in it: the harnesses
        # that are next to it.
        self.library = f"{targets.BUILDS / name}/neutral/work/library/"
        self.outside = protocol["target"][name]["outside"]
        self.timeout = protocol["coverage"]["timeout"]

    def add(self, profile, paths, place, core):
        """Runs inputs and adds what they reach to a profile. Returns the counts."""
        place.mkdir(parents=True, exist_ok=True)
        profiles, crashed, stopped = run_inputs(self.program, paths, place, core, self.timeout)
        before = [profile] if profile.exists() else []
        merged = place / "merged"
        subprocess.run(["llvm-profdata", "merge", "-sparse", *before, *profiles, "-o", merged],
                       check=True, stderr=subprocess.DEVNULL)
        merged.rename(profile)
        for one in profiles:
            one.unlink()
        return crashed, stopped

    def measure(self, profile):
        """Returns what a profile reaches."""
        done = subprocess.run(
            ["llvm-cov", "export", "-summary-only", "-skip-expansions", "-num-threads=1",
             f"-instr-profile={profile}", self.program], check=True, stdout=subprocess.PIPE)
        return count(json.loads(done.stdout), self.library, self.outside)


def replay(protocol, level, directory, core, harness):
    """Measures the states of one run, and writes coverage.json next to them. `harness` is
    the digest of the scripts that do it."""
    result = json.loads((directory / "result.json").read_text())
    target = Target(protocol, result["target"])
    place = WORK / f"core-{core}"
    shutil.rmtree(place, ignore_errors=True)
    place.mkdir(parents=True)
    profile = place / "profile"
    seeds = targets.BUILDS / result["target"] / "neutral/out/seeds"
    if protocol["level"][level].get("seeds") == "uninformed":
        seeds = targets.UNINFORMED
    crashed, stopped = target.add(profile, sorted(seeds.iterdir()), place / "run", core)
    reached, whole = target.measure(profile)
    points = [{"seconds": 0, "inputs": len(list(seeds.iterdir())), **reached}]
    for number, state in enumerate(result["states"], start=1):
        inputs = points[-1]["inputs"]
        if state["new"]:
            unpacked = place / "inputs"
            with tarfile.open(directory / f"state-{number:03}.tar.xz") as archive:
                archive.extractall(unpacked, filter="data")
            paths = sorted(unpacked.iterdir())
            if len(paths) != state["new"]:
                raise RuntimeError(f"{directory.name}: state {number} has {len(paths)} inputs, "
                                   f"and its record {state['new']}")
            more = target.add(profile, paths, place / "run", core)
            crashed, stopped = crashed + more[0], stopped + more[1]
            shutil.rmtree(unpacked)
            reached, _ = target.measure(profile)
            inputs += len(paths)
        points.append({"seconds": state["seconds"], "inputs": inputs, **reached})
    shutil.rmtree(place)
    stamp = targets.BUILDS / result["target"] / "neutral/stamp"
    value = {"schema": SCHEMA, "harness": harness, "build": stamp.read_text(), "whole": whole,
             "crashed": crashed, "stopped": stopped, "points": points}
    write_json(directory / "coverage.json", value)
    return value


def replay_level(protocol, level, cores, again, harness):
    """Measures every run of a level that has a result and no coverage yet."""
    targets.check_tools(protocol)
    for name in protocol["level"][level]["targets"]:
        if not targets.is_built(protocol, name, "neutral"):
            sys.exit(f"eval: {name} is not built as neutral")
    place = targets.VOLUME / protocol["name"] / level
    left = [path.parent for path in sorted(place.glob("*/result.json"))
            if again or not path.with_name("coverage.json").exists()]
    lock = threading.Lock()
    failures = []

    def work(core):
        """Takes runs until there are no more."""
        while not failures:
            with lock:
                if not left:
                    return
                directory = left.pop(0)
            try:
                value = replay(protocol, level, directory, core, harness)
            except Exception as error:  # pylint: disable=broad-except
                failures.append(error)
                return
            print(f"{level}: {directory.name} reaches {value['points'][-1]['branches']} of "
                  f"{value['whole']['branches']} branches", flush=True)

    threads = [threading.Thread(target=work, args=(core,)) for core in cores]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if failures:
        raise failures[0]
