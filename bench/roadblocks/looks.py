#!/usr/bin/env python3
# @file looks.py
# @brief Asks why a fuzzer did or did not get through a roadblock, by changing one thing.
# @details These campaigns were chosen after the ones of the protocol were seen, to explain
#          them. Nothing was expected of them in writing, they have other seeds, and they
#          are not in the tables of docs/roadblocks.md.
#
#          ./dev.sh bench bench/roadblocks/looks.py --cpus 5,6,7 \
#              --output bench/roadblocks/results/DATE-looks.json
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Runs the campaigns that explain the results of the roadblocks."""

import argparse
import datetime
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import roadblocks

SCHEMA = "splicefuzz.bench.roadblocks.looks/1"
SEEDS = range(301, 311)
UNCHECKED = "FUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION"
FUZZERS = ("aflpp", "aflpp-cmplog", "aflpp-transforms", "libfuzzer", "libfuzzer-value-profile")

# What each one asks: the question, the program, the fuzzer, and what is not as in the
# protocol. "build" is about the program, and the others about the campaign.
LOOKS = [
    *[("The check of the checksum is off, as the compiler of AFL++ does on its own",
       "checksum-word", fuzzer, {"build": "unchecked"}) for fuzzer in FUZZERS],
    ("CmpLog without trimming", "checksum", "aflpp-cmplog",
     {"environment": {"AFL_DISABLE_TRIM": "1"}}),
    ("The transformations at level 2 of CmpLog", "decimal", "aflpp-cmplog",
     {"options": ["-l", "2AT"]}),
    ("Five times the budget", "many-cases", "aflpp-cmplog", {"budget": 100000}),
    ("Five times the budget, and the switch is split in the fuzzed program too", "many-cases",
     "aflpp-cmplog", {"budget": 100000, "build": "split"}),
    ("Ten times the budget", "string", "libfuzzer", {"budget": 200000}),
    ("Ten times the budget", "string", "libfuzzer-value-profile", {"budget": 200000}),
    ("Ten times the budget", "many-cases", "libfuzzer", {"budget": 200000}),
    ("Ten times the budget", "many-cases", "libfuzzer-value-profile", {"budget": 200000}),
    ("Ten times the budget", "two-halves", "libfuzzer-value-profile", {"budget": 1000000}),
    ("A million executions", "checksum", "libfuzzer", {"budget": 1000000}),
    ("A million executions", "checksum", "libfuzzer-value-profile", {"budget": 1000000}),
    ("A million executions", "decimal", "libfuzzer", {"budget": 1000000}),
    ("A million executions", "decimal", "libfuzzer-value-profile", {"budget": 1000000}),
]


def compile_others(protocol):
    """Compiles the programs that the protocol does not have, next to its own."""
    build = roadblocks.WORK / "build"
    source = roadblocks.TARGETS / "roadblocks"
    for name, kind, fuzzer, options, variables in (
            ("checksum-word", "unchecked", "aflpp", [], {}),
            ("checksum-word", "unchecked", "aflpp-cmplog", [], {}),
            ("many-cases", "split", "aflpp", [], {"AFL_LLVM_LAF_SPLIT_SWITCHES": "1"}),
            ("checksum-word", "unchecked", "libfuzzer", [f"-D{UNCHECKED}"], {})):
        if fuzzer == "libfuzzer":
            command = ["clang", "-O2", "-fsanitize=fuzzer", *options, "-DFORGET=(void)0",
                       f'-DROADBLOCK="{name}.c"', f"-I{source}", roadblocks.HERE / "harness.c"]
        else:
            command = ["afl-clang-fast", "-O2", source / f"{name}.c", build / "no-core.o"]
        settings = protocol.data["build"][fuzzer].get("environment", {})
        subprocess.run([*command, "-o", build / name / f"{fuzzer}.{kind}"], check=True,
                       env=dict(os.environ, **settings, **variables))


def look(protocol, one, seed, cpu):
    """Runs one campaign with its change. Returns the executions until the first crash."""
    _, name, fuzzer, change = one
    out = roadblocks.WORK / f"look-{cpu}"
    subprocess.run(["rm", "-rf", out], check=True)
    for part in ("crashes", "corpus"):
        (out / part).mkdir(parents=True)
    command, variables = roadblocks.command_of(protocol, (name, fuzzer, roadblocks.WITHOUT),
                                               seed, out)
    before = protocol.manifest[name]["budget"]
    budget = change.get("budget", before)
    given = {str(before): str(budget), f"-runs={before}": f"-runs={budget}"}
    command = [given.get(part, part) for part in command]
    for kind in ("aflpp", "aflpp-cmplog", "libfuzzer"):
        usual = str(roadblocks.WORK / "build" / name / kind)
        other = f"{usual}.{change.get('build')}"
        if Path(other).exists():
            command = [other if part == usual else part for part in command]
    command[1:1] = change.get("options", [])
    with open(out / "log", "wb") as log:
        subprocess.run(["taskset", "-c", str(cpu), "prlimit", "--core=1:1", *command], cwd=out,
                       stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT, check=False,
                       env=dict(os.environ, **variables, **change.get("environment", {})))
    found = roadblocks.READERS[protocol.fuzzers[fuzzer]["reader"]](out)
    if found["first"] is None and found["executions"] < budget:
        raise RuntimeError(f"{name} {fuzzer} seed {seed}: it ended before its budget")
    if found["first"] and "build" not in change:
        if not roadblocks.shows_the_bug(name, found["input"]):
            raise RuntimeError(f"{name} {fuzzer} seed {seed}: the crash is not the bug")
    return roadblocks.solved_at(found["first"], budget)


def main():
    """Runs all of them, and writes what came out."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cpus", required=True, help="one campaign at a time on each")
    parser.add_argument("--output", type=Path, required=True)
    options = parser.parse_args()
    cpus = [int(cpu) for cpu in options.cpus.split(",")]
    protocol = roadblocks.Protocol()
    roadblocks.compile_programs(protocol)
    compile_others(protocol)
    looks = []
    for one in LOOKS:
        def share(index, one=one):
            return {seed: look(protocol, one, seed, cpus[index])
                    for seed in SEEDS[index::len(cpus)]}
        with ThreadPoolExecutor(len(cpus)) as pool:
            found = {seed: first for part in pool.map(share, range(len(cpus)))
                     for seed, first in part.items()}
        firsts = [found[seed] for seed in SEEDS]
        question, name, fuzzer, change = one
        looks.append({"question": question, "program": name, "fuzzer": fuzzer, "change": change,
                      "first_crash": firsts})
        solved = [first for first in firsts if first is not None]
        middle = roadblocks.half(firsts)
        print(f"{name}, {fuzzer}. {question}: {len(solved)} of {len(firsts)}, "
              f"half in {middle}, {firsts}", flush=True)
    options.output.write_text(json.dumps(
        {"schema": SCHEMA, "date": datetime.date.today().isoformat(), "seeds": list(SEEDS),
         "protocol": protocol.digest, "looks": looks}, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
