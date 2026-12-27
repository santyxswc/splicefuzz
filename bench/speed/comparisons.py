#!/usr/bin/env python3
# @file comparisons.py
# @brief Measures what `splicefuzz cc --cmp` costs, and counts what it records.
# @details Runs in the bench image: ./dev.sh bench bench/speed/comparisons.py --help
#          What it needs is built before, as bench/README.md says.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.6.0
# @copyright Apache-2.0

"""Measures what `splicefuzz cc --cmp` costs, and counts what it records."""

import argparse
import collections
import json
import os
import re
import shutil
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent), str(HERE.parent / "cves")]

import bench  # noqa: E402
import machine  # noqa: E402
import measure  # noqa: E402

# The example of splicefuzz-exec that asks for the comparisons of every input. A
# campaign never does.
EXAMPLE = (
    measure.REPOSITORY / "target/x86_64-unknown-linux-musl/release/examples/comparisons"
)
WORK = Path("/tmp/comparisons")
# The limits that the program was built with.
HEADER = measure.REPOSITORY / "crates/splicefuzz-proto/runtime/splicefuzz-protocol.h"
# What the limits have to be to see what lower ones lose.
RAISED = {"RECORDS": 32768, "SITES": 16384, "SITE_RECORDS": 1024, "SWITCH_RECORDS": 1024}
# The bounds that are tried, of a place and of a switch. The last ones are as good
# as none.
PLACE_BOUNDS = [4, 8, 16, RAISED["SITE_RECORDS"]]
SWITCH_BOUNDS = [32, 64, RAISED["SWITCH_RECORDS"]]
LOG_RECORDS = 4096
# The libraries whose comparisons are counted, and the one that is also timed.
LIBRARIES = ["c-ares", "md4c", "oniguruma", "libxml2"]
TIMED = "libxml2"
MODES = ["forkserver", "persistent"]
# Whether the target is built with --cmp, and what is asked of it.
BUILDS = {"without": (False, "quiet"), "never": (True, "quiet"), "always": (True, "armed")}


def build_small(cmp):
    """Compiles the two harnesses of this directory. Returns them by name."""
    found = {}
    for harness, seed in measure.HARNESSES.items():
        directory = WORK / f"{harness}-{'cmp' if cmp else 'plain'}"
        (directory / "seeds").mkdir(parents=True)
        (directory / "seeds/seed").write_bytes(seed)
        measure.run(
            [measure.SPLICEFUZZ, "cc", "--driver", *(["--cmp"] if cmp else []), "--",
             *measure.FLAGS, HERE / f"{harness}.c", "-o", directory / "target"],
            directory / "compile.log",
        )
        found[harness] = directory
    return found


def build_library(name, cmp):
    """Builds a library as bench/cves/bench.py does. Returns its directory."""
    # The builds of the ablation in the volume stay as they are.
    bench.BUILDS = WORK / ("cmp" if cmp else "plain")
    os.environ["SPLICEFUZZ_CMP"] = "1" if cmp else "0"
    bench.build(name, bench.descriptions()[name], "splicefuzz")
    return bench.BUILDS / name / "splicefuzz/out"


def grow(directory, executions):
    """Runs a campaign on a target. Returns its queue, which are inputs that go
    further than the seed. Those of a library with a bug that everybody finds are
    saved apart, and are not in it."""
    out = directory / "grown"
    done = subprocess.run(
        [measure.SPLICEFUZZ, "fuzz", "-i", directory / "seeds", "-o", out, "--seed", "1",
         "--deterministic", "--budget", f"{executions}x", "--quiet", "--", directory / "target"],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, check=False,
    )
    if done.returncode not in (0, 1):
        sys.exit(f"comparisons: {done.stderr.decode(errors='replace')}")
    return sorted(path for path in (out / "queue").iterdir() if path.is_file())


def spread(values):
    """Returns the middle, the high end and the most of some numbers."""
    values = sorted(values)
    return {
        "median": statistics.median(values),
        "p90": values[(len(values) - 1) * 9 // 10],
        "maximum": values[-1],
    }


def limits():
    """Returns the limits of the log, from the header of the runtime."""
    text = HEADER.read_text()
    return {
        name: int(machine.first_match(rf"_LOG_{name} \(\(size_t\)(\d+)\)", text))
        for name in RAISED
    }


def list_comparisons(name, executions):
    """Lists what each input of a queue compares, one process for each. Returns the
    reports of showmap."""
    directory = build_library(name, True)
    reports = []
    for path in grow(directory, executions):
        done = subprocess.run(
            [measure.SPLICEFUZZ, "showmap", "--cmp", "--no-symbolize", "--no-core",
             "--timeout", "60s", "--format", "json", path, "--", directory / "target"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
        )
        if done.returncode not in (0, 1):
            sys.exit(f"comparisons: {done.stderr.decode(errors='replace')}")
        reports.append(json.loads(done.stdout))
    return reports


def records_of_places(report):
    """Counts the records of each place, which is a switch or not."""
    return collections.Counter(
        (line["module"], line["offset"], line["kind"] == "case")
        for line in report["comparisons"]
    )


def share(part, whole):
    """Returns a part and what it is of the whole."""
    return {"count": part, "percent": round(100 * part / whole, 2) if whole else None}


def bounds(name, executions):
    """Cuts the logs of a library at lower bounds, and counts what each one loses."""
    reports = list_comparisons(name, executions)
    logs = [records_of_places(report) for report in reports]
    row = {"library": name, "inputs": len(logs)}
    for is_switch, kind, plural, tried in [
        (False, "place", "places", PLACE_BOUNDS),
        (True, "switch", "switches", SWITCH_BOUNDS),
    ]:
        # One for each input and place.
        sizes = [size for log in logs for (_, _, case), size in log.items() if case == is_switch]
        row[f"records_of_a_{kind}"] = spread(sizes) if sizes else None
        row[plural] = len(sizes)
        row[f"{plural}_that_lose"] = {
            bound: share(sum(size > bound for size in sizes), len(sizes)) for bound in tried[:-1]
        }
    row["records"] = []
    for place in PLACE_BOUNDS:
        for switch in SWITCH_BOUNDS:
            totals = [
                sum(min(size, switch if case else place) for (_, _, case), size in log.items())
                for log in logs
            ]
            row["records"].append({
                "place": place,
                "switch": switch,
                **spread(totals),
                f"inputs_above_{LOG_RECORDS}": sum(total > LOG_RECORDS for total in totals),
            })
    # The longer operand of each call. One that is cut has more than 32 bytes.
    calls = [
        (max(length(line["first"]), length(line["second"])),
         line["first"]["cut"] or line["second"]["cut"])
        for report in reports for line in report["comparisons"]
        if line["kind"] in ("memory", "text")
    ]
    row["calls"] = {"records": len(calls), "cut_at_32": sum(cut for _, cut in calls)}
    for bound in (8, 16, 24):
        row["calls"][f"longer_than_{bound}"] = sum(size > bound for size, _ in calls)
    print(json.dumps(row), flush=True)
    return row


def length(operand):
    """Returns the bytes of an operand, whose text has some of them escaped."""
    return len(re.sub(r"\\(x[0-9a-f]{2}|.)", ".", operand["bytes"]))


def count(name, executions):
    """Counts the comparisons of each input of a queue."""
    reports = list_comparisons(name, executions)
    row = {"library": name, "inputs": len(reports)}
    row["records"] = spread([len(report["comparisons"]) for report in reports])
    row["sites"] = spread([report["sites"] for report in reports])
    row["comparisons"] = spread([
        len(report["comparisons"]) + report["repeated"] + sum(report["dropped"].values())
        for report in reports
    ])
    row["repeated"] = spread([report["repeated"] for report in reports])
    row["dropped"] = {
        reason: spread([report["dropped"][reason] for report in reports])
        for reason in reports[0]["dropped"]
    }
    # How many records one place has, over all the inputs.
    places = collections.Counter()
    for report in reports:
        at = records_of_places(report)
        places.update((case, many) for (_, _, case), many in at.items())
    for case, key in [(False, "records_of_a_place"), (True, "records_of_a_switch")]:
        many = [size for (is_case, size), times in places.items() if is_case == case
                for _ in range(times)]
        row[key] = spread(many) if many else None
    print(json.dumps(row), flush=True)
    return row


def one_pass(mode, build, target, inputs, options):
    """Runs one pass. Returns the rate, and the records of an input."""
    _, log = BUILDS[build]
    before = machine.load()
    done = subprocess.run(
        ["taskset", "-c", str(options.cpu), EXAMPLE, mode, log, str(options.seconds), target,
         *inputs],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if done.returncode != 0:
        sys.exit(f"comparisons: {done.stderr.decode(errors='replace')}")
    said = json.loads(done.stdout)
    return {
        "execs_per_sec": round(said["executions"] * 1e6 / said["elapsed_us"], 2),
        "records_per_exec": round(said["records"] / said["executions"], 2),
        "load_before": before,
    }


def speed(options):
    """Gives each mode, target and build a pass in turn."""
    targets = {}
    for cmp in (False, True):
        for name, directory in build_small(cmp).items():
            targets[name, cmp] = (directory / "target", [directory / "seeds/seed"])
    plain = build_library(TIMED, False)
    # The same inputs for the three builds, and all of them end by themselves.
    inputs = grow(plain, options.executions)
    targets[TIMED, False] = (plain / "target", inputs)
    targets[TIMED, True] = (build_library(TIMED, True) / "target", inputs)
    names = [*measure.HARNESSES, TIMED]
    cases = [(name, mode, build) for name in names for mode in MODES for build in BUILDS]
    passes = {case: [] for case in cases}
    for number in range(options.passes):
        for case in cases:
            name, mode, build = case
            entry = one_pass(mode, build, *targets[name, BUILDS[build][0]], options)
            passes[case].append(entry)
            print(f"{name} {mode} {build} pass {number + 1}: {entry['execs_per_sec']:.0f}/s, "
                  f"load {entry['load_before'][0]}", flush=True)
    return [
        {
            "target": name,
            "inputs": len(targets[name, False][1]),
            "mode": mode,
            "log": build,
            "median_execs_per_sec": statistics.median(
                entry["execs_per_sec"] for entry in passes[name, mode, build]
            ),
            "passes": passes[name, mode, build],
        }
        for name, mode, build in cases
    ]


def main():
    """Reads the arguments, measures and writes the results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("what", choices=["count", "bounds", "speed"])
    parser.add_argument("--cpu", type=int, help="the CPU that every pass uses")
    parser.add_argument("--seconds", type=int, default=20)
    parser.add_argument("--passes", type=int, default=3)
    parser.add_argument("--executions", type=int, default=100_000,
                        help="budget of the campaign that makes the inputs")
    parser.add_argument("--output", type=Path, help="write the results here, as JSON")
    options = parser.parse_args()
    if options.what == "speed" and options.cpu is None:
        parser.error("speed needs --cpu")
    for program in (measure.SPLICEFUZZ, EXAMPLE):
        if not program.exists():
            parser.error(f"there is no {program}, see bench/README.md")
    if options.what == "bounds" and limits() != RAISED:
        parser.error(f"bounds needs a program with other limits: {RAISED}, see bench/README.md")
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir()
    result = {
        "schema": "splicefuzz.bench.comparisons/1",
        "machine": machine.describe([options.cpu] if options.cpu is not None else [0]),
        "executions_of_the_campaign": options.executions,
    }
    if options.what == "count":
        result["results"] = [count(name, options.executions) for name in LIBRARIES]
    elif options.what == "bounds":
        result["limits"] = limits()
        result["results"] = [bounds(name, options.executions) for name in LIBRARIES]
    else:
        result["seconds_per_pass"] = options.seconds
        result["results"] = speed(options)
    result["machine"]["load_average_after"] = machine.load()
    if options.output:
        options.output.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
