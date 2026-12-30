#!/usr/bin/env python3
# @file eval.py
# @brief The commands of the evaluation: fetch, build, run, replay, collect, report.
# @details Runs in the bench image: ./dev.sh bench bench/eval/eval.py --help
#          bench/README.md has the commands in their order, and protocol.toml
#          everything that they decide.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Measures splicefuzz next to AFL++ and libFuzzer, as protocol.toml says."""

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent), str(HERE.parent / "cves")]

import machine  # noqa: E402
import targets  # noqa: E402
from campaign import Harness  # noqa: E402
from coverage import replay_level  # noqa: E402
from protocol import Protocol, waves  # noqa: E402
import report  # noqa: E402


def numbers(text):
    """Reads numbers and ranges, as 2,3 or 1-10."""
    found = []
    for part in text.split(","):
        first, _, last = part.partition("-")
        found += range(int(first), int(last or first) + 1)
    return found


def collect(protocol, level, output):
    """Writes the records of a level as one file, a line for each run."""
    place = targets.VOLUME / protocol["name"] / level
    runs = []
    for run in protocol.runs(level):
        directory = place / run.name
        if not (directory / "result.json").exists():
            continue
        record = json.loads((directory / "result.json").read_text())
        if record["protocol"] != protocol.digest:
            sys.exit(f"eval: {run.name} is of another protocol")
        if protocol["level"][level]["kind"] == "coverage":
            path = directory / "coverage.json"
            if not path.exists():
                sys.exit(f"eval: {run.name} has no coverage yet, run replay")
            record["coverage"] = json.loads(path.read_text())
        del record["protocol"], record["level"], record["schema"]
        runs.append(record)
    where = machine.describe(protocol["machine"]["cores"])
    head = {"schema": report.SCHEMA, "protocol": protocol["name"], "sha256": protocol.digest,
            "trial": protocol.trial, "level": level,
            "planned": len(protocol.runs(level)), "machine": where}
    lines = ",\n".join("    " + json.dumps(run) for run in runs)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(head, indent=2)[:-2] + ',\n  "runs": [\n' + lines + "\n  ]\n}\n")
    print(f"{level}: {len(runs)} of {head['planned']} runs")


def cost(protocol):
    """Prints what each level costs."""
    print("| Level | Runs | Hours of a core | Waves on six cores | Days on six | Days on four |")
    print("| --- | --- | --- | --- | --- | --- |")
    for name, plan in protocol["level"].items():
        hours = protocol.core_hours(name)
        at_most = "at most " if plan["kind"] == "bugs" else ""
        print(f"| `{name}` | {len(protocol.runs(name))} | {at_most}{hours:,.0f} "
              f"| {len(waves(protocol.runs(name), 6, protocol.pair))} "
              f"| {protocol.days(name, 6):.1f} | {protocol.days(name, 4):.1f} |")


def say_if_changed(harness):
    """Says if the scripts on the disk are not the ones any more that this command began
    with, and which its records name."""
    if targets.harness_digest() != harness:
        print(f"eval: the scripts were changed while this ran. Its records have the digest of "
              f"the ones that it began with: {harness}", file=sys.stderr)


def main():
    """Reads the arguments and does what they say."""
    # Before anything else: what Python has loaded is what is on the disk now.
    harness = targets.harness_digest()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--protocol", type=Path, default=HERE / "protocol.toml")
    parser.add_argument("--trial", action="store_const", dest="protocol",
                        const=HERE / "trial.toml", help="use trial.toml: minutes, and no result")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("cost", help="print what each level costs")
    command = commands.add_parser("fetch", help="download the sources (needs network)")
    command.add_argument("names", nargs="*", metavar="TARGET")
    command = commands.add_parser("build", help="build what is missing")
    command.add_argument("names", nargs="*", metavar="TARGET")
    command.add_argument("--jobs", type=int, default=3)
    command = commands.add_parser("run", help="do the runs of a level that have no result")
    command.add_argument("level")
    command.add_argument("--cores", type=numbers, help="as 2-7; all of the protocol by default")
    command.add_argument("--batches", type=numbers, help="only these repetitions, as 1-3")
    command = commands.add_parser("replay", help="measure the coverage of what was saved")
    command.add_argument("level")
    command.add_argument("--cores", type=numbers, required=True)
    command.add_argument("--again", action="store_true", help="also what was measured before")
    command = commands.add_parser("collect", help="write the records of a level as one file")
    command.add_argument("level")
    command.add_argument("output", type=Path)
    command = commands.add_parser("report", help="write the tables and the figures")
    command.add_argument("results", nargs="+", type=Path, help="files that collect wrote")
    command.add_argument("--document", type=Path,
                         help="the document whose places are filled; its figures go to img/ "
                              "next to it. Without it the tables are printed")
    command.add_argument("--figures", type=Path, help="where the figures go without --document")
    command.add_argument("--mixed", action="store_true",
                         help="also records that other scripts or other builds made; every "
                              "table says so")
    options = parser.parse_args()
    protocol = Protocol(options.protocol)
    if getattr(options, "level", None) not in (None, *protocol["level"]):
        parser.error(f"there is no level {options.level}: {', '.join(protocol['level'])}")
    if options.command == "cost":
        cost(protocol)
    elif options.command == "fetch":
        targets.fetch(protocol, options.names)
    elif options.command == "build":
        targets.build_all(protocol, options.names, options.jobs)
    elif options.command == "run":
        cores = options.cores or protocol["machine"]["cores"]
        try:
            Harness(protocol, options.level, cores, harness).run(options.batches)
        finally:
            say_if_changed(harness)
    elif options.command == "replay":
        try:
            replay_level(protocol, options.level, options.cores, options.again, harness)
        finally:
            say_if_changed(harness)
    elif options.command == "collect":
        collect(protocol, options.level, options.output)
    else:
        report.write(protocol, options.results, options.document, options.figures,
                     options.mixed)


if __name__ == "__main__":
    main()
