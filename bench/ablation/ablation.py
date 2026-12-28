#!/usr/bin/env python3
# @file ablation.py
# @brief Runs splicefuzz against itself, with one thing changed at a time.
# @details Runs in the bench image: ./dev.sh bench bench/ablation/ablation.py --help
#          splicefuzz and the libraries are built before, as bench/README.md says.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.5.0
# @copyright Apache-2.0

"""Runs splicefuzz against itself, with one thing changed at a time.

Two measures decide whether a configuration is better or worse than the base,
and they were chosen before the first campaign: the positions of the
map that were seen at the end, and the executions until the first crash. The
others describe a campaign and decide nothing.

There are three suites. "mechanisms" is the table of 0.5.0. "comparisons" is about
what a target compares: the programs are built with --cmp. "limits" is about how
many inputs of that stage can come from values that are everywhere, and needs the
programs that limits.sh builds.
"""

import argparse
import json
import os
import queue
import shutil
import statistics
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import machine  # noqa: E402
from stats import holm, mann_whitney, superiority  # noqa: E402

REPOSITORY = HERE.parents[1]
SPLICEFUZZ = REPOSITORY / "target/x86_64-unknown-linux-musl/release/splicefuzz"
ROADBLOCKS = REPOSITORY / "targets"
# What bench/cves/bench.py built, in the volume of the bench.
LIBRARIES = Path("/bench/build")
# A tmpfs in the container, so the disk takes no part in the figures.
WORK = Path("/tmp/ablation")
SEEDS = range(1, 11)
SIGNIFICANT = 0.05

# Executions of each campaign. The libraries were tried with one or two
# campaigns before, to know how long they take. Three of them began with
# more, up to a million: with the options of 0.4.0 one campaign took more than
# half an hour, so all the libraries got the same budget and began again.
BUDGETS = {
    "magic-bytes": 250_000,
    "whole-word": 50_000,
    "two-halves": 50_000,
    "c-ares": 200_000,
    "md4c": 200_000,
    "oniguruma": 200_000,
    "libxml2": 200_000,
}
# The roadblocks of the suite about comparisons, with the same budget as the others
# that nothing solved in 0.5.0. A campaign with comparisons needs a few dozen.
COMPARED = ("magic-32", "magic-64", "long-block", "string", "many-cases", "decimal", "checksum",
            "checksum-word")
ROADBLOCK_NAMES = ("magic-bytes", "whole-word", "two-halves", *COMPARED)
LIBRARY_NAMES = ("c-ares", "md4c", "oniguruma", "libxml2")

# What every campaign has: the base is what the defaults were when the table was
# made, with trimming, and --no-trim after it wins. Nothing depends on the clock,
# except in the configuration that is about it, which has the same deadline.
TRIM = ["--trim"]
COMPARE = ["--cmp", "--auto-dictionary"]
FIXED = ["--deterministic"]
CLOCK = ["--cost", "time", "--timeout", "1s"]

BASE = "base"
# Each configuration: the options that it adds to the ones of the base.
SWITCHES = {
    BASE: [],
    "--schedule fast": ["--schedule", "fast"],
    "--schedule uniform": ["--schedule", "uniform"],
    "--no-favored": ["--no-favored"],
    "--no-trim": ["--no-trim"],
    "--no-splice": ["--no-splice"],
    "--walk": ["--walk"],
    "--block-sizes even": ["--block-sizes", "even"],
    "--cost time": CLOCK,
    "as 0.4.0": ["--schedule", "uniform", "--no-trim", "--block-sizes", "even"],
}
DICTIONARY = "-x"
# The executors make the same inputs, so what they change is the speed. They
# are compared with each other, and with a twentieth of the budget, because a
# forkserver would take most of the time of the table.
EXECUTORS = {
    "persistent": ["--executor", "persistent"],
    "forkserver": ["--executor", "forkserver"],
}
EXECUTOR_PART = 20

# The suite about comparisons. Its base has the defaults of 0.6.0, so it does not
# trim, and both uses of the comparisons. They were the default when the table was
# made. The rule for it was written before the first campaign: the stage and the
# dictionary stay on if switching them off, one or both, is not significantly better
# (p < 0.05) on any target by any of the two measures. It was, so they are off now.
WITHOUT = "built without --cmp"
OFF = "--no-cmp --no-auto-dictionary"
COMPARISONS = {
    BASE: [],
    "--no-cmp": ["--no-cmp"],
    "--no-auto-dictionary": ["--no-auto-dictionary"],
    OFF: OFF.split(),
    WITHOUT: [],
}
# The build without --cmp has another map. So its queue, and the one of the
# base, are run again on the build with --cmp, and those positions are compared.
REPLAYED = (BASE, WITHOUT)

# How many of the 128 inputs of the stage can come from a value that is everywhere.
# The base is the program itself.
LIMITS = {BASE: None, "0 trivial inputs": "trivial-0", "128 trivial inputs": "trivial-128"}
VARIANTS = REPOSITORY / "target/limits"


class Target:
    """A program that is fuzzed: how it is run, and with what."""

    def __init__(self, name, suite):
        self.name = name
        self.suite = suite
        self.budget = SUITES[suite][name]
        self.is_roadblock = name in ROADBLOCK_NAMES
        if self.is_roadblock:
            manifest = tomllib.loads((ROADBLOCKS / "manifest.toml").read_text())
            entry = next(one for one in manifest["roadblock"] if one["name"] == name)
            place = WORK / "targets" / name
            self.directory = place
            self.program = place / "target"
            self.seeds = place / "seeds"
            self.options = ["--max-len", str(entry["max-len"])]
            words = entry.get("dictionary")
            self.dictionary = ROADBLOCKS / words if words else None
            self.plain = place / "plain"
            self.source = ROADBLOCKS / entry["source"]
            self.contents = [entry[key] for key in ("seed", "second-seed") if key in entry]
        else:
            build = "splicefuzz" if suite == "mechanisms" else "splicefuzz-cmp"
            self.directory = LIBRARIES / name / build / "out"
            self.program = self.directory / "target"
            self.plain = LIBRARIES / name / "splicefuzz/out/target"
            self.seeds = self.directory / "seeds"
            self.options = []
            words = self.directory / "dictionary"
            self.dictionary = words if words.exists() else None

    def prepare(self):
        """Compiles a roadblock, or checks that a library was built."""
        if self.is_roadblock:
            self.seeds.mkdir(parents=True)
            for number, contents in enumerate(self.contents, start=1):
                (self.seeds / str(number)).write_text(contents)
            builds = {self.program: []}
            if self.suite != "mechanisms":
                builds = {self.program: ["--cmp"], self.plain: []}
            for program, more in builds.items():
                subprocess.run([SPLICEFUZZ, "cc", *more, "--", "-O2", "-static", "-o", program,
                                self.source], check=True)
        elif not self.program.exists() or not self.plain.exists():
            engines = "splicefuzz" if self.suite == "mechanisms" else "splicefuzz-cmp"
            sys.exit(f"ablation: {self.name} is not built, run "
                     f"./dev.sh bench bench/cves/bench.py build {engines} {self.name}, "
                     "and the same with splicefuzz")

    def configurations(self):
        """Returns the options and the budget of each configuration."""
        if self.suite == "comparisons":
            return {name: (options, self.budget) for name, options in COMPARISONS.items()}
        if self.suite == "limits":
            return {name: ([], self.budget) for name in LIMITS}
        found = {name: (options, self.budget) for name, options in SWITCHES.items()}
        if self.dictionary:
            found[DICTIONARY] = (["-x", str(self.dictionary)], self.budget)
        if not self.is_roadblock:
            for name, options in EXECUTORS.items():
                found[name] = (options, self.budget // EXECUTOR_PART)
        return found


# The targets of each suite, with their budgets.
SUITES = {
    "mechanisms": BUDGETS,
    "comparisons": {name: BUDGETS.get(name, 50_000) for name in (*ROADBLOCK_NAMES, *LIBRARY_NAMES)},
    "limits": {name: BUDGETS[name] for name in LIBRARY_NAMES},
}


def replay(target, corpus, place, cpu):
    """Runs a corpus again on the build with --cmp. Returns the positions it reaches."""
    done = subprocess.run(
        ["taskset", "-c", str(cpu), SPLICEFUZZ, "cmin", "-i", corpus, "-o", place / "reduced",
         "--no-check", "--format", "json", "--", target.program],
        cwd=target.directory, stdout=subprocess.PIPE, check=False)
    if done.returncode not in (0, 1):
        raise RuntimeError(f"{target.name}: cmin ended with {done.returncode}")
    return json.loads(done.stdout)["positions"]


def campaign(target, name, options, budget, seed, cpu):
    """Runs one campaign on one CPU. Returns what it came to."""
    place = WORK / f"cpu-{cpu}"
    shutil.rmtree(place, ignore_errors=True)
    place.mkdir(parents=True)
    out = place / "out"
    fixed = [] if "--cost" in options else FIXED
    fixed = [*fixed, *(TRIM if target.suite == "mechanisms" else COMPARE)]
    variant = LIMITS.get(name) if target.suite == "limits" else None
    fuzzer = VARIANTS / variant / "splicefuzz" if variant else SPLICEFUZZ
    program = target.plain if name == WITHOUT else target.program
    before = machine.load()
    with open(place / "log", "wb") as log:
        done = subprocess.run(
            ["taskset", "-c", str(cpu), fuzzer, "fuzz", "-i", target.seeds, "-o", out,
             "--seed", str(seed), "--budget", f"{budget}x", "--quiet", *fixed,
             *target.options, *options, "--", program],
            cwd=target.directory, stdout=log, stderr=subprocess.STDOUT, check=False,
        )
    if done.returncode not in (0, 1):
        sys.stderr.write((place / "log").read_text(errors="replace")[-3000:])
        raise RuntimeError(f"{target.name} {name} seed {seed}: exit code {done.returncode}")
    first = None
    with open(out / "events.jsonl", encoding="ascii") as events:
        for line in events:
            event = json.loads(line)
            if (first is None and event["event"] == "finding_saved"
                    and event["verdict"]["kind"] == "crashed"):
                first = event["execution"]
    if event["event"] != "finished" or event["executions"] != budget:
        raise RuntimeError(f"{target.name} {name} seed {seed}: it ended before its budget")
    coverage = event["coverage"]
    more = {}
    if target.suite != "mechanisms":
        words = out / "splicefuzz/auto-dictionary"
        lines = words.read_text(encoding="ascii").splitlines() if words.exists() else []
        more["words"] = sum(not line.startswith("#") for line in lines)
        if target.suite == "comparisons" and name in REPLAYED:
            more["replayed"] = replay(target, out / "queue", place, cpu)
    lengths = [path.stat().st_size for path in (out / "queue").iterdir()]
    shutil.rmtree(place)
    return {
        "target": target.name,
        "configuration": name,
        "seed": seed,
        "budget": budget,
        "positions": coverage["positions"],
        "first_crash": first,
        "entries": coverage["entries"],
        "mean_length": round(statistics.mean(lengths), 1),
        "execs_per_sec": round(budget * 1e6 / event["elapsed_us"], 1),
        "cycle": event["queue"]["cycle"],
        "stability_permille": coverage["stability_permille"],
        "first_timeout": event["first_timeout"],
        "load_before": before[0],
        **more,
    }


def write(path, result):
    """Writes the results, one line for each campaign."""
    head = {key: value for key, value in result.items() if key != "campaigns"}
    lines = ",\n".join("    " + json.dumps(entry) for entry in result["campaigns"])
    text = json.dumps(head, indent=2)[:-2] + ',\n  "campaigns": [\n' + lines + "\n  ]\n}\n"
    partial = path.with_name(f".{path.name}.partial")
    partial.write_text(text)
    partial.rename(path)


def run(options):
    """Runs every campaign that the results do not have yet, one on each CPU."""
    shutil.rmtree(WORK, ignore_errors=True)
    targets = [Target(name, options.suite) for name in options.targets or SUITES[options.suite]]
    for target in targets:
        target.budget = options.budget or target.budget
        target.prepare()
    if options.output.exists():
        result = json.loads(options.output.read_text())
        if result.get("suite", "mechanisms") != options.suite:
            sys.exit("ablation: the results are of another suite")
    else:
        result = {"schema": "splicefuzz.bench.ablation/1", "suite": options.suite,
                  "machine": machine.describe(options.cpus), "sessions": [], "campaigns": []}
    have = {(one["target"], one["configuration"], one["seed"]) for one in result["campaigns"]}
    # All the configurations have their first seed before any has its second, so
    # that a change in the load of the machine reaches all of them.
    work = queue.Queue()
    for seed in options.seeds:
        for target in targets:
            for name, (more, budget) in target.configurations().items():
                wanted = not options.only or name in options.only
                if wanted and (target.name, name, seed) not in have:
                    work.put((target, name, more, budget, seed))
    total = work.qsize()
    session = {"begin": machine.describe(options.cpus)["date"], "campaigns": total,
               "together": len(options.cpus), "load_before": machine.load()}
    result["sessions"].append(session)
    lock = threading.Lock()
    failures = []
    begin = time.monotonic()

    def worker(cpu):
        """Runs campaigns on a CPU until there are no more."""
        while not failures:
            try:
                target, name, more, budget, seed = work.get_nowait()
            except queue.Empty:
                return
            try:
                entry = campaign(target, name, more, budget, seed, cpu)
            except Exception as error:  # pylint: disable=broad-except
                failures.append(error)
                return
            with lock:
                result["campaigns"].append(entry)
                session["seconds"] = round(time.monotonic() - begin)
                session["load_after"] = machine.load()
                write(options.output, result)
                print(f"{total - work.qsize()}/{total} {target.name} {name} seed {seed}: "
                      f"{entry['positions']} positions, crash {entry['first_crash']}, "
                      f"{entry['execs_per_sec']:.0f}/s", flush=True)

    threads = [threading.Thread(target=worker, args=(cpu,)) for cpu in options.cpus]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if failures:
        sys.exit(f"ablation: {failures[0]}")


def compare(ours, theirs, positions="positions"):
    """Compares a cell with its reference by the two measures that decide.

    A campaign without a crash counts as one that needed its whole budget. The
    effect is the A12 turned so that above a half is always better: more
    positions, or fewer executions.
    """
    def crash(entry):
        """The executions until the first crash, or the budget."""
        return entry["budget"] if entry["first_crash"] is None else entry["first_crash"]

    found = {}
    a, b = [one[positions] for one in ours], [one[positions] for one in theirs]
    found["positions"] = (superiority(a, b), mann_whitney(a, b)[1])
    if any(one["first_crash"] is not None for one in [*ours, *theirs]):
        a, b = [crash(one) for one in ours], [crash(one) for one in theirs]
        found["crash"] = (superiority(b, a), mann_whitney(a, b)[1])
    return found


def number(value):
    """Writes a number with a space between the thousands."""
    return f"{round(value):,}".replace(",", " ")


def spread(values):
    """Writes the median and the range."""
    low, high = min(values), max(values)
    if low == high:
        return number(low)
    return f"{number(statistics.median(values))} ({number(low)}–{number(high)})"


def verdict(effect, p_value):
    """Writes a comparison. Only a significant one is called better or worse."""
    if p_value >= SIGNIFICANT:
        return f"{effect:.2f}, p {p_value:.2f}"
    word = "better" if effect > 0.5 else "worse"
    shown = f"{p_value:.3f}" if p_value >= 0.001 else "< 0.001"
    return f"**{word}**: {effect:.2f}, p {shown}"


def cells(result):
    """Returns the campaigns of each target and configuration, by seed."""
    found = {}
    for entry in sorted(result["campaigns"], key=lambda one: one["seed"]):
        found.setdefault(entry["target"], {}).setdefault(entry["configuration"], []).append(entry)
    return found


def crash_cell(campaigns):
    """Writes the executions until the first crash of a cell."""
    solved = [one["first_crash"] for one in campaigns if one["first_crash"] is not None]
    if not solved:
        return f"none in {number(campaigns[0]['budget'])}"
    values = [one["first_crash"] or one["budget"] for one in campaigns]
    return f"{spread(values)}, {len(solved)} of {len(campaigns)}"


def table(options):
    """Prints the tables of docs/ablation.md from the results."""
    result = json.loads(options.results.read_text())
    suite = result.get("suite", "mechanisms")
    configurations = {"mechanisms": [*SWITCHES, DICTIONARY, *EXECUTORS],
                      "comparisons": COMPARISONS, "limits": LIMITS}[suite]
    found = cells(result)
    tests = []
    for name in (one for one in SUITES[suite] if one in found):
        budget = found[name][BASE][0]["budget"]
        print(f"\n### `{name}`: {number(budget)} executions\n")
        print("| Configuration | Positions | Against the base | Executions until the first crash "
              "| Against the base | Entries | Mean length | Executions per second |")
        print("| --- | --- | --- | --- | --- | --- | --- | --- |")
        for configuration in configurations:
            ours = found[name].get(configuration)
            if not ours:
                continue
            reference = "persistent" if configuration in EXECUTORS else BASE
            # Two builds are only compared on the map of one of them.
            measured = "replayed" if configuration == WITHOUT else "positions"
            judged = {}
            if configuration != reference:
                judged = compare(ours, found[name][reference], measured)
                tests += [(name, configuration, measure, *values)
                          for measure, values in judged.items()]
            shown = {key: verdict(*values) for key, values in judged.items()}
            label = f"`{configuration}`" if configuration.startswith("-") else configuration
            if configuration in EXECUTORS:
                label = f"`--executor {configuration}`, {number(ours[0]['budget'])} executions"
            print(f"| {label} | {spread([one[measured] for one in ours])} "
                  f"| {shown.get('positions', '')} | {crash_cell(ours)} | {shown.get('crash', '')} "
                  f"| {number(statistics.median(one['entries'] for one in ours))} "
                  f"| {number(statistics.median(one['mean_length'] for one in ours))} "
                  f"| {spread([one['execs_per_sec'] for one in ours])} |")
    corrected = holm([test[4] for test in tests])
    print(f"\n{len(tests)} tests, {sum(test[4] < SIGNIFICANT for test in tests)} below "
          f"{SIGNIFICANT}\n")
    print("| Target | Configuration | Measure | Better or worse | Effect | p | Corrected p |")
    print("| --- | --- | --- | --- | --- | --- | --- |")
    for (name, configuration, measure, effect, p_value), after in zip(tests, corrected):
        if p_value < SIGNIFICANT:
            print(f"| `{name}` | `{configuration}` | {measure} "
                  f"| {'better' if effect > 0.5 else 'worse'} | {effect:.2f} | {p_value:.5f} "
                  f"| {after:.4f} |")


def seeds(text):
    """Reads a range of seeds, as 1-10."""
    first, _, last = text.partition("-")
    return range(int(first), int(last or first) + 1)


def main():
    """Reads the arguments and does what they say."""
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("run", help="run the campaigns that the results do not have")
    command.add_argument("targets", nargs="*", metavar="TARGET",
                         help="all of the suite by default: "
                              f"{', '.join(SUITES['comparisons'])}")
    command.add_argument("--suite", choices=SUITES, default="mechanisms",
                         help="what is compared, mechanisms by default")
    command.add_argument("--cpus", type=lambda text: [int(one) for one in text.split(",")],
                         required=True, help="one campaign at a time on each, as 4,5,6,7")
    command.add_argument("--seeds", type=seeds, default=SEEDS, help="1-10 by default")
    command.add_argument("--only", action="append", metavar="CONFIGURATION",
                         help="only this one; can be repeated")
    command.add_argument("--budget", type=int, metavar="EXECUTIONS",
                         help="in place of the one of each target; needs a file of its own")
    command.add_argument("--output", type=Path, required=True,
                         help="the results, as JSON; what is there is kept and completed")
    command = commands.add_parser("table", help="print the tables of a file of results")
    command.add_argument("results", type=Path)
    options = parser.parse_args()
    if options.command == "table":
        table(options)
        return
    unknown = set(options.targets) - set(SUITES[options.suite])
    if unknown:
        parser.error(f"unknown target {', '.join(sorted(unknown))}")
    if not SPLICEFUZZ.exists():
        parser.error(f"there is no {SPLICEFUZZ.relative_to(REPOSITORY)}, see bench/README.md")
    run(options)


if __name__ == "__main__":
    main()
