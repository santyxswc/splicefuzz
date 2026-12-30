#!/usr/bin/env python3
# @file roadblocks.py
# @brief Runs AFL++ and libFuzzer on the roadblocks, counted in executions.
# @details Runs in the bench image: ./dev.sh bench bench/roadblocks/roadblocks.py --help
#          protocol.toml decides everything. The programs are compiled in the container
#          at the start of a run, and nothing is left in a volume.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Runs AFL++ and libFuzzer on the roadblocks, counted in executions."""

import argparse
import hashlib
import json
import os
import queue
import re
import shutil
import signal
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

TARGETS = HERE.parents[1] / "targets"
PROTOCOL = HERE / "protocol.toml"
# In the memory of the container.
WORK = Path("/tmp/roadblocks")
SCHEMA = "splicefuzz.bench.roadblocks/1"
# How the bug of a roadblock ends the program: SIGSEGV, or SIGILL if the address that the
# input wrote is a place with something else than code (targets/README.md).
BUG = (signal.SIGSEGV, signal.SIGILL)
WITH, WITHOUT = "with", "without"


class Protocol:
    """protocol.toml, with what the manifest says about each roadblock."""

    def __init__(self, path=PROTOCOL):
        text = path.read_bytes()
        self.data = tomllib.loads(text.decode())
        self.digest = hashlib.sha256(text).hexdigest()
        manifest = tomllib.loads((TARGETS / "manifest.toml").read_text())
        self.manifest = {one["name"]: one for one in manifest["roadblock"]}
        self.fuzzers = self.data["fuzzer"]
        self.programs = self.data["program"]

    def cells(self):
        """Returns every cell: the program, the fuzzer, and with or without a dictionary."""
        found = []
        for name in self.programs:
            words = [WITHOUT, WITH] if "dictionary" in self.manifest[name] else [WITHOUT]
            found += [(name, fuzzer, word) for word in words for fuzzer in self.fuzzers]
        return found

    def expected(self, cell):
        """Returns what the protocol expects of a cell."""
        name, fuzzer, words = cell
        key = "expected-dictionary" if words == WITH else "expected"
        return self.programs[name][key][fuzzer]


def digest_of_sources():
    """Returns a hash of what makes the programs and runs them."""
    parts = [HERE / "roadblocks.py", HERE / "harness.c", HERE / "as-it-is.h",
             HERE.parent / "cves/no-core.c", TARGETS / "manifest.toml",
             *sorted((TARGETS / "roadblocks").iterdir())]
    listed = "".join(f"{hashlib.sha256(path.read_bytes()).hexdigest()} {path.name}\n"
                     for path in parts)
    return hashlib.sha256(listed.encode()).hexdigest()


def compile_programs(protocol):
    """Compiles each program for each fuzzer, and plain, to look at a crash again."""
    build = WORK / "build"
    build.mkdir(parents=True)
    subprocess.run(["clang", "-O2", "-c", HERE.parent / "cves/no-core.c", "-o",
                    build / "no-core.o"], check=True)
    for name, program in protocol.programs.items():
        entry = protocol.manifest[name]
        place = build / name
        (place / "seeds").mkdir(parents=True)
        for number, key in enumerate(("seed", "second-seed"), start=1):
            if key in entry:
                (place / "seeds" / str(number)).write_text(entry[key])
        values = {"source": TARGETS / entry["source"], "no_core": build / "no-core.o",
                  "harness": HERE / "harness.c", "as_it_is": HERE / "as-it-is.h",
                  "include": TARGETS / "roadblocks",
                  "file": Path(entry["source"]).name, "forget": program.get("forget", "(void)0")}
        for kind, one in protocol.data["build"].items():
            command = [part.format(**values) for part in one["command"]]
            subprocess.run([*command, "-o", place / kind], check=True,
                           env=dict(os.environ, **one.get("environment", {})))


def command_of(protocol, cell, seed, out):
    """Returns the command line and the variables of a campaign."""
    name, fuzzer, words = cell
    entry = protocol.manifest[name]
    settings = protocol.fuzzers[fuzzer]
    place = WORK / "build" / name
    values = {"seeds": place / "seeds", "out": out, "seed": seed, "budget": entry["budget"],
              "max_len": entry["max-len"], "target": place / settings["build"],
              "second": place / settings.get("second", "none"),
              "dictionary": TARGETS / entry.get("dictionary", "none")}
    parts = [*settings["command"]]
    if words == WITH:
        parts += settings["dictionary"]
    parts += settings["target"]
    return ([part.format(**values) for part in parts],
            {key: value.format(**values) for key, value in settings["environment"].items()})


def read_aflpp(out):
    """Reads what afl-fuzz left. The name of a crash has the executions until it."""
    stats = (out / "campaign/default/fuzzer_stats").read_text()
    found = {key: int(re.search(rf"^{key}\s*:\s*(\d+)", stats, re.M).group(1))
             for key in ("execs_done", "corpus_count")}
    crashes = []
    for path in (out / "campaign/default/crashes").glob("id:*"):
        crashes.append((int(re.search(r",execs:(\d+)", path.name).group(1)), path))
    first, path = min(crashes, default=(None, None))
    how = path.name.partition(",op:")[2] if path else None
    return {"first": first, "input": path, "how": how, "executions": found["execs_done"],
            "entries": found["corpus_count"]}


def read_libfuzzer(out):
    """Reads what libFuzzer said. It ends at the first crash, and counts that input."""
    log = (out / "log").read_text(errors="replace")
    if "no interesting inputs were found" in log:
        raise RuntimeError("libFuzzer sees no coverage in the program")
    executions = int(re.search(r"^stat::number_of_executed_units: (\d+)", log, re.M).group(1))
    paths = list((out / "crashes").iterdir())
    if any(not path.name.startswith("crash-") for path in paths) or len(paths) > 1:
        raise RuntimeError(f"libFuzzer left {[path.name for path in paths]}")
    # The changes that made the last input: "MS: 2 CMP-EraseBytes- DE: ...; base unit: ...".
    how = re.search(r"^MS: \d+ ([^;]*?)-?(?: DE: [^;]*)?;", log, re.M)
    entries = re.findall(r"^#\d+\t.* corp: (\d+)", log, re.M)
    return {"first": executions if paths else None, "input": paths[0] if paths else None,
            "how": how.group(1) if paths and how else None, "executions": executions,
            "entries": int(entries[-1]) if entries else None}


READERS = {"aflpp": read_aflpp, "libfuzzer": read_libfuzzer}


def shows_the_bug(name, path):
    """Runs an input on the program that no fuzzer built. Returns whether it is the bug."""
    with open(path, "rb") as data:
        done = subprocess.run(["prlimit", "--core=1:1", WORK / "build" / name / "plain"],
                              stdin=data, stdout=subprocess.DEVNULL, check=False)
    return -done.returncode in BUG


def solved_at(first, budget):
    """Returns the executions until the first crash, or None if they are over the budget:
    afl-fuzz looks at its limit from time to time, and can go beyond it."""
    return first if first is not None and first <= budget else None


def campaign(protocol, cell, seed, cpu):
    """Runs one campaign on one CPU. Returns its record."""
    name, fuzzer, words = cell
    out = WORK / f"cpu-{cpu}"
    shutil.rmtree(out, ignore_errors=True)
    for part in ("crashes", "corpus"):
        (out / part).mkdir(parents=True)
    command, variables = command_of(protocol, cell, seed, out)
    begin = time.monotonic()
    before = machine.load()[0]
    with open(out / "log", "wb") as log:
        done = subprocess.run(["taskset", "-c", str(cpu), "prlimit", "--core=1:1", *command],
                              cwd=out, stdin=subprocess.DEVNULL, stdout=log,
                              stderr=subprocess.STDOUT, env=dict(os.environ, **variables),
                              check=False)
    try:
        found = READERS[protocol.fuzzers[fuzzer]["reader"]](out)
    except (AttributeError, OSError, ValueError) as error:
        sys.stderr.write((out / "log").read_text(errors="replace")[-3000:])
        raise RuntimeError(f"{name} {fuzzer} seed {seed}: exit code {done.returncode}") from error
    budget = protocol.manifest[name]["budget"]
    if found["input"] and not shows_the_bug(name, found["input"]):
        raise RuntimeError(f"{name} {fuzzer} seed {seed}: the crash is not the bug")
    if found["first"] is None and found["executions"] < budget:
        raise RuntimeError(f"{name} {fuzzer} seed {seed}: it ended before its budget")
    return {
        "program": name, "fuzzer": fuzzer, "dictionary": words == WITH, "seed": seed,
        "budget": budget, "first_crash": solved_at(found["first"], budget), "how": found["how"],
        "executions": found["executions"], "entries": found["entries"],
        "seconds": round(time.monotonic() - begin, 1), "load_before": before,
    }


def write(path, result):
    """Writes the results, one line for each campaign."""
    head = {key: value for key, value in result.items() if key != "campaigns"}
    lines = ",\n".join("    " + json.dumps(entry) for entry in result["campaigns"])
    text = json.dumps(head, indent=2)[:-2] + ',\n  "campaigns": [\n' + lines + "\n  ]\n}\n"
    partial = path.with_name(f".{path.name}.partial")
    partial.write_text(text)
    partial.rename(path)


def key_of(entry):
    """Returns the cell and the seed of a record."""
    words = WITH if entry["dictionary"] else WITHOUT
    return (entry["program"], entry["fuzzer"], words), entry["seed"]


def planned(protocol, seeds, programs, have):
    """Returns the campaigns that are missing. Every cell has its first seed before any has
    its second, so that a change in the load of the machine reaches all of them."""
    return [(cell, seed) for seed in seeds for cell in protocol.cells()
            if (not programs or cell[0] in programs) and (cell, seed) not in have]


def run(protocol, options):
    """Runs every campaign that the results do not have yet, one on each CPU."""
    trial = protocol.data["trial"]
    seeds = trial["seeds"] if options.trial else protocol.data["campaigns"]["seeds"]
    programs = trial["programs"] if options.trial else []
    described = machine.describe(options.cpus)
    for tool, wanted in protocol.data["tools"].items():
        if described[tool] != wanted:
            sys.exit(f"roadblocks: the image has {tool} {described[tool]}, not {wanted}")
    made_of = {"protocol": protocol.digest, "sources": digest_of_sources()}
    if options.output.exists():
        result = json.loads(options.output.read_text())
        if result["made_of"] != made_of or result["trial"] != options.trial:
            sys.exit("roadblocks: the results are of another protocol or of other scripts")
    else:
        result = {"schema": SCHEMA, "trial": options.trial, "made_of": made_of,
                  "machine": described, "sessions": [], "campaigns": []}
    shutil.rmtree(WORK, ignore_errors=True)
    compile_programs(protocol)
    work = queue.Queue()
    for one in planned(protocol, seeds, programs, {key_of(one) for one in result["campaigns"]}):
        work.put(one)
    total = work.qsize()
    session = {"begin": described["date"], "campaigns": total, "cpus": options.cpus,
               "load_before": machine.load()}
    result["sessions"].append(session)
    lock = threading.Lock()
    failures = []
    begin = time.monotonic()

    def worker(cpu):
        """Runs campaigns on a CPU until there are no more."""
        while not failures:
            try:
                cell, seed = work.get_nowait()
            except queue.Empty:
                return
            try:
                entry = campaign(protocol, cell, seed, cpu)
            except Exception as error:  # pylint: disable=broad-except
                failures.append(error)
                return
            with lock:
                result["campaigns"].append(entry)
                session["seconds"] = round(time.monotonic() - begin)
                session["load_after"] = machine.load()
                write(options.output, result)
                print(f"{len(result['campaigns'])} {' '.join(cell)} seed {seed}: "
                      f"{entry['first_crash']} of {entry['executions']}, {entry['how']}, "
                      f"{entry['seconds']} s", flush=True)

    threads = [threading.Thread(target=worker, args=(cpu,)) for cpu in options.cpus]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if failures:
        sys.exit(f"roadblocks: {failures[0]}")


def number(value):
    """Writes a number with a space between the thousands."""
    return f"{round(value):,}".replace(",", " ")


def half(firsts):
    """Returns the executions that half of the campaigns need, by the median where one that
    did not find the bug is above all the others, or None if half of them did not."""
    values = sorted(float("inf") if one is None else one for one in firsts)
    middle = statistics.median(values) if values else float("inf")
    return None if middle == float("inf") else middle


def compare(expected, firsts):
    """Says whether a cell came out as expected: how many campaigns solve it, and how many
    executions half of them need."""
    solved = sum(one is not None for one in firsts)
    low, high = expected["solved"]
    if solved < low:
        return "fewer"
    if solved > high:
        return "more"
    middle = half(firsts)
    if "half" in expected and middle is not None:
        low, high = expected["half"]
        if middle < low:
            return "sooner"
        if middle > high:
            return "later"
    return "as expected"


def span(values):
    """Writes a range, or one number if both ends are the same."""
    low, high = values
    return number(low) if low == high else f"{number(low)} to {number(high)}"


def tables(protocol, result):
    """Returns the tables of the document, as Markdown."""
    found = {}
    for entry in sorted(result["campaigns"], key=lambda one: one["seed"]):
        found.setdefault(key_of(entry)[0], []).append(entry["first_crash"])
    cells = [cell for cell in protocol.cells() if cell in found]
    lines = ["| Roadblock | " + " | ".join(f"`{name}`" for name in protocol.fuzzers) + " |",
             "| --- |" + " --- |" * len(protocol.fuzzers)]
    for row in dict.fromkeys((name, words) for name, _, words in cells):
        shown = []
        for fuzzer in protocol.fuzzers:
            firsts = found.get((row[0], fuzzer, row[1]), [])
            solved = sum(one is not None for one in firsts)
            text = f"{solved} of {len(firsts)}"
            shown.append(f"**{text}**" if solved else text)
        lines.append(f"| {label(*row)} | {' | '.join(shown)} |")
    lines += ["", "| Roadblock and configuration | Budget | Half need | Slowest "
              "| The seeds 1 to 10 |", "| --- | --- | --- | --- | --- |"]
    for cell in cells:
        name, fuzzer, words = cell
        firsts = found[cell]
        solved = [one for one in firsts if one is not None]
        middle = half(firsts)
        listed = ", ".join("none" if one is None else number(one) for one in firsts)
        lines.append(f"| {label(name, words)}, `{fuzzer}` "
                     f"| {number(protocol.manifest[name]['budget'])} "
                     f"| {'none' if middle is None else number(middle)} "
                     f"| {number(max(solved)) if len(solved) == len(firsts) else 'none'} "
                     f"| {listed if solved else 'none'} |")
    lines += ["", "| Roadblock and configuration | Expected to solve it | Solved "
              "| Expected for half | Half need | |", "| --- | --- | --- | --- | --- | --- |"]
    for cell in cells:
        name, fuzzer, words = cell
        expected, firsts = protocol.expected(cell), found[cell]
        middle = half(firsts)
        verdict = compare(expected, firsts)
        lines.append(f"| {label(name, words)}, `{fuzzer}` | {span(expected['solved'])} "
                     f"| {sum(one is not None for one in firsts)} "
                     f"| {span(expected['half']) if 'half' in expected else ''} "
                     f"| {'none' if middle is None else number(middle)} "
                     f"| {verdict if verdict == 'as expected' else f'**{verdict}**'} |")
    return "\n".join(lines) + "\n"


def label(name, words):
    """Writes the name of a row."""
    return f"`{name}`" + (" and its dictionary" if words == WITH else "")


def main():
    """Reads the arguments and does what they say."""
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("run", help="run the campaigns that the results do not have")
    command.add_argument("--cpus", type=lambda text: [int(one) for one in text.split(",")],
                         required=True, help="one campaign at a time on each, as 5,6,7")
    command.add_argument("--trial", action="store_true",
                         help="only the programs and the seeds of [trial]; no result")
    command.add_argument("--output", type=Path, required=True,
                         help="the results, as JSON; what is there is kept and completed")
    command = commands.add_parser("table", help="print the tables of a file of results")
    command.add_argument("results", type=Path)
    options = parser.parse_args()
    protocol = Protocol()
    if options.command == "run":
        run(protocol, options)
        return
    result = json.loads(options.results.read_text())
    if result["made_of"]["protocol"] != protocol.digest:
        sys.exit("roadblocks: the results are of another protocol")
    print(tables(protocol, result), end="")


if __name__ == "__main__":
    main()
