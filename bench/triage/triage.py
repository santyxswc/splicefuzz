#!/usr/bin/env python3
# @file triage.py
# @brief Measures the groups of `splicefuzz triage` on bugs whose truth is known.
# @details Runs in the bench image: ./dev.sh bench bench/triage/triage.py --help
#          splicefuzz and the libraries are built before, as bench/README.md says.
#          What is claimed, and every number that decides something, is in
#          protocol.toml.
# @author Santiago Caicedo
# @date 2026-12-28
# @since 0.7.0
# @copyright Apache-2.0

"""Measures the groups of `splicefuzz triage` on bugs whose truth is known.

"campaigns" makes the inputs, "measure" labels them with the truth and gives them to
splicefuzz and to CASR, and "tables" prints the tables of docs/triage.md. No input
leaves the volume of the bench: the results have names, sizes, labels and signatures.
"""

import argparse
import hashlib
import json
import os
import queue
import random
import re
import shutil
import statistics
import subprocess
import sys
import threading
import time
import tomllib
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE.parent / "cves"))

import bench as bugs  # noqa: E402
import machine  # noqa: E402
from agreement import adjusted_rand, pairs  # noqa: E402

REPOSITORY = HERE.parents[1]
TARGETS = REPOSITORY / "targets"
SPLICEFUZZ = bugs.SPLICEFUZZ
PROTOCOL = HERE / "protocol.toml"
WORK = bugs.VOLUME / "triage"
SETS = {"A": "the planted bugs", "B": "the libraries"}
# A trial is not a result: it has other seeds, and a small part of the executions.
TRIAL_FIRST_SEED = 1000
TRIAL_SEEDS = 2
TRIAL_PART = 20
# A limit of 0 does not keep a crash from a program that the host gives core dumps to,
# and one of 1 byte does. Children inherit it.
NO_CORE = ["prlimit", "--core=1:1"]
# For a program that is run by hand, to label an input. splicefuzz has its own.
PATIENCE_SECONDS = 60


class Target:
    """A program with bugs: how it is built, fuzzed and run."""

    def __init__(self, name, group, plan, options):
        protocol = options.protocol
        self.name = name
        self.group = group
        self.budget = plan["budget"]
        self.seeds = range(1, plan.get("seeds", protocol["campaigns"]["seeds"]) + 1)
        if options.trial:
            self.budget //= TRIAL_PART
            self.seeds = range(TRIAL_FIRST_SEED, TRIAL_FIRST_SEED + TRIAL_SEEDS)
        self.campaigns = options.work / "campaigns" / name
        self.scratch = options.work / "measure" / name
        self.options = [*protocol["campaigns"]["options"], *plan.get("options", [])]
        self.ubsan = False
        if group == "A":
            manifest = tomllib.loads((TARGETS / "manifest.toml").read_text())
            source = f"bugs/{name}.c"
            self.bugs = [one for one in manifest["bug"] if one["source"] == source]
            self.ubsan = self.bugs[0]["sanitizer"] == "ubsan"
            self.source = TARGETS / source
            self.directory = options.work / "build" / name
            self.inputs = self.directory / "seeds"
        else:
            self.description = bugs.descriptions()[name]
            self.directory = bugs.BUILDS / name / "splicefuzz/out"
            self.inputs = self.directory / "seeds"
            if (self.directory / "dictionary").exists():
                self.options += ["-x", "dictionary"]
        self.program = "./target"
        # The same code, linked to run at a fixed address. personality.c says why.
        self.fixed = (self.directory / "target-fixed" if group == "A"
                      else bugs.BUILDS / name / "splicefuzz-fixed/out/target")

    def known(self):
        """Returns the names of the bugs that it is known to have."""
        if self.group == "A":
            return [one["name"] for one in self.bugs]
        return [one["cve"] for one in self.description["bug"]]

    def prepare(self, builds):
        """Compiles a planted bug in every way, or checks that a library was built."""
        if self.group == "B":
            for engine, program in (("splicefuzz", self.directory / "target"),
                                    ("splicefuzz-fixed", self.fixed)):
                if not program.exists():
                    sys.exit(f"triage: {self.name} is not built, run "
                             f"./dev.sh bench bench/cves/bench.py build {engine} {self.name}")
            return
        self.inputs.mkdir(parents=True, exist_ok=True)
        (self.inputs / "harmless").write_text(self.bugs[0]["harmless"])
        sanitizer = "--ubsan" if self.ubsan else "--asan"
        ways = [(self.directory / ("target" if number == 0 else f"target-{number}"), flags)
                for number, (_, flags) in enumerate(builds)]
        for program, flags in [*ways, (self.fixed, [*builds[0][1], "-no-pie"])]:
            subprocess.run([SPLICEFUZZ, "cc", sanitizer, "--", "-std=gnu17", *flags, self.source,
                            "-o", program], check=True)

    def truth(self, text):
        """Returns the bugs that a run showed, by the mark or by the rule of cve.toml. What
        no rule of a CVE takes is named by its error and the function on top."""
        if self.group == "A":
            return sorted(set(re.findall(r"^bug-mark triggered (\S+)$", text, re.MULTILINE)))
        crash = bugs.frames(text)
        if crash["error"] is None:
            return []
        cve = bugs.identify(self.description, crash)
        words = [crash["error"], crash["access"], "in", (crash["frames"] or ["?"])[0]]
        return [cve or "other: " + " ".join(word for word in words if word)]


def builds_of(protocol):
    """Returns the name and the flags of each build of set A. The first is the usual one."""
    plan = protocol["builds"]
    return [(f"{level} {name}", [level, *flags])
            for name, flags in plan["symbols"].items() for level in plan["levels"]]


def load_targets(options):
    """Returns the targets of the protocol, or those that are named."""
    protocol, names = options.protocol, options.targets
    found = [Target(name, "A", protocol["planted"], options)
             for name in protocol["planted"]["programs"]]
    found += [Target(name, "B", plan, options) for name, plan in protocol["library"].items()]
    unknown = set(names) - {one.name for one in found}
    if unknown:
        sys.exit(f"triage: unknown target {', '.join(sorted(unknown))}")
    return [one for one in found if not names or one.name in names]


def spread(cpus, jobs, work):
    """Does a list of jobs, one at a time on each CPU. Returns the results in order."""
    waiting = queue.Queue()
    for number, job in enumerate(jobs):
        waiting.put((number, job))
    results = [None] * len(jobs)
    failures = []

    def worker(cpu):
        """Takes jobs until there are no more, or one failed."""
        while not failures:
            try:
                number, job = waiting.get_nowait()
            except queue.Empty:
                return
            try:
                results[number] = work(job, cpu)
            except Exception as error:  # pylint: disable=broad-except
                failures.append(error)

    threads = [threading.Thread(target=worker, args=(cpu,)) for cpu in cpus]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    if failures:
        raise failures[0]
    return results


def pinned(cpu, *command, good=(0,), **more):
    """Runs a command on one CPU, and returns it if it ended as expected."""
    done = subprocess.run(["taskset", "-c", str(cpu), *command], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, check=False, **more)
    if done.returncode not in good:
        raise RuntimeError(f"{' '.join(map(str, command))} ended with {done.returncode}:\n"
                           f"{done.stderr.decode(errors='replace')[-2000:]}")
    return done


def saved(directory):
    """Returns the findings of a campaign: the crashes, then the hangs, by name."""
    return [path for kind in ("crashes", "hangs") for path in sorted((directory / kind).iterdir())]


def contents(directory):
    """Returns the names and the bytes of all that a campaign saved, as one hash."""
    total = hashlib.sha256()
    for kind in ("queue", "crashes", "hangs"):
        for path in sorted((directory / kind).iterdir()):
            content = hashlib.sha256(path.read_bytes()).digest()
            total.update(f"{kind}/{path.name}\0".encode() + content)
    return total.hexdigest()


def campaign(target, seed, cpu, place):
    """Runs one campaign, unless it is there, and returns what it came to."""
    summary = place.with_suffix(".json")
    if summary.exists():
        return json.loads(summary.read_text())
    shutil.rmtree(place, ignore_errors=True)
    place.parent.mkdir(parents=True, exist_ok=True)
    load = machine.load()
    done = pinned(cpu, SPLICEFUZZ, "fuzz", "-i", target.inputs, "-o", place, "--seed", str(seed),
                  "--budget", f"{target.budget}x", "--quiet", "--format", "json",
                  *target.options, "--", target.program, good=(0, 1), cwd=target.directory)
    told = json.loads(done.stdout)
    if told["executions"] != target.budget:
        raise RuntimeError(f"{target.name} seed {seed}: it ended before its budget")
    result = {
        "target": target.name,
        "seed": seed,
        "budget": target.budget,
        "crashes": len(list((place / "crashes").iterdir())),
        "hangs": len(list((place / "hangs").iterdir())),
        "failed_executions": sum(one["saved"] + one["duplicates"] + one["over_limit"]
                                 + one.get("known_trace", 0) for one in told["findings"]),
        "over_limit": sum(one["over_limit"] for one in told["findings"]),
        "executor": told["executor"],
        "stability_permille": told["coverage"]["stability_permille"],
        "first_timeout": told["first_timeout"],
        "seconds": round(told["elapsed_us"] / 1e6, 1),
        "load_before": load[0],
        "contents": contents(place),
    }
    summary.write_text(json.dumps(result) + "\n")
    print(f"{target.name} seed {seed}: {result['crashes']} crashes, {result['hangs']} hangs, "
          f"{result['seconds']} s", flush=True)
    return result


def run_campaigns(options, targets):
    """Runs the campaigns that are missing. The first seed of each target comes twice."""
    options.work.mkdir(parents=True, exist_ok=True)
    begin = time.monotonic()
    where = machine.describe(options.cpus)
    for target in targets:
        target.prepare(builds_of(options.protocol))
    jobs = [(target, seed, target.campaigns / str(seed))
            for target in targets for seed in target.seeds]
    jobs += [(target, target.seeds[0], target.campaigns / "again") for target in targets]
    # The long ones first, so that no CPU waits for the last one.
    jobs.sort(key=lambda job: (job[0].group == "A", -job[0].budget))
    missing = [job for job in jobs if not job[2].with_suffix(".json").exists()]
    if not missing:
        print("every campaign is there")
        return
    spread(options.cpus, missing, lambda job, cpu: campaign(job[0], job[1], cpu, job[2]))
    session = {"protocol": digest(PROTOCOL), "machine": where, "campaigns": len(missing),
               "seconds": round(time.monotonic() - begin), "load_after": machine.load()}
    with open(options.work / "sessions.jsonl", "a", encoding="ascii") as file:
        file.write(json.dumps(session) + "\n")


def digest(path):
    """Returns the SHA-256 of a file."""
    return hashlib.sha256(path.read_bytes()).hexdigest()


def gather(target, directory, findings):
    """Makes a directory like the one of a campaign, with some findings: a list of the
    name that each one gets, and its bytes."""
    shutil.rmtree(directory, ignore_errors=True)
    for part in ("queue", "crashes", "hangs", "not-reproduced", "splicefuzz"):
        (directory / part).mkdir(parents=True)
    shutil.copy(target.campaigns / "again/splicefuzz/format", directory / "splicefuzz/format")
    for name, content in findings:
        (directory / name).write_bytes(content)


def splicefuzz_triage(target, directory, policy, cpu, program=None):
    """Groups the findings of a directory. Returns the report."""
    frames, _, precision = policy.partition("-")
    done = pinned(cpu, SPLICEFUZZ, "triage", directory, "--no-core", "--format", "json",
                  "--signature-frames", frames, "--signature-by", precision, "--",
                  program or target.program, good=(0, 1, 4), cwd=target.directory)
    report = json.loads(done.stdout)
    if report["omitted"] or report["ungrouped"] or report["not_run"]:
        raise RuntimeError(f"{target.name}: the triage left something out")
    return report


def group_of_each(report):
    """Returns the group of each input that has one."""
    return {name: group["id"] for group in report["groups"] for name in group["inputs"]}


def look(target, path, cpu):
    """Runs an input by hand and returns the labels that it has by the truth."""
    environment = dict(os.environ, ASAN_OPTIONS="detect_leaks=0:symbolize=1",
                       UBSAN_OPTIONS="print_stacktrace=1:symbolize=1")
    with open(path, "rb") as file:
        try:
            done = subprocess.run(
                ["taskset", "-c", str(cpu), *NO_CORE, target.program], stdin=file,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, cwd=target.directory,
                env=environment, timeout=PATIENCE_SECONDS, check=False)
        except subprocess.TimeoutExpired:
            return []
    return target.truth(done.stderr.decode(errors="replace"))


def one_label(labels):
    """Writes the labels of an input as one word."""
    return " + ".join(labels) or "none"


def casr(target, inputs, options):
    """Gives the inputs to CASR. Returns what it said about each one, and the clusters."""
    reports = target.scratch / "casr"
    shutil.rmtree(reports, ignore_errors=True)
    (reports / "all").mkdir(parents=True)
    shim = options.work / "measure/personality.so"
    environment = dict(os.environ, LD_PRELOAD=str(shim),
                       ASAN_OPTIONS=options.protocol["casr"]["asan_options"])

    def report(job, cpu):
        """Makes the report of one input. Returns its severity, or None."""
        number, path = job
        name = reports / "all" / f"{number:06}.casrep"
        if target.ubsan:
            alone, out = reports / f"in-{number}", reports / f"out-{number}"
            alone.mkdir()
            shutil.copy(path, alone)
            command = ["casr-ubsan", "-j", "1", "-i", alone, "-o", out, "--", target.fixed]
            pinned(cpu, *NO_CORE, *command, cwd=target.directory, env=environment)
            found = list(out.glob("*.casrep"))
            if len(found) == 1:
                found[0].rename(name)
        else:
            command = ["casr-san", "-o", name, "--stdin", path, "--", target.fixed]
            pinned(cpu, *NO_CORE, *command, good=(0, 1), cwd=target.directory, env=environment)
        if not name.exists():
            return None
        severity = json.loads(name.read_text())["CrashSeverity"]
        return f"{severity['Type']}: {severity['ShortDescription']}"

    severities = spread(options.cpus, list(enumerate(inputs)), report)
    made = sorted((reports / "all").iterdir())
    clusters = [None] * len(inputs)
    if len(made) > 1:
        pinned(options.cpus[0], "casr-cluster", "-c", reports / "all", reports / "clusters")
        for path in (reports / "clusters").glob("*/*.casrep"):
            clusters[int(path.stem)] = path.parent.name
        if any((reports / "clusters/clerr").glob("*")):
            raise RuntimeError(f"{target.name}: CASR could not read a report of its own")
    elif made:
        # It does not cluster one report.
        clusters[int(made[0].stem)] = "cl1"
    return severities, clusters


def reduce(target, entries, pool, options):
    """Makes a sample of the inputs of each known bug smaller, and looks again at which
    group and which bug the results are."""
    plan = options.protocol["tmin"]
    chosen = []
    for bug in target.known():
        ours = [entry for entry in entries if entry["labels"] == [bug] and entry["group"]]
        size = min(len(ours), plan["sample"])
        chosen += random.Random(f"{plan['seed']} {bug}").sample(ours, size)
    if not chosen:
        return []
    small = target.scratch / "small"
    gather(target, small, [])

    def shorten(entry, cpu):
        """Runs tmin on one input."""
        done = pinned(cpu, SPLICEFUZZ, "tmin", pool / entry["name"], "-o", small / entry["name"],
                      "--format", "json", "--", target.program, good=(0, 2), cwd=target.directory)
        if done.returncode == 2:
            print(f"{target.name}: tmin refused {entry['name']}: "
                  f"{done.stderr.decode(errors='replace').strip()}", flush=True)
            return None
        told = json.loads(done.stdout)
        return {
            "name": entry["name"], "bug": entry["labels"][0], "refused": False,
            "before": told["input"]["size"], "after": told["output"]["size"],
            "executions": told["checks"] + told["candidates"], "others": told["others"],
            "fixed_point": told["fixed_point"], "group": entry["group"],
        }

    results = spread(options.cpus, chosen, shorten)
    policy = options.protocol["triage"]["policies"][0]
    report = splicefuzz_triage(target, small, policy, options.cpus[0])
    after = group_of_each(report)
    for number, entry in enumerate(chosen):
        if results[number] is None:
            results[number] = {"name": entry["name"], "bug": entry["labels"][0], "refused": True}
            continue
        results[number]["group_after"] = after.get(entry["name"])
        labels = look(target, small / entry["name"], options.cpus[0])
        results[number]["bug_after"] = one_label(labels)
    return results


def measure(target, options):
    """Does everything that is measured about the inputs of one target."""
    first = {}
    for seed in target.seeds:
        for path in saved(target.campaigns / str(seed)):
            content = path.read_bytes()
            entry = first.setdefault(hashlib.sha256(content).digest(), {
                "seed": seed, "saved_as": f"{path.parent.name}/{path.name}", "size": len(content),
                "copies": 0, "content": content})
            entry["copies"] += 1
    entries = list(first.values())
    pool = target.scratch / "pool"
    findings = []
    for number, entry in enumerate(entries):
        kind, _, rest = entry["saved_as"].partition("/")
        _, comma, signal = rest.partition(",")
        entry["name"] = f"{kind}/id:{number:06}{comma}{signal}"
        findings.append((entry["name"], entry.pop("content")))
    gather(target, pool, findings)

    paths = [pool / entry["name"] for entry in entries]
    for entry, labels in zip(entries, spread(options.cpus, paths,
                                             lambda path, cpu: look(target, path, cpu))):
        entry["labels"] = labels
    policies = options.protocol["triage"]["policies"]
    reports = spread(options.cpus, policies,
                     lambda policy, cpu: splicefuzz_triage(target, pool, policy, cpu))
    grouped = [group_of_each(report) for report in reports]
    severities, clusters = casr(target, paths, options)
    for number, entry in enumerate(entries):
        entry["group"] = grouped[0].get(entry["name"])
        entry["policies"] = [groups.get(entry["name"]) for groups in grouped[1:]]
        entry["severity"] = severities[number]
        entry["cluster"] = clusters[number]
    result = {
        "target": target.name,
        "set": target.group,
        "known": target.known(),
        "groups": [[{key: group[key] for key in ("id", "kind", "frames", "class", "count")}
                    for group in report["groups"]] for report in reports],
        "not_reproduced": [one["input"] for one in reports[0]["not_reproduced"]],
        "tmin": reduce(target, entries, pool, options),
        "inputs": entries,
    }
    if target.group == "A":
        names = [name for name, _ in builds_of(options.protocol)]
        found = spread(options.cpus, list(range(len(names))), lambda number, cpu: splicefuzz_triage(
            target, pool, policies[0], cpu, "./target" if number == 0 else f"./target-{number}"))
        result["builds"] = {
            name: {"groups": {group["id"]: [group["kind"], *group["frames"]]
                              for group in report["groups"]},
                   "of_each": [group_of_each(report).get(entry["name"]) for entry in entries]}
            for name, report in zip(names, found)}
    print(f"{target.name}: {len(entries)} inputs, {len(result['groups'][0])} groups, "
          f"{len(set(clusters) - {None})} clusters", flush=True)
    return result


def run_measure(options, targets):
    """Measures the inputs of every target, and writes the results."""
    protocol = options.protocol
    scratch = options.work / "measure"
    shutil.rmtree(scratch, ignore_errors=True)
    scratch.mkdir(parents=True)
    subprocess.run(["clang", "-shared", "-fPIC", "-O2", HERE / "personality.c",
                    "-o", scratch / "personality.so"], check=True)
    # What the project measures with has to be what it says.
    version = machine.output("casr-san", "--version").split()[-1]
    if version != protocol["casr"]["version"]:
        sys.exit(f"triage: CASR is {version}, and the protocol is about "
                 f"{protocol['casr']['version']}")
    begin = time.monotonic()
    where = machine.describe(options.cpus)
    campaigns = []
    repeats = {}
    for target in targets:
        told = {}
        for name in [*map(str, target.seeds), "again"]:
            path = target.campaigns / f"{name}.json"
            if not path.exists():
                sys.exit(f"triage: {target.name} has no campaign {name}, run campaigns first")
            told[name] = json.loads(path.read_text())
        repeats[target.name] = told[str(target.seeds[0])]["contents"] == (
            told["again"]["contents"])
        campaigns += [told[str(seed)] for seed in target.seeds]
    sessions = (options.work / "sessions.jsonl").read_text().splitlines()
    result = {
        "schema": "splicefuzz.bench.triage/1",
        "trial": options.trial,
        "protocol": digest(PROTOCOL),
        "casr": version,
        "policies": protocol["triage"]["policies"],
        "sessions": [json.loads(line) for line in sessions],
        "machine": where,
        "repeats": repeats,
        "targets": [measure(target, options) for target in targets],
    }
    result["measure_seconds"] = round(time.monotonic() - begin)
    write(options.output, result, campaigns)


# The columns of an input in the file. What is long and comes many times is a number
# there: its place in the list of the labels, of the severities, or of the groups.
COLUMNS = ["seed", "saved_as", "size", "copies", "labels", "groups of each policy", "severity",
           "cluster", "groups of each build"]


def place(values, value):
    """Returns the place of a value in a list, and adds it if it is not there."""
    if value is None:
        return None
    if value not in values:
        values.append(value)
    return values.index(value)


def pack(target):
    """Writes the inputs of a target as rows of COLUMNS."""
    labels, severities = [], []
    policies = [[group["id"] for group in groups] for groups in target["groups"]]
    ways = [(list(way["groups"]), way["of_each"]) for way in target.get("builds", {}).values()]
    rows = [[entry["seed"], entry["saved_as"], entry["size"], entry["copies"],
             place(labels, entry["labels"]),
             [place(ids, group) for ids, group in
              zip(policies, [entry["group"], *entry["policies"]], strict=True)],
             place(severities, entry["severity"]), entry["cluster"],
             [place(ids, of_each[number]) for ids, of_each in ways]]
            for number, entry in enumerate(target["inputs"])]
    packed = dict(target, labels=labels, severities=severities, inputs=rows)
    if ways:
        packed["builds"] = {name: way["groups"] for name, way in target["builds"].items()}
    return packed


def unpack(packed):
    """Undoes pack. The name in the pool comes from the place of the input."""
    target = dict(packed)
    labels, severities = target.pop("labels"), target.pop("severities")
    policies = [[group["id"] for group in groups] for groups in target["groups"]]

    def pick(values, number):
        """Returns the value at a place, or None."""
        return None if number is None else values[number]

    target["inputs"] = []
    for number, cells in enumerate(packed["inputs"]):
        entry = dict(zip(COLUMNS, cells, strict=True))
        kind, _, rest = entry["saved_as"].partition("/")
        entry["name"] = f"{kind}/id:{number:06}{''.join(rest.partition(',')[1:])}"
        entry["labels"] = labels[entry["labels"]]
        entry["severity"] = pick(severities, entry["severity"])
        entry["group"], *entry["policies"] = [
            pick(ids, group) for ids, group in
            zip(policies, entry.pop("groups of each policy"), strict=True)]
        del entry["groups of each build"]
        target["inputs"].append(entry)
    if "builds" in packed:
        target["builds"] = {
            name: {"groups": groups,
                   "of_each": [pick(list(groups), cells[-1][number]) for cells in packed["inputs"]]}
            for number, (name, groups) in enumerate(packed["builds"].items())}
    return target


def write(path, result, campaigns):
    """Writes the results, with one line for each campaign, input and reduction."""
    lines = {}

    def folded(name, values):
        """Keeps a place for a list, whose elements get one line each."""
        lines[name] = "[\n" + ",\n".join("  " + json.dumps(one) for one in values) + "\n]"
        return name

    whole = dict(result, columns=COLUMNS, campaigns=folded("@campaigns@", campaigns), targets=[
        {key: folded(f"@{target['target']} {key}@", value) if key in ("inputs", "tmin", "groups")
         else value for key, value in pack(target).items()} for target in result["targets"]])
    text = json.dumps(whole, indent=1)
    for name, value in lines.items():
        text = text.replace(json.dumps(name), value)
    if [unpack(target) for target in json.loads(text)["targets"]] != result["targets"]:
        raise RuntimeError("the results are not what was measured")
    path.write_text(text + "\n")


def labelled(target, column):
    """Returns the label and the group of the inputs that have one of the known bugs and
    are in a group. The group is a field of the input or the number of a policy."""
    found = []
    for entry in target["inputs"]:
        group = entry[column] if isinstance(column, str) else [
            entry["group"], *entry["policies"]][column]
        if len(entry["labels"]) == 1 and entry["labels"][0] in target["known"] and group:
            found.append((entry["labels"][0], group))
    return found


def judge(targets, column):
    """Returns the groups with two bugs, and the number of groups of each bug."""
    mixed, splits = [], {}
    for target in targets:
        found = set(labelled(target, column))
        for group in sorted({group for _, group in found}):
            names = sorted(bug for bug, one in found if one == group)
            if len(names) > 1:
                mixed.append((target["target"], group, names))
        for bug in target["known"]:
            count = sum(one == bug for one, _ in found)
            if count:
                splits[bug] = count
    return mixed, splits


def groups_of(target, column):
    """Returns every group of a target, whatever its inputs are."""
    if isinstance(column, int):
        return {group["id"] for group in target["groups"][column]}
    return {entry[column] for entry in target["inputs"]} - {None}


def row(*cells):
    """Prints a row of a table."""
    print("| " + " | ".join(str(cell) for cell in cells) + " |")


def heading(*cells):
    """Prints the first row of a table and the line under it."""
    row(*cells)
    row(*["---"] * len(cells))


def number(value):
    """Writes a number without a useless fraction."""
    return f"{value:.1f}".removesuffix(".0")


def range_of(values):
    """Writes the median and the range."""
    return f"{number(statistics.median(values))} ({min(values)}–{max(values)})"


def counts(result, targets):
    """Prints the ways of counting next to the truth."""
    heading("Target", "Campaigns", "Unique crashes of a campaign", "Of all", "Different inputs",
            "Groups", "Clusters of CASR", "Known bugs found", "Inputs of no known bug")
    for target in targets:
        ours = [one for one in result["campaigns"] if one["target"] == target["target"]]
        files = [one["crashes"] + one["hangs"] for one in ours]
        seen = {bug for bug, _ in labelled(target, "group")}
        rest = sum(entry["labels"] == [] or entry["labels"][0] not in target["known"]
                   for entry in target["inputs"])
        row(f"`{target['target']}`", len(ours), range_of(files), sum(files), len(target["inputs"]),
            len(groups_of(target, 0)), len(groups_of(target, "cluster")),
            f"{len(seen)} of {len(target['known'])}", rest)


def verdicts(targets, columns):
    """Prints the two claims about groups, for each way of grouping."""
    heading("Groups by", "Groups", "With two bugs", "Bugs", "Groups of a bug: median", "Most",
            "Bugs in more than one")
    for name, column in columns:
        mixed, splits = judge(targets, column)
        several = [f"`{bug}` {count}" for bug, count in splits.items() if count > 1]
        row(name, sum(len(groups_of(target, column)) for target in targets), len(mixed),
            len(splits), number(statistics.median(splits.values())), max(splits.values()),
            ", ".join(several) or "none")


def tables(result):
    """Prints all the tables."""
    names = [f"{name.partition('-')[0]} frames, by {name.partition('-')[2]}"
             for name in result["policies"]]
    for kind, title in SETS.items():
        targets = [one for one in result["targets"] if one["set"] == kind]
        if not targets:
            continue
        print(f"\n## Set {kind}: {title}\n")
        counts(result, targets)
        print("\n### The claims, and CASR\n")
        verdicts(targets, [(names[0] + " (the default)", 0), ("CASR", "cluster")])
        print("\n### Other policies\n")
        verdicts(targets, list(zip(names, range(len(names)))))
        for name, column in [*zip(names, range(len(names))), ("CASR", "cluster")]:
            for target, group, bugs_there in judge(targets, column)[0]:
                print(f"\ntwo bugs, {name}: {target} {group}: {', '.join(bugs_there)}")
        print("\n### Agreement with CASR\n")
        heading("Target", "Same, same", "Same here, not in CASR", "Same in CASR, not here",
                "Different in both", "Adjusted Rand index")
        for target in targets:
            both = [(entry["group"], entry["cluster"]) for entry in target["inputs"]
                    if entry["group"] and entry["cluster"]]
            if both:
                first, second = zip(*both)
                row(f"`{target['target']}`", *pairs(first, second),
                    f"{adjusted_rand(first, second):.2f}")
        print("\n### Groups, with their labels\n")
        heading("Target", "Group", "Kind", "Frames", "Labels", "Clusters of CASR")
        for target in targets:
            for group in target["groups"][0]:
                inside = [one for one in target["inputs"] if one["group"] == group["id"]]
                labels = Counter(one_label(one["labels"]) for one in inside)
                clusters = Counter(one["cluster"] or "none" for one in inside)
                row(f"`{target['target']}`", f"`{group['id']}`", group["kind"],
                    " < ".join(f"`{frame}`" for frame in group["frames"]) or "none",
                    ", ".join(f"{label} ({count})" for label, count in labels.items()),
                    ", ".join(f"{label} ({count})" for label, count in clusters.items()))
        print("\n### Class and severity\n")
        heading("Bug", "Class", "Severity of CASR")
        for target in targets:
            classes = {group["id"]: group["class"] for group in target["groups"][0]}
            for bug in target["known"]:
                ours = [one for one in target["inputs"] if one["labels"] == [bug]]
                if ours:
                    said = Counter(classes.get(one["group"], "none") for one in ours)
                    theirs = Counter(one["severity"] or "no report" for one in ours)
                    row(f"`{bug}`", ", ".join(f"`{key}` ({count})" for key, count in said.items()),
                        ", ".join(f"`{key}` ({count})" for key, count in theirs.items()))
        print("\n### tmin\n")
        heading("Bug", "Inputs", "Refused", "Bytes before", "Bytes after", "Executions",
                "Smaller ones that failed in another way", "Other group", "Other bug")
        for target in targets:
            for bug in target["known"]:
                every = [one for one in target["tmin"] if one["bug"] == bug]
                done = [one for one in every if not one["refused"]]
                if done:
                    row(f"`{bug}`", len(every), len(every) - len(done),
                        *(range_of([one[key] for one in done])
                          for key in ("before", "after", "executions")),
                        sum(one["others"] for one in done),
                        sum(one["group"] != one["group_after"] for one in done),
                        sum(one["bug"] != one["bug_after"] for one in done))
                elif every:
                    row(f"`{bug}`", len(every), len(every), *[""] * 6)
        if kind == "A":
            builds(targets)
    print(f"\nrepeated byte for byte: {result['repeats']}")


def builds(targets):
    """Prints how the groups of the same inputs change with the build."""
    print("\n### Other builds\n")
    names = list(targets[0]["builds"])
    heading("Build", "Groups", "With two bugs", "Most groups of a bug",
            "Inputs with the signature of the first build", "Not a crash there",
            "Bugs with another signature")
    for name in names:
        total, same, lost, mixed, most, moved = 0, 0, 0, 0, 0, set()
        for target in targets:
            here, first = target["builds"][name], target["builds"][names[0]]
            total += len(here["groups"])
            found = {}
            for entry, group, before in zip(target["inputs"], here["of_each"], first["of_each"]):
                same += group is not None and group == before
                lost += group is None
                if group and len(entry["labels"]) == 1:
                    found.setdefault(group, set()).add(entry["labels"][0])
                    if group != before:
                        moved.add(entry["labels"][0])
            mixed += sum(len(labels) > 1 for labels in found.values())
            each = Counter(one for labels in found.values() for one in labels)
            most = max([most, *each.values()])
        row(f"`{name}`", total, mixed, most, same, lost, ", ".join(sorted(moved)) or "none")


def main():
    """Reads the arguments and does what they say."""
    parser = argparse.ArgumentParser(description=__doc__.partition("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("campaigns", "make the inputs; those that are there are kept"),
                       ("measure", "label and group the inputs, and write the results")):
        command = commands.add_parser(name, help=text)
        command.add_argument("targets", nargs="*", metavar="TARGET", help="all by default")
        command.add_argument("--cpus", type=lambda text: [int(one) for one in text.split(",")],
                             required=True, help="one process at a time on each, as 4,5,6,7")
        command.add_argument("--trial", action="store_true",
                             help="other seeds and few executions, apart from the results")
        if name == "measure":
            command.add_argument("--output", type=Path, required=True, help="the results, as JSON")
    command = commands.add_parser("tables", help="print the tables of a file of results")
    command.add_argument("results", type=Path)
    options = parser.parse_args()
    if options.command == "tables":
        result = json.loads(options.results.read_text())
        result["targets"] = [unpack(target) for target in result["targets"]]
        tables(result)
        return
    if not SPLICEFUZZ.exists():
        parser.error(f"there is no {SPLICEFUZZ.relative_to(REPOSITORY)}, see bench/README.md")
    options.protocol = tomllib.loads(PROTOCOL.read_text())
    options.work = WORK / "trial" if options.trial else WORK / "result"
    targets = load_targets(options)
    if options.command == "campaigns":
        run_campaigns(options, targets)
    else:
        run_measure(options, targets)


if __name__ == "__main__":
    main()
