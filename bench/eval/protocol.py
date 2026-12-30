#!/usr/bin/env python3
# @file protocol.py
# @brief Reads the protocol of the evaluation, and says what it runs and in which
#        order.
# @details test_eval.py checks the order, the cost and what the file has to have.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Reads the protocol of the evaluation, and says what it runs and in which order."""

import hashlib
import tomllib
from dataclasses import dataclass
from pathlib import Path

HERE = Path(__file__).resolve().parent
SCHEMA = "splicefuzz.bench.eval.protocol/1"


@dataclass(frozen=True)
class Run:
    """One fuzzer on one target, once."""

    level: str
    target: str
    fuzzer: str
    repetition: int
    seed: int

    @property
    def name(self):
        """The name of its directory."""
        return f"{self.target}.{self.fuzzer}.{self.repetition:02}"


def grouped(runs):
    """Returns runs that are next to each other in the groups that are compared: the
    fuzzers of one target and one repetition."""
    groups = {}
    for run in runs:
        groups.setdefault((run.target, run.repetition), []).append(run)
    return list(groups.values())


def waves(runs, cores, pair):
    """Divides runs, which are in their order, in waves. The runs of a wave start together,
    one on each core.

    A group is whole in a wave if it fits. If only a part of it does, the two fuzzers of
    `pair` go into that wave together and the others into the next one. If not even those
    two fit, or if they are not both in the group, the cores that are left stay idle.
    """
    found = [[]]
    for group in grouped(runs):
        if len(group) <= cores - len(found[-1]):
            found[-1] += group
            continue
        first = [run for run in group if run.fuzzer in pair]
        rest = [run for run in group if run.fuzzer not in pair]
        if len(first) == 2 and rest and (len(first) <= cores - len(found[-1])
                                         or cores < len(group)):
            if len(first) > cores - len(found[-1]):
                found.append([])
            parts = [first, rest]
        else:
            parts = [group]
            found.append([])
        for part in parts:
            # With fewer cores than a part has runs, not even that is kept together.
            while part:
                room = cores - len(found[-1])
                if len(part) > room and found[-1]:
                    found.append([])
                    continue
                found[-1] += part[:room]
                part = part[room:]
    return [wave for wave in found if wave]


def merge(base, changes):
    """Returns a table with some of its values changed, also in the tables inside."""
    result = dict(base)
    for key, value in changes.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            value = merge(result[key], value)
        result[key] = value
    return result


class Protocol:
    """A protocol. One that has `base` changes some values of that other one."""

    def __init__(self, path):
        text = path.read_bytes()
        digest = hashlib.sha256(text)
        self.values = tomllib.loads(text.decode())
        base = self.values.pop("base", None)
        if base:
            text = (path.parent / base).read_bytes()
            digest.update(text)
            only = self.values.pop("levels")
            self.values = merge(tomllib.loads(text.decode()), self.values)
            self.values["level"] = {name: self.values["level"][name] for name in only}
        if self.values.get("schema") != SCHEMA:
            raise ValueError(f"{path.name}: the schema is not {SCHEMA}")
        # Every record has it, so that a record of another protocol is not taken for one
        # of this one.
        self.digest = digest.hexdigest()

    def __getitem__(self, key):
        return self.values[key]

    @property
    def trial(self):
        """Whether what it measures is no result."""
        return self.values.get("is_trial", False)

    def runs(self, level):
        """Returns the runs of a level, in their order."""
        plan = self["level"][level]
        found = []
        for repetition in range(1, plan["repetitions"] + 1):
            for target in self._sorted(plan["targets"], level, repetition):
                for fuzzer in self._sorted(plan["fuzzers"], level, repetition, target):
                    found.append(Run(level, target, fuzzer, repetition,
                                     plan["seed"] + repetition))
        return found

    def bugs(self, target):
        """Returns the CVEs of a target of the bug bench."""
        path = HERE.parent / "cves" / self["cves"][target] / "cve.toml"
        return [bug["cve"] for bug in tomllib.loads(path.read_text())["bug"]]

    def _sorted(self, names, *place):
        """Sorts names by a hash that the seed of the order decides."""
        def key(name):
            text = "/".join(str(part) for part in (self["order"]["seed"], *place, name))
            return hashlib.sha256(text.encode()).digest()
        return sorted(names, key=key)

    @property
    def pair(self):
        """The two fuzzers of the claim about coverage, which are always neighbours."""
        claim = self["claims"]["coverage"]
        return claim["ours"], claim["reference"]

    def days(self, level, cores):
        """Returns how many days a level takes at most on so many cores."""
        return len(waves(self.runs(level), cores, self.pair)) * self["level"][level]["seconds"] \
            / 86400

    def core_hours(self, level):
        """Returns what a level costs at most."""
        plan = self["level"][level]
        runs = len(plan["targets"]) * len(plan["fuzzers"]) * plan["repetitions"]
        return runs * plan["seconds"] / 3600
