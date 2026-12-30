#!/usr/bin/env python3
# @file report.py
# @brief Makes every table and every figure of docs/evaluation.md from the records of
#        the runs.
# @details Through eval.py. The document has places with a name, and what is in them is
#          replaced. Nothing in them is written by hand.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Makes every table and every figure of docs/evaluation.md from the records."""

import json
import re
import statistics
import sys

import figures
from meter import is_noisy
from stats import (
    holm, log_rank_exact, mann_whitney, median_band, ratio_interval, restricted_mean,
    superiority, survival, survival_median,
)

SCHEMA = "splicefuzz.bench.eval.results/1"
PLACE = re.compile(r"(<!-- eval: (\S+) -->\n).*?(<!-- end -->)", re.DOTALL)
NOT_YET = "*Not measured yet.*\n"


def number(value):
    """Writes a number with a space between the thousands."""
    return f"{round(value):,}".replace(",", " ")


def seconds(value):
    """Writes a time in seconds, short ones with decimals."""
    if value < 10:
        return f"{value:.2f} s"
    return f"{value:.1f} s" if value < 100 else f"{number(value)} s"


def table(head, rows):
    """Writes a table of Markdown."""
    lines = [head, ["---"] * len(head), *rows]
    return "".join("| " + " | ".join(str(cell) for cell in line) + " |\n" for line in lines)


def p_text(value):
    """Writes a p-value."""
    return "< 0.001" if value < 0.001 else f"{value:.3f}"


def holm_of(p_values, planned):
    """Corrects p-values over all the comparisons that the protocol plans. One that is not
    there yet counts as one that shows nothing, so a table of a part of the runs is not
    easier than the whole one."""
    return holm([*p_values, *[1.0] * (planned - len(p_values))])[:len(p_values)]


class Level:
    """The records of a level, or a part of them."""

    def __init__(self, protocol, name, runs):
        self.protocol = protocol
        self.name = name
        self.plan = protocol["level"][name]
        self.runs = runs
        self.measure = protocol["coverage"]["measure"]
        self.rules = protocol["statistics"]

    def of(self, target, fuzzer):
        """Returns the runs of a fuzzer on a target, by repetition."""
        return sorted((run for run in self.runs
                       if run["target"] == target and run["fuzzer"] == fuzzer),
                      key=lambda run: run["repetition"])

    def ends(self, target, fuzzer, at=None):
        """Returns what each run reached at its end, or at a time."""
        return [self.reached(run, at) for run in self.of(target, fuzzer)]

    def reached(self, run, at=None):
        """Returns what a run had reached at a time. One that died keeps what it had."""
        points = run["coverage"]["points"]
        if at is not None:
            # A state is taken a moment after its time.
            slack = self.protocol["states"]["every"] / 10
            points = [point for point in points if point["seconds"] <= at + slack]
        return points[-1][self.measure]

    def seeds(self, target):
        """Returns what the seeds of a target reach, or None without a run."""
        return next((run["coverage"]["points"][0][self.measure] for run in self.runs
                     if run["target"] == target), None)

    def noisy(self):
        """Returns the groups that were disturbed, as pairs of a target and a repetition."""
        limits = self.protocol["noise"]
        return {(run["target"], run["repetition"]) for run in self.runs
                if is_noisy(run["looks"], limits)}

    def quiet(self):
        """Returns the level without the noisy groups, and without the targets that have
        too few others."""
        noisy = self.noisy()
        left = [run for run in self.runs if (run["target"], run["repetition"]) not in noisy]
        groups = {}
        for run in left:
            groups.setdefault(run["target"], set()).add(run["repetition"])
        enough = {name for name, found in groups.items()
                  if len(found) >= self.protocol["noise"]["least"]}
        return Level(self.protocol, self.name, [run for run in left if run["target"] in enough])

    def has(self, target):
        """Tells whether there is a run of a target."""
        return any(run["target"] == target for run in self.runs)

    def complete(self, target, fuzzers):
        """Tells whether every planned repetition of some fuzzers is there."""
        return all(len(self.of(target, fuzzer)) == self.plan["repetitions"]
                   for fuzzer in fuzzers)

    def died(self, target, fuzzer):
        """Returns how many runs of a fuzzer ended by themselves before the limit."""
        return sum(run["ended"] == "died" for run in self.of(target, fuzzer))

    def split(self):
        """Returns the groups whose runs were not all at the same time, as pairs of a target
        and a repetition."""
        found = {}
        for run in self.runs:
            found.setdefault((run["target"], run["repetition"]), set()).add(run["wave"])
        return {group for group, begun in found.items() if len(begun) > 1}

    def neighbours(self, other):
        """Returns the level with only our fuzzer and another one, and only the repetitions
        of a target where both ran at the same time."""
        waves = {(run["target"], run["repetition"], run["fuzzer"]): run["wave"]
                 for run in self.runs}
        names = (self.ours(), other)

        def together(run):
            """Whether the two runs of its group were in one wave."""
            begun = [waves.get((run["target"], run["repetition"], name)) for name in names]
            return begun[0] is not None and begun[0] == begun[1]

        return Level(self.protocol, self.name, [run for run in self.runs
                                                if run["fuzzer"] in names and together(run)])

    def ours(self):
        """Returns the fuzzer that the others are compared with: the first one."""
        return self.plan["fuzzers"][0]

    def comparisons(self, at=None, near=False):
        """Compares our fuzzer with each of the others on each target, with `near` only
        where both ran at the same time. Returns a list of target, other, A12 and corrected
        p."""
        found = []
        for target in self.plan["targets"]:
            for other in self.plan["fuzzers"][1:]:
                source = self.neighbours(other) if near else self
                a, b = source.ends(target, self.ours(), at), source.ends(target, other, at)
                if a and b:
                    found.append((target, other, superiority(a, b), mann_whitney(a, b)[1]))
        planned = len(self.plan["targets"]) * (len(self.plan["fuzzers"]) - 1)
        corrected = holm_of([one[3] for one in found], planned)
        return [(*one[:3], p_value) for one, p_value in zip(found, corrected)]

    def verdict(self, effect, p_value):
        """Says who is better, only if both the test and the effect do."""
        if p_value < self.rules["significant"]:
            if effect >= self.rules["effect"]:
                return "**better**"
            if effect <= 1 - self.rules["effect"]:
                return "**worse**"
        return "no difference shown"


def count_text(level, target, fuzzer):
    """Writes how many repetitions a cell has. Fewer than planned stand out."""
    have, planned = len(level.of(target, fuzzer)), level.plan["repetitions"]
    return f"{have} of {planned}" if have == planned else f"**{have} of {planned}**"


def counts_text(level, target, *fuzzers):
    """Writes how many repetitions each of some fuzzers has."""
    planned = level.plan["repetitions"]
    have = [len(level.of(target, fuzzer)) for fuzzer in fuzzers]
    text = " and ".join(str(one) for one in have) + f" of {planned}"
    return text if all(one == planned for one in have) else f"**{text}**"


def coverage_table(level):
    """The median at the end of each fuzzer, with its band and its range."""
    rows = []
    for target in level.plan["targets"]:
        seeds = level.seeds(target)
        if seeds is None:
            continue
        for fuzzer in level.plan["fuzzers"]:
            values = level.ends(target, fuzzer)
            if not values:
                continue
            low, high = median_band(values, level.rules["band"])
            median = statistics.median(values)
            rows.append((f"`{target}`", f"`{fuzzer}`", count_text(level, target, fuzzer),
                         number(median), f"{number(low)}–{number(high)}",
                         f"{number(min(values))}–{number(max(values))}", number(seeds),
                         number(median - seeds), level.died(target, fuzzer)))
    return table(("Target", "Fuzzer", "Repetitions", "Branches, median", "Band", "Range",
                  "Of the seeds", "Added, median", "Died"), rows)


def comparison_table(level, near=False):
    """Our fuzzer against each of the others."""
    rows = []
    for target, other, effect, p_value in level.comparisons(near=near):
        source = level.neighbours(other) if near else level
        rows.append((f"`{target}`", f"`{other}`",
                     counts_text(source, target, level.ours(), other), f"{effect:.2f}",
                     p_text(p_value), level.verdict(effect, p_value)))
    return table(("Target", f"`{level.ours()}` against", "Repetitions", "Â12", "p, corrected",
                  f"`{level.ours()}` is"), rows)


def quiet_text(level):
    """The same comparisons without the noisy groups."""
    noisy = level.noisy()
    groups = {(run["target"], run["repetition"]) for run in level.runs}
    text = f"{len(noisy)} of {len(groups)} groups are noisy"
    text += ": " + ", ".join(f"`{name}` {repetition}" for name, repetition in sorted(noisy)) \
        if noisy else ""
    text += ".\n"
    if not noisy:
        return text + "So there is no second table.\n"
    quiet = level.quiet()
    left_out = [name for name in level.plan["targets"]
                if level.has(name) and not quiet.has(name)]
    if left_out:
        text += ("Too few groups are left of " + ", ".join(f"`{name}`" for name in left_out)
                 + ".\n")
    if quiet.runs:
        body = bug_comparisons(quiet) if level.plan["kind"] == "bugs" else comparison_table(quiet)
        text += "\n" + body
    return text


def split_text(level):
    """The comparisons without the groups that were divided: between two waves, or because
    the harness was stopped when one of them had ended and another one had not."""
    split = level.split()
    groups = {(run["target"], run["repetition"]) for run in level.runs}
    text = f"{len(split)} of {len(groups)} groups were not whole in one wave.\n"
    if not split:
        return text
    body = bug_comparisons if level.plan["kind"] == "bugs" else comparison_table
    return text + "\nOnly the repetitions where both ran at the same time:\n\n" + \
        body(level, near=True)


def clock_text(level):
    """Names the runs whose two clocks do not agree."""
    most = level.protocol["machine"]["clocks"]
    names = []
    for run in level.runs:
        wall, steady = (last - first for first, last in run["clocks"].values())
        if abs(wall - steady) > most:
            names.append(f"`{run['target']}.{run['fuzzer']}.{run['repetition']:02}`")
    if not names:
        return ""
    return (f"\n**The two clocks of {len(names)} runs differ by more than {most} s:** "
            + ", ".join(names) + ". They count all the same, here and in the answer.\n")


def runs_table(level):
    """How the runs went."""
    rows = []
    for target in level.plan["targets"]:
        for fuzzer in level.plan["fuzzers"]:
            runs = level.of(target, fuzzer)
            if not runs:
                continue
            rates = [run["executions"] / run["seconds"] for run in runs
                     if run["executions"] and run["seconds"] >= 1]
            looks = [look for run in runs for look in run["looks"]]
            whole = sum(look["seconds"] for look in looks) or 1
            spent = sum(run["seconds"] for run in runs) or 1
            if level.plan["kind"] == "coverage":
                crashed = sum(run["crashes"]["files"] for run in runs)
            else:
                crashed = sum(run["crash_files"] + run["crashes_left"] for run in runs)
            full = sum(bool(run["saved_limit"]) for run in runs)

            def mean(name, looks=looks, whole=whole):
                """The mean of a share over all the time of these runs."""
                return f"{100 * sum(one[name] * one['seconds'] for one in looks) / whole:.1f} %"

            rows.append((f"`{target}`", f"`{fuzzer}`", count_text(level, target, fuzzer),
                         number(statistics.median(rates)) if rates else "",
                         sum(run["restarts"] for run in runs),
                         f"{100 * sum(run['restarting'] for run in runs) / spent:.1f} %",
                         sum(run["ended"] == "died" for run in runs),
                         sum(len(run["cuts"]) for run in runs), mean("others"),
                         mean("sibling"), crashed, full))
    return table(("Target", "Fuzzer", "Repetitions", "Executions per second, median", "Restarts",
                  "Time of the restarts", "Died", "Cut and done again", "Its CPU used by others",
                  "The other thread in use", "Saved crashes and hangs",
                  "Runs that reached their limit of them"), rows) + clock_text(level)


def ratios(level, reference):
    """Returns for each target the ratio of the medians of ours to a reference, its
    interval, and the ratio of what each added to the seeds."""
    found = {}
    rules = level.rules
    for target in level.plan["targets"]:
        a, b = level.ends(target, level.ours()), level.ends(target, reference)
        if not a or not b:
            continue
        seeds = level.seeds(target)
        added = statistics.median(b) - seeds
        found[target] = {
            "ratio": statistics.median(a) / statistics.median(b),
            "interval": ratio_interval(a, b, rules["interval"], rules["resamples"],
                                       rules["seed"]),
            "added": (statistics.median(a) - seeds) / added if added > 0 else None,
        }
    return found


def decide(whole, quiet, noise="", missing=False):
    """Puts the answers of the two tables together, by the rule of [noise]. Each one is
    True, False or None if the table cannot say. The first words are the weakest that is
    true: a goal is met, or not met, only if no run is missing and both tables say so."""
    word = "met" if whole else "not met"
    if missing or whole is None:
        return "not decided: runs are missing. The runs so far " + (
            "do not say it either" if whole is None else f"say that it is {word}")
    if quiet is None:
        return f"not confirmed. All the runs say that it is {word}, and {noise}"
    if quiet != whole:
        return f"not decided. All the runs say that it is {word}, and without the noisy " \
               f"groups it is {'met' if quiet else 'not met'}"
    return word


def noise_text(level):
    """Writes how many groups are noisy."""
    groups = {(run["target"], run["repetition"]) for run in level.runs}
    return f"{len(level.noisy())} of {len(groups)} groups were noisy, too many to do without them"


def at_least(answers, needed):
    """Tells whether enough of some answers are True, or None if those that are not known
    could change that."""
    if sum(one is True for one in answers) >= needed:
        return True
    if sum(one is not False for one in answers) < needed:
        return False
    return None


def coverage_claim(level):
    """The goal about coverage."""
    claim = level.protocol["claims"]["coverage"]
    quiet = level.quiet()
    main, apart = ratios(level, claim["reference"]), ratios(quiet, claim["reference"])
    others = [name for name in level.plan["fuzzers"][1:] if name != claim["reference"]]
    beside = {name: ratios(level, name) for name in others}
    rows = []
    for target, found in main.items():
        low, high = found["interval"]
        rows.append((
            f"`{target}`", counts_text(level, target, level.ours(), claim["reference"], *others),
            f"{found['ratio']:.3f}",
            f"{low:.3f}–{high:.3f}", "yes" if found["ratio"] >= claim["ratio"] else "no",
            "" if found["added"] is None else f"{found['added']:.3f}",
            f"{apart[target]['ratio']:.3f}" if target in apart else "",
            *(f"{beside[name][target]['ratio']:.3f}" if target in beside[name] else ""
              for name in others)))

    def answer(found):
        """Whether enough targets reach the ratio. One that is not measured is not known,
        and neither is one that a trial does not have."""
        known = [found[name]["ratio"] >= claim["ratio"] if name in found else None
                 for name in level.plan["targets"]]
        return at_least(known + [None] * (claim["targets"] - len(known)), claim["targets"])

    missing = len(level.plan["targets"]) < claim["targets"] or not all(
        level.complete(name, (claim["ours"], claim["reference"]))
        for name in level.plan["targets"])
    result = decide(answer(main), answer(apart), noise_text(level), missing)
    names = ", ".join(f"`{name}`" for name in (level.ours(), claim["reference"], *others))
    head = ("Target", f"Repetitions of {names}", f"Ratio to `{claim['reference']}`", "Interval",
            f"At least {claim['ratio']}", "Ratio of what was added to the seeds",
            "Ratio without the noisy groups", *(f"Ratio to `{name}`" for name in others))
    return table(head, rows) + f"\n**O2 is {result}.**\n"


def observations(level, target, fuzzer, cve):
    """Returns the time of a bug in each repetition. One that did not find it is censored at
    the limit, also if the fuzzer died before: it had the hour, and to die is no excuse."""
    return [(run["found"][cve], 1) if cve in run["found"]
            else (level.plan["seconds"], 0)
            for run in level.of(target, fuzzer)]


def bugs_of(level):
    """Returns the target and the CVE of each bug of the level."""
    return [(target, cve) for target in level.plan["targets"]
            for cve in level.protocol.bugs(target)]


def bug_table(level):
    """How often and when each fuzzer found each bug."""
    rows = []
    horizon = level.plan["seconds"]
    for target, cve in bugs_of(level):
        for fuzzer in level.plan["fuzzers"]:
            times = observations(level, target, fuzzer, cve)
            if not times:
                continue
            median = survival_median(times)
            found = sorted(time for time, seen in times if seen)
            rows.append((cve, f"`{target}`", f"`{fuzzer}`", count_text(level, target, fuzzer),
                         len(found), seconds(restricted_mean(times, horizon)),
                         "not reached" if median is None else seconds(median),
                         f"{seconds(found[0])} to {seconds(found[-1])}" if found else "",
                         level.died(target, fuzzer)))
    return table(("Bug", "Target", "Fuzzer", "Repetitions", "Found in",
                  f"Mean time, restricted to {number(horizon)} s", "Median time",
                  "First and last time", "Died"), rows) + clock_text(level)


def bug_comparisons(level, near=False):
    """Our fuzzer against each of the others, for each bug, with `near` only where both ran
    at the same time."""
    found = []
    horizon = level.plan["seconds"]
    for target, cve in bugs_of(level):
        for other in level.plan["fuzzers"][1:]:
            source = level.neighbours(other) if near else level
            a = observations(source, target, level.ours(), cve)
            b = observations(source, target, other, cve)
            if a and b:
                difference = restricted_mean(a, horizon) - restricted_mean(b, horizon)
                found.append((cve, other, counts_text(source, target, level.ours(), other),
                              difference, log_rank_exact(a, b)))
    rows = []
    planned = len(bugs_of(level)) * (len(level.plan["fuzzers"]) - 1)
    for one, p_value in zip(found, holm_of([one[4] for one in found], planned)):
        cve, other, size, difference, _ = one
        word = "no difference shown"
        if p_value < level.rules["significant"] and difference:
            word = "**faster**" if difference < 0 else "**slower**"
        sign = "+" if difference > 0 else "−" if difference < 0 else ""
        rows.append((cve, f"`{other}`", size,
                     f"{sign}{seconds(abs(difference))}", p_text(p_value), word))
    return table(("Bug", f"`{level.ours()}` against", "Repetitions",
                  "Difference of the restricted means", "p, corrected",
                  f"`{level.ours()}` is"), rows)


def bug_claim(level):
    """The goal about bugs."""
    claim = level.protocol["claims"]["bugs"]
    where = {cve: target for target, cve in bugs_of(level)}

    def share(source, cve, fuzzer):
        """How many of the repetitions found a bug, and how many there are."""
        times = observations(source, where[cve], fuzzer, cve)
        return sum(seen for _, seen in times), len(times)

    quiet = level.quiet()
    rows, whole, apart, there = [], [], [], 0
    for cve in claim["counted"]:
        if cve not in where:
            # A trial has only some of the targets.
            whole.append(None)
            apart.append(None)
            continue
        ours, size = share(level, cve, claim["ours"])
        theirs, their_size = share(level, cve, claim["reference"])
        enough = ours > claim["share"] * size if size else None
        whole.append(enough)
        there += level.complete(where[cve], (claim["ours"], claim["reference"]))
        few, left = share(quiet, cve, claim["ours"])
        apart.append(few > claim["share"] * left if left else None)
        rows.append((cve, f"`{where[cve]}`",
                     counts_text(level, where[cve], claim["ours"], claim["reference"]),
                     f"{ours} of {size}", f"{theirs} of {their_size}",
                     "" if enough is None else "yes" if enough else "no"))
    counted = len(claim["counted"])
    result = decide(at_least(whole, claim["needed"]), at_least(apart, claim["needed"]),
                    noise_text(level), there < counted)
    have = f"{there} of {counted}" if there == counted else f"**{there} of {counted}**"
    return table(("Bug", "Target",
                  f"Repetitions of `{claim['ours']}` and `{claim['reference']}`",
                  f"Found by `{claim['ours']}`", f"Found by `{claim['reference']}`",
                  "In more than half"), rows) + (
        f"\n{have} CVEs that count have every planned run of both.\n"
        f"\n**The first sentence of O3 is {result}.** It needs {claim['needed']} of "
        f"{counted}.\n")


def hours_table(level, early):
    """The comparison at the time of the main table and at the end."""
    rows = []
    for before, after in zip(level.comparisons(early), level.comparisons()):
        target, other = before[:2]
        medians = [number(statistics.median(level.ends(target, name, at)))
                   for at in (early, None) for name in (level.ours(), other)]
        rows.append((f"`{target}`", counts_text(level, target, level.ours(), other),
                     f"{medians[0]} and {medians[1]}", f"{before[2]:.2f}",
                     p_text(before[3]), f"{medians[2]} and {medians[3]}", f"{after[2]:.2f}",
                     p_text(after[3])))
    first, last = f"{early / 3600:g} h", f"{level.plan['seconds'] / 3600:g} h"
    return table(("Target", "Repetitions", f"Medians at {first}", f"Â12 at {first}", "p, corrected",
                  f"Medians at {last}", f"Â12 at {last}", "p, corrected"), rows)


def size_text(level, target, fuzzers):
    """Writes how many repetitions the lines of a panel have."""
    have = {len(level.of(target, name)) for name in fuzzers}
    text = str(min(have)) if len(have) == 1 else f"{min(have)} to {max(have)}"
    return f"{text} of {level.plan['repetitions']} repetitions"


def curves(level):
    """Returns the figure of the coverage over time."""
    every, limit = level.protocol["states"]["every"], level.plan["seconds"]
    times = [*range(0, limit, every), limit]
    panels = []
    for target in level.plan["targets"]:
        lines = {}
        for fuzzer in level.plan["fuzzers"]:
            runs = level.of(target, fuzzer)
            if runs:
                values = [[level.reached(run, at) for run in runs] for at in times]
                lines[fuzzer] = [(at, statistics.median(one),
                                  *median_band(one, level.rules["band"]))
                                 for at, one in zip(times, values)]
        if lines:
            text = f"{target}, {size_text(level, target, lines)}"
            panels.append((text, lines))
    return figures.coverage(panels, limit)


def survivals(level):
    """Returns the figure of the bugs over time."""
    panels = []
    for target, cve in bugs_of(level):
        lines = {}
        for fuzzer in level.plan["fuzzers"]:
            times = observations(level, target, fuzzer, cve)
            if times:
                lines[fuzzer] = survival(times)
        if lines:
            panels.append((f"{cve}, {size_text(level, target, lines)}", lines))
    return figures.bugs(panels, level.plan["seconds"])


def pieces(protocol, levels):
    """Returns the text of each place that the levels can fill, and the figures."""
    texts, drawn = {}, {}
    main_seconds = protocol["level"].get("main", {}).get("seconds")
    for name, level in levels.items():
        if level.plan["kind"] == "bugs":
            texts[f"{name}.found"] = bug_table(level)
            texts[f"{name}.comparisons"] = bug_comparisons(level)
            drawn[name] = survivals(level)
        else:
            texts[f"{name}.coverage"] = coverage_table(level)
            texts[f"{name}.comparisons"] = comparison_table(level)
            drawn[name] = curves(level)
            if main_seconds and level.plan["seconds"] > main_seconds:
                texts[f"{name}.hours"] = hours_table(level, main_seconds)
        texts[f"{name}.quiet"] = quiet_text(level)
        if name == level.protocol["claims"]["coverage"]["level"]:
            # The only level with groups that do not fit on six cores.
            texts[f"{name}.split"] = split_text(level)
        elif level.split():
            # Only a stop of the harness divides one.
            texts[f"{name}.comparisons"] += "\n" + split_text(level)
        texts[f"{name}.runs"] = runs_table(level)
    for key, function in (("coverage", coverage_claim), ("bugs", bug_claim)):
        level = protocol["claims"][key]["level"]
        if level in levels:
            texts[f"claim.{key}"] = function(levels[level])
    return texts, drawn


def fill(document, texts):
    """Replaces what is in the places of a document. A place whose level was not run says
    so."""
    names = [match.group(2) for match in PLACE.finditer(document)]
    missing = set(texts) - set(names)
    if missing:
        raise ValueError(f"the document has no place for {', '.join(sorted(missing))}")
    return PLACE.sub(lambda match: match.group(1) + texts.get(match.group(2), NOT_YET)
                     + match.group(3), document)


def makers(runs):
    """Returns what made some records, as sets of hashes: the scripts that ran them and the
    ones that measured them, and how each program was built."""
    found = {}
    for run in runs:
        found.setdefault("the scripts", set()).add(run["harness"])
        for name, digest in run["builds"].items():
            found.setdefault(f"the build {name} of {run['target']}", set()).add(digest)
        if "coverage" in run:
            found.setdefault("the scripts of the replay", set()).add(run["coverage"]["harness"])
            found.setdefault(f"the neutral build of {run['target']}", set()).add(
                run["coverage"]["build"])
    return found


def load(protocol, paths, mixed):
    """Reads files of results. Returns the levels, and for each one what its records do not
    have in common."""
    levels, differences = {}, {}
    for path in paths:
        data = json.loads(path.read_text())
        name = data["level"]
        if data["schema"] != SCHEMA or data["sha256"] != protocol.digest:
            sys.exit(f"eval: {path.name} is not of the protocol {protocol['name']}")
        if name in levels:
            sys.exit(f"eval: {path.name} is a second file of the level {name}")
        differences[name] = sorted(what for what, digests in makers(data["runs"]).items()
                                   if len(digests) > 1)
        if differences[name] and not mixed:
            sys.exit(f"eval: the records of {name} differ in {', '.join(differences[name])}; "
                     "--mixed puts them in one table, which says so")
        levels[name] = Level(protocol, name, data["runs"])
    return levels, differences


def mixed_text(differences):
    """Writes what the records of a table do not have in common."""
    return f"**These runs were not all made by the same:** {', '.join(differences)}.\n\n"


def write(protocol, paths, document, directory, mixed=False):
    """Writes the tables and the figures, into the document or to the output."""
    if document and protocol.trial:
        sys.exit("eval: a trial is no result, and does not go into a document")
    levels, differences = load(protocol, paths, mixed)
    texts, drawn = pieces(protocol, levels)
    of_claims = {f"claim.{key}": protocol["claims"][key]["level"] for key in ("coverage", "bugs")}
    for name in texts:
        found = differences[of_claims.get(name, name.partition(".")[0])]
        if found:
            texts[name] = mixed_text(found) + texts[name]
    if document:
        directory = document.parent / "img"
        for name in drawn:
            texts[f"{name}.figure"] = f"![{figures.TEXTS[levels[name].plan['kind']]}]" \
                                      f"(img/evaluation-{name}.svg)\n"
        document.write_text(fill(document.read_text(), texts))
    else:
        if protocol.trial:
            print("**This is a trial of the scripts, and no result.**\n")
        for name, text in texts.items():
            print(f"### {name}\n\n{text}")
    if directory:
        directory.mkdir(parents=True, exist_ok=True)
        for name, svg in drawn.items():
            (directory / f"evaluation-{name}.svg").write_text(svg)
