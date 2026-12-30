#!/usr/bin/env python3
# @file meter.py
# @brief Says what else the machine was doing while a fuzzer ran: the pressure, and
#        who used its core.
# @details test_eval.py checks the arithmetic on texts of the kernel.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Says what else the machine was doing while a fuzzer ran."""

import os
import time
from pathlib import Path

PROC = Path("/proc")
CPU_STAT = Path("/sys/fs/cgroup/cpu.stat")
TICKS = os.sysconf("SC_CLK_TCK")


def pressure(proc=PROC):
    """Returns the microseconds that something waited for CPU, memory and IO since the
    machine started: `some` if one task waited, `full` if all did."""
    found = {}
    for resource in ("cpu", "memory", "io"):
        for line in (proc / "pressure" / resource).read_text().splitlines():
            kind, *fields = line.split()
            values = dict(field.split("=") for field in fields)
            found[f"{resource}_{kind}"] = int(values["total"])
    return found


def throttled(text):
    """Reads cpu.stat of the container. Returns the microseconds that the kernel stopped its
    threads because all of them together had used what they may."""
    values = dict(line.split() for line in text.splitlines())
    return int(values.get("throttled_usec", 0))


def busy(text):
    """Reads /proc/stat. Returns the seconds that each CPU did something."""
    found = {}
    for line in text.splitlines():
        name, *fields = line.split()
        if name.startswith("cpu") and name != "cpu":
            user, nice, system, _idle, _iowait, irq, softirq, steal = map(int, fields[:8])
            # The time of guests is in user already.
            found[int(name[3:])] = (user + nice + system + irq + softirq + steal) / TICKS
    return found


def read_process(text):
    """Reads /proc/PID/stat. Returns the parent, and the seconds that the process and the
    children that it waited for used."""
    # The name is between parentheses and can have anything in it.
    fields = text.rpartition(")")[2].split()
    return int(fields[1]), sum(map(int, fields[11:15])) / TICKS


def used_by(root, processes):
    """Returns the seconds that a process and everything below it used. `processes` has the
    parent and the seconds of each one that is alive."""
    total = 0.0
    for number, (_, seconds) in processes.items():
        above = number
        while above != root and above in processes:
            above = processes[above][0]
        if above == root:
            total += seconds
    return total


def alive(proc=PROC):
    """Returns the parent and the seconds of every process."""
    found = {}
    for entry in os.scandir(proc):
        if entry.name.isdigit():
            try:
                found[int(entry.name)] = read_process(
                    (Path(entry.path) / "stat").read_text(errors="replace"))
            except (OSError, IndexError, ValueError):
                pass
    return found


class Meter:
    """Measures from one look to the next, for one run."""

    def __init__(self, core, sibling):
        self.core = core
        self.sibling = sibling
        # What the processes of the run that have ended used.
        self.ended = 0.0
        self.before = self._read(None)

    def _read(self, process):
        """Reads everything at this moment."""
        used = used_by(process, alive()) if process else 0.0
        return {"time": time.monotonic(), "busy": busy((PROC / "stat").read_text()),
                "own": self.ended + used, "pressure": pressure(),
                "throttled": throttled(CPU_STAT.read_text()) if CPU_STAT.exists() else 0}

    def look(self, process):
        """Returns what happened since the last look, as shares of that time."""
        now, before = self._read(process), self.before
        self.before = now
        return shares(before, now, self.core, self.sibling)


def shares(before, now, core, sibling):
    """Returns the pressure and the use of a core between two readings."""
    seconds = max(now["time"] - before["time"], 1e-6)
    own = (now["own"] - before["own"]) / seconds
    whole = (now["busy"][core] - before["busy"][core]) / seconds
    found = {
        "seconds": round(seconds, 1),
        "own": round(own, 3),
        "others": round(max(0.0, whole - own), 3),
        "sibling": round((now["busy"][sibling] - before["busy"][sibling]) / seconds, 3),
        # Of all the threads of the container together, so it can be more than 1.
        "throttled": round((now["throttled"] - before["throttled"]) / 1e6 / seconds, 4),
    }
    for name, value in now["pressure"].items():
        found[name] = round((value - before["pressure"][name]) / 1e6 / seconds, 4)
    return found


def disturbed(look, limits):
    """Tells whether other programs took more of the core, or of the memory, than the
    protocol allows, or the container had too little CPU. A time that is too short to be
    measured is not disturbed."""
    if look["seconds"] < limits["shortest"]:
        return False
    return (look["others"] > limits["others"] or look["sibling"] > limits["sibling"]
            or look["memory_full"] > limits["memory_full"]
            or look["throttled"] > limits["throttled"])


def is_noisy(looks, limits):
    """Tells whether a run was disturbed for more of its time than the protocol allows."""
    whole = sum(look["seconds"] for look in looks)
    return sum(look["seconds"] for look in looks if disturbed(look, limits)) > (
        limits["part"] * whole)
