#!/usr/bin/env python3
# @file machine.py
# @brief Describes the machine and the tools of a measurement.
# @author Santiago Caicedo
# @date 2026-12-27
# @since 0.4.0
# @copyright Apache-2.0

"""Describes the machine and the tools of a measurement."""

import datetime
import os
import re
import subprocess
from pathlib import Path


def first_match(pattern, text):
    """Returns the first group of a pattern in a text, or None."""
    match = re.search(pattern, text, re.MULTILINE)
    return match.group(1).strip() if match else None


def output(*command):
    """Runs a command and returns what it printed on both outputs."""
    done = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, check=False)
    return done.stdout.decode(errors="replace")


def load():
    """Returns the load averages of 1, 5 and 15 minutes. They are the host's."""
    return [round(value, 2) for value in os.getloadavg()]


def governor(cpu):
    """Returns the frequency governor of a CPU, or None."""
    policy = Path(f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor")
    return policy.read_text().strip() if policy.exists() else None


def moment(cpu):
    """Returns what can change between two runs on the same machine."""
    return {"kernel": os.uname().release, "governor": governor(cpu), "load_average": load()}


def describe(cpus):
    """Returns what a result has to say about where it was measured."""
    siblings = Path(f"/sys/devices/system/cpu/cpu{cpus[0]}/topology/thread_siblings_list")
    return {
        "date": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "processor": first_match(r"^model name\s*:\s*(.*)$", Path("/proc/cpuinfo").read_text()),
        "logical_cpus": os.cpu_count(),
        "cpus_used": cpus,
        "threads_of_the_same_core": siblings.read_text().strip() if siblings.exists() else None,
        "governor": governor(cpus[0]),
        "kernel": os.uname().release,
        "load_average": load(),
        "clang": first_match(r"version (\S+)", output("clang", "--version")),
        "aflpp": first_match(r"afl-fuzz\+\+([0-9.a-z]+)", output("afl-fuzz", "-h")),
    }
