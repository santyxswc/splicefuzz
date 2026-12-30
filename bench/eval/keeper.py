#!/usr/bin/env python3
# @file keeper.py
# @brief Keeps what a fuzzer saves: each input of its corpus, also the ones that it
#        removes later, and the inputs that crash or hang.
# @details It works from the cores of the harness, and the fuzzer is not told. Each new
#          file gets a second name, a hard link, so its content stays when the fuzzer
#          removes it or puts another one in its place. Of the fuzzers of the protocol,
#          AFL++ removes a file and writes it again when it trims it. splicefuzz and
#          libFuzzer in its fork mode remove nothing from it. libFuzzer has what a job
#          found in a directory of that job until it ends, so that is looked at too when
#          a state is taken. None writes other content into a file that it had closed,
#          which a link would follow.
# @author Santiago Caicedo
# @date 2026-12-30
# @since 0.9.0
# @copyright Apache-2.0

"""Keeps what a fuzzer saves."""

import ctypes
import io
import os
import struct
import shutil
import tarfile
import threading
import time

import targets

# A file can be seen while it is being written. What was seen last is read after so many
# seconds, when it is whole.
SETTLE = 1.0


LIBC = ctypes.CDLL(None, use_errno=True)


def born(path):
    """Returns when a file was made, by statx(2). libFuzzer writes an input that crashes
    again into the file that it has, which changes every other time of it."""
    answer = ctypes.create_string_buffer(256)
    here, follow_no_link, wanted = -100, 0x100, 0x800
    if LIBC.statx(here, os.fsencode(path), follow_no_link, wanted, answer) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number), str(path))
    if not struct.unpack_from("I", answer, 0)[0] & wanted:
        raise RuntimeError(f"the file system of {path} does not say when a file was made")
    seconds, nanoseconds = struct.unpack_from("qI", answer, 80)
    return seconds + nanoseconds / 1e9


class Full(RuntimeError):
    """The place where the fuzzers write has no room left."""


def check_room(place, spare):
    """Ends the runs if the fuzzers have less room than so many MiB. A fuzzer that cannot
    save what it finds would look like a bad one."""
    room = shutil.disk_usage(place).free >> 20
    if room < spare:
        raise Full(f"the place where the fuzzers write had only {room} MiB left")


def pack(path, contents):
    """Writes contents into an archive, each one named by its hash."""
    with tarfile.open(path, "w:xz", preset=1) as archive:
        for digest in sorted(contents):
            entry = tarfile.TarInfo(digest)
            entry.size = len(contents[digest])
            archive.addfile(entry, io.BytesIO(contents[digest]))


class Corpus:
    """The directory where a fuzzer saves its inputs, looked at often."""

    def __init__(self, directory, links, known=(), unfinished=None):
        self.directory = directory
        # A directory and a pattern below it, of what is not in the corpus yet.
        self.unfinished = unfinished
        self.links = links
        self.known = set(known)
        # The file that each name was at the last look.
        self.names = {}
        # The second name of each file. While there is one, its number is not used again.
        self.kept = {}
        self.inside = set()
        self.fresh = []
        self.count = 0
        self.removed = 0
        self.looks = 0
        self.seconds = 0.0
        self.longest = 0.0

    def look(self, everything=False):
        """Gives a second name to each file that is new, or is another one than before.
        With `everything` also to what the fuzzer has not put into its corpus yet."""
        begin = time.monotonic()
        if everything and self.unfinished:
            place, pattern = self.unfinished
            for path in place.glob(pattern):
                self._link(path)
        names = {}
        try:
            entries = os.scandir(self.directory)
        except FileNotFoundError:
            entries = []
        for entry in entries:
            # A name with a dot is a file that is being written, or a directory of AFL++
            # with its own notes.
            if entry.name.startswith(".") or not entry.is_file(follow_symlinks=False):
                continue
            number = entry.inode()
            if self.names.get(entry.name) != number:
                number = self._link(entry.path)
            if number is not None:
                names[entry.name] = number
                self.inside.add(number)
        self.names = names
        self._release(set(names.values()))
        took = time.monotonic() - begin
        self.looks += 1
        self.seconds += took
        self.longest = max(self.longest, took)

    def _link(self, path):
        """Gives a file its second name. Returns its number, or None if it is gone."""
        link = self.links / str(self.count)
        try:
            os.link(path, link, follow_symlinks=False)
        except FileNotFoundError:
            return None
        self.count += 1
        number = link.stat().st_ino
        if number in self.kept:
            # The same file under another name.
            link.unlink()
        else:
            self.kept[number] = link
            self.fresh.append(number)
        return number

    def _release(self, present):
        """Lets go of the files that the fuzzer removed, if they were read already."""
        for number in set(self.kept) - present - set(self.fresh):
            self.kept.pop(number).unlink()
            if number in self.inside:
                self.inside.remove(number)
                self.removed += 1

    def new(self):
        """Returns the contents that were seen since the last time and are not known, by
        their hash."""
        found = {}
        for number in self.fresh:
            data = self.kept[number].read_bytes()
            digest = targets.sha256(data)
            if digest not in self.known:
                self.known.add(digest)
                found[digest] = data
        self.fresh = []
        return found


class Keeper(threading.Thread):
    """Looks at the corpus of a run and takes its states. It is a thread of its own, so
    that an archive does not keep the harness from the fuzzer."""

    def __init__(self, protocol, corpus, directory, place, begin):
        super().__init__()
        self.every = protocol["states"]["every"]
        self.pause = protocol["states"]["look"]
        self.spare = protocol["machine"]["spare"]
        self.corpus = corpus
        self.directory = directory
        self.place = place
        self.begin = begin
        self.states = []
        self.failure = None
        self.told = threading.Event()
        self.seen = threading.Event()

    def run(self):
        """Works until it is told to end."""
        try:
            following = self.every
            while True:
                wait = min(self.pause, self.begin + following - time.monotonic())
                last = self.told.wait(max(0.0, wait))
                check_room(self.place, self.spare)
                seconds = time.monotonic() - self.begin
                if self.corpus:
                    self.corpus.look(last or seconds >= following)
                if last:
                    self.seen.set()
                if self.corpus and (last or seconds >= following):
                    self._take(seconds)
                if last:
                    return
                if seconds >= following:
                    following += self.every
        except BaseException as error:  # pylint: disable=broad-except
            self.failure = error
        finally:
            self.seen.set()

    def _take(self, seconds):
        """Takes a state: what was seen until now and is not in the ones before."""
        time.sleep(SETTLE)
        new = self.corpus.new()
        self.states.append({"seconds": round(seconds, 1), "new": len(new),
                            "files": len(self.corpus.names)})
        if new:
            pack(self.directory / f"state-{len(self.states):03}.tar.xz", new)

    def last_look(self):
        """Has it look once more, and waits for that look and not for the archive."""
        self.told.set()
        self.seen.wait()

    def finish(self):
        """Waits for the last state."""
        self.told.set()
        self.join()

    def check(self):
        """Fails if the thread did."""
        if self.failure:
            raise self.failure

    def record(self):
        """Returns what a record says about the corpus."""
        corpus = self.corpus
        return {"states": self.states, "removed": corpus.removed,
                "corpus_looks": {"times": corpus.looks, "seconds": round(corpus.seconds, 3),
                                 "longest": round(corpus.longest, 4)}}


def crash_files(directories):
    """Returns the inputs that crashed or hung, the first one that was saved first."""
    found = []
    for directory in directories:
        if directory.is_dir():
            # README is of AFL++. A slow unit of libFuzzer is an input that ended.
            found += [path for path in directory.iterdir() if path.is_file()
                      and not path.name.startswith((".", "README", "slow-unit-"))]
    return sorted(found, key=lambda path: (born(path), path.name))


def keep_crashes(paths, archive, limit):
    """Keeps the inputs that crashed or hung, each content once and the first ones first,
    up to so many bytes. Returns how many files there were, how many contents were kept
    and their bytes."""
    contents, size = {}, 0
    for path in paths:
        data = path.read_bytes()
        digest = targets.sha256(data)
        if digest not in contents and size + len(data) <= limit:
            contents[digest] = data
            size += len(data)
    if contents:
        pack(archive, contents)
    return {"files": len(paths), "kept": len(contents), "bytes": size}
