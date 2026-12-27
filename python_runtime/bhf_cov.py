# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""bhf Python coverage agent — the Python analog of java_runtime Coverage.java.

Joins bhf's file-backed edge map (path in BHF_COV_SHM, mmap MAP_SHARED,
BHF_COV_BITS = 1<<16) and records what the target runs in it. Pure stdlib — no
coverage.py, no Atheris, no native helper.

Where the interpreter has sys.monitoring (PEP 669, 3.12+), a byte of the map is a
line that ran or a way that a branch went. Python stops reporting a line once it ran
and a branch once it went both ways, so most code that has run before runs at its
own speed.

Else sys.settrace reports every line, and a byte is an edge from one line to the
next. The edge hash MUST match the C driver / Coverage.java:
    idx = (prev ^ block) & MASK ; map[idx]++ (saturating 0xff) ; prev = block >> 1
prev is reset to 0 at the start of each input so identical inputs hash to
identical edges (deterministic coverage).

Runs on Python 2.7 as well as Python 3 (#285), where a map byte is a
one-character `str` and settrace is the only backend.
"""
import mmap
import os
import sys

_PY2 = sys.version_info[0] < 3
# os.replace is Python 3.3+; on POSIX os.rename replaces the same way.
_replace = getattr(os, "replace", os.rename)

COV_BITS = 1 << 16
COV_MASK = COV_BITS - 1

_map = None
_prev = 0
_traced_prefix = None
_tool_id = 1

# Covered (file:line) set for negative fuzz-confirmation: a static finding whose
# line the fuzzer EXECUTED without a crash/finding is exercised-and-survived (weak
# evidence of a false positive), distinct from a line never reached. Captured only
# when BHF_COVERED_LINES names a sidecar; dumped periodically by the driver.
_covered = set()
_covered_dumped = 0


def note_line(filename, lineno):
    _covered.add("{0}:{1}".format(filename, lineno))


def dump_covered_lines():
    """Write the covered (file:line) set to BHF_COVERED_LINES when it grew.
    Cheap + best-effort: skipped if unset, no-op if nothing new since last dump.

    A process that runs one input (no BHF_FRAMED: the engine's re-run of a queue
    entry in a process of its own, a replay) adds its lines to the ones already
    listed. It used to replace the list, so that a campaign's list ended as the
    few lines of whichever re-run wrote last."""
    global _covered_dumped
    path = os.environ.get("BHF_COVERED_LINES")
    if not path or len(_covered) == _covered_dumped:
        return
    try:
        lines = set(_covered)
        if os.environ.get("BHF_FRAMED") is None and os.path.isfile(path):
            with open(path) as fh:
                lines.update(line for line in fh.read().split("\n") if line)
        tmp = path + ".tmp"
        with open(tmp, "w") as fh:
            fh.write("\n".join(sorted(lines)))
        _replace(tmp, path)
        _covered_dumped = len(_covered)
    except Exception:
        pass


def _open():
    global _map
    path = os.environ.get("BHF_COV_SHM")
    if not path:
        return None
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        if os.fstat(fd).st_size < COV_BITS:
            os.ftruncate(fd, COV_BITS)
        if hasattr(mmap, "MAP_SHARED"):
            m = mmap.mmap(fd, COV_BITS, mmap.MAP_SHARED, mmap.PROT_READ | mmap.PROT_WRITE)
        else:
            # Windows: a file mapping is shared with every process mapping the
            # same file, which is how the engine reads it.
            m = mmap.mmap(fd, COV_BITS, access=mmap.ACCESS_WRITE)
        os.close(fd)
        return m
    except Exception:
        return None


def enabled():
    return _map is not None


# A byte that this process has set since the monitoring events were started, and
# what starts them again.
_set_byte = None
_start_events = None


def begin_input():
    """An input is about to run. When the engine has cleared the map, to see what
    this input hits, all that ran before is to be reported again."""
    global _prev, _set_byte
    _prev = 0
    if _set_byte is not None and not _map[_set_byte]:
        _set_byte = None
        _start_events()


# Whether what runs is left out of the map.
_paused = False


def pause():
    """Leave out of the map what runs until the function returned is called."""
    global _paused
    tracer = sys.gettrace()
    sys.settrace(None)
    _paused = True

    def resume():
        global _paused
        _paused = False
        sys.settrace(tracer)

    return resume


def traced_files():
    """The files of the target that have run."""
    return list(_file_blocks)


def _record(block):
    global _prev
    m = _map
    if m is None:
        return
    idx = (_prev ^ block) & COV_MASK
    v = m[idx]
    if v != 0xFF:
        m[idx] = v + 1
    _prev = (block >> 1) & COV_MASK


if _PY2:

    def _record(block):  # noqa: F811 - a Python 2 map byte is a 1-char str
        global _prev
        m = _map
        if m is None:
            return
        idx = (_prev ^ block) & COV_MASK
        v = ord(m[idx])
        if v != 0xFF:
            m[idx] = chr(v + 1)
        _prev = (block >> 1) & COV_MASK


# The FNV-1a state after each file name's bytes, so a name is hashed once
# rather than on every line event.
_file_hash = {}


def _name_hash(filename):
    h = _file_hash.get(filename)
    if h is None:
        name = filename if isinstance(filename, bytes) else filename.encode("utf-8", "replace")
        h = 0xCBF29CE484222325
        for byte in bytearray(name):
            h = ((h ^ byte) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
        _file_hash[filename] = h
    return h


def _block_id(filename, lineno):
    # Stable per (file,line). hash() is salted per-process for str, so use a
    # deterministic FNV-1a over the bytes instead — coverage must be reproducible.
    h = _name_hash(filename)
    h = ((h ^ (lineno & 0xFF)) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    h = ((h ^ ((lineno >> 8) & 0xFF)) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h & COV_MASK


# The block id of each line that has run, by file name: a line is hashed, and
# noted as covered, the first time it runs, not on every line event. A loop
# over the input's bytes is a line event or more for each byte, and hashing and
# formatting the line each time was most of what an execution cost. Only a
# traced file is kept: code compiled from a string can be given any file name,
# and so any number of them.
_file_blocks = {}


# Where bhf's own files are, the harness it writes among them. They are no part of
# the target, but can be in its directory: `bhf auto` puts the work directory where
# it is started.
_OWN_FILES = os.path.join(os.path.dirname(os.path.abspath(note_line.__code__.co_filename)), "")


def _file_lines(filename, prefix):
    """The line -> block table of `filename`, made at its first line event;
    None for a file that is not traced."""
    if prefix is not None and not filename.startswith(prefix):
        return None
    if filename.startswith(_OWN_FILES):
        return None
    lines = _file_blocks[filename] = {}
    return lines


def _first_run(lines, filename, lineno):
    """A traced line's block id, the first time the line runs."""
    block = _block_id(filename, lineno)
    lines[lineno] = block
    note_line(filename, lineno)
    return block


# ---- sys.monitoring backend (3.12+) ----


def _way_block(code, offset, destination):
    """The byte of a branch, at `offset` in `code`, that goes to `destination`."""
    place = (code.co_firstlineno << 40) ^ (offset << 20) ^ destination
    h = (_name_hash(code.co_filename) ^ place) * 0x9E3779B97F4A7C15
    return (h & 0xFFFFFFFFFFFFFFFF) >> 48


# How many branches may have gone one way only before they are forgotten, and
# reported anew: a target can compile the same code again for each input.
_MOST_BRANCHES = 1 << 16


def _install_monitoring(prefix):
    global _start_events
    mon = sys.monitoring
    mon.use_tool_id(_tool_id, "bhf")
    E = mon.events
    disable = mon.DISABLE
    m = _map
    blocks = _file_blocks
    # The way that each branch went first, and the code objects these are of: an
    # id is good for as long as the object is there.
    first_way = {}
    codes = {}

    def on_line(code, line_number):
        global _set_byte
        fn = code.co_filename
        lines = blocks.get(fn)
        if lines is None:
            lines = _file_lines(fn, prefix)
            if lines is None:
                return disable
        if _paused:
            return None
        block = lines.get(line_number)
        if block is None:
            block = _first_run(lines, fn, line_number)
        m[block] = 1
        _set_byte = block
        return disable

    def on_branch(code, offset, destination):
        # Python stops reporting both ways of a branch or none.
        branch = (id(code), offset)
        first = first_way.get(branch)
        if first == destination:
            return None
        fn = code.co_filename
        if blocks.get(fn) is None and _file_lines(fn, prefix) is None:
            return disable
        if _paused:
            return None
        m[_way_block(code, offset, destination)] = 1
        if first is not None:
            return disable
        if len(first_way) >= _MOST_BRANCHES:
            first_way.clear()
            codes.clear()
        first_way[branch] = destination
        codes[id(code)] = code
        return None

    def start_events():
        first_way.clear()
        codes.clear()
        mon.restart_events()

    _start_events = start_events
    mon.register_callback(_tool_id, E.LINE, on_line)
    mon.register_callback(_tool_id, E.BRANCH, on_branch)
    mon.set_events(_tool_id, E.LINE | E.BRANCH)


# ---- settrace backend (fallback) ----

def _install_settrace(prefix):
    blocks = _file_blocks

    def tracer(frame, event, arg):
        if event == "line":
            fn = frame.f_code.co_filename
            lines = blocks.get(fn)
            if lines is None:
                lines = _file_lines(fn, prefix)
            if lines is not None:
                lineno = frame.f_lineno
                block = lines.get(lineno)
                if block is None:
                    block = _first_run(lines, fn, lineno)
                _record(block)
        elif event == "call":
            fn = frame.f_code.co_filename
            if blocks.get(fn) is None and _file_lines(fn, prefix) is None:
                # A frame of a file that is not traced has no line to report.
                return None
        return tracer
    sys.settrace(tracer)
    # settrace only applies to frames entered after the call; threads need
    # settrace too, but the harness is single-threaded per input.


def install(traced_prefix=None):
    """Arm coverage. traced_prefix limits instrumentation to files under that path
    (the target/harness source root) so stdlib/driver noise is excluded."""
    global _map, _traced_prefix
    _map = _open()
    _traced_prefix = traced_prefix
    if _map is None:
        return False
    if hasattr(sys, "monitoring"):
        try:
            _install_monitoring(traced_prefix)
            return True
        except Exception:
            pass
    _install_settrace(traced_prefix)
    return True
