# SPDX-License-Identifier: Apache-2.0
# -*- coding: utf-8 -*-
"""What a Python target compares, for the engine to put into its inputs.

The engine arms the comparison ring (path in BHF_CMP_SHM, layout in
c_runtime/bhf_driver.c) for one run of each entry of its queue. The interpreter
has no event for a comparison, so the input then runs a second time, with the
code of the target's functions replaced by a copy compiled from a rewritten
syntax tree: each operand passes through a function here that returns it as it
is. The operator, the order of evaluation and the lines stay those of the source.
After the run the functions have their own code again, so that all other runs
cost nothing.

Atheris rewrites the bytecode for this instead, which differs from one release of
Python to the next. Needs Python 3.8.
"""
import ast
import builtins
import gc
import itertools
import mmap
import os
import struct
import sys
import time
import types
import warnings
import weakref

import bhf_cov

RING_BYTES = 1 << 18
_HEADER = 8
_RECORDS = 0x80000000
_IS_INT, _CONSTANT_A, _CONSTANT_B = 1, 2, 4
_LONGEST = 32
_HEAD = slice(0, _LONGEST)
# A loop's comparisons would take the room of all that follow it, and the time.
_PAIRS_PER_SITE = 16
_LOOKS_PER_SITE = 256
_MOST_LOOKS = 20000
# How far into a dict or a list something is compared with what is in there, and
# how far into a text it is looked for.
_MOST_ELEMENTS = 1024
_SEARCHED = 4096
# The seconds that one input may spend on rewriting files (the others wait for
# the next one that is recorded), and the most bytes of source of one file.
_REWRITING = 0.1
_LONGEST_SOURCE = 1 << 18

_ring = None


def open_ring():
    """Map the engine's ring, whose file may not be there yet. False where the
    engine has none."""
    global _ring
    path = os.environ.get("BHF_CMP_SHM")
    if not path:
        return False
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if os.fstat(fd).st_size < RING_BYTES:
                os.ftruncate(fd, RING_BYTES)
            _ring = mmap.mmap(fd, RING_BYTES)
        finally:
            os.close(fd)
    except (OSError, ValueError):
        return False
    return True


def armed():
    return _ring[0] != 0


# ---- The ring ----


class _Records(object):
    """The records of one run, each pair of operands once."""

    def __init__(self):
        self.used = 0
        self.left = _MOST_LOOKS
        self.looks = {}
        self.seen = set()
        self.pairs = {}

    def put(self, site, flags, a, b):
        a, b = a[_HEAD], b[_HEAD]
        pairs = self.pairs.get(site, 0)
        if a == b or pairs == _PAIRS_PER_SITE or (site, a, b) in self.seen:
            return
        self.seen.add((site, a, b))
        self.pairs[site] = pairs + 1
        # A string's comparison is not known by its place in the program.
        place = site if flags & _IS_INT else 0
        record = struct.pack("=IBBBB", place, flags, len(a), len(b), 0) + a + b
        record += b"\0" * (-len(record) % 4)
        start = _HEADER + self.used
        if start + len(record) > RING_BYTES:
            self.left = 0
            return
        _ring[start : start + len(record)] = record
        self.used += len(record)

    def close(self):
        _ring[4:_HEADER] = struct.pack("=I", _RECORDS | self.used)


_records = None
# Which of the recorded inputs this is.
_turn = 0


# Everything below asks the type of an operand, and calls the methods of the
# built-in one: those of a subclass are code of the target.


def _is(value, *kinds):
    return issubclass(type(value), kinds)


def _head(value):
    """The first bytes of a buffer; None for what is none."""
    for kind in (bytes, bytearray, memoryview):
        if _is(value, kind):
            return bytes(kind.__getitem__(value, _HEAD))
    return None


def _numbers(site, flags, a, b):
    if (a == 0 or b == 0) and abs(a) + abs(b) <= 0xFF:
        # A zero is found all over an input, and a small edit makes the rest.
        return
    if 0 <= a < 10 or 0 <= b < 10:
        # The engine looks for larger ones written in digits by itself.
        _records.put(site, flags, b"%d" % a, b"%d" % b)
    for width in (1, 2, 4, 8):
        bits = 8 * width
        if min(a, b) >= -(1 << (bits - 1)) and max(a, b) < 1 << bits:
            mask = (1 << bits) - 1
            _records.put(
                site,
                flags | _IS_INT,
                (a & mask).to_bytes(width, "little"),
                (b & mask).to_bytes(width, "little"),
            )
            return


def _texts(site, flags, a, b):
    a, b = str.__getitem__(a, _HEAD), str.__getitem__(b, _HEAD)
    _records.put(
        site, flags, a.encode("utf-8", "surrogatepass"), b.encode("utf-8", "surrogatepass")
    )
    if not (a.isascii() and b.isascii()):
        # A parser of bytes that decodes them as Latin-1 compares these.
        _records.put(site, flags, a.encode("latin-1"), b.encode("latin-1"))


def _compared(site, flags, a, b):
    """`a` was compared with `b`: what of it can stand in an input."""
    if _is(a, str) and _is(b, str):
        _texts(site, flags, a, b)
    elif _is(a, int) and _is(b, int):
        if type(a) is not bool and type(b) is not bool:
            _numbers(site, flags, int.__int__(a), int.__int__(b))
    else:
        a, b = _head(a), _head(b)
        if a is not None and b is not None:
            _records.put(site, flags, a, b)


def _compared_with_each(site, flags, one, others):
    """`one` was looked for in `others`. Each input that is recorded tells of
    the next elements, as many as there is room for."""
    for kind in (dict, set, frozenset, list, tuple):
        if _is(others, kind):
            break
    else:
        return
    size = min(kind.__len__(others), _MOST_ELEMENTS)
    if size == 0:
        return
    start = _turn * _PAIRS_PER_SITE % size
    twice = itertools.chain(kind.__iter__(others), kind.__iter__(others))
    for other in itertools.islice(twice, start, start + min(size, _PAIRS_PER_SITE)):
        _compared(site, flags, one, other)


def _searched(site, flags, needle, container):
    """`needle in container`."""
    if not _is(container, str, bytes, bytearray):
        _compared_with_each(site, flags, needle, container)
    elif _is(needle, str, bytes, bytearray) and needle not in _start_of(container, _SEARCHED):
        # It can be in any place: at the end, after all there is, or at the start.
        _compared(site, flags, needle, _start_of(container, 0))
        _compared(site, flags, needle, _start_of(container, len(needle)))


def _start_of(value, size):
    for kind in (str, bytes, bytearray):
        if _is(value, kind):
            return kind.__getitem__(value, slice(0, size))


def _end_of(value, size):
    for kind in (str, bytes, bytearray):
        if _is(value, kind):
            return kind.__getitem__(value, slice(max(kind.__len__(value) - size, 0), None))


def _called(site, flags, bound, args):
    """A method that compares: `bound(*args)`."""
    if type(bound) is not types.BuiltinMethodType:
        return
    of, wanted = bound.__self__, args[0]
    if bound.__name__ not in ("startswith", "endswith"):
        _searched(site, flags, wanted, of)
        return
    piece = _end_of if bound.__name__ == "endswith" else _start_of
    for part in wanted[:_PAIRS_PER_SITE] if type(wanted) is tuple else (wanted,):
        if _is(part, str, bytes, bytearray):
            _compared(site, flags, part, piece(of, len(part)))


def _matched(site, subject, wanted, names):
    """The values of a `match` statement's patterns: (where in the subject,
    value, or the name that has it in the module)."""
    for where, value, name in wanted:
        part = _part_of(site, subject, where)
        if name is not None:
            value = _value_of(names, name)
        _compared(site, _CONSTANT_B, part, value)


def _part_of(site, subject, where):
    for step in where:
        if type(subject) is dict:
            if step not in subject:
                _compared_with_each(site, _CONSTANT_A, step, subject)
                return None
        elif type(subject) not in (list, tuple) or type(step) is not int or len(subject) <= step:
            return None
        subject = subject[step]
    return subject


def _value_of(names, dotted):
    """The value of `Kind.HELLO`, where no code of the target has to run for it."""
    first, _, rest = dotted.partition(".")
    value = names.get(first)
    for name in rest.split("."):
        if not _is(value, type, types.ModuleType):
            return None
        value = getattr(value, name, None)
    return value


# ---- What the rewritten code calls ----

# The left operand of each comparison, by its site, until the right one is known.
_lefts = {}
_flags = []


def _note(record, site, *what):
    global _records
    if _records is None:
        return
    looks = _records.looks.get(site, 0)
    if looks == _LOOKS_PER_SITE:
        return
    if _records.left == 0:
        # What follows runs without a look at its operands.
        _records = None
        return
    _records.looks[site] = looks + 1
    _records.left -= 1
    try:
        record(site, *what)
    except Exception:
        # An operand that does not do what its type says.
        pass


def _bhf_left_(site, value):
    if _records is not None:
        _lefts[site] = value
    return value


def _bhf_right_(site, value):
    if site in _lefts:
        _note(_compared, site, _flags[site], _lefts.pop(site), value)
    return value


def _bhf_in_(site, value):
    if site in _lefts:
        _note(_searched, site, _flags[site], _lefts.pop(site), value)
    return value


def _bhf_key_(site, value):
    if site in _lefts:
        container = _lefts.pop(site)
        if _is(container, dict):
            _note(_compared_with_each, site, _flags[site], value, container)
    return value


def _bhf_call_(site, bound, /, *args, **named):
    if args:
        _note(_called, site, _flags[site], bound, args)
    return bound(*args, **named)


def _bhf_match_(site, subject, wanted):
    if _records is not None:
        _note(_matched, site, subject, wanted, sys._getframe(1).f_globals)
    return subject


# ---- The rewritten syntax tree ----

_EQUALITY = (ast.Eq, ast.NotEq, ast.Lt, ast.LtE, ast.Gt, ast.GtE)
_MEMBERSHIP = (ast.In, ast.NotIn)
_METHODS = frozenset(
    "startswith endswith find rfind index rindex count split rsplit partition rpartition"
    " get pop".split()
)


def _constant(node):
    if isinstance(node, ast.UnaryOp):
        node = node.operand
    if isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return all(_constant(one) for one in node.elts)
    return isinstance(node, ast.Constant)


class _Rewritten(ast.NodeTransformer):
    def site(self, a, b):
        _flags.append(
            (_CONSTANT_A if _constant(a) else 0) | (_CONSTANT_B if _constant(b) else 0)
        )
        # 0 is the place of what has none.
        return len(_flags) - 1

    @staticmethod
    def call(name, *args, **named):
        return ast.Call(
            func=ast.Name(id=name, ctx=ast.Load()),
            args=[ast.Constant(value=a, kind=None) if type(a) is int else a for a in args],
            keywords=named.get("keywords", []),
        )

    def visit_Compare(self, node):
        self.generic_visit(node)
        operands = [node.left] + node.comparators
        originals = list(operands)
        for n, op in enumerate(node.ops):
            a, b = originals[n], originals[n + 1]
            if not isinstance(op, _EQUALITY + _MEMBERSHIP) or _constant(a) and _constant(b):
                continue
            site = self.site(a, b)
            right = "_bhf_in_" if isinstance(op, _MEMBERSHIP) else "_bhf_right_"
            operands[n] = self.call("_bhf_left_", site, operands[n])
            operands[n + 1] = self.call(right, site, operands[n + 1])
        node.left, node.comparators = operands[0], operands[1:]
        return node

    def visit_Call(self, node):
        self.generic_visit(node)
        method = node.func
        if (
            not isinstance(method, ast.Attribute)
            or method.attr not in _METHODS
            or not node.args
            or isinstance(node.args[0], ast.Starred)
        ):
            return node
        site = self.site(node.args[0], method.value)
        return self.call("_bhf_call_", site, method, *node.args, keywords=node.keywords)

    def visit_Subscript(self, node):
        self.generic_visit(node)
        # Python 3.8 has the index in a node of its own.
        holder = node.slice if type(node.slice).__name__ == "Index" else None
        index = holder.value if holder else node.slice
        kind = type(index).__name__
        if not isinstance(node.ctx, ast.Load) or kind in ("Slice", "ExtSlice", "Tuple"):
            return node
        if _constant(index) and not isinstance(getattr(index, "value", None), (str, bytes)):
            return node
        site = self.site(index, node.value)
        node.value = self.call("_bhf_left_", site, node.value)
        index = self.call("_bhf_key_", site, index)
        if holder:
            holder.value = index
        else:
            node.slice = index
        return node

    def visit_Match(self, node):
        self.generic_visit(node)
        wanted = [one for case in node.cases for one in _values_of(case.pattern, ())]
        if wanted:
            site = self.site(node.subject, node.subject)
            wanted = ast.Constant(value=tuple(wanted), kind=None)
            node.subject = self.call("_bhf_match_", site, node.subject, wanted)
        return node


def _values_of(pattern, where):
    """(where in the subject, value, name of the value) of a pattern."""
    kind = type(pattern).__name__
    if kind == "MatchValue":
        if isinstance(pattern.value, ast.Attribute):
            return [(where, None, name) for name in _dotted(pattern.value)]
        return [(where, ast.literal_eval(pattern.value), None)]
    if kind == "MatchOr":
        return [one for part in pattern.patterns for one in _values_of(part, where)]
    if kind == "MatchAs" and pattern.pattern is not None:
        return _values_of(pattern.pattern, where)
    if kind == "MatchSequence":
        parts = enumerate(pattern.patterns)
    elif kind == "MatchMapping":
        keys = [ast.literal_eval(key) if _constant(key) else None for key in pattern.keys]
        parts = [(key, part) for key, part in zip(keys, pattern.patterns) if key is not None]
        # A mapping without the key is no match, whatever the pattern of its value.
        return [
            one
            for key, part in parts
            for one in _values_of(part, where + (key,)) or [(where + (key,), None, None)]
        ]
    else:
        return []
    found = []
    for n, part in parts:
        if type(part).__name__ == "MatchStar":
            break
        found.extend(_values_of(part, where + (n,)))
    return found


def _dotted(node):
    names = []
    while isinstance(node, ast.Attribute):
        names.append(node.attr)
        node = node.value
    if names and isinstance(node, ast.Name):
        return [".".join([node.id] + names[::-1])]
    return []


# ---- The target's functions and their other code ----


def _key(code):
    return (
        code.co_filename,
        code.co_name,
        code.co_firstlineno,
        code.co_argcount,
        code.co_kwonlyargcount,
        code.co_flags,
        code.co_freevars,
    )


# The rewritten code of the functions of each file, and the functions there are:
# (function, its own code, the rewritten code).
_files = set()
_rewritten = {}
_functions = []


def _rewrite(filename):
    with open(filename, "rb") as f:
        source = f.read()
    with warnings.catch_warnings():
        # They were told of when the target loaded it.
        warnings.simplefilter("ignore")
        tree = compile(source, filename, "exec", ast.PyCF_ONLY_AST, True)
        tree = ast.fix_missing_locations(_Rewritten().visit(tree))
        _enter(compile(tree, filename, "exec", 0, True))


def _enter(code):
    for one in code.co_consts:
        if isinstance(one, types.CodeType):
            key = _key(one)
            # Two on one line that this does not tell apart keep their own.
            _rewritten[key] = None if key in _rewritten else one
            _enter(one)


def _look_for_functions():
    """Take in the files that the target has loaded since."""
    new = [one for one in bhf_cov.traced_files() if one not in _files]
    if not new:
        return
    until = time.time() + _REWRITING
    for filename in new:
        _files.add(filename)
        try:
            if os.path.getsize(filename) <= _LONGEST_SOURCE:
                _rewrite(filename)
        except Exception:
            # Not the source of a file, or one too deep to walk: its functions
            # keep their own code.
            pass
        if time.time() > until:
            break
    del _functions[:]
    for one in gc.get_objects():
        if type(one) is types.FunctionType and one.__code__.co_filename in _files:
            rewritten = _rewritten.get(_key(one.__code__))
            if rewritten is not None:
                _functions.append((weakref.ref(one), one.__code__, rewritten))


def _give_code(which):
    for entry in _functions:
        function = entry[0]()
        if function is not None:
            function.__code__ = entry[which]


def record(run_one, data):
    """Run the input again, and record what the target compares."""
    global _records, _turn
    _look_for_functions()
    _turn += 1
    records = _Records()
    resume = bhf_cov.pause()
    _give_code(2)
    _records = records
    try:
        run_one(data)
    except BaseException:  # noqa: BLE001 - the run before this one was judged
        pass
    finally:
        _records = None
        _lefts.clear()
        _give_code(1)
        resume()
    records.close()


for _helper in (_bhf_left_, _bhf_right_, _bhf_in_, _bhf_key_, _bhf_call_, _bhf_match_):
    # Where every module of the target finds it, without a name of its own.
    setattr(builtins, _helper.__name__, _helper)
