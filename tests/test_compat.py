"""Static guard for the "Python 3.6+, do not silently use newer APIs" requirement.

This cannot prove compatibility: the real check is running the whole suite on an actual
Python 3.6 interpreter (see README). It catches the common accidents on any newer Python.
"""

import ast
import glob
import importlib.util
import io
import os
import sys
import sysconfig
import tokenize
import unittest

from tests.support import ROOT

SOURCES = [os.path.join(ROOT, "proxy.py")] + sorted(glob.glob(os.path.join(ROOT, "tests", "*.py")))
TEST_SOURCES = SOURCES[1:]
PROJECT_MODULES = {"proxy", "tests"}  # what the tests may import besides the standard library

# Test helpers that exist only on newer Pythons (hard constraint 7: not used, not even imported).
NEWER_TEST_HELPERS = {
    "AsyncMock": "unittest.mock.AsyncMock is 3.8+",
    "IsolatedAsyncioTestCase": "unittest.IsolatedAsyncioTestCase is 3.8+",
}

# asyncio names added after Python 3.6: use the oldest equivalent instead.
NEWER_ASYNCIO = {
    "run": "3.7 (use new_event_loop() + run_until_complete())",
    "create_task": "3.7 (use ensure_future())",
    "get_running_loop": "3.7 (use get_event_loop() inside coroutines)",
    "current_task": "3.7 (track tasks explicitly)",
    "all_tasks": "3.7 (track tasks explicitly)",
    "to_thread": "3.9",
    "timeout": "3.11 (use wait_for())",
    "timeout_at": "3.11",
    "TaskGroup": "3.11",
    "Runner": "3.11",
    "Barrier": "3.11",
}
# StreamWriter.wait_closed() and is_closing() are 3.7. Server.wait_closed() (3.4) and BaseTransport.is_closing()
# (3.5.1) are older, so only a receiver whose name says it is a server or a transport may call them; any other
# receiver is taken for a writer. Code that wants the writer's method on 3.7+ spells it getattr(writer, "...").
NEWER_WRITER_METHODS = {"wait_closed": "server", "is_closing": "transport"}


def _read(path):
    with open(path, "rb") as handle:
        return handle.read()


def _last_name(node):
    """The right-most identifier of ``a.b.c`` / ``a``; None for anything else."""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        return node.attr
    return None


def _exception_names(node):
    """The identifiers named by an ``except`` clause's type: ``A`` / ``mod.A`` / ``(A, B)``."""
    if node is None:
        return set()
    if isinstance(node, ast.Tuple):
        names = set()
        for element in node.elts:
            names |= _exception_names(element)
        return names
    name = _last_name(node)
    return {name} if name else set()


def _module_names(tree, module):
    """The names ``module`` is bound to: its own name and every ``import module as other``."""
    names = {module}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.asname for alias in node.names if alias.name == module and alias.asname)
    return names


def newer_asyncio_uses(source):
    """``line: asyncio.name`` for every name of NEWER_ASYNCIO used as an attribute of the module (under any
    name it is imported as) or imported from it."""
    tree = ast.parse(source)
    modules = _module_names(tree, "asyncio")
    found = []
    for node in ast.walk(tree):
        if (isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in modules
                and node.attr in NEWER_ASYNCIO):
            found.append("%d: asyncio.%s" % (node.lineno, node.attr))
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "asyncio":
            found.extend("%d: asyncio.%s" % (node.lineno, alias.name)
                         for alias in node.names if alias.name in NEWER_ASYNCIO)
    return sorted(set(found))


def newer_writer_methods(source):
    """``line: name`` for every ``x.wait_closed`` / ``x.is_closing`` whose receiver is not named as a server /
    transport (see NEWER_WRITER_METHODS)."""
    found = []
    for node in ast.walk(ast.parse(source)):
        if (isinstance(node, ast.Attribute) and node.attr in NEWER_WRITER_METHODS
                and NEWER_WRITER_METHODS[node.attr] not in (_last_name(node.value) or "").lower()):
            found.append("%d: %s" % (node.lineno, node.attr))
    return sorted(set(found))


def newer_subprocess_keywords(source):
    """``line: keyword=`` for capture_output= in any call (only subprocess.run() has it) and text= in a call
    of a subprocess function (the module under any name, or a name imported from it)."""
    tree = ast.parse(source)
    modules = _module_names(tree, "subprocess")
    functions = {alias.asname or alias.name for node in ast.walk(tree)
                 if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module == "subprocess"
                 for alias in node.names}
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        of_subprocess = ((isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)
                          and func.value.id in modules) or (isinstance(func, ast.Name) and func.id in functions))
        found.extend("%d: %s=" % (node.lineno, keyword.arg) for keyword in node.keywords
                     if keyword.arg == "capture_output" or (keyword.arg == "text" and of_subprocess))
    return sorted(set(found))


# Grammar that ast.parse(feature_version=(3, 6)) accepts although Python 3.6 does not.
TRIPLE_QUOTES = ("'" * 3, '"' * 3)


def _first_quote(literal):
    return min(index for index in (literal.find("'"), literal.find('"')) if index >= 0)


def _fstring_literals(text):
    """``(line, literal)`` for every f-string in ``text``, prefix and quotes included. Before 3.12 an f-string
    is one STRING token; from 3.12 on it is FSTRING_START ... FSTRING_END, possibly with f-strings inside."""
    lines = io.StringIO(text).readlines()
    fstring_start = getattr(tokenize, "FSTRING_START", None)
    found, start, depth = [], None, 0
    for token in tokenize.generate_tokens(io.StringIO(text).readline):
        if token.type == tokenize.STRING and not depth:
            if "f" in token.string[:_first_quote(token.string)].lower():
                found.append((token.start[0], token.string))
        elif fstring_start is not None and token.type == fstring_start:
            depth += 1
            start = token.start if depth == 1 else start
        elif fstring_start is not None and token.type == tokenize.FSTRING_END:
            depth -= 1
            if not depth:
                (row, col), (end_row, end_col) = start, token.end
                literal = (lines[row - 1][col:end_col] if row == end_row else
                           lines[row - 1][col:] + "".join(lines[row:end_row - 1]) + lines[end_row - 1][:end_col])
                found.append((row, literal))
    return found


def fstring_problems(literal):
    """What one f-string literal (prefix and quotes included) uses that Python 3.6 cannot parse."""
    start = _first_quote(literal)
    raw = "r" in literal[:start].lower()
    quote = literal[start:start + 3] if literal[start:start + 3] in TRIPLE_QUOTES else literal[start]
    body = literal[start + len(quote):len(literal) - len(quote)]
    # Before 3.12 an f-string is lexed like any other string first: it ends at the first closing quote.
    pos = 0
    while pos < len(body):
        if body[pos] == "\\":
            pos += 2
        elif body.startswith(quote, pos):
            return ["its own quote inside {} (3.12)"]
        elif body[pos] == "\n" and len(quote) == 1:
            return ["a line break inside a single-quoted f-string (3.12)"]
        else:
            pos += 1
    problems = set()
    _fstring_text(body, 0, raw, problems, False)
    return sorted(problems)


def _fstring_text(body, pos, raw, problems, in_spec):
    """Literal text (or a format spec, which ends at its '}') from ``pos``; returns where it ends."""
    while pos < len(body):
        char = body[pos]
        if char == "{" and body.startswith("{{", pos) and not in_spec:
            pos += 2
        elif char == "{":
            pos = _fstring_field(body, pos + 1, raw, problems)
        elif char == "}" and in_spec:
            return pos + 1
        elif char == "\\" and not raw and body.startswith("N{", pos + 1):
            pos = body.find("}", pos) + 1 or len(body)  # \N{NAME} is an escape, not a field
        else:
            pos += 1
    return pos


def _fstring_field(body, pos, raw, problems):
    """One replacement field from just after its '{', read with the pre-3.12 rules; returns the position
    after its '}'."""
    depth = 0
    while pos < len(body):
        char = body[pos]
        if char == "\\":
            problems.add("a backslash inside {} (3.12)")
        elif char in "'\"":
            quote = body[pos:pos + 3] if body[pos:pos + 3] in TRIPLE_QUOTES else char
            end = body.find(quote, pos + len(quote))
            end = len(body) if end < 0 else end
            if "\\" in body[pos:end]:
                problems.add("a backslash inside {} (3.12)")
            pos = end + len(quote)
            continue
        elif char == "#":
            problems.add("a comment inside {} (3.12)")
        elif char in "([{":
            depth += 1
        elif char in ")]" or (char == "}" and depth):
            depth -= 1
        elif depth:
            pass
        elif char == "}":
            return pos + 1
        elif char == "!" and body[pos + 1:pos + 2] != "=":
            pos += 2  # a conversion: !r, !s or !a
            continue
        elif char == ":":
            return _fstring_text(body, pos + 1, raw, problems, True)
        elif (char == "=" and body[pos - 1] not in "=!<>" and body[pos + 1:pos + 2] != "="
              and body[pos + 1:].lstrip()[:1] in ("}", "!", ":")):
            problems.add("the '=' specifier (3.8)")
        pos += 1
    return pos


def _parenthesized_with(text):
    """Lines of ``with (a as b, c):``, the 3.9 form. On 3.6, ``with (a, b):`` is a tuple, not two managers."""
    tokens = [token for token in tokenize.generate_tokens(io.StringIO(text).readline)
              if token.type not in (tokenize.NL, tokenize.COMMENT)]
    found = []
    for index, token in enumerate(tokens[:-1]):
        if not (token.type == tokenize.NAME and token.string == "with" and tokens[index + 1].string == "("):
            continue
        depth, several, after = 0, False, index
        for after in range(index + 1, len(tokens)):
            current = tokens[after]
            if current.type == tokenize.OP and current.string in ("(", "[", "{"):
                depth += 1
            elif current.type == tokenize.OP and current.string in (")", "]", "}"):
                depth -= 1
                if not depth:
                    break
            elif depth == 1 and current.string in (",", "as"):
                several = True
        if several and after + 1 < len(tokens) and tokens[after + 1].string == ":":
            found.append(token.start[0])
    return found


def _parenthesized(text, node):
    """True if ``node`` (a tuple) is written in parentheses of its own. Needs Python 3.8+ positions."""
    lines = text.splitlines(True)
    before = lines[node.lineno - 1].encode("utf-8")[:node.col_offset].decode("utf-8")
    after = lines[node.end_lineno - 1].encode("utf-8")[node.end_col_offset:].decode("utf-8")
    if before.rstrip().endswith("(") and after.lstrip().startswith(")"):
        return True  # a position that leaves the parentheses out; in return/yield/for/[] they are the tuple's
    segment = ast.get_source_segment(text, node) or ""
    if not segment.startswith("("):
        return False
    depth = 0
    for token in tokenize.generate_tokens(io.StringIO(segment).readline):
        if token.type == tokenize.OP and token.string in ("(", "[", "{"):
            depth += 1
        elif token.type == tokenize.OP and token.string in (")", "]", "}"):
            depth -= 1
            if not depth:  # where the first "(" closes: the end of the tuple, unless it was "(a), b"
                return token.end == (segment.count("\n") + 1, len(segment.rsplit("\n", 1)[-1]))
    return False


def _unparenthesized_starred(text, node):
    return (isinstance(node, ast.Tuple) and any(isinstance(element, ast.Starred) for element in node.elts)
            and not _parenthesized(text, node))


def _dotted(node):
    while isinstance(node, ast.Attribute):
        node = node.value
    return isinstance(node, ast.Name)


def newer_grammar(source):
    """``line: what`` for the grammar newer than 3.6 that ast.parse(feature_version=(3, 6)) lets through:
    f-string '=' (3.8) and the 3.12 f-string grammar, ``with (a as b):`` (3.9), relaxed decorators (3.9),
    unparenthesized ``*`` unpacking in return/yield (3.8), for (3.9) and subscripts (3.11). The last three
    need the source positions of Python 3.8+; older versions reject that code themselves. Not covered:
    ``continue`` in ``finally`` (3.8) and anything else that the compiler, not the parser, refuses."""
    text = source.decode("utf-8") if isinstance(source, bytes) else source
    found = []
    for line, literal in _fstring_literals(text):
        found.extend("%d: f-string with %s" % (line, problem) for problem in fstring_problems(literal))
    found.extend("%d: parenthesized context managers (3.9)" % line for line in _parenthesized_with(text))
    positions = hasattr(ast, "get_source_segment")
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found.extend("%d: a decorator that is not a dotted name or a call of one (3.9)" % decorator.lineno
                         for decorator in node.decorator_list
                         if not _dotted(decorator.func if isinstance(decorator, ast.Call) else decorator))
        if not positions:
            continue
        if isinstance(node, (ast.Return, ast.Yield)) and _unparenthesized_starred(text, node.value):
            found.append("%d: unparenthesized * unpacking in return/yield (3.8)" % node.lineno)
        elif isinstance(node, (ast.For, ast.AsyncFor)) and _unparenthesized_starred(text, node.iter):
            found.append("%d: unparenthesized * unpacking after for ... in (3.9)" % node.lineno)
        elif isinstance(node, ast.Subscript) and (isinstance(node.slice, ast.Starred)
                                                  or _unparenthesized_starred(text, node.slice)):
            found.append("%d: * unpacking in a subscript (3.11)" % node.lineno)
    return sorted(set(found), key=lambda hit: (int(hit.split(":")[0]), hit))


def newer_test_helpers(source):
    """``line: name`` for every use or import of a helper in NEWER_TEST_HELPERS in ``source`` (bytes or str)."""
    found = []
    for node in ast.walk(ast.parse(source)):
        names = []
        if isinstance(node, ast.Name):
            names.append(node.id)
        elif isinstance(node, ast.Attribute):
            names.append(node.attr)
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            names.extend(alias.name.split(".")[-1] for alias in node.names)
        found.extend("%d: %s" % (node.lineno, name) for name in names if name in NEWER_TEST_HELPERS)
    return sorted(set(found))


def imported_modules(source):
    """The top-level names of every absolute import in ``source``, wherever the import statement is."""
    imported = set()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            imported.update(alias.name.split(".")[0] for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            imported.add(node.module.split(".")[0])
    return imported


# Standard-library modules that exist on one platform only: before 3.10 a module that cannot be
# imported here cannot be located either (test_hardening imports ``resource`` where it exists).
PLATFORM_ONLY_STDLIB = frozenset((
    "_overlapped", "_winapi", "fcntl", "grp", "msvcrt", "nt", "posix", "pwd", "resource", "termios",
    "winreg", "winsound"))


def is_standard_library(name):
    """True if ``name`` is a standard-library module. Python 3.10+ knows the list; older versions are
    asked where the module lives: built in, or a file in the standard library directory but not in
    site-packages or dist-packages (a module that is not installed counts as not standard)."""
    names = getattr(sys, "stdlib_module_names", None)
    if names is not None:
        return name in names
    if name in sys.builtin_module_names:  # before find_spec: on 3.6/3.7 the spec of `sys` has no origin
        return True
    if name in PLATFORM_ONLY_STDLIB:
        return True
    try:
        spec = importlib.util.find_spec(name)
    except (ImportError, ValueError):
        return False
    if spec is None:
        return False
    origin = spec.origin
    if origin in ("built-in", "frozen"):
        return True
    if not origin:
        return False
    origin = os.path.realpath(origin)
    if "site-packages" in origin or "dist-packages" in origin:
        return False
    return origin.startswith(os.path.realpath(sysconfig.get_paths()["stdlib"]) + os.sep)


def non_ascii_places(data):
    """``line:column`` of every byte above 0x7f in ``data`` (bytes), at most the first ten."""
    found = []
    for number, line in enumerate(data.split(b"\n"), 1):
        for column, byte in enumerate(bytearray(line), 1):
            if byte > 0x7F:
                found.append("%d:%d" % (number, column))
    return found[:10]


def outside_standard_library(source, allowed=()):
    """Imported top-level modules that are neither standard library nor in ``allowed``."""
    return sorted(name for name in imported_modules(source)
                  if name not in allowed and not is_standard_library(name))


class Python36Compatibility(unittest.TestCase):

    def test_syntax_is_valid_python_36(self):
        if sys.version_info < (3, 8):
            self.skipTest("ast.parse(feature_version=...) needs Python 3.8+; older versions are the real thing")
        for path in SOURCES:
            with self.subTest(path=os.path.basename(path)):
                ast.parse(_read(path), filename=path, feature_version=(3, 6))

    def test_no_asyncio_apis_newer_than_36(self):
        found = []
        for path in SOURCES:
            found.extend("%s:%s is new in %s" % (os.path.basename(path), hit, NEWER_ASYNCIO[hit.split(".")[-1]])
                         for hit in newer_asyncio_uses(_read(path)))
        self.assertEqual(found, [])

    def test_no_stream_writer_methods_newer_than_36(self):
        found = []
        for path in SOURCES:
            found.extend("%s:%s is StreamWriter's (3.7) unless the receiver is named as a server/transport" % (
                os.path.basename(path), hit) for hit in newer_writer_methods(_read(path)))
        self.assertEqual(found, [])

    def test_no_subprocess_keywords_newer_than_36(self):
        """capture_output= and text= are 3.7: use stdout=PIPE, stderr=PIPE and universal_newlines=True."""
        found = []
        for path in SOURCES:
            found.extend("%s:%s is new in 3.7" % (os.path.basename(path), hit)
                         for hit in newer_subprocess_keywords(_read(path)))
        self.assertEqual(found, [])

    def test_no_grammar_newer_than_36_that_feature_version_misses(self):
        found = []
        for path in SOURCES:
            found.extend("%s:%s" % (os.path.basename(path), hit) for hit in newer_grammar(_read(path)))
        self.assertEqual(found, [])

    def test_no_future_annotations_import(self):
        """``from __future__ import annotations`` needs 3.7 and is not caught by feature_version."""
        found = []
        for path in SOURCES:
            for node in ast.walk(ast.parse(_read(path), filename=path)):
                if (isinstance(node, ast.ImportFrom) and node.module == "__future__"
                        and any(alias.name == "annotations" for alias in node.names)):
                    found.append("%s:%d" % (os.path.basename(path), node.lineno))
        self.assertEqual(found, [])

    def test_broad_except_in_coroutines_never_swallows_cancellation(self):
        """Before 3.8 CancelledError is an Exception, so a broad ``except`` in a coroutine must be
        preceded by ``except asyncio.CancelledError: raise`` or a cancelled task would carry on."""
        path = SOURCES[0]
        problems = set()
        for func in ast.walk(ast.parse(_read(path), filename=path)):
            if not isinstance(func, ast.AsyncFunctionDef):
                continue
            for node in ast.walk(func):
                if not isinstance(node, ast.Try):
                    continue
                cancellation_reraised = False
                for handler in node.handlers:
                    names = _exception_names(handler.type)
                    if "CancelledError" in names:
                        cancellation_reraised = any(
                            isinstance(stmt, ast.Raise) and stmt.exc is None for stmt in handler.body)
                    elif handler.type is None or names & {"Exception", "BaseException"}:
                        if not cancellation_reraised:
                            problems.add("%s:%d broad except in async def %s without a preceding "
                                         "'except asyncio.CancelledError: raise'" % (
                                             os.path.basename(path), handler.lineno, func.name))
        self.assertEqual(sorted(problems), [])

    def test_proxy_imports_only_the_standard_library(self):
        imported = imported_modules(_read(SOURCES[0]))
        self.assertTrue(imported)
        self.assertEqual(outside_standard_library(_read(SOURCES[0])), [])

    def test_tests_import_only_the_standard_library_and_the_project(self):
        """Hard constraint 7: no third-party test packages."""
        found = []
        for path in TEST_SOURCES:
            found.extend("%s imports %s" % (os.path.basename(path), name)
                         for name in outside_standard_library(_read(path), PROJECT_MODULES))
        self.assertEqual(found, [])

    def test_tests_do_not_use_asyncmock_or_isolatedasynciotestcase(self):
        """Hard constraint 7: both are 3.8+, the suite must run on 3.6."""
        found = []
        for path in TEST_SOURCES:
            found.extend("%s:%s (%s)" % (os.path.basename(path), hit, NEWER_TEST_HELPERS[hit.split(": ")[1]])
                         for hit in newer_test_helpers(_read(path)))
        self.assertEqual(found, [])

    def test_proxy_py_is_pure_ascii(self):
        """proxy.py is also run as ``python3 - < proxy.py``, and Windows pipes it through the console
        or ANSI code page: with only ASCII in the file nothing can be mangled or fail to decode."""
        self.assertEqual(non_ascii_places(_read(SOURCES[0])), [])

    def test_the_guards_can_fail(self):
        """The checks above must flag what they exist to flag, in every spelling."""
        self.assertEqual(non_ascii_places(b"ok\nna\xc3\xafve \xe2\x80\x94\n"), ["2:3", "2:4", "2:8", "2:9", "2:10"])
        self.assertEqual(non_ascii_places(b"plain ascii\r\n\t~\x7f\n"), [])
        for source in (
                "from unittest.mock import AsyncMock\n",
                "from unittest import mock\nm = mock.AsyncMock()\n",
                "import unittest\nclass T(unittest.IsolatedAsyncioTestCase): pass\n",
                "from unittest import IsolatedAsyncioTestCase as Base\n",
                "def f():\n    from unittest.mock import AsyncMock as A\n"):
            with self.subTest(source=source):
                self.assertTrue(newer_test_helpers(source))
        self.assertEqual(newer_test_helpers("from unittest import mock\nmock.MagicMock()\n"), [])
        for source, expected in (
                ("import requests\n", ["requests"]),
                ("from requests.adapters import HTTPAdapter\n", ["requests"]),
                ("import os\ndef f():\n    import yaml\n", ["yaml"]),
                ("try:\n    import definitely_not_installed_anywhere\nexcept ImportError: pass\n",
                 ["definitely_not_installed_anywhere"]),
                ("import asyncio, socket\nfrom unittest import mock\nfrom . import support\n", []),
                ("from tests.support import proxy\nimport proxy\n", [])):
            with self.subTest(source=source):
                self.assertEqual(outside_standard_library(source, PROJECT_MODULES), expected)
        self.assertEqual(outside_standard_library("import proxy\n"), ["proxy"])  # not allowed unless named


    def test_the_asyncio_writer_and_subprocess_guards_can_fail(self):
        """Every spelling of a newer API is flagged, the older APIs next to it are not."""
        for check, source, expected in (
                (newer_asyncio_uses, "import asyncio\nasyncio.create_task(f())\n", ["2: asyncio.create_task"]),
                (newer_asyncio_uses, "from asyncio import create_task\n", ["1: asyncio.create_task"]),
                (newer_asyncio_uses, "from asyncio import run as start\n", ["1: asyncio.run"]),
                (newer_asyncio_uses, "import asyncio as aio\naio.get_running_loop()\n",
                 ["2: asyncio.get_running_loop"]),
                (newer_asyncio_uses, "def f():\n    from asyncio import all_tasks\n", ["2: asyncio.all_tasks"]),
                (newer_asyncio_uses, "import asyncio\nfrom asyncio import ensure_future, wait_for\n"
                                     "asyncio.get_event_loop().create_task(f())\n", []),
                (newer_writer_methods, "async def f(w):\n    await w.wait_closed()\n", ["2: wait_closed"]),
                (newer_writer_methods, "async def f(self):\n    await self._out.wait_closed()\n", ["2: wait_closed"]),
                (newer_writer_methods, "def f(writer):\n    return writer.is_closing()\n", ["2: is_closing"]),
                (newer_writer_methods, "async def f(self, server, transport, writer):\n"
                                       "    await self._server.wait_closed()\n    await server.wait_closed()\n"
                                       "    transport.is_closing()\n    getattr(writer, 'wait_closed', None)\n", []),
                (newer_subprocess_keywords, "import subprocess\nsubprocess.run(['x'], capture_output=True)\n",
                 ["2: capture_output="]),
                (newer_subprocess_keywords, "import subprocess as sp\nsp.check_output(['x'], text=True)\n",
                 ["2: text="]),
                (newer_subprocess_keywords, "from subprocess import run\nrun(['x'], text=True)\n", ["2: text="]),
                (newer_subprocess_keywords, "def f(run):\n    return run(['x'], capture_output=True)\n",
                 ["2: capture_output="]),
                (newer_subprocess_keywords, "import subprocess\nsubprocess.run(['x'], stdout=subprocess.PIPE, "
                                            "universal_newlines=True)\nlabel.configure(text='ok')\n", [])):
            with self.subTest(check=check.__name__, source=source):
                self.assertEqual(check(source), expected)

    def test_the_grammar_guard_can_fail(self):
        """Each construct is flagged on every Python that can parse it (older ones reject it themselves)."""
        valid_36 = (
            "x = d = a = b = None\n"
            "f'{x!r} {x:=10} {x == 1} {x != 1} {x <= 1} {(x)} {d[\"a\"]} {d}'\n"
            "f\"x={x!r:>{10}} {{x=}} \\N{BULLET} {'#'}\"\n"
            "rf'\\{x}' + f'''{d[\"a\"]} {d['b']}''' + F\"{ {'a': 1}['a'] }\"\n"
            "@unittest.skipIf(True, 'x')\n@staticmethod\ndef f(a):\n    yield (1, *a)\n    return (1, *a)\n"
            "for x in (*a, *b):\n    pass\n"
            "a[(1, *b)], a[1:2, b]\n")
        # Parentheses around one context manager are Python 3.6 syntax (an ordinary parenthesized expression), not
        # the 3.9 form, and must not be flagged. CPython 3.10's parser nevertheless refuses them under
        # feature_version=(3, 6) ("Parenthesized context managers are only supported in Python 3.9 and greater"),
        # so the cross-check with ast.parse() skips them on 3.10 only; newer_grammar() runs on them everywhere.
        parenthesized_36 = "with (open(a)) as f, (open(b)) as g:\n    pass\nwith (a):\n    pass\n"
        if sys.version_info >= (3, 8):
            ast.parse(valid_36, feature_version=(3, 6))
            if sys.version_info[:2] != (3, 10):
                ast.parse(parenthesized_36, feature_version=(3, 6))
        self.assertEqual(newer_grammar(valid_36), [])
        self.assertEqual(newer_grammar(parenthesized_36), [])
        self.assertEqual(newer_grammar(valid_36 + parenthesized_36), [])
        fstring = "1: f-string with "
        for source, expected in (
                ("f'{x=}'\n", [fstring + "the '=' specifier (3.8)"]),
                ("f'{x = !r:>10}'\n", [fstring + "the '=' specifier (3.8)"]),
                ("f'{x:{y=}}'\n", [fstring + "the '=' specifier (3.8)"]),
                ("f\"{d[\"a\"]}\"\n", [fstring + "its own quote inside {} (3.12)"]),
                ("f\"{'\\n'.join(x)}\"\n", [fstring + "a backslash inside {} (3.12)"]),
                ("f'''{x # note\n}'''\n", [fstring + "a comment inside {} (3.12)"]),
                ("f'{x\n+ 1}'\n", [fstring + "a line break inside a single-quoted f-string (3.12)"]),
                ("with (open(a) as f, open(b) as g):\n    pass\n", ["1: parenthesized context managers (3.9)"]),
                ("with (a, b):\n    pass\n", ["1: parenthesized context managers (3.9)"]),
                ("async def f():\n    async with (a as b):\n        pass\n",
                 ["2: parenthesized context managers (3.9)"]),
                ("@buttons[0].clicked\ndef f(): pass\n",
                 ["1: a decorator that is not a dotted name or a call of one (3.9)"]),
                ("@a()()\ndef f(): pass\n", ["1: a decorator that is not a dotted name or a call of one (3.9)"]),
                ("def f(a):\n    return 1, *a\n", ["2: unparenthesized * unpacking in return/yield (3.8)"]),
                ("def f(a):\n    yield (0), *a\n", ["2: unparenthesized * unpacking in return/yield (3.8)"]),
                ("for x in *a, *b:\n    pass\n", ["1: unparenthesized * unpacking after for ... in (3.9)"]),
                ("a[*b]\n", ["1: * unpacking in a subscript (3.11)"]),
                ("a[1:2, *b]\n", ["1: * unpacking in a subscript (3.11)"])):
            with self.subTest(source=source):
                try:
                    ast.parse(source)
                except SyntaxError:
                    continue  # this Python rejects it itself, which is the real check
                self.assertEqual(newer_grammar(source), expected)


if __name__ == "__main__":
    unittest.main()
