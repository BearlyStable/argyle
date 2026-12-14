"""F1: ``--print-address``, the opt-in report of the listening addresses (ROADMAP F1 and its Decisions rows).

The specification the tests come from (ROADMAP Decisions 2026-12-14, the architect's design and the
devils-advocate review):

* ``--print-address`` is a plain flag (``--print-address=1``, ``--print-addr`` and ``--print-addresses`` are usage
  errors, exit 2). Without it nothing is ever written to stdout while the proxy runs.
* Once every socket listens, the proxy writes ONE line to stdout and flushes it: every listening address, separated by
  single spaces, IPv4 first. An IPv4 address is ``host:port``, an IPv6 address ``[host]:port``, and one with a scope
  is ``[host%N]:port`` with the NUMERIC scope id on every Python version (the textual zone is replaced).
* No line on a usage error, ``--help``, ``--version``, a failed or partial bind, a stop that comes during startup,
  or a stop that is already set when start() has finished.
* A line that cannot be written (stdout closed, a broken pipe, a full disk, no stdout at all) is a startup failure:
  exit status 1, with ``--verbose`` one ERROR line "cannot print the listening addresses: <Type>: <message>" (not
  "cannot listen"), no traceback, and every listening socket closed.
* ``proxy._run(server, print_address=False)`` and ``proxy._print_address(sockaddrs, stream)`` are the interface.

The tests observe everything through ``main()``, ``_run()`` and the command line. They use no new attribute of
``Socks5Server``, no ``asyncio.start_server``, and neither ``_OWN_ACCEPT`` nor ``_own_accept``, so they hold before and
after M1.17 (own accept loop everywhere). The ones that need M4.4 (``_run`` races ``start()`` against the stop) say
so in their docstring; they are red until both land.

Traps worked around here (the design's review, item 11): a real broken pipe inside this process trips the leak gate
(the in-process tests use a fake stream that raises); a closed or missing ``sys.stdout`` makes argparse itself fail
on Python 3.14 (that is tested at the ``_run`` level, never through ``main()``); a second listening address needs a
child with a resolver stub (a vetted ``--host 127.0.0.1`` plus a ``sitecustomize``), never a wildcard bind; on
Windows the exception class of a broken pipe differs, so the child tests assert the message prefix only.

Standard library only; nothing newer than Python 3.6.
"""

import asyncio
import contextlib
import errno
import io
import logging
import os
import re
import shutil
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from unittest import mock

from tests import loopback, test_cli, test_hardening, test_startup
from tests.netutil import async_test, ipv6_loopback_available, wait_until
from tests.support import (ROOT, WINDOWS, AsyncTestCase, child_env, isolate_environment, popen_kwargs, proxy, scaled,
                           send_stop)
from tests.test_protocol import FakeBoundSocket

PROXY_PY = os.path.join(ROOT, "proxy.py")
LINE_DEADLINE = scaled(8.0)  # seconds a child may take to print its line; a passing run needs milliseconds
LINE_RE = re.compile(r"^127\.0\.0\.1:([1-9][0-9]*)$")  # the line of a default (--host 127.0.0.1 --port 0) proxy
PRINT_ERROR = "cannot print the listening addresses: "

# The POSIX shell launcher the README shows (docs-keeper copies this text verbatim; ReadmeSnippetTests checks that it
# did), run by ShellSnippetTests with `python3` and `curl` replaced by test doubles on PATH. $(...) cannot be used for
# this (it waits for the end of the output, which comes with the end of the proxy); a FIFO opened by the shell and read
# once can. The proxy writes its line when it listens; EOF without a line means it exited without listening. The EXIT
# trap stops the proxy whatever ends the script (a failing curl, a signal) and leaves the script's exit status alone;
# `|| :` keeps `set -e` from ending the script at a read that met EOF before the "did not start" message. A launcher
# that must not wait for ever needs a timeout of its own (this snippet has none).
README_SH_SNIPPET = """\
dir=$(mktemp -d) && mkfifo "$dir/address" || exit 1
python3 proxy.py --port 0 --print-address >"$dir/address" &
proxy_pid=$!
trap 'kill "$proxy_pid" 2>/dev/null' EXIT
read -r addresses <"$dir/address" || :
rm -rf "$dir"
[ -n "$addresses" ] || { echo "proxy.py did not start" >&2; exit 1; }
address=${addresses%% *}
curl --proxy "socks5h://$address" https://example.com/
"""


# --------------------------------------------------------------------------------------------- fake streams

class RecordingStream(object):
    """A text stream that remembers every write and flush, in order (``text``: all written, ``flushed``: what
    had been written when flush() was last called)."""

    encoding = "utf-8"

    def __init__(self):
        self.events = []
        self.text = ""
        self.flushed = ""

    def write(self, data):
        self.events.append(("write", data))
        self.text += data
        return len(data)

    def flush(self):
        self.events.append(("flush", None))
        self.flushed = self.text

    def isatty(self):
        return False


class RaisingStream(RecordingStream):
    """A stream whose write() (or flush(), with ``where="flush"``) raises ``error``; what is written first stays."""

    def __init__(self, error, where="write"):
        RecordingStream.__init__(self)
        self.error = error
        self.where = where

    def write(self, data):
        if self.where == "write":
            raise self.error
        return RecordingStream.write(self, data)

    def flush(self):
        if self.where == "flush":
            raise self.error
        RecordingStream.flush(self)


class ConnectingStream(RecordingStream):
    """The readiness probe: when the first complete line is written, it connects to every address in it.

    A connection to a socket that listens succeeds at once (the kernel completes the handshake), without anybody
    accepting it, so this works inside the event loop. ``outcomes`` holds ``(token, None or the error)``.
    """

    def __init__(self):
        RecordingStream.__init__(self)
        self.outcomes = []

    def write(self, data):
        result = RecordingStream.write(self, data)
        if "\n" in self.text and not self.outcomes:
            for token in self.text.split():
                host, _, port = token.rpartition(":")
                try:
                    socket.create_connection((host.strip("[]"), int(port)), timeout=3).close()
                except (OSError, ValueError) as exc:
                    self.outcomes.append((token, exc))
                else:
                    self.outcomes.append((token, None))
        return result


class LineStream(io.StringIO):
    """A StringIO that tells a thread when a line has been flushed."""

    def __init__(self):
        io.StringIO.__init__(self)
        self.line_flushed = threading.Event()

    def flush(self):
        io.StringIO.flush(self)
        if "\n" in self.getvalue():
            self.line_flushed.set()


def listening_sockets(recorder):
    """The sockets of ``recorder`` that are open and listening (not the loop's own socket pair)."""
    return [sock for sock in recorder.open_sockets if sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)]


def close_listeners(recorder):
    """Close what ``listening_sockets()`` still finds, so that a failing test does not leak it."""
    for sock in listening_sockets(recorder):
        sock.close()


def loopback_pair_resolver():
    """A ``socket.getaddrinfo`` that answers the bind lookup of ``localhost`` with ``::1`` FIRST and ``127.0.0.1``
    second (so that the proxy has to put IPv4 first itself), and asks the real resolver for anything else."""
    real = socket.getaddrinfo

    def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
        if host == "localhost" and family == socket.AF_UNSPEC:
            return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
                    (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return real(host, port, family, type, proto, flags)

    return getaddrinfo


# ------------------------------------------------------------------------------------------ the command line

class ParseArgsTests(unittest.TestCase):

    def setUp(self):
        isolate_environment(self)

    def parse(self, *argv):
        return proxy._parse_args(list(argv))

    def parse_exits(self, *argv):
        """``(exit code, stdout, stderr)`` of _parse_args() that is expected to end the process."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            with self.assertRaises(SystemExit) as caught:
                proxy._parse_args(list(argv))
        return caught.exception.code, out.getvalue(), err.getvalue()

    def test_the_flag_is_off_by_default(self):
        """F1: without --print-address nothing is printed: the option is False, whatever else is given."""
        self.assertIs(self.parse().print_address, False)
        self.assertIs(self.parse("--port", "0", "--verbose").print_address, False)

    def test_the_flag_turns_it_on_wherever_it_stands(self):
        """F1: --print-address is a plain flag; it does not change the other options or depend on their order."""
        self.assertIs(self.parse("--print-address").print_address, True)
        args = self.parse("--port", "0", "--print-address", "--host", "::1", "--verbose")
        self.assertEqual((args.print_address, args.port, args.host, args.verbose), (True, 0, "::1", True))

    def test_only_the_exact_spelling_without_a_value_is_accepted(self):
        """F1: the name is permanent (allow_abbrev=False): an abbreviation, a longer name, a value after
        '=' or a value after the flag is a usage error (exit 2, nothing on stdout)."""
        self.assertIs(self.parse("--print-address").print_address, True)  # the exact spelling works
        for argv in (["--print-addr"], ["--print"], ["--print-addresses"], ["--print-address=1"],
                     ["--print-address=", ], ["--print-address", "1"]):
            with self.subTest(argv=argv):
                code, out, err = self.parse_exits(*argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, "")
                self.assertIn("usage: proxy.py", err)

    def test_a_usage_error_with_the_flag_writes_nothing_to_stdout(self):
        """F1: argparse refuses the rest of the command line: exit 2, stderr only, no address line."""
        self.assertIs(self.parse("--print-address", "--port", "1").print_address, True)
        for argv in (["--print-address", "--port", "70000"], ["--print-address", "--host", ""],
                     ["--print-address", "--no-such-option"]):
            with self.subTest(argv=argv):
                code, out, err = self.parse_exits(*argv)
                self.assertEqual((code, out), (2, ""))
                self.assertIn("usage: proxy.py", err)

    def test_help_lists_the_option_and_version_stays_the_only_output(self):
        """F1: --help documents --print-address; --print-address --version prints the version line and nothing
        else (exit 0, no proxy was started, no address)."""
        with mock.patch.dict(os.environ, {"COLUMNS": "200"}):
            code, out, err = self.parse_exits("--help")
        self.assertEqual((code, err), (0, ""))
        self.assertIn("--print-address", " ".join(out.split()))
        code, out, err = self.parse_exits("--print-address", "--version")
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(out, "proxy.py %s\n" % proxy.__version__)


# --------------------------------------------------------------------------------------- _print_address()

class PrintAddressFunctionTests(unittest.TestCase):
    """``proxy._print_address(sockaddrs, stream)``: the format. ``sockaddrs`` are ``getsockname()`` results."""

    def printed(self, sockaddrs):
        stream = RecordingStream()
        proxy._print_address(sockaddrs, stream)
        return stream

    def test_an_ipv4_address_is_host_colon_port(self):
        self.assertEqual(self.printed([("127.0.0.1", 41234)]).text, "127.0.0.1:41234\n")

    def test_an_ipv6_address_is_in_brackets_whether_the_sockaddr_has_two_or_four_fields(self):
        self.assertEqual(self.printed([("::1", 1080)]).text, "[::1]:1080\n")
        self.assertEqual(self.printed([("::1", 1080, 0, 0)]).text, "[::1]:1080\n")

    def test_a_scope_is_written_as_its_number_and_a_textual_zone_is_replaced(self):
        """The zone is the numeric scope id from the sockaddr (the textual one differs between Python versions
        and platforms, and an unencodable one must not be able to fail the write)."""
        self.assertEqual(self.printed([("fe80::1", 1080, 0, 7)]).text, "[fe80::1%7]:1080\n")
        text = self.printed([("fe80::1%eth0", 1080, 0, 2)]).text
        self.assertEqual(text, "[fe80::1%2]:1080\n")
        self.assertNotIn("eth0", text)

    def test_several_addresses_are_one_line_in_the_given_order_separated_by_single_spaces(self):
        text = self.printed([("127.0.0.1", 1), ("::1", 2, 0, 0), ("fe80::1", 3, 0, 4)]).text
        self.assertEqual(text, "127.0.0.1:1 [::1]:2 [fe80::1%4]:3\n")
        self.assertEqual(text.count("\n"), 1)
        self.assertEqual(len(text.split()), 3, "a token holds no whitespace, so a reader can split the line")

    def test_the_line_is_written_in_full_and_then_flushed(self):
        """A launcher reads the line from a pipe: it must be flushed, after everything was written."""
        stream = self.printed([("127.0.0.1", 41234), ("::1", 41235, 0, 0)])
        kinds = [kind for kind, _ in stream.events]
        self.assertIn("flush", kinds)
        self.assertEqual(kinds[-1], "flush", "something was written after the last flush")
        self.assertEqual(stream.flushed, "127.0.0.1:41234 [::1]:41235\n")

    def test_no_standard_output_is_an_oserror_ebadf(self):
        """pythonw.exe, or a process started with fd 1 closed, has sys.stdout None: that fails with an OSError
        the caller reports, not an AttributeError."""
        with self.assertRaises(OSError) as caught:
            proxy._print_address([("127.0.0.1", 1080)], None)
        self.assertEqual(caught.exception.errno, errno.EBADF)

    def test_what_the_stream_raises_is_not_swallowed(self):
        """A broken pipe, a full disk, a closed file (ValueError) and a failing flush all reach the caller."""
        closed = io.StringIO()
        closed.close()
        cases = [("write EPIPE", RaisingStream(BrokenPipeError(errno.EPIPE, "Broken pipe")), OSError),
                 ("write ENOSPC", RaisingStream(OSError(errno.ENOSPC, "No space left on device")), OSError),
                 ("flush EPIPE", RaisingStream(BrokenPipeError(errno.EPIPE, "Broken pipe"), "flush"), OSError),
                 ("closed file", closed, ValueError)]
        for name, stream, expected in cases:
            with self.subTest(case=name):
                with self.assertRaises(expected):
                    proxy._print_address([("127.0.0.1", 1080)], stream)


class ListeningLogLineTests(AsyncTestCase):
    """The "listening on" INFO line of ``Socks5Server.start()`` names an address exactly as ``--print-address``
    does: the scope of a link-local address is its number. (Fake listening sockets: a real link-local address
    cannot be bound on loopback, and no wildcard socket may ever be opened.)"""

    def logged_addresses(self, sockaddrs):
        """The address part of every "listening on" line start() logs for fake listeners on ``sockaddrs``."""
        async def listen(host, port):
            return [FakeBoundSocket(sockaddr) for sockaddr in sockaddrs]

        async def accept_loop(listener):
            await asyncio.sleep(3600)

        server = proxy.Socks5Server("127.0.0.1", 0)
        with mock.patch.object(proxy, "_listen", listen), mock.patch.object(server, "_accept_loop", accept_loop):
            with self.assertLogs("socks5", level="INFO") as captured:
                self.run_async(server.start())
        self.run_async(server.stop())
        found = [re.match(r"^listening on (\S+) \(", record.getMessage()) for record in captured.records
                 if record.levelno == logging.INFO]
        self.assertTrue(all(found), [record.getMessage() for record in captured.records])
        return [match.group(1) for match in found]

    def test_a_link_local_scope_is_logged_as_its_number_like_the_printed_address(self):
        sockaddrs = [("127.0.0.1", 1080), ("fe80::2", 1081, 0, 2), ("fe80::3%lo", 1082, 0, 3), ("::1", 1083, 0, 0)]
        logged = self.logged_addresses(sockaddrs)
        self.assertEqual(logged, ["127.0.0.1:1080", "[fe80::2%2]:1081", "[fe80::3%3]:1082", "[::1]:1083"])
        stream = RecordingStream()
        for sockaddr, token in zip(sockaddrs, logged):
            stream.text = ""
            proxy._print_address([sockaddr], stream)
            self.assertEqual(token + "\n", stream.text)  # the same text in the log and on stdout

    def test_a_listener_without_a_scope_is_logged_as_before(self):
        self.assertEqual(self.logged_addresses([("::1", 4321, 0, 0), ("::", 4322), ("192.0.2.7", 4323)]),
                         ["[::1]:4321", "[::]:4322", "192.0.2.7:4323"])


# ---------------------------------------------------------------------------------------- _run(), no signals

class RunPrintAddressTests(AsyncTestCase):
    """``proxy._run(server, print_address)`` driven directly; the stop is the callback it registered."""

    NOTHING = object()

    def setUp(self):
        super().setUp()
        self.callbacks = []
        self.servers = []

        def add_signal_handler(sig, callback, *args):
            self.callbacks.append(callback)

        patcher = mock.patch.object(self.loop, "add_signal_handler", add_signal_handler, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        try:
            for server in self.servers:  # no listener outlives the test, whatever the test did
                self.loop.run_until_complete(asyncio.wait_for(server.stop(), 10))
        finally:
            super().tearDown()

    def make_server(self, host="127.0.0.1", port=0):
        server = proxy.Socks5Server(host, port)
        self.servers.append(server)
        return server

    def patch_stdout(self, stream):
        patcher = mock.patch.object(sys, "stdout", stream)
        patcher.start()
        self.addCleanup(patcher.stop)

    def start_run(self, server, stream, *args, **kwargs):
        """Make ``stream`` the process's stdout and start ``_run(server, ...)`` as a task; returns the task."""
        self.patch_stdout(stream)
        return asyncio.ensure_future(proxy._run(server, *args, **kwargs))

    def stop(self):
        self.assertTrue(self.callbacks, "_run registered no stop callback")
        for callback in self.callbacks:
            callback()

    async def wait_for_line(self, run, stream):
        """Until the stream holds a line; a ``_run`` that ended (or failed) first is the test's failure."""
        await wait_until(lambda: "\n" in stream.text or run.done(), what="the address line")
        if run.done():
            run.result()  # raises what _run raised
            self.fail("_run ended with status %r and wrote no line" % (run.result(),))

    async def finish(self, run):
        """Send the stop and return _run's status."""
        self.stop()
        return await asyncio.wait_for(run, 3)

    @async_test
    async def test_one_line_with_the_address_is_written_and_flushed_once_listening(self):
        """F1: _run(server, True) (positional, as main() calls it) writes exactly one line, the listening
        address, flushed; the port is the server's; a stop then ends it with status 0 and nothing more is written."""
        server = self.make_server()
        stream = RecordingStream()
        run = self.start_run(server, stream, True)
        await self.wait_for_line(run, stream)
        line = "127.0.0.1:%d\n" % server.port
        self.assertGreater(server.port, 0)
        self.assertEqual(stream.text, line)
        self.assertEqual(stream.flushed, line, "the line was written but not flushed")
        self.assertEqual(await self.finish(run), 0)
        self.assertEqual(stream.text, line, "something was written after the line")

    @async_test
    async def test_nothing_is_written_unless_asked_for(self):
        """F1: the default and print_address=False write nothing to stdout, the same server in both cases is
        listening and stopped normally; the same call with True writes the line (so the proxy did run)."""
        for kwargs, expect_line in (({}, False), ({"print_address": False}, False), ({"print_address": True}, True)):
            with self.subTest(kwargs=kwargs):
                del self.callbacks[:]
                server = self.make_server()
                stream = RecordingStream()
                run = self.start_run(server, stream, **kwargs)
                await wait_until(lambda: server.port or run.done(), what="the server to listen")
                if run.done():
                    run.result()
                for _ in range(10):  # let a print that comes a step later happen
                    await asyncio.sleep(0)
                self.assertEqual(await self.finish(run), 0)
                self.assertEqual(stream.text != "", expect_line)
                self.assertEqual(stream.events == [], not expect_line)

    @async_test
    async def test_the_line_is_written_only_after_every_socket_listens(self):
        """F1 (readiness): a stream whose write() connects to every address in the line: every connection works,
        so a launcher that acts on the line at once finds the proxy listening. Kills printing before listen()."""
        server = self.make_server()
        stream = ConnectingStream()
        run = self.start_run(server, stream, print_address=True)
        await self.wait_for_line(run, stream)
        self.assertEqual([token for token, _ in stream.outcomes], ["127.0.0.1:%d" % server.port])
        self.assertEqual([error for _, error in stream.outcomes], [None], "the address was not listening yet")
        self.assertEqual(await self.finish(run), 0)

    @async_test
    async def test_two_addresses_are_one_line_ipv4_first_and_all_listening(self):
        """F1: the lookup answers ::1 first and 127.0.0.1 second: ONE line with both, IPv4 first, on distinct ports,
        both already listening when it is written (not one line per socket while binding); the first token's
        port is server.port (a launcher takes the first token)."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback in this environment")
        patcher = mock.patch.object(socket, "getaddrinfo", loopback_pair_resolver())
        patcher.start()
        self.addCleanup(patcher.stop)
        server = self.make_server("localhost", 0)
        stream = ConnectingStream()
        run = self.start_run(server, stream, print_address=True)
        await self.wait_for_line(run, stream)
        self.assertEqual(stream.text.count("\n"), 1)
        tokens = stream.text.split()
        self.assertEqual(len(tokens), 2, stream.text)
        match4 = re.match(r"^127\.0\.0\.1:([1-9][0-9]*)$", tokens[0])
        match6 = re.match(r"^\[::1\]:([1-9][0-9]*)$", tokens[1])
        self.assertTrue(match4 and match6, "IPv4 first, then IPv6 in brackets: %r" % (stream.text,))
        self.assertNotEqual(match4.group(1), match6.group(1))
        self.assertEqual(int(match4.group(1)), server.port)
        self.assertEqual([error for _, error in stream.outcomes], [None, None])
        self.assertEqual(stream.flushed, stream.text)
        self.assertEqual(await self.finish(run), 0)
        self.assertEqual(stream.text.count("\n"), 1)

    @async_test
    async def test_a_stop_that_is_already_set_when_start_finishes_prints_nothing(self):
        """F1: start() finishes in the very step the stop is set: _run returns 0 and writes no line (the proxy is
        going away; a launcher must not be told about it)."""
        server = self.make_server()
        real_start = proxy.Socks5Server.start
        test = self

        async def start(self):
            await real_start(self)
            test.stop()  # in the same step as the end of start()

        patcher = mock.patch.object(proxy.Socks5Server, "start", start)
        patcher.start()
        self.addCleanup(patcher.stop)
        stream = RecordingStream()
        run = self.start_run(server, stream, print_address=True)
        self.assertEqual(await asyncio.wait_for(run, 3), 0)
        self.assertGreater(server.port, 0, "start() did not finish: nothing was tested")
        self.assertEqual(stream.events, [])

    @async_test
    async def test_a_listener_lost_before_the_line_is_not_announced(self):
        """F1: the accept loop ends in its very first step (sock_accept raises something that is not an OSError), so
        the listener is already lost when start() returns: _run returns 1 ("no longer accepting") and writes no
        line (a launcher must not be told about an address that no longer serves)."""
        def sock_accept(sock):
            raise RuntimeError("accept is broken")  # not an OSError: it ends the accept loop

        patcher = mock.patch.object(self.loop, "sock_accept", sock_accept, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        server = self.make_server()
        stream = RecordingStream()
        with self.assertLogs(proxy.log, level="ERROR") as logs:
            run = self.start_run(server, stream, True)
            status = await asyncio.wait_for(run, 5)
        self.assertGreater(server.port, 0, "start() did not finish: nothing was tested")
        self.assertEqual(status, 1)
        self.assertEqual(stream.events, [], "a line was written for a listener that was already lost")
        self.assertTrue(any("no longer accepting" in message for message in logs.output), logs.output)

    @async_test
    async def test_a_stop_while_start_is_pending_prints_nothing_and_exits_0(self):
        """F1 (needs M4.4): the bind-address lookup never answers, the stop comes: _run returns 0 at once, no
        line was written, no socket was made."""
        gate = self.loop.create_future()
        entered = []

        async def lookup(host, port, *args, **kwargs):
            entered.append(host)
            await gate  # cancelled together with start()
            return []

        server = self.make_server("localhost", 0)
        stream = RecordingStream()
        with test_startup.SocketRecorder() as recorder, \
                mock.patch.object(self.loop, "getaddrinfo", lookup, create=True):
            try:
                run = self.start_run(server, stream, print_address=True)
                await wait_until(lambda: entered or run.done(), what="start() to reach the lookup")
                if run.done():
                    run.result()
                self.stop()
                try:
                    status = await asyncio.wait_for(asyncio.shield(run), 2)
                except asyncio.TimeoutError:
                    self.fail("_run kept waiting for start() after the stop")
                self.assertEqual(status, 0)
                self.assertEqual(stream.events, [])
                self.assertEqual(recorder.created, [])
            finally:
                recorder.close_leftovers(self.loop)
                run.cancel()
                await asyncio.gather(run, return_exceptions=True)

    @async_test
    async def test_a_partial_bind_failure_prints_nothing(self):
        """F1: the first address binds, the second is taken: _run raises the bind error (main() exits 1), no
        line was written (not even for the address that did bind), and nothing is left listening."""
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        taken = held.getsockname()[1]
        real = socket.getaddrinfo

        def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            if host == "localhost" and family == socket.AF_UNSPEC:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port)),  # port 0: free
                        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", taken))]
            return real(host, port, family, type, proto, flags)

        patcher = mock.patch.object(socket, "getaddrinfo", getaddrinfo)
        patcher.start()
        self.addCleanup(patcher.stop)
        server = self.make_server("localhost", 0)
        stream = RecordingStream()
        with test_startup.SocketRecorder() as recorder:
            try:
                run = self.start_run(server, stream, print_address=True)
                with self.assertRaises(OSError) as caught:
                    await asyncio.wait_for(run, 5)
                self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
                self.assertEqual(stream.events, [], "a line was written although the start failed")
                await asyncio.wait_for(server.stop(), 5)
                self.assertEqual(listening_sockets(recorder), [])
            finally:
                recorder.close_leftovers(self.loop)

    @async_test
    async def test_a_line_that_cannot_be_written_is_a_startup_failure(self):
        """F1: write or flush fails (broken pipe, full disk, closed file, no stdout at all): _run RETURNS status 1
        (it does not carry on serving, and it does not raise: main() would call that "cannot listen"), logs one
        ERROR "cannot print the listening addresses: <Type>: <message>" without a traceback, and server.stop()
        (which main() calls next) leaves no socket open."""
        closed = io.StringIO()
        closed.close()
        cases = [
            ("EPIPE on write", RaisingStream(BrokenPipeError(errno.EPIPE, "Broken pipe")), "BrokenPipeError"),
            ("ENOSPC on write", RaisingStream(OSError(errno.ENOSPC, "No space left on device")), "OSError"),
            ("EPIPE on flush", RaisingStream(BrokenPipeError(errno.EPIPE, "Broken pipe"), "flush"),
             "BrokenPipeError"),
            ("ValueError on write", RaisingStream(ValueError("I/O operation on closed file")), "ValueError"),
            ("closed file", closed, "ValueError"),
            ("no stdout", None, "OSError"),
        ]
        for name, stream, type_name in cases:
            with self.subTest(case=name):
                del self.callbacks[:]
                server = self.make_server()
                with test_startup.SocketRecorder() as recorder:
                    try:
                        with self.assertLogs(proxy.log, level="ERROR") as logs:
                            run = self.start_run(server, stream, print_address=True)
                            try:
                                status = await asyncio.wait_for(asyncio.shield(run), 3)
                            except asyncio.TimeoutError:
                                run.cancel()
                                self.fail("_run kept serving after the line could not be written")
                        self.assertEqual(status, 1)
                        self.assertGreater(server.port, 0, "the server never listened: nothing was tested")
                        self.assertEqual(len(logs.records), 1, logs.output)
                        record = logs.records[0]
                        self.assertTrue(record.getMessage().startswith(PRINT_ERROR + type_name + ": "),
                                        record.getMessage())
                        self.assertFalse(record.exc_info, "no traceback")
                        await asyncio.wait_for(server.stop(), 5)
                        self.assertEqual(listening_sockets(recorder), [])
                    finally:
                        recorder.close_leftovers(self.loop)


# ------------------------------------------------------------------------------------- main(), in-process

class MainPrintAddressTests(test_hardening.InProcessMainCase):

    def run_main_with(self, stdout, *argv, **options):
        """``(status, stderr text)`` of ``main(argv)`` with ``stdout`` as sys.stdout (like run_main(), which
        makes its own StringIO); logging starts as in a fresh process and is put back.

        A watchdog thread ends a main() that runs on (SIGINT after a deadline, or, with ``stop_on_line=True``,
        as soon as ``stdout`` (a LineStream) holds a flushed line): the failure is an assertion, never a hang.
        With ``stop_on_line`` the deadline is "no line came"; otherwise "main() did not end by itself".
        """
        stop_on_line = options.pop("stop_on_line", False)
        assert not options, options
        err = io.StringIO()
        done = threading.Event()
        state = {"gave_up": False}

        def watcher():
            deadline = time.monotonic() + scaled(8)
            while not (done.is_set() or (stop_on_line and stdout.line_flushed.is_set())):
                if time.monotonic() > deadline:
                    state["gave_up"] = True
                    break
                time.sleep(0.005)
            if not done.is_set():
                test_startup.deliver_sigint()

        root = logging.getLogger()
        saved_handlers, saved_level, saved_proxy_level = root.handlers[:], root.level, proxy.log.level
        saved_disable = root.manager.disable
        root.handlers[:] = []
        logging.disable(logging.NOTSET)
        thread = threading.Thread(target=watcher)
        thread.daemon = True
        thread.start()
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(err):
                status = proxy.main(list(argv))
        finally:
            done.set()
            thread.join(10)
            for handler in root.handlers:
                handler.close()
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            proxy.log.setLevel(saved_proxy_level)
            logging.disable(saved_disable)
        if state["gave_up"]:
            self.fail("%s within the deadline (status %r, stderr: %r)" % (
                "no flushed line on stdout" if stop_on_line else "main() did not end by itself", status,
                err.getvalue()))
        return status, err.getvalue()

    def run_until_line(self, *argv):
        """``(status, stdout, stderr)`` of ``main(argv)``, stopped (SIGINT) once its stdout holds a flushed line."""
        stdout = LineStream()
        status, err = self.run_main_with(stdout, *argv, stop_on_line=True)
        return status, stdout.getvalue(), err

    def test_main_prints_the_line_and_a_stop_ends_it_with_status_0(self):
        """F1: main(['--port','0','--print-address']): stdout is exactly one line with the real port, stderr is
        empty (silent), and SIGINT ends it with 0."""
        status, out, err = self.run_until_line("--port", "0", "--print-address")
        self.assertEqual((status, err), (0, ""))
        self.assertTrue(out.endswith("\n") and LINE_RE.match(out[:-1]), repr(out))

    def test_the_line_and_the_verbose_log_name_the_same_address_and_the_log_stays_on_stderr(self):
        """F1: with --verbose the address is on stdout (one line, nothing else there) and in the "listening on"
        log line on stderr."""
        status, out, err = self.run_until_line("--port", "0", "--print-address", "--verbose")
        self.assertEqual(status, 0)
        match = LINE_RE.match(out[:-1])
        self.assertTrue(out.endswith("\n") and match, repr(out))
        self.assertEqual(out.count("\n"), 1)
        self.assertIn("listening on 127.0.0.1:%s " % match.group(1), err)
        self.assertNotIn("ERROR", err)

    def test_a_line_that_cannot_be_written_is_status_1_with_one_log_line_and_no_listener(self):
        """F1: the pipe is broken (a fake stream that raises, not a real pipe: a real one trips the leak gate):
        status 1, under --verbose one "cannot print the listening addresses: BrokenPipeError: ..." line and
        neither "cannot listen" nor a traceback, and main()'s stop() has closed every listening socket."""
        stream = RaisingStream(BrokenPipeError(errno.EPIPE, "Broken pipe"))
        with test_startup.SocketRecorder() as recorder:
            try:
                status, err = self.run_main_with(stream, "--port", "0", "--print-address", "--verbose")
                self.assertEqual(listening_sockets(recorder), [], "a listening socket outlived main()")
            finally:
                close_listeners(recorder)  # not close_leftovers(): the loop main() made has sockets in here too
        self.assertEqual(status, 1)
        self.assertEqual(err.count(PRINT_ERROR), 1, err)
        self.assertIn(PRINT_ERROR + "BrokenPipeError: ", err)
        self.assertNotIn("cannot listen", err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("unexpected error", err)
        self.assertEqual(stream.text, "")

    def test_a_line_that_cannot_be_written_is_silent_without_verbose(self):
        """F1: the same without --verbose: status 1, nothing on stderr."""
        stream = RaisingStream(BrokenPipeError(errno.EPIPE, "Broken pipe"))
        self.assertEqual(self.run_main_with(stream, "--port", "0", "--print-address"), (1, ""))

    def test_a_port_in_use_prints_nothing_and_is_status_1(self):
        """F1: the port is taken: exit 1, empty stdout (EOF without a line means "did not listen"), and under
        --verbose the usual "cannot listen" (not "cannot print")."""
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = str(held.getsockname()[1])
        for extra, expect_log in (((), False), (("--verbose",), True)):
            with self.subTest(extra=extra):
                stream = RecordingStream()
                status, err = self.run_main_with(stream, "--host", "127.0.0.1", "--port", port, "--print-address",
                                                 *extra)
                self.assertEqual((status, stream.events), (1, []))
                self.assertEqual("cannot listen" in err, expect_log, err)
                self.assertNotIn(PRINT_ERROR, err)

    def test_a_lookup_that_fails_prints_nothing_and_is_status_1(self):
        """F1: the bind address does not resolve: (1, no output)."""
        failing = mock.Mock(side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"))
        stream = RecordingStream()
        with mock.patch.object(socket, "getaddrinfo", failing):
            status, err = self.run_main_with(stream, "--host", "localhost", "--port", "0", "--print-address")
        self.assertTrue(failing.called, "the lookup was not even tried")
        self.assertEqual((status, err, stream.events), (1, "", []))


# ------------------------------------------------------------------------------------------ real processes

class PrintingProxy(test_cli.ProxyProcess):
    """ProxyProcess that can also wait for a line on stdout."""

    def wait_for_line(self, timeout=LINE_DEADLINE):
        """Block until stdout holds a complete line; returns it without its line end."""
        deadline = time.monotonic() + timeout
        while True:
            data = self.stdout
            if b"\n" in data:
                return data.split(b"\n")[0].decode("utf-8").rstrip("\r")
            if self.proc.poll() is not None:
                self._join_readers()
                if b"\n" in self.stdout:
                    continue
                raise AssertionError("the proxy exited (status %r) before it printed a line%s"
                                     % (self.proc.returncode, self._describe()))
            if time.monotonic() > deadline:
                raise AssertionError("no line on stdout after %.0f s%s" % (timeout, self._describe()))
            time.sleep(0.01)


def write_script(path, text, executable=False):
    with open(path, "w") as handle:
        handle.write(text)
    if executable:
        os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR)


class PrintAddressCliTests(test_cli.CliTestCase):

    def start_printing(self, *args, **kwargs):
        proc = PrintingProxy(args, **kwargs)
        self.addCleanup(proc.close)
        return proc

    def stdout_line(self, port):
        return ("127.0.0.1:%d" % port).encode("ascii") + os.linesep.encode("ascii")

    def test_the_line_appears_while_running_names_a_working_port_and_is_all_there_is(self):
        """F1: `--port 0 --print-address`: the line shows up while the proxy runs (so it was flushed into the
        pipe), the port in it is real (a tunnel through it reaches the echo server), and after SIGTERM the
        whole of stdout is exactly that line (ends with the platform's line end), stderr is empty, status 0."""
        echo = self.start_echo_server()
        proc = self.start_printing("--port", "0", "--print-address")
        match = LINE_RE.match(proc.wait_for_line())
        self.assertTrue(match, "not one IPv4 address with a port")
        port = int(match.group(1))
        self.assert_echo(self.tunnel(port, echo.port))
        self.assertEqual(proc.stop(), (0, self.stdout_line(port), b""))

    def test_with_verbose_and_every_kind_of_client_stdout_is_still_one_line(self):
        """F1: --verbose --print-address, then a success and every failure a client can cause: stdout stays the
        one line (the logs are on stderr), and the line and the "listening on" log name the same address."""
        echo = self.start_echo_server()
        proc = self.start_printing("--port", "0", "--print-address", "--verbose")
        port = int(LINE_RE.match(proc.wait_for_line()).group(1))
        proc.wait_for_stderr(r"listening on 127\.0\.0\.1:%d " % port)
        test_cli.exercise_every_path(self, port, echo.port)
        status, out, err = proc.stop()
        self.assertEqual((status, out), (0, self.stdout_line(port)))
        self.assertNotIn(b"Traceback", err)

    def test_an_occupied_port_gives_no_line_exit_1_and_end_of_file(self):
        """F1: the port is taken: (1, b"", b"") silently; with --verbose the "cannot listen" error, stdout still
        empty. A launcher sees EOF without a line: "exited without listening"."""
        held = socket.socket()
        self.addCleanup(held.close)
        held.bind(("127.0.0.1", 0))
        held.listen(1)
        port = str(held.getsockname()[1])
        proc = self.start_printing("--port", port, "--print-address")
        self.assertEqual(proc.wait_exit(), (1, b"", b""))
        proc = self.start_printing("--port", port, "--print-address", "--verbose")
        status, out, err = proc.wait_exit()
        self.assertEqual((status, out), (1, b""))
        self.assertIn(b"cannot listen", err)
        self.assertNotIn(b"cannot print", err)

    def test_a_link_local_address_is_printed_with_a_numeric_zone(self):
        """F1: listeners whose getsockname() gives (host, port, flowinfo, scope): the token is [host%scope]:port
        with the NUMBER, also where the host carries a textual zone; scope 0 gives no zone. (A fake listener: a
        real link-local address cannot be bound on loopback.)"""
        addresses = [("127.0.0.1", 1080), ("fe80::1", 1081, 0, 7), ("fe80::2%lo", 1082, 0, 1), ("::1", 1083, 0, 0)]
        script = self.fake_listener_script(addresses=addresses)
        proc = self.start_printing("--port", "0", "--print-address", script=script, binds=False)
        line = proc.wait_for_line()
        self.assertEqual(line, "127.0.0.1:1080 [fe80::1%7]:1081 [fe80::2%1]:1082 [::1]:1083")
        status, out, err = proc.stop()
        self.assertEqual((status, err), (0, b""))
        self.assertEqual(out.decode("ascii").replace("\r\n", "\n"), line + "\n")

    def test_two_real_listeners_are_one_line_ipv4_first(self):
        """F1: a resolver stub (sitecustomize) answers the proxy's bind lookup for the vetted --host 127.0.0.1
        with ::1 first and 127.0.0.1 second: the child listens on both and prints ONE line, IPv4 first, two
        different ports, both of which serve SOCKS5."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback in this environment")
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        write_script(os.path.join(directory, "sitecustomize.py"), textwrap.dedent("""\
            import socket
            _real = socket.getaddrinfo

            def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
                if host == "127.0.0.1" and family == socket.AF_UNSPEC:  # the proxy's bind lookup
                    return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", port, 0, 0)),
                            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
                return _real(host, port, family, type, proto, flags)

            socket.getaddrinfo = getaddrinfo
            """))
        env = child_env(PYTHONPATH=os.pathsep.join(filter(None, [directory, os.environ.get("PYTHONPATH")])))
        proc = self.start_printing("--host", "127.0.0.1", "--port", "0", "--print-address", env=env)
        line = proc.wait_for_line()
        tokens = line.split(" ")
        self.assertEqual(len(tokens), 2, line)
        match4 = re.match(r"^127\.0\.0\.1:([1-9][0-9]*)$", tokens[0])
        match6 = re.match(r"^\[::1\]:([1-9][0-9]*)$", tokens[1])
        self.assertTrue(match4 and match6, "IPv4 first, then IPv6 in brackets: %r" % line)
        self.assertNotEqual(match4.group(1), match6.group(1))
        for host, match in (("127.0.0.1", match4), ("::1", match6)):
            sock = socket.create_connection((host, int(match.group(1))), timeout=5)
            self.addCleanup(sock.close)
            self.assertEqual(test_cli.greet(sock), b"\x05\x00", host)
        status, out, err = proc.stop()
        self.assertEqual((status, err), (0, b""))
        self.assertEqual(out.decode("ascii").replace("\r\n", "\n"), line + "\n")

    def test_a_stdout_nobody_reads_is_a_startup_failure(self):
        """F1: the read end of stdout is closed before the child can write: exit 1, promptly, not a hang;
        silent without --verbose, and with --verbose the "cannot print the listening addresses" line (the
        exception class differs on Windows: only the message is pinned) and neither "cannot listen" nor a
        traceback."""
        for extra in ((), ("--verbose",)):
            with self.subTest(extra=extra):
                args = ["--port", "0", "--print-address"] + list(extra)
                loopback.check_child_argv(args)
                proc = subprocess.Popen([sys.executable, PROXY_PY] + args, stdin=subprocess.DEVNULL,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=child_env(),
                                        **popen_kwargs())
                self.addCleanup(proc.stderr.close)

                def reap(proc=proc):
                    if proc.poll() is None:
                        proc.kill()
                    proc.wait()

                self.addCleanup(reap)
                proc.stdout.close()  # long before the child has started its interpreter
                try:
                    status = proc.wait(LINE_DEADLINE)
                except subprocess.TimeoutExpired:
                    self.fail("the proxy kept running after its line could not be written")
                err = proc.stderr.read()
                self.assertEqual(status, 1, err)
                if extra:
                    self.assertIn(PRINT_ERROR.encode("ascii"), err)
                    self.assertNotIn(b"cannot listen", err)
                    self.assertNotIn(b"Traceback", err)
                else:
                    self.assertEqual(err, b"")

    @unittest.skipUnless(sys.platform.startswith("linux"),
                         "needs a numeric --host that still goes through getaddrinfo (an IPv6 literal with a "
                         "zone, '::1%lo') and a SIGTERM that can be sent to a child: Linux only")
    def test_a_stop_during_startup_prints_nothing_and_exits_0(self):
        """F1 (needs M4.4): SIGTERM while the lookup of the bind address is stuck: status 0, empty stdout and
        stderr, promptly. EOF without a line, here, means "stopped before it listened"."""
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        marker = os.path.join(directory, "entered")
        host = "::1%lo"  # loopback (so the child is vetted), and not shortcut by asyncio: a zone forces the lookup
        write_script(os.path.join(directory, "sitecustomize.py"), textwrap.dedent("""\
            import socket, time
            _real = socket.getaddrinfo

            def getaddrinfo(host, *args, **kwargs):
                if host == %r:
                    open(%r, "w").close()
                    time.sleep(8)  # a resolver that is slow to answer
                return _real(host, *args, **kwargs)

            socket.getaddrinfo = getaddrinfo
            """ % (host, marker)))
        env = child_env(PYTHONPATH=os.pathsep.join(filter(None, [directory, os.environ.get("PYTHONPATH")])))
        proc = self.start_printing("--host", host, "--port", "0", "--print-address", env=env)
        deadline = time.monotonic() + scaled(15)
        while not os.path.exists(marker):
            if proc.proc.poll() is not None:
                self.fail("the proxy ended (status %s) before it looked the address up: %r"
                          % (proc.proc.returncode, proc.wait_exit()))
            if time.monotonic() > deadline:
                self.fail("the proxy never reached the lookup")
            time.sleep(0.02)
        sent = time.monotonic()
        send_stop(proc.proc)
        result = proc.wait_exit(scaled(20))
        self.assertLess(time.monotonic() - sent, 3.0, "the proxy waited for its stuck lookup")
        self.assertEqual(result, (0, b"", b""))


# ---------------------------------------------------------------------------------- the README launcher

def posix_shells():
    """``(name, argv prefix)`` of every POSIX shell here that can run the launcher, each program once: ``sh`` and
    ``dash`` are usually one binary, zsh runs in its sh emulation, busybox as its ``sh`` applet."""
    candidates = [("sh", ["sh"]), ("dash", ["dash"]), ("bash", ["bash"]), ("busybox ash", ["busybox", "sh"]),
                  ("zsh", ["zsh", "--emulate", "sh", "-f"])]
    found, seen = [], set()
    for name, argv in candidates:
        path = shutil.which(argv[0])
        if path is None:
            continue
        key = (os.path.realpath(path), tuple(argv[1:]))
        if key in seen:
            continue
        try:
            usable = subprocess.call(argv + ["-c", "exit 0"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL, timeout=20) == 0
        except (OSError, subprocess.SubprocessError):
            usable = False
        if usable:
            seen.add(key)
            found.append((name, argv))
    return found


def process_gone(pid):
    """True when no live process has this pid (a zombie that nobody has reaped yet counts as gone)."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    except OSError:
        return False
    try:
        with open("/proc/%d/stat" % pid) as handle:
            stat_line = handle.read()
    except OSError:
        return False
    return stat_line[stat_line.rindex(")") + 2] == "Z"


@unittest.skipIf(WINDOWS or shutil.which("sh") is None or shutil.which("mkfifo") is None,
                 "the README's POSIX shell launcher (sh, mkfifo)")
class ShellSnippetTests(unittest.TestCase):
    """The README's `sh` launcher (README_SH_SNIPPET) run verbatim under every POSIX shell here: `python3` is this
    interpreter (or a stand-in that fails to start), `curl` a stand-in that either says the SOCKS5 greeting of the
    address it was given was answered or exits 7. ``-c`` and ``-ec`` (``set -e``) are both used.

    Left-overs are looked for in a private TMPDIR (the FIFO's directory) and by the pid the `python3` stand-in
    wrote down (the proxy)."""

    FAKE_CURL = textwrap.dedent("""\
        import socket, sys
        args = sys.argv[1:]
        proxy = args[args.index("--proxy") + 1]
        assert proxy.startswith("socks5h://"), proxy
        host, _, port = proxy[len("socks5h://"):].rpartition(":")
        with socket.create_connection((host, int(port)), timeout=5) as sock:
            sock.sendall(b"\\x05\\x01\\x00")
            print("answered %s %r" % (proxy[len("socks5h://"):], sock.recv(2)))
        """)

    def setUp(self):
        self.shells = posix_shells()
        if not self.shells:
            self.skipTest("no POSIX shell could be started")
        self.bin = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.bin, True)
        self.tmp = tempfile.mkdtemp()  # the snippet's TMPDIR: mktemp -d makes the FIFO's directory here
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.pid_file = os.path.join(self.bin, "proxy.pid")
        self.sessions = []
        self.addCleanup(self.reap)

    def reap(self):
        """Kill what every earlier run left in its session (a proxy the snippet failed to stop, a hung read)
        and close the pipes; what a test wants to find out about it, it has found out before."""
        for proc in self.sessions:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except OSError:
                pass
            proc.wait()
            proc.stdout.close()
            proc.stderr.close()
        del self.sessions[:]

    def install(self, python3_body, curl_body=None):
        """``python3`` writes its own pid down, then runs ``python3_body``; ``curl`` is the stand-in client unless
        ``curl_body`` (a shell script body) replaces it."""
        write_script(os.path.join(self.bin, "python3"),
                     "#!/bin/sh\necho $$ >'%s'\n%s" % (self.pid_file, python3_body), executable=True)
        write_script(os.path.join(self.bin, "fake_curl.py"), self.FAKE_CURL)
        if curl_body is None:
            curl_body = 'exec "%s" "%s" "$@"\n' % (sys.executable, os.path.join(self.bin, "fake_curl.py"))
        write_script(os.path.join(self.bin, "curl"), "#!/bin/sh\n" + curl_body, executable=True)

    def run_snippet(self, argv, flags="-c"):
        """``(status, stdout, stderr)`` of the snippet run by the shell ``argv`` with ``-c`` or ``-ec``."""
        self.reap()  # the run before this one, if the test made several
        for leftover in os.listdir(self.tmp):  # an earlier run's mess must not be blamed on this one
            shutil.rmtree(os.path.join(self.tmp, leftover), True)
        env = child_env(PATH=self.bin + os.pathsep + os.environ.get("PATH", ""), TMPDIR=self.tmp)
        if os.path.exists(self.pid_file):
            os.remove(self.pid_file)
        proc = subprocess.Popen(argv + [flags, README_SH_SNIPPET], cwd=ROOT, env=env, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        self.sessions.append(proc)
        try:
            out, err = proc.communicate(timeout=scaled(20))
        except subprocess.TimeoutExpired:
            self.fail("the launcher snippet hung")
        return proc.returncode, out.decode("utf-8"), err.decode("utf-8")

    def proxy_pid(self):
        """The pid the `python3` stand-in wrote (the proxy, which it replaced by exec)."""
        with open(self.pid_file) as handle:
            return int(handle.read())

    def assert_proxy_ends(self, pid):
        deadline = time.monotonic() + scaled(10)
        while not process_gone(pid):
            if time.monotonic() > deadline:
                self.fail("the proxy (pid %d) was still running after the snippet ended" % pid)
            time.sleep(0.05)

    def assert_nothing_left_in_tmp(self):
        self.assertEqual(os.listdir(self.tmp), [], "the snippet left its FIFO directory behind")

    def test_the_snippet_reads_the_address_uses_it_and_stops_the_proxy(self):
        """F1: the snippet gets the address from the FIFO, the (stand-in) client reaches the proxy through it, the
        shell exits 0, the proxy has been stopped (its port stops accepting, the process is gone) and the FIFO's
        directory is removed."""
        self.install('exec "%s" "$@"\n' % sys.executable)
        for name, shell in self.shells:
            with self.subTest(shell=name):
                status, out, err = self.run_snippet(shell)
                self.assertEqual((status, err), (0, ""), out)
                match = re.match(r"^answered (127\.0\.0\.1):([1-9][0-9]*) b'\\x05\\x00'\n$", out)
                self.assertTrue(match, out)
                deadline = time.monotonic() + scaled(10)
                while True:
                    try:
                        socket.create_connection(("127.0.0.1", int(match.group(2))), timeout=1).close()
                    except OSError:
                        break
                    if time.monotonic() > deadline:
                        self.fail("the proxy was still accepting after the snippet ended")
                    time.sleep(0.05)
                self.assert_proxy_ends(self.proxy_pid())
                self.assert_nothing_left_in_tmp()

    def test_a_proxy_that_exits_without_a_line_ends_the_snippet_with_an_error(self):
        """F1: the proxy dies before it listens (here: at once): the FIFO reaches end-of-file, the snippet does
        not hang, says "proxy.py did not start" on stderr and exits 1 without calling the client, removes its
        directory, and does the same under `set -e` (the failed `read` must not end it silently)."""
        self.install("exit 1\n")
        for name, shell in self.shells:
            for flags in ("-c", "-ec"):
                with self.subTest(shell=name, flags=flags):
                    status, out, err = self.run_snippet(shell, flags)
                    self.assertEqual((status, out), (1, ""))
                    self.assertIn("proxy.py did not start", err)
                    self.assert_nothing_left_in_tmp()

    def test_a_failing_client_keeps_its_exit_status_and_the_proxy_is_stopped(self):
        """F1: curl fails (the stand-in exits 7): the script ends with status 7, not 0 and not the trap's status,
        the proxy it started is gone (no orphan listening for ever), and no FIFO directory is left; with and
        without `set -e`."""
        self.install('exec "%s" "$@"\n' % sys.executable, curl_body="exit 7\n")
        for name, shell in self.shells:
            for flags in ("-c", "-ec"):
                with self.subTest(shell=name, flags=flags):
                    status, out, err = self.run_snippet(shell, flags)
                    self.assertEqual((status, out, err), (7, "", ""))
                    self.assert_proxy_ends(self.proxy_pid())
                    self.assert_nothing_left_in_tmp()


class ReadmeSnippetTests(unittest.TestCase):

    def test_the_readme_shows_the_snippet_the_tests_run_verbatim(self):
        """F1: README_SH_SNIPPET is inside one of the README's ```sh blocks, character for character (the README
        and the test change together, or the README advertises a launcher nobody ran)."""
        with io.open(os.path.join(ROOT, "README.md"), encoding="utf-8") as handle:
            readme = handle.read()
        blocks = re.findall(r"```sh\n(.*?)```", readme, re.S)
        self.assertTrue(blocks, "the README has no ```sh block")
        self.assertTrue(any(README_SH_SNIPPET in block for block in blocks),
                        "no ```sh block of the README contains README_SH_SNIPPET")


if __name__ == "__main__":
    unittest.main()
