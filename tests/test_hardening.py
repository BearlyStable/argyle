"""Regression tests for problems found in review.

* shutdown must finish even if a client task swallows a cancellation
  (asyncio.wait_for() does that on Python 3.8-3.11 when the cancel lands at the wrong moment),
* IP literals must not depend on the resolver thread pool,
* the connect budget is shared between the addresses of a name: a blackholed address must not use
  it up, and time an early address did not need goes to the later ones,
* a sender must be slowed down when the target does not read (no unbounded buffering),
* startup errors of any type stay silent (exit status 1) and never print a traceback,
* credentials in the environment without --auth are refused, and non-ASCII credentials work,
* the process exits promptly and with status 0 however signals arrive, and even while a lookup
  is stuck in getaddrinfo().
* running out of file descriptors (EMFILE on accept) neither kills nor wedges the listener: it serves again
  as soon as descriptors are free,
* the test harness itself: an ERROR log record fails a test wherever it is emitted (also inside
  ``assertLogs`` and while leftover tasks are cancelled), and a spinning parser fails instead of hanging.

Standard library only; nothing newer than Python 3.6.
"""

import asyncio
import concurrent.futures
import contextlib
import errno
import functools
import io
import logging
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import textwrap
import _thread
import threading
import time
import unittest
import warnings
from unittest import mock

try:
    import resource  # POSIX only
except ImportError:  # pragma: no cover
    resource = None

from tests import loopback
from tests.netutil import ipv6_loopback_available
from tests.support import (ROOT, STOP_SIGNAL_PAIRS, WINDOWS, AsyncTestCase, FakeReader, FakeWriter, child_env,
                           isolate_environment, isolated_environ, popen_kwargs, proxy, scaled,
                           send_late_signal, send_stop, signal_name, stop_signals_of_this_process)

PROXY_PY = os.path.join(ROOT, "proxy.py")


# --------------------------------------------------------------------------- helpers

class Sink(object):
    """A local TCP server that keeps every accepted connection open until the peer or close() ends it."""

    def __init__(self):
        self.writers = []
        self.server = None
        self.port = None

    async def start(self):
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]
        return self

    async def _handle(self, reader, writer):
        self.writers.append(writer)
        try:
            await reader.read(-1)
        except OSError:
            pass
        finally:
            writer.close()

    async def close(self):
        self.server.close()
        for writer in self.writers:
            writer.close()
        await asyncio.sleep(0.05)  # let the loop run the close callbacks before the test ends


def connect_request(ip, port):
    return b"\x05\x01\x00\x01" + socket.inet_aton(ip) + port.to_bytes(2, "big")


class BlockingReader(object):
    """A remote reader that never delivers data and never reaches EOF."""

    async def read(self, n=-1):
        await asyncio.get_event_loop().create_future()


class FakeTransport(object):
    def __init__(self):
        self.closed = False
        self.aborted = False

    def close(self):
        self.closed = True

    def abort(self):
        self.aborted = True

    def get_write_buffer_size(self):
        return 0


class FakeRemoteWriter(FakeWriter):
    def __init__(self):
        FakeWriter.__init__(self)
        self.transport = FakeTransport()


def fake_getaddrinfo(*addresses):
    """A replacement for loop.getaddrinfo() returning the given (ip, port) pairs, in order."""
    async def getaddrinfo(host, port, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, p)) for ip, p in addresses]
    return getaddrinfo


def free_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


# --------------------------------------------------------------------------- shutdown

class ShutdownTests(AsyncTestCase):

    def test_stop_finishes_when_tasks_swallow_several_cancellations(self):
        """stop() cancels repeatedly, so a client task that ignores a few cancels still ends."""
        async def scenario():
            sink = await Sink().start()
            sink_port = sink.port
            real_connect = proxy.connect_upstream
            entered = asyncio.Event()
            swallowed = []

            async def swallowing_connect(host, port, timeout=proxy.CONNECT_TIMEOUT):
                entered.set()
                for _ in range(3):
                    try:
                        await asyncio.sleep(30)  # a connect that is "in progress" when stop() cancels
                    except asyncio.CancelledError:
                        swallowed.append(True)  # what wait_for() does on 3.8-3.11 in the unlucky case
                return await real_connect(host, port, timeout)  # ...and the task carries on

            server = proxy.Socks5Server("127.0.0.1", 0, idle_timeout=60)
            await server.start()
            with mock.patch.object(proxy, "connect_upstream", swallowing_connect):
                reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
                writer.write(b"\x05\x01\x00" + connect_request("127.0.0.1", sink_port))
                await entered.wait()
                started = self.loop.time()
                await server.stop()
                elapsed = self.loop.time() - started
            self.assertEqual(swallowed, [True, True, True])
            self.assertLess(elapsed, 4.0)
            self.assertEqual(server.active_connections, 0)
            writer.close()
            await sink.close()
        self.run_async(scenario())

    def test_stop_finishes_whatever_moment_the_cancellation_arrives(self):
        """Sweep the cancel across event-loop hops around the completion of a connect."""
        async def scenario(hops):
            loop = asyncio.get_event_loop()
            server = proxy.Socks5Server("127.0.0.1", 0, idle_timeout=60)
            await server.start()
            stops = []

            def hop(n):
                if n == 0:
                    stops.append(asyncio.ensure_future(server.stop()))
                else:
                    loop.call_soon(hop, n - 1)

            real_open = asyncio.open_connection

            async def stub_open_connection(host=None, port=None, **kwargs):
                if "sock" in kwargs:  # an accepted client socket (the own accept loop, Windows): real streams
                    return await real_open(**kwargs)
                loop.call_soon(hop, hops)
                await asyncio.sleep(0)  # the connect "finishes" here...
                return BlockingReader(), FakeRemoteWriter()  # ...and the relay would block forever

            with mock.patch("asyncio.open_connection", stub_open_connection):
                reader, writer = await real_open("127.0.0.1", server.port)
                writer.write(b"\x05\x01\x00" + connect_request("192.0.2.1", 9))
                while not stops:
                    await asyncio.sleep(0.01)
                await asyncio.wait_for(stops[0], 3.0)
            self.assertEqual(server.active_connections, 0)
            writer.close()

        for hops in range(0, 10):
            with self.subTest(hops=hops):
                self.run_async(scenario(hops), timeout=8)


# --------------------------------------------------------------------------- connecting

class ConnectUpstreamTests(AsyncTestCase):

    def test_ip_literals_do_not_touch_the_resolver(self):
        """ATYP 1/4 and domain-typed literals connect without loop.getaddrinfo()."""
        async def scenario():
            sink = await Sink().start()
            port = sink.port

            async def no_dns(*args, **kwargs):
                raise AssertionError("getaddrinfo() must not be used for an IP literal")

            with mock.patch.object(self.loop, "getaddrinfo", no_dns):
                reader, writer = await proxy.connect_upstream("127.0.0.1", port)
                writer.close()
            await sink.close()
        self.run_async(scenario())

    def test_ip_literal_connects_even_if_the_resolver_pool_is_saturated(self):
        """Wedged DNS lookups occupy the executor; a literal CONNECT must not queue behind them."""
        executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self.addCleanup(executor.shutdown)

        async def scenario():
            sink = await Sink().start()
            port = sink.port
            self.loop.set_default_executor(executor)
            wedged = self.loop.run_in_executor(None, time.sleep, 1.5)  # a stuck lookup holds the only worker
            started = self.loop.time()
            reader, writer = await proxy.connect_upstream("127.0.0.1", port)
            elapsed = self.loop.time() - started
            writer.close()
            await sink.close()
            await wedged
            return elapsed
        self.assertLess(self.run_async(scenario(), timeout=8), 0.5)

    def test_a_hanging_first_address_does_not_starve_the_next_one(self):
        """Each address gets its share of the budget: half of it for the first of two."""
        async def scenario():
            sink = await Sink().start()
            port = sink.port
            real_open = asyncio.open_connection
            first_attempt = []

            async def open_connection(host, p, **kwargs):
                if host == "192.0.2.1":  # documentation address: pretend it swallows our SYNs
                    started = self.loop.time()
                    try:
                        await asyncio.sleep(30)
                    except asyncio.CancelledError:
                        first_attempt.append(self.loop.time() - started)
                        raise
                return await real_open(host, p, **kwargs)

            getaddrinfo = fake_getaddrinfo(("192.0.2.1", port), ("127.0.0.1", port))
            with mock.patch.object(self.loop, "getaddrinfo", getaddrinfo), \
                    mock.patch("asyncio.open_connection", open_connection):
                reader, writer = await proxy.connect_upstream("two-addresses.test", port, timeout=2.0)
            self.assertEqual(writer.get_extra_info("peername")[0], "127.0.0.1")
            self.assertEqual(len(first_attempt), 1)
            # half of the 2 s budget: neither all of it (give-all) nor a third of it (bad share)
            self.assertGreaterEqual(first_attempt[0], 0.9)
            self.assertLess(first_attempt[0], 1.8)
            writer.close()
            await sink.close()
        self.run_async(scenario())

    def test_time_an_early_address_did_not_need_goes_to_the_later_ones(self):
        """The share is of what is LEFT: a fast failure leaves more for a slow but reachable address."""
        async def scenario():
            sink = await Sink().start()
            port = sink.port
            real_open = asyncio.open_connection

            async def open_connection(host, p, **kwargs):
                if host == "192.0.2.1":  # refuses at once
                    raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")
                if host == "192.0.2.2":  # slow but reachable: needs more than a third of the budget
                    await asyncio.sleep(1.2)
                    return await real_open("127.0.0.1", p, **kwargs)
                await asyncio.sleep(30)  # the third address hangs

            getaddrinfo = fake_getaddrinfo(("192.0.2.1", port), ("192.0.2.2", port), ("192.0.2.3", port))
            with mock.patch.object(self.loop, "getaddrinfo", getaddrinfo), \
                    mock.patch("asyncio.open_connection", open_connection):
                reader, writer = await proxy.connect_upstream("three-addresses.test", port, timeout=3.0)
            self.assertEqual(writer.get_extra_info("peername")[0], "127.0.0.1")
            writer.close()
            await sink.close()
        self.run_async(scenario())

    def test_the_budget_is_shared_not_repeated_for_every_address(self):
        """Three hanging addresses together take one budget, not three."""
        async def scenario():
            async def open_connection(host, p, **kwargs):
                await asyncio.sleep(30)

            getaddrinfo = fake_getaddrinfo(("192.0.2.1", 9), ("192.0.2.2", 9), ("192.0.2.3", 9))
            with mock.patch.object(self.loop, "getaddrinfo", getaddrinfo), \
                    mock.patch("asyncio.open_connection", open_connection):
                started = self.loop.time()
                with self.assertRaises(asyncio.TimeoutError):
                    await proxy.connect_upstream("three-addresses.test", 9, timeout=0.9)
                return self.loop.time() - started
        elapsed = self.run_async(scenario())
        self.assertGreaterEqual(elapsed, 0.85)
        self.assertLess(elapsed, 1.5)

    def test_names_with_only_ipv6_addresses_are_tried(self):
        """Every address family the resolver returns is a candidate."""
        async def scenario():
            seen = []

            async def getaddrinfo(host, port, **kwargs):
                return [(socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2001:db8::1", port, 0, 0))]

            async def open_connection(host, p, **kwargs):
                seen.append((host, p))
                raise ConnectionRefusedError(errno.ECONNREFUSED, "refused")

            with mock.patch.object(self.loop, "getaddrinfo", getaddrinfo), \
                    mock.patch("asyncio.open_connection", open_connection):
                with self.assertRaises(ConnectionRefusedError):
                    await proxy.connect_upstream("ipv6-only.test", 9)
            self.assertEqual(seen, [("2001:db8::1", 9)])
        self.run_async(scenario())

    def scoped_resolution(self, scope, connect=None):
        """Patch the loop so "scoped.test" resolves to ('::1', port, 0, scope) and every other lookup (asyncio's
        own, of the zone) is real; record each sockaddr asyncio connects with. ``connect`` replaces the real
        sock_connect (None: connect for real). Returns (patchers, connected)."""
        real_getaddrinfo, real_sock_connect = self.loop.getaddrinfo, self.loop.sock_connect
        connected = []

        def getaddrinfo(host, port, **kwargs):
            # A Future, not a coroutine: Python 3.6 calls .result() on what loop.getaddrinfo() returns.
            if host == "scoped.test":
                result = self.loop.create_future()
                result.set_result([(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP, "",
                                    ("::1", port, 0, scope))])
                return result
            return real_getaddrinfo(host, port, **kwargs)

        async def sock_connect(sock, address):
            connected.append(address)
            if connect is not None:
                return await connect(sock, address)
            return await real_sock_connect(sock, address)

        patchers = (mock.patch.object(self.loop, "getaddrinfo", getaddrinfo),
                    mock.patch.object(self.loop, "sock_connect", sock_connect))
        return patchers, connected

    def assert_connected_with_scope(self, connected, port, scope):
        # Python 3.6 also writes the zone into the host ('::1%7'), later versions only into the scope id.
        self.assertEqual([(a[0].split("%")[0], a[1], a[3]) for a in connected], [("::1", port, scope)])

    def test_the_scope_of_a_resolved_address_is_what_the_socket_connects_with(self):
        """M4.5, on every platform: a name that resolves to a scoped IPv6 address is connected with that scope id,
        through asyncio's real lookup of the numeric zone. The connect is refused at the socket, so what the
        kernel does with the scope does not matter (before the fix the scope id here was 0)."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback")
        try:
            scope = socket.if_nameindex()[0][0]  # an interface that exists, so every resolver takes the zone
        except (AttributeError, OSError, IndexError):
            scope = 1

        async def refuse(sock, address):
            raise ConnectionRefusedError(errno.ECONNREFUSED, "refused by the test")

        async def scenario():
            patchers, connected = self.scoped_resolution(scope, connect=refuse)
            with patchers[0], patchers[1]:
                with self.assertRaises(ConnectionRefusedError):
                    await proxy.connect_upstream("scoped.test", 9, timeout=5.0)
            self.assert_connected_with_scope(connected, 9, scope)
        self.run_async(scenario())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux connects to ::1 whatever its scope id")
    def test_the_scope_of_a_resolved_address_reaches_the_connecting_socket(self):
        """M4.5, with asyncio's real resolution and a real connect: a name that resolves to a scoped IPv6 address
        is connected with that scope id. Loopback ignores the scope, so the sockaddr given to sock_connect() is
        what shows it arrived (before the fix it was ('::1', port, 0, 0))."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback")

        async def scenario():
            server = await asyncio.start_server(lambda r, w: w.close(), "::1", 0)
            port = server.sockets[0].getsockname()[1]
            patchers, connected = self.scoped_resolution(7)
            try:
                with patchers[0], patchers[1]:
                    reader, writer = await proxy.connect_upstream("scoped.test", port, timeout=5.0)
                writer.close()
            finally:
                server.close()
            self.assert_connected_with_scope(connected, port, 7)
        self.run_async(scenario())

    @unittest.skipUnless(sys.platform.startswith("linux"), "the accept-queue blackhole is Linux behaviour")
    def test_really_blackholed_first_address_falls_through(self):
        """No mocks on the connect path: a listener with a full accept queue drops SYNs."""
        blackhole = socket.socket()
        self.addCleanup(blackhole.close)
        try:
            blackhole.bind(("127.0.0.2", 0))
        except OSError:
            self.skipTest("127.0.0.2 is not available as a loopback address")
        blackhole.listen(1)
        port = blackhole.getsockname()[1]
        fillers = []
        for _ in range(5):
            filler = socket.socket()
            filler.setblocking(False)
            try:
                filler.connect(("127.0.0.2", port))
            except (BlockingIOError, OSError):
                pass
            fillers.append(filler)
            self.addCleanup(filler.close)

        async def scenario():
            live = await asyncio.start_server(lambda r, w: w.close(), "127.0.0.1", port)
            await asyncio.sleep(0.2)  # let the fillers occupy the accept queue
            getaddrinfo = fake_getaddrinfo(("127.0.0.2", port), ("127.0.0.1", port))
            with mock.patch.object(self.loop, "getaddrinfo", getaddrinfo):
                started = self.loop.time()
                reader, writer = await proxy.connect_upstream("two-addresses.test", port, timeout=2.0)
                elapsed = self.loop.time() - started
            self.assertEqual(writer.get_extra_info("peername")[0], "127.0.0.1")
            writer.close()
            live.close()
            return elapsed
        self.assertLess(self.run_async(scenario(), timeout=8), 1.9)


# --------------------------------------------------------------------------- forwarding

class BackpressureTests(AsyncTestCase):

    def test_a_sender_is_stalled_while_the_target_does_not_read(self):
        """Without drain() after each write the proxy would buffer everything a fast client sends."""
        async def scenario():
            async def deaf(reader, writer):  # accepts, never reads
                try:
                    await asyncio.sleep(3600)
                finally:
                    writer.close()

            target = await asyncio.start_server(deaf, "127.0.0.1", 0, limit=1024)
            target_port = target.sockets[0].getsockname()[1]
            server = proxy.Socks5Server("127.0.0.1", 0)
            await server.start()
            reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
            writer.write(b"\x05\x01\x00" + connect_request("127.0.0.1", target_port))
            await reader.readexactly(2 + 10)
            chunk = b"x" * (256 * 1024)
            sent, stalled = 0, False
            while sent < 128 * 1024 * 1024:
                writer.write(chunk)
                try:
                    await asyncio.wait_for(writer.drain(), 1.0)
                except asyncio.TimeoutError:
                    stalled = True
                    break
                sent += len(chunk)
            writer.transport.abort()  # megabytes are still queued and will never be flushed
            await server.stop()
            target.close()
            await asyncio.sleep(0.05)  # let the loop run the close callbacks
            self.assertTrue(stalled, "sent %d MiB without ever being slowed down" % (sent >> 20))
            self.assertLess(sent, 64 * 1024 * 1024)
        self.run_async(scenario(), timeout=30)


class VerboseLogTests(AsyncTestCase):

    def test_the_log_counts_bytes_in_the_right_direction(self):
        """'N bytes up' is client -> target, 'M bytes down' is target -> client."""
        async def scenario():
            async def target_handler(reader, writer):
                await reader.readexactly(5)  # 5 bytes arrive from the client...
                writer.write(b"goodbye")  # ...and 7 go back
                await writer.drain()
                writer.close()

            target = await asyncio.start_server(target_handler, "127.0.0.1", 0)
            target_port = target.sockets[0].getsockname()[1]
            server = proxy.Socks5Server("127.0.0.1", 0)
            await server.start()
            with self.assertLogs("socks5", level="INFO") as logs:
                reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
                writer.write(b"\x05\x01\x00" + connect_request("127.0.0.1", target_port))
                await reader.readexactly(2 + 10)
                writer.write(b"hello")
                self.assertEqual(await reader.read(-1), b"goodbye")
                writer.close()
                while server.active_connections:
                    await asyncio.sleep(0.01)
            self.assertTrue(any("5 bytes up, 7 bytes down" in line for line in logs.output), logs.output)
            await server.stop()
            target.close()
        self.run_async(scenario())

    def test_a_hostile_name_cannot_forge_or_reorder_log_lines(self):
        """read_request() refuses ASCII control characters, but U+0085, U+2028 and U+2029 also start a new
        line for Unicode-aware readers and U+202E reorders the text. Such names are answered (REP 04, they
        fail IDNA encoding before any lookup) and logged, so the log must show them escaped: in the target,
        in the error text that quotes them (U+FFFD is printable, so repr() leaves it raw), and with a
        literal backslash escaped as well, so that a name cannot imitate an escape."""
        names = ("evil\u2028FAKE forged line", "evil\u0085NEL", "evil\u2029PS", "evil\u202eexe.txt",
                 "a\ufffdb.example", "back\\slash\u2028")
        real_getaddrinfo = socket.getaddrinfo
        resolver_errors = {}

        def recording_getaddrinfo(host, *args, **kwargs):
            try:
                return real_getaddrinfo(host, *args, **kwargs)
            except Exception as exc:
                resolver_errors[host] = exc
                raise

        async def scenario():
            server = proxy.Socks5Server("127.0.0.1", 0)
            await server.start()
            with self.assertLogs("socks5", level="INFO") as logs, \
                    mock.patch.object(socket, "getaddrinfo", recording_getaddrinfo):
                for name in names:
                    raw = name.encode("utf-8")
                    reader, writer = await asyncio.open_connection("127.0.0.1", server.port)
                    writer.write(b"\x05\x01\x00" + b"\x05\x01\x00\x03" + bytes((len(raw),)) + raw
                                 + (80).to_bytes(2, "big"))
                    reply = await reader.readexactly(2 + 10)
                    self.assertEqual(reply[2:4], b"\x05\x04", "REP 04 expected for %r" % name)
                    writer.close()
                while server.active_connections:
                    await asyncio.sleep(0.01)
            await server.stop()
            return logs.output

        output = self.run_async(scenario())
        for name in names:  # no DNS traffic: each name failed IDNA encoding before the resolver
            self.assertIsInstance(resolver_errors.get(name), UnicodeError, ascii(name))
        text = "\n".join(output)
        self.assertEqual(len(text.splitlines()), len(output), "a log record was split into several lines")
        self.assertEqual([char for char in text if ord(char) > 127], [], "raw non-ASCII text reached the log")
        for escaped in ("\\u2028", "\\x85", "\\u2029", "\\u202e", "\\ufffd", "back\\\\slash\\u2028"):
            self.assertIn(escaped, text)


# --------------------------------------------------------------------------- command line

def run_proxy(args, env=None, timeout=scaled(20)):
    """Run proxy.py to completion; returns (returncode, stdout, stderr)."""
    loopback.check_child_argv(args)
    process = subprocess.Popen([sys.executable, PROXY_PY] + args, stdin=subprocess.DEVNULL,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env or child_env(),
                               **popen_kwargs())
    try:
        out, err = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        process.kill()
        out, err = process.communicate()
        raise
    return process.returncode, out, err


class Running(object):
    """proxy.py as a subprocess, terminated on exit from the ``with`` block."""

    def __init__(self, args=(), env=None):
        loopback.check_child_argv(args)
        self.port = free_port()
        self.process = subprocess.Popen(
            [sys.executable, PROXY_PY, "--port", str(self.port)] + list(args), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env or child_env(), **popen_kwargs())

    def stop(self, sig=None):
        """Send the platform's graceful stop (SIGTERM; CTRL_BREAK_EVENT on Windows) or ``sig``."""
        send_stop(self.process, sig)

    def __enter__(self):
        deadline = time.time() + scaled(10)
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return self
            except OSError:
                if self.process.poll() is not None:
                    break
                time.sleep(0.05)
        self.__exit__()
        raise AssertionError("proxy.py did not start listening")

    def __exit__(self, *exc_info):
        if self.process.poll() is None:
            self.process.kill()
        self.process.wait()
        for stream in (self.process.stdout, self.process.stderr):
            if stream is not None:
                stream.close()


class StartupErrorTests(unittest.TestCase):

    def test_malformed_host_exits_1_silently(self):
        """UnicodeError (not an OSError) from an unencodable --host must not print a traceback."""
        status, out, err = run_proxy(["--host", "a..b", "--port", "0"])
        self.assertEqual((status, out, err), (1, b"", b""))

    def test_unresolvable_host_exits_1_silently(self):
        """A --host that cannot be resolved is a silent startup failure."""
        # glibc's getaddrinfo() rejects a scope on an IPv6 address that is not link-local with EAI_NONAME, without
        # asking anyone. A name such as 300.300.300.300 goes to the DNS server instead: a query that leaves the
        # machine (constraint 7), and with a nameserver that does not answer it takes 20 s or more, longer than
        # run_proxy() waits.
        status, out, err = run_proxy(["--host", "::1%nosuchif0", "--port", "0"])
        self.assertEqual((status, out, err), (1, b"", b""))

    def test_startup_error_is_explained_with_verbose(self):
        """--verbose says why it could not start, without a traceback."""
        status, out, err = run_proxy(["--host", "a..b", "--port", "0", "--verbose"])
        self.assertEqual((status, out), (1, b""))
        self.assertIn(b"cannot listen", err)
        self.assertNotIn(b"Traceback", err)


class InProcessMainCase(unittest.TestCase):
    """Base for the tests that run proxy.main() inside the test process.

    main() changes global state: the current event loop, logging, warning filters and, because it
    leaves its loop open on purpose, signal handlers. All of it is put back afterwards. Windows (and a
    loop without ``add_signal_handler``) uses ``signal.signal`` handlers, which unlike the loop's own
    survive ``loop.close()``; left in place they would call into a dead loop in whatever test runs next.
    """

    def setUp(self):
        # Registered first, so it runs last: after the loops are closed (which give SIGINT/SIGTERM back
        # their defaults on POSIX), the handlers the process had before the test are put back.
        self.addCleanup(self._restore_signal_handlers, {
            sig: signal.getsignal(sig) for sig in stop_signals_of_this_process()})
        self.addCleanup(logging.disable, logging.NOTSET)
        # main() reads the credentials from os.environ and argparse the colour settings: what the caller has
        # exported (even empty) would make every run here a usage error. Tests that want them set them
        # themselves (isolated_environ(...)); the caller's environment is back when the test is over.
        isolate_environment(self)
        catcher = warnings.catch_warnings()
        catcher.__enter__()
        self.addCleanup(catcher.__exit__, None, None, None)
        self.addCleanup(asyncio.set_event_loop, None)  # main() installs its own loop
        self.loops = []
        real_new_event_loop = asyncio.new_event_loop

        def spy():
            loop = real_new_event_loop()
            self.loops.append(loop)
            self.prepare_loop(loop)
            return loop
        patcher = mock.patch("asyncio.new_event_loop", spy)
        patcher.start()
        self.addCleanup(patcher.stop)
        # main() leaves its loop open (see below), so close it here: that also gives SIGINT and
        # SIGTERM back their default handlers. Runs before the cleanups registered above.
        self.addCleanup(lambda: [loop.close() for loop in self.loops])

    @staticmethod
    def _restore_signal_handlers(saved):
        for sig, handler in saved.items():
            signal.signal(sig, handler)

    def prepare_loop(self, loop):
        """Hook: change the loop main() is about to use."""

    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        # main() --verbose calls logging.basicConfig(), which does nothing once the root logger has a handler,
        # and a silent main() calls logging.disable(CRITICAL), which stays: a later verbose run in this process
        # would capture nothing. Each run starts as a fresh process would (no root handlers, logging enabled)
        # and the logging state is put back afterwards.
        first_loop = len(self.loops)
        root = logging.getLogger()
        saved_handlers, saved_level, saved_proxy_level = root.handlers[:], root.level, proxy.log.level
        saved_disable = root.manager.disable
        root.handlers[:] = []
        logging.disable(logging.NOTSET)
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = proxy.main(list(argv))
        finally:
            for handler in root.handlers:
                handler.close()
            root.handlers[:] = saved_handlers
            root.setLevel(saved_level)
            proxy.log.setLevel(saved_proxy_level)
            logging.disable(saved_disable)
        # main() leaves its loop open, so whatever it did not end stays on it: nothing may be left running
        # (a forgotten stopping.cancel() in _run leaves its stop.wait() task pending, for example).
        all_tasks = getattr(asyncio, "all_tasks", None) or asyncio.Task.all_tasks  # 3.6 spelling
        for loop in self.loops[first_loop:]:
            left = [task for task in all_tasks(loop) if not task.done()]
            self.assertEqual(left, [], "main() returned with unfinished tasks on its loop")
        return status, out.getvalue(), err.getvalue()


class MainInProcessTests(InProcessMainCase):

    def test_empty_credentials_without_auth_exit_2_before_any_server_is_made(self):
        """An empty SOCKS5_USER or SOCKS5_PASS without --auth is refused before a server (and so any
        listening socket) exists: present counts as set, so an empty placeholder never starts it open."""
        for env in ({"SOCKS5_USER": "", "SOCKS5_PASS": ""}, {"SOCKS5_USER": ""}, {"SOCKS5_PASS": ""}):
            with self.subTest(env=env):
                del self.loops[:]  # a loop a failing subtest made must not fail the next one
                with isolated_environ(**env), mock.patch.object(
                        proxy, "Socks5Server", side_effect=AssertionError("a server was made")) as server_class:
                    with self.assertRaises(SystemExit) as caught:
                        self.run_main("--port", "0", "--verbose")
                self.assertEqual(caught.exception.code, 2)
                server_class.assert_not_called()
                self.assertEqual(self.loops, [], "main() got as far as making its event loop")

    def test_an_unexpected_startup_error_exits_1_silently(self):
        """Any exception while starting, not just OSError/ValueError, is a silent exit status 1."""
        with mock.patch.object(proxy.Socks5Server, "start", side_effect=RuntimeError("boom")):
            self.assertEqual(self.run_main("--port", "0"), (1, "", ""))

    def test_the_loop_and_its_signal_handlers_are_still_in_place_when_main_returns(self):
        """Closing the loop removes its signal handlers one by one, and a second signal in that moment
        kills the process or prints a traceback; so main() leaves them for the exit that follows."""
        if WINDOWS:
            # os.kill(os.getpid(), SIGINT) is TerminateProcess on Windows: it would end the test runner.
            interrupt = _thread.interrupt_main  # a simulated SIGINT: runs the Python-level handler
        else:
            interrupt = functools.partial(os.kill, os.getpid(), signal.SIGINT)  # safe even if unhandled
        timer = threading.Timer(0.5, interrupt)
        timer.start()
        self.addCleanup(timer.cancel)
        self.assertEqual(self.run_main("--port", "0"), (0, "", ""))
        loop = self.loops[0]
        self.assertFalse(loop.is_closed())
        if WINDOWS:  # no add_signal_handler there: signal.signal() handlers of the proxy's own are installed
            for sig in stop_signals_of_this_process():
                handler = signal.getsignal(sig)
                self.assertTrue(callable(handler) and handler is not signal.default_int_handler,
                                "%s has handler %r" % (signal_name(sig), handler))
        else:
            self.assertIsNot(signal.getsignal(signal.SIGINT), signal.default_int_handler)
            self.assertNotEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)


class _CountedErrors(logging.Handler):
    """The ERROR records of one logger, to compare with what the log output says."""

    def __init__(self):
        logging.Handler.__init__(self, level=logging.ERROR)
        self.records = []

    def emit(self, record):
        self.records.append(record)


class LogForgeryMainTests(InProcessMainCase):
    """What main() writes for --verbose cannot be made to look like log records by anything an exception carries.

    The message of a record goes through _loggable(); the traceback that follows it is formatted by logging and
    used to bypass it: an exception text with a newline and a timestamp wrote a line at column 0 that looks like
    a record (and U+2028, a carriage return or an escape sequence did their own damage on a terminal or in a
    viewer that splits lines). The exception block is now escaped like a message, line by line, and every line
    of it is indented, so nothing in it can start a record. The tests use the real logging set-up of main().
    """

    FORGED_TIMESTAMP = "1999-01-01 00:00:00,000"  # no real record has this one
    HOSTILE = (u"boom\n%s INFO 10.0.0.1:1 -> bank.example:443: connected from 10.0.0.2:2 (FORGED)"
               u"\u2028next\r%s ERROR 10.0.0.1:1 (FORGED after a carriage return)\x1b[2J" % (
                   FORGED_TIMESTAMP, FORGED_TIMESTAMP))
    RECORD = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} ")

    def setUp(self):
        InProcessMainCase.setUp(self)
        self.counted = _CountedErrors()
        proxy.log.addHandler(self.counted)
        self.addCleanup(proxy.log.removeHandler, self.counted)

    def assert_cannot_forge(self, err):
        """Nothing in ``err`` can pass for a record that was not logged, and the exception is still all there."""
        stray = sorted(set(ch for ch in err if not (ch == "\n" or " " <= ch <= "~")))
        self.assertEqual(stray, [], "raw non-ASCII or control characters on stderr")
        lines = err.split("\n")
        self.assertEqual([line for line in lines if line.startswith("1999-")], [], "a forged record")
        records = [line for line in lines if self.RECORD.match(line)]
        errors = [line for line in records if line[24:].startswith("ERROR ")]
        self.assertEqual(len(errors), len(self.counted.records), err)  # one line per ERROR record that was logged
        block = [line for line in lines if line.strip() and not self.RECORD.match(line)]
        self.assertEqual([line for line in block if not line.startswith("    ")], [], "lines of an exception block not indented")
        text = "\n".join(block)
        self.assertIn("Traceback (most recent call last):", text)  # the traceback itself is still there ...
        self.assertTrue(any(line.lstrip().startswith("File ") for line in block), err)  # ... frame by frame
        self.assertIn("FORGED", text)  # ... and so is the exception's text, defanged
        self.assertIn("\\u2028", text)

    def test_the_traceback_of_a_startup_error_cannot_forge_a_record(self):
        """An exception out of start() whose text carries a fake record, U+2028, a carriage return and an escape
        sequence: --verbose logs it with a traceback; stderr is ASCII, the fake line is not a line of its own and
        every line of the traceback is indented."""
        with mock.patch.object(proxy.Socks5Server, "start", side_effect=RuntimeError(self.HOSTILE)):
            status, out, err = self.run_main("--port", "0", "--verbose")
        self.assertEqual((status, out), (1, ""))
        self.assertEqual(len(self.counted.records), 1)
        self.assert_cannot_forge(err)

    def test_the_traceback_of_an_internal_error_on_the_connect_path_cannot_forge_a_record_and_comes_once(self):
        """A client whose connect step raises that exception (five times, by a real client on a real socket): five
        ERROR records, the exception's text escaped in each, one traceback in all (one place), none of it forged."""
        async def connect_stub(host, port, timeout=None):
            raise RuntimeError(self.HOSTILE)

        port = free_port()
        replies = []
        interrupt = _thread.interrupt_main if WINDOWS else functools.partial(os.kill, os.getpid(), signal.SIGINT)

        def client():
            try:
                for attempt in range(5):
                    deadline = time.time() + scaled(20)
                    while True:
                        try:
                            sock = socket.create_connection(("127.0.0.1", port), 2)
                            break
                        except OSError:  # the proxy is not listening yet
                            if time.time() > deadline:
                                return
                            time.sleep(0.05)
                    with contextlib.closing(sock):
                        sock.settimeout(10)
                        sock.sendall(b"\x05\x01\x00")
                        sock.recv(2)
                        sock.sendall(b"\x05\x01\x00\x01\x7f\x00\x00\x01\x00\x09")
                        replies.append(sock.recv(64))
            except OSError as exc:
                replies.append(exc)
            finally:
                interrupt()

        thread = threading.Thread(target=client)
        thread.daemon = True
        self.addCleanup(thread.join, 10)
        with mock.patch.object(proxy, "connect_upstream", connect_stub):
            thread.start()
            status, out, err = self.run_main("--port", str(port), "--verbose")
        self.assertEqual((status, out), (0, ""))
        self.assertEqual(replies, [b"\x05\x01\x00\x01\x00\x00\x00\x00\x00\x00"] * 5)
        self.assertEqual(len(self.counted.records), 5)
        self.assertEqual(err.count("Traceback"), 1, err)
        self.assert_cannot_forge(err)


class LostListenerMainTests(InProcessMainCase):
    """M4.3 through main(): an accept loop that ends outside stop() ends the proxy with status 1.

    The proxy's own accept loop (the Windows default) is forced on, and the loop main() makes gets a
    sock_accept() that raises RuntimeError: before M4.3 that ended the only accept task and main() kept
    waiting for a signal. A watchdog sends the stop after WATCHDOG seconds, so code that does not notice the
    loss fails the test (status 0) instead of hanging it.
    """

    WATCHDOG = 10.0

    def setUp(self):
        InProcessMainCase.setUp(self)
        self.fail_accept = False
        self.failure_offset = None  # iterations between the stop and the failure, see time_failure_against_stop
        self.failure_on_cancel = False  # the accept answers the cancellation by a failure

    def prepare_loop(self, loop):
        if self.fail_accept:
            async def sock_accept(listener):
                raise RuntimeError("injected accept failure")
            loop.sock_accept = sock_accept
        if self.failure_offset is not None:
            self.time_failure_against_stop(loop, self.failure_offset)
        if self.failure_on_cancel:
            async def sock_accept(listener):
                try:
                    await loop.create_future()  # never resolves: only a cancellation ends it
                except asyncio.CancelledError:
                    raise RuntimeError("accept failed while stopping")
            loop.sock_accept = sock_accept

    def time_failure_against_stop(self, loop, offset):
        """Make the accept fail ``offset`` loop iterations after the stop is delivered (before it for a negative
        offset), without a real signal: ``_run``'s stop callback is called by hand, once the accept is waiting.
        The accept fails the way the selector loop's does: a callback sets an exception on the future that
        sock_accept() awaits."""
        waiting, stops = [], []

        def fail():
            for future in waiting:
                if not future.done():
                    future.set_exception(RuntimeError("late accept failure"))

        def after(n, what):
            if n <= 0:
                what()
            else:
                loop.call_soon(after, n - 1, what)

        def stop_and_fail():
            if offset >= 0:
                stops[0]()
                after(offset, fail)
            else:
                fail()
                after(-offset, stops[0])

        async def sock_accept(listener):
            future = loop.create_future()
            waiting.append(future)
            if len(waiting) == 1:
                loop.call_later(0.05, stop_and_fail)  # the proxy is up and waiting in asyncio.wait()
            return await future

        loop.sock_accept = sock_accept
        loop.add_signal_handler = lambda sig, callback, *args: stops.append(callback)

    def stop_after(self, delay):
        """Deliver a stop (SIGINT) to this process after ``delay`` seconds, as Ctrl-C would."""
        if WINDOWS:
            # os.kill(os.getpid(), SIGINT) is TerminateProcess on Windows: it would end the test runner.
            interrupt = _thread.interrupt_main  # a simulated SIGINT: runs the Python-level handler
        else:
            interrupt = functools.partial(os.kill, os.getpid(), signal.SIGINT)
        timer = threading.Timer(delay, interrupt)
        timer.start()
        self.addCleanup(timer.cancel)  # registered after setUp's cleanups, so it runs before they do

    def test_a_lost_accept_loop_exits_1_silently(self):
        """Without --verbose: status 1 and no output, at once (not after the watchdog's stop)."""
        self.fail_accept = True
        self.stop_after(self.WATCHDOG)
        started = time.monotonic()
        self.assertEqual(self.run_main("--port", "0"), (1, "", ""))
        self.assertLess(time.monotonic() - started, self.WATCHDOG / 2)

    def test_a_lost_accept_loop_is_reported_with_verbose_and_never_shows_the_credentials(self):
        """With --verbose: status 1, nothing on stdout, and on stderr the listener, the exception with its
        traceback and the exit line; with --auth neither credential appears. Two verbose runs in one test also
        show that the harness captures the second one."""
        user, password = "lost-listener-user", "lost-listener-s3cret"
        self.fail_accept = True
        runs = (("plain", ("--port", "0", "--verbose"), {}),
                ("auth", ("--port", "0", "--verbose", "--auth"), {"SOCKS5_USER": user, "SOCKS5_PASS": password}))
        for name, argv, env in runs:
            with self.subTest(run=name):
                self.stop_after(self.WATCHDOG)  # one per run: code that misses the loss waits for it each time
                with isolated_environ(**env):
                    status, out, err = self.run_main(*argv)
                self.assertEqual((status, out), (1, ""), err)
                self.assertIn("stopped accepting on 127.0.0.1:", err)  # first: the checks below need output
                self.assertIn("RuntimeError: injected accept failure", err)
                self.assertIn("Traceback", err)
                self.assertIn("no longer accepting connections", err)
                self.assertNotIn(user, err)
                self.assertNotIn(password, err)

    def test_a_failure_right_after_the_stop_is_reported_and_the_status_says_so(self):
        """The status always agrees with the log: an accept failure that is logged as "stopped accepting" (ERROR,
        with its traceback) makes main() return 1, however many loop iterations it comes before or after the
        stop signal's callback, as long as it is logged at all. Where exactly the window ends depends on the
        Python version, so the offsets are swept; the failure that comes first must be a loss on any of them."""
        logged = {}
        for offset in range(-2, 9):
            with self.subTest(offset=offset):
                self.failure_offset = offset
                status, out, err = self.run_main("--port", "0", "--verbose")
                self.assertEqual(out, "")
                logged[offset] = "stopped accepting on 127.0.0.1:" in err
                if logged[offset]:
                    self.assertIn("RuntimeError: late accept failure", err)
                    self.assertIn("Traceback", err)
                self.assertEqual(status, 1 if logged[offset] else 0,
                                 "status %d, but the failure %s logged as lost:\n%s"
                                 % (status, "was" if logged[offset] else "was not", err))
        self.assertTrue(logged[-2] and logged[0], "a failure before or with the stop must be reported")

    def test_a_failure_while_stop_is_closing_is_not_a_loss(self):
        """An accept that fails because it is being stopped (here: it answers the cancellation by raising) is
        no loss: status 0, and no "stopped accepting", ERROR or exit line, silent without --verbose."""
        self.failure_on_cancel = True
        self.stop_after(0.5)
        self.assertEqual(self.run_main("--port", "0"), (0, "", ""))
        self.stop_after(0.5)
        status, out, err = self.run_main("--port", "0", "--verbose")
        self.assertEqual((status, out), (0, ""), err)
        self.assertIn("listening on 127.0.0.1:", err)
        for text in ("stopped accepting", "no longer accepting", "ERROR", "WARNING", "Traceback"):
            self.assertNotIn(text, err)

    def test_a_normal_stop_is_still_0_and_quiet(self):
        """Control: with a working accept loop a stop is status 0 and nothing is reported as lost."""
        for argv in (("--port", "0"), ("--port", "0", "--verbose")):
            with self.subTest(argv=argv):
                self.stop_after(0.5)
                status, out, err = self.run_main(*argv)
                self.assertEqual((status, out), (0, ""), err)
                if "--verbose" in argv:
                    self.assertIn("listening on 127.0.0.1:", err)
                    self.assertNotIn("stopped accepting", err)
                    self.assertNotIn("ERROR", err)
                else:
                    self.assertEqual(err, "")


class SignalFallbackTests(InProcessMainCase):
    """Where the loop has no ``add_signal_handler`` (every loop on Windows) the proxy uses ``signal.signal``.

    The loop main() gets is made to raise NotImplementedError from ``add_signal_handler``, as the
    Proactor loop does, so this exercises the fallback on Linux too. main() runs in the test's main
    thread, as it must for signals; a second thread waits until the server is up and then sends
    the signal. A SIGINT that the proxy has not taken over would be a KeyboardInterrupt out of main(),
    and SIGTERM would end the whole test run, so SIGTERM is caught by a recorder first: a proxy that
    forgets to install its handler then fails the test instead of killing the runner.
    """

    DEADLINE = 2.0  # seconds from the signal to main() returning; passing runs take a few milliseconds

    def prepare_loop(self, loop):
        def add_signal_handler(sig, callback, *args):
            raise NotImplementedError("this loop has no signal support")
        loop.add_signal_handler = add_signal_handler
        if not WINDOWS:
            # Like the Proactor loop (3.8+), which points the wakeup fd at its self-pipe so that a signal
            # arriving just before it blocks still wakes it; without this, a signal landing between the
            # loop's last check and epoll_wait() would sleep until the watchdog (seen on 3.6 in CI).
            previous = signal.set_wakeup_fd(loop._csock.fileno())
            self.addCleanup(signal.set_wakeup_fd, previous)  # runs before the loop is closed

    def setUp(self):
        InProcessMainCase.setUp(self)
        self.leaked = []  # signals that reached the test's own recorder: the proxy did not handle them
        self.started = threading.Event()
        self.signalled_at = []
        real_start = proxy.Socks5Server.start
        test = self

        async def start(server):
            await real_start(server)
            test.started.set()

        patcher = mock.patch.object(proxy.Socks5Server, "start", start)
        patcher.start()
        self.addCleanup(patcher.stop)
        for name in ("SIGTERM", "SIGBREAK"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), lambda signum, frame: self.leaked.append(signum))

    @staticmethod
    def deliver(sig):
        """Send ``sig`` to this process, to its main thread (where the Python-level handler runs)."""
        if not WINDOWS:
            # A real signal: it interrupts the main thread's select() and the handler then wakes the loop
            # up. pthread_kill() rather than os.kill(): the kernel may give a process-wide signal to
            # any thread, and one that lands on the sender leaves the main thread asleep in select().
            signal.pthread_kill(threading.main_thread().ident, sig)
        elif sig == signal.SIGINT:
            _thread.interrupt_main()  # os.kill(getpid(), SIGINT) would be TerminateProcess here
        else:
            signal.raise_signal(sig)  # runs the C-level handler (CRT raise()); Python 3.8+, as is Windows support

    def signal_when_started(self, sig):
        """From a thread: wait until the server listens, then deliver ``sig``. A watchdog gets main()
        out of a run that never ends, so a broken proxy fails the test instead of hanging the suite."""
        def run():
            if not self.started.wait(10):
                self.deliver(signal.SIGINT)
                return
            self.signalled_at.append(time.monotonic())
            self.deliver(sig)
        thread = threading.Thread(target=run)
        thread.daemon = True
        thread.start()
        self.addCleanup(thread.join, 5)
        # A real signal (not interrupt_main(), which cannot wake a main thread asleep in select()).
        watchdog = threading.Timer(15, self.deliver, (signal.SIGINT,))
        watchdog.start()
        self.addCleanup(watchdog.cancel)

    def run_and_time(self):
        try:
            result = self.run_main("--port", "0")
        except KeyboardInterrupt:  # as an exception it would abort the whole test run, not fail one test
            self.fail("KeyboardInterrupt escaped from main(): a signal was not handled by the proxy")
        self.assertTrue(self.signalled_at, "the proxy never started listening")
        elapsed = time.monotonic() - self.signalled_at[0]
        self.assertEqual(self.leaked, [], "the signal reached the test's recorder: the proxy had not taken it over")
        self.assertEqual(result, (0, "", ""))
        self.assertLess(elapsed, self.DEADLINE)

    def test_sigint_stops_the_proxy_cleanly_and_silently(self):
        """The signal fallback: SIGINT ends main() with status 0, no output, no KeyboardInterrupt, at once;
        the handler stays installed (a second Ctrl-C after main() returns finds a handler, not the default)."""
        self.signal_when_started(signal.SIGINT)
        self.run_and_time()
        self.assertFalse(self.loops[0].is_closed())
        self.assertIsNot(signal.getsignal(signal.SIGINT), signal.default_int_handler)

    @unittest.skipIf(WINDOWS, "SIGTERM cannot be raised at the main thread from another thread on Windows; "
                              "Ctrl-Break (SIGBREAK) is the Windows counterpart, tested separately")
    def test_sigterm_stops_the_proxy_cleanly_and_silently(self):
        """The signal fallback: SIGTERM ends main() with status 0 and no output, within 2 s."""
        self.signal_when_started(signal.SIGTERM)
        self.run_and_time()
        self.assertNotEqual(signal.getsignal(signal.SIGTERM), signal.SIG_DFL)

    @unittest.skipUnless(hasattr(signal, "SIGBREAK"), "SIGBREAK (Ctrl-Break) exists on Windows only")
    def test_sigbreak_stops_the_proxy_cleanly_and_silently(self):
        """The signal fallback: Ctrl-Break (SIGBREAK) ends main() with status 0 and no output, within 2 s."""
        self.signal_when_started(signal.SIGBREAK)
        self.run_and_time()

    def second_signal_during_shutdown(self, first, second):
        """Deliver ``second`` from inside stop(), that is while main() shuts down, deterministically."""
        real_stop = proxy.Socks5Server.stop
        delivered = []

        async def stop(server):
            delivered.append(second)
            self.deliver(second)  # handled in this thread at the next bytecode boundary
            await asyncio.sleep(0)
            await real_stop(server)

        with mock.patch.object(proxy.Socks5Server, "stop", stop):
            self.signal_when_started(first)
            self.run_and_time()
        self.assertEqual(delivered, [second])

    def test_a_second_sigint_during_shutdown_changes_nothing(self):
        """A second Ctrl-C while the proxy shuts down is harmless: status 0, no KeyboardInterrupt, no output."""
        self.second_signal_during_shutdown(signal.SIGINT, signal.SIGINT)

    @unittest.skipIf(WINDOWS, "see test_sigterm_stops_the_proxy_cleanly_and_silently")
    def test_a_second_sigterm_during_shutdown_changes_nothing(self):
        """A second SIGTERM while the proxy shuts down is harmless: status 0 and no output."""
        self.second_signal_during_shutdown(signal.SIGTERM, signal.SIGTERM)

    @unittest.skipIf(WINDOWS, "see test_sigterm_stops_the_proxy_cleanly_and_silently")
    def test_sigint_after_sigterm_during_shutdown_changes_nothing(self):
        """SIGTERM then Ctrl-C while shutting down: status 0 and no output."""
        self.second_signal_during_shutdown(signal.SIGTERM, signal.SIGINT)


class CredentialTests(unittest.TestCase):

    def test_credentials_in_the_environment_without_auth_are_refused(self):
        """A forgotten --auth must not silently leave an open proxy behind."""
        for env in (child_env(SOCKS5_USER="alice", SOCKS5_PASS="pw"), child_env(SOCKS5_PASS="pw"),
                    child_env(SOCKS5_USER="alice")):
            with self.subTest(env=sorted(k for k in env if k.startswith("SOCKS5_"))):
                status, out, err = run_proxy(["--port", "0"], env=env)
                self.assertEqual((status, out), (2, b""))
                self.assertIn(b"--auth", err)
                self.assertNotIn(b"pw", err.replace(b"--port", b""))

    def test_non_ascii_credentials_work_end_to_end(self):
        """The environment bytes are compared with the bytes the client sends, whatever the locale."""
        user, password = u"usér".encode("utf-8"), u"pässwörd".encode("utf-8")
        env = child_env(SOCKS5_USER=os.fsdecode(user), SOCKS5_PASS=os.fsdecode(password))
        with Running(["--auth"], env=env) as running:
            for name, good in (("correct", True), ("wrong", False)):
                with self.subTest(credentials=name):
                    sock = socket.create_connection(("127.0.0.1", running.port), timeout=5)
                    self.addCleanup(sock.close)
                    sock.sendall(b"\x05\x01\x02")
                    self.assertEqual(sock.recv(2), b"\x05\x02")
                    sent = password if good else password + b"x"
                    sock.sendall(b"\x01" + bytes((len(user),)) + user + bytes((len(sent),)) + sent)
                    self.assertEqual(sock.recv(2), b"\x01\x00" if good else b"\x01\x01")


class ShutdownProcessTests(unittest.TestCase):

    def _open_connections(self, port, target_port, established=4, half_open=3):
        sockets = []
        for _ in range(established):
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.sendall(b"\x05\x01\x00")
            sock.recv(2)
            sock.sendall(connect_request("127.0.0.1", target_port))
            self.assertEqual(sock.recv(10)[:2], b"\x05\x00")
            sockets.append(sock)
        for _ in range(half_open):  # greeting sent, request never finished
            sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            sock.sendall(b"\x05\x01")
            sockets.append(sock)
        for sock in sockets:
            self.addCleanup(sock.close)
        return sockets

    def test_repeated_signals_with_live_connections_exit_cleanly_and_silently(self):
        """Two signals in quick succession, established relays, half-open handshakes: rc 0, no output."""
        target = socket.socket()
        target.bind(("127.0.0.1", 0))
        target.listen(20)
        self.addCleanup(target.close)
        stop = threading.Event()

        def accept_and_stream():
            accepted = []
            target.settimeout(0.2)
            while not stop.is_set():
                try:
                    accepted.append(target.accept()[0])
                except (socket.timeout, OSError):
                    continue
            for sock in accepted:
                sock.close()
        thread = threading.Thread(target=accept_and_stream, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)

        for first, second in STOP_SIGNAL_PAIRS:
            with self.subTest(signals=(signal_name(first), signal_name(second))):
                with Running() as running:
                    self._open_connections(running.port, target.getsockname()[1])
                    started = time.time()
                    running.stop(first)
                    time.sleep(0.05)
                    send_late_signal(running.process, second)  # the group may be gone by now
                    out, err = running.process.communicate(timeout=scaled(10))
                    self.assertEqual((running.process.returncode, out, err), (0, b"", b""))
                    self.assertLess(time.time() - started, 3.0)

    def test_a_late_second_signal_never_changes_the_exit_status(self):
        """A second signal while the process shuts down must change nothing: no status -15/-2, no
        traceback, no 'Exception ignored when trying to write to the signal wakeup fd'. The risky
        moments are a few milliseconds after the first signal, so probe those, several times."""
        pairs = [pair for pair in STOP_SIGNAL_PAIRS if pair[0] == pair[1]]  # (SIGTERM, SIGTERM), (SIGINT, SIGINT)
        for first, second in pairs:
            for delay in (0.001, 0.002, 0.003, 0.005, 0.02):
                for attempt in (1, 2):
                    with self.subTest(signals=(signal_name(first), signal_name(second)), delay=delay,
                                      attempt=attempt):
                        with Running() as running:
                            self._open_connections(running.port, 0, established=0, half_open=3)
                            running.stop(first)
                            time.sleep(delay)
                            send_late_signal(running.process, second)  # the group may be gone by now
                            out, err = running.process.communicate(timeout=scaled(10))
                            self.assertEqual((running.process.returncode, out, err), (0, b"", b""))

    def test_exit_is_not_held_up_by_a_resolver_thread_that_never_returns(self):
        """A lookup stuck in getaddrinfo() must not delay the exit: the interpreter would wait for it."""
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        with open(os.path.join(directory, "sitecustomize.py"), "w") as handle:
            handle.write(textwrap.dedent("""\
                import socket, time
                _real = socket.getaddrinfo
                def getaddrinfo(host, *args, **kwargs):
                    if host == "wedged.test":
                        time.sleep(60)  # a resolver that never answers
                    return _real(host, *args, **kwargs)
                socket.getaddrinfo = getaddrinfo
                """))
        env = child_env(PYTHONPATH=os.pathsep.join(filter(None, [directory, os.environ.get("PYTHONPATH")])))
        with Running(env=env) as running:
            sock = socket.create_connection(("127.0.0.1", running.port), timeout=5)
            self.addCleanup(sock.close)
            sock.sendall(b"\x05\x01\x00")
            sock.recv(2)
            name = b"wedged.test"
            sock.sendall(b"\x05\x01\x00\x03" + bytes((len(name),)) + name + (80).to_bytes(2, "big"))
            time.sleep(0.5)  # the proxy is now inside getaddrinfo() on a worker thread
            started = time.time()
            running.stop()
            out, err = running.process.communicate(timeout=scaled(20))
            self.assertEqual((running.process.returncode, out, err), (0, b"", b""))
            self.assertLess(time.time() - started, 5.0)

    @unittest.skipUnless(sys.platform.startswith("linux"), "the accept-queue blackhole is Linux behaviour")
    def test_signal_while_a_connect_is_in_flight_is_silent(self):
        """A client task cancelled in the middle of wait_for(open_connection) leaves no noise."""
        blackhole = socket.socket()
        self.addCleanup(blackhole.close)
        blackhole.bind(("127.0.0.1", 0))
        blackhole.listen(1)
        target_port = blackhole.getsockname()[1]
        for _ in range(5):
            filler = socket.socket()
            filler.setblocking(False)
            try:
                filler.connect(("127.0.0.1", target_port))
            except (BlockingIOError, OSError):
                pass
            self.addCleanup(filler.close)
        time.sleep(0.2)
        with Running() as running:
            clients = []
            for _ in range(3):
                sock = socket.create_connection(("127.0.0.1", running.port), timeout=5)
                self.addCleanup(sock.close)
                sock.sendall(b"\x05\x01\x00")
                sock.recv(2)
                sock.sendall(connect_request("127.0.0.1", target_port))  # proxy now hangs in connect()
                clients.append(sock)
            time.sleep(0.4)
            running.stop()
            out, err = running.process.communicate(timeout=scaled(10))
            self.assertEqual((running.process.returncode, out, err), (0, b"", b""))



# --------------------------------------------------------------------------- descriptors

@unittest.skipUnless(resource is not None and hasattr(resource, "prlimit"),
                     "needs resource.prlimit() to lower the proxy's descriptor limit (Linux)")
class DescriptorExhaustionTests(unittest.TestCase):
    """When accept() fails with EMFILE, the proxy's accept loop waits (until a client ends, at most a second)
    and retries.

    What this pins down is that the proxy neither dies nor keeps the descriptors it already
    accepted once those clients are gone, so it serves again by itself. Silent mode: there is
    nothing on stderr to flood.

    Limit: garbage collection can close a leaked socket and so mask a missing explicit close
    here; the tests that watch descriptors and transports directly (test_integration) catch that.
    """

    LIMIT = 40  # descriptors the proxy may have open (about 7 are its own)
    CLIENTS = 90  # more than fit; the surplus waits in the kernel's accept queue

    @staticmethod
    def greeting_answered(port, timeout):
        """True if a fresh client gets the method-selection reply within ``timeout`` seconds."""
        try:
            with contextlib.closing(socket.create_connection(("127.0.0.1", port), timeout=timeout)) as sock:
                sock.settimeout(timeout)
                sock.sendall(b"\x05\x01\x00")
                return sock.recv(2) == b"\x05\x00"
        except (socket.timeout, OSError):
            return False

    def test_listener_survives_running_out_of_descriptors_and_recovers(self):
        with Running() as running:
            resource.prlimit(running.process.pid, resource.RLIMIT_NOFILE, (self.LIMIT, self.LIMIT))
            clients = []
            self.addCleanup(lambda: [client.close() for client in clients])
            for _ in range(self.CLIENTS):
                clients.append(socket.create_connection(("127.0.0.1", running.port), timeout=5))
            # Precondition, or the test proves nothing: the proxy really is out of descriptors.
            # (The idle clients are only reaped after HANDSHAKE_TIMEOUT, 15 s, so this stays true.)
            self.assertFalse(self.greeting_answered(running.port, 1.0),
                             "the proxy still answers: the descriptor limit did not take effect")
            for client in clients:
                client.close()
            deadline = time.time() + 15
            while not self.greeting_answered(running.port, 1.0):
                self.assertIsNone(running.process.poll(), "the proxy exited while out of descriptors")
                self.assertLess(time.time(), deadline, "the proxy never served again after the clients left")
            running.stop()
            out, err = running.process.communicate(timeout=10)
            self.assertEqual((running.process.returncode, out, err), (0, b"", b""))


_LOG_RECORD = re.compile(r"^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d,\d{3} \w+ ", re.MULTILINE)  # the --verbose format


@unittest.skipUnless(resource is not None and hasattr(resource, "prlimit"),
                     "needs resource.prlimit() to lower the proxy's descriptor limit (Linux)")
class AcceptExhaustionTests(unittest.TestCase):
    """M1.17: running out of descriptors makes the proxy retry slowly and quietly, and recover quickly.

    The proxy accepts by itself (``_accept_loop``) on every platform. With asyncio's own server, one
    wake-up made up to 101 failed attempts, each scheduled its own retry, and with ``--verbose`` every
    attempt wrote a traceback (thousands per second after a while, measured on Python 3.14); abandoned
    connections in the accept queue were then accepted before a new client (14 to 55 s with one free
    descriptor). The proxy's loop makes one attempt per ``ACCEPT_RETRY_DELAY`` and retries as soon as a
    client connection has closed.
    """

    LIMIT = 40  # descriptors the proxy may have open (about 7 are its own)
    WINDOW = 5.0  # seconds observed while the proxy is out of descriptors

    @staticmethod
    def wait_for_text(errfile, text, timeout):
        deadline = time.time() + timeout
        while time.time() < deadline:
            errfile.seek(0)
            if text in errfile.read():
                return True
            time.sleep(0.05)
        return False

    @staticmethod
    def stderr_tail(errfile, size=3000):
        """The last ``size`` characters of the child's stderr file, for a failure message."""
        errfile.seek(0)
        return errfile.read().decode("utf-8", "replace")[-size:]

    def start_verbose_proxy(self, errfile):
        """proxy.py --verbose with stderr in a file (a pipe nobody reads would block the proxy)."""
        port = free_port()
        args = ["--port", str(port), "--verbose"]
        loopback.check_child_argv(args)
        process = subprocess.Popen([sys.executable, PROXY_PY] + args, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=errfile, env=child_env(), **popen_kwargs())
        self.addCleanup(lambda: (process.poll() is None and process.kill(), process.wait()))
        if not self.wait_for_text(errfile, b"listening on", scaled(10)):
            self.fail("proxy.py did not start listening")
        return process, port

    def test_sustained_exhaustion_costs_one_attempt_per_retry_delay_and_no_tracebacks(self):
        """M1.17: 90 idle clients against a limit of 40 descriptors, --verbose, for 5 s: no traceback at
        all, and no more log records than one failed accept per ACCEPT_RETRY_DELAY (plus slack). The exit
        status after the stop is still 0."""
        clients = []
        self.addCleanup(lambda: [client.close() for client in clients])
        with tempfile.TemporaryFile() as errfile:
            process, port = self.start_verbose_proxy(errfile)
            resource.prlimit(process.pid, resource.RLIMIT_NOFILE, (self.LIMIT, self.LIMIT))
            for _ in range(90):
                clients.append(socket.create_connection(("127.0.0.1", port), timeout=5))
            # Precondition, or the test proves nothing: the proxy really is out of descriptors.
            # (The idle clients are only reaped after HANDSHAKE_TIMEOUT, 15 s, so this stays true.)
            self.assertFalse(DescriptorExhaustionTests.greeting_answered(port, 1.0),
                             "the proxy still answers: the descriptor limit did not take effect")
            errfile.seek(0, os.SEEK_END)
            start, began = errfile.tell(), time.monotonic()
            time.sleep(self.WINDOW)
            elapsed = time.monotonic() - began
            errfile.seek(start)
            window = errfile.read().decode("utf-8", "replace")
            records = len(_LOG_RECORD.findall(window))
            self.assertFalse("Traceback" in window, "%d tracebacks (%d log records) in %.1f s while out of "
                             "descriptors; the first lines:\n%s" % (window.count("Traceback"), records, elapsed,
                                                                    window[:1500]))
            self.assertLessEqual(records, elapsed / proxy.ACCEPT_RETRY_DELAY + 3,
                                 "%d log records in %.1f s while out of descriptors:\n%s"
                                 % (records, elapsed, window[:2000]))
            self.assertGreaterEqual(window.count("accept failed"), 1,
                                    "no failed accept was logged: the proxy was not out of descriptors")
            self.assertIsNone(process.poll(), "the proxy exited while out of descriptors")
            send_stop(process)
            try:
                status = process.wait(timeout=scaled(10))
            except subprocess.TimeoutExpired:
                self.fail("the proxy did not exit after the stop; the end of its stderr:\n%s"
                          % self.stderr_tail(errfile))
            self.assertEqual(status, 0, "exit status %r after the stop; the end of its stderr:\n%s"
                             % (status, self.stderr_tail(errfile)))
            errfile.seek(0)
            self.assertFalse(b"Traceback" in errfile.read(),
                             "a traceback after the stop; the end of the proxy's stderr:\n%s"
                             % self.stderr_tail(errfile))

    def test_a_freed_descriptor_serves_a_new_client_before_the_abandoned_ones(self):
        """M1.17: the proxy is full (every descriptor held by a client it greeted), 30 more clients wait in
        the accept queue and give up (closed, but still queued), then one held connection closes. A new
        client gets its greeting answered within 5 s: the loop retries when that connection has closed
        and gets through the abandoned ones in no time. (Retrying only after ACCEPT_RETRY_DELAY took 55 s
        here: one free descriptor, a pause after every abandoned client.)"""
        holders, queued = [], []
        self.addCleanup(lambda: [sock.close() for sock in holders + queued])
        with Running() as running:
            resource.prlimit(running.process.pid, resource.RLIMIT_NOFILE, (self.LIMIT, self.LIMIT))
            for _ in range(self.LIMIT + 20):  # more than fit: the first one that is not answered is the last
                sock = socket.create_connection(("127.0.0.1", running.port), timeout=5)
                holders.append(sock)
                sock.settimeout(2.0)
                sock.sendall(b"\x05\x01\x00")
                try:
                    if sock.recv(2) == b"\x05\x00":
                        continue
                except socket.timeout:
                    pass
                queued.append(holders.pop())  # not served: waiting in the accept queue, like the next ones
                break
            self.assertGreater(len(holders), 10, "the proxy never ran out of descriptors early enough")
            self.assertEqual(len(queued), 1, "the descriptor limit did not take effect")
            for _ in range(30):
                queued.append(socket.create_connection(("127.0.0.1", running.port), timeout=5))
            for sock in queued:  # abandoned: closed, but the proxy has not accepted them yet
                sock.close()
            holders.pop().close()  # one descriptor is free again
            began = time.monotonic()
            self.assertTrue(DescriptorExhaustionTests.greeting_answered(running.port, 5.0),
                            "no answer %.1f s after a descriptor was freed" % (time.monotonic() - began))
            running.stop()
            out, err = running.process.communicate(timeout=scaled(10))
            self.assertEqual((running.process.returncode, out, err), (0, b"", b""))


# --------------------------------------------------------------------------- the harness itself

def run_inner(test_class, name):
    """Run one test of ``test_class`` (defined inside a test, so discovery never sees it) and return the result."""
    result = unittest.TestResult()
    test_class(name).run(result)
    return result


class HarnessTests(unittest.TestCase):
    """AsyncTestCase must not let an ERROR log record go unnoticed (the proxy logs "unexpected error"
    where a bug would otherwise look like an ordinary disconnect)."""

    def assertFailsBecauseOfErrorRecord(self, result, text):
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.failures), 1, "the inner test passed: the ERROR record went unnoticed")
        self.assertIn("ERROR-level log records", result.failures[0][1])
        self.assertIn(text, result.failures[0][1])

    def test_an_error_record_during_the_test_fails_it(self):  # control for the cases below
        class Inner(AsyncTestCase):
            def scenario_it(self):
                logging.getLogger("socks5").error("from the body")

        self.assertFailsBecauseOfErrorRecord(run_inner(Inner, "scenario_it"), "from the body")

    def test_an_error_record_while_leftover_tasks_are_cancelled_fails_the_test(self):
        class Inner(AsyncTestCase):
            def scenario_it(self):
                async def leftover():
                    try:
                        await asyncio.sleep(3600)
                    except asyncio.CancelledError:
                        logging.getLogger("socks5").error("from the drain")
                        raise
                asyncio.ensure_future(leftover(), loop=self.loop)
                self.run_async(asyncio.sleep(0))  # the test ends with the task still pending

        self.assertFailsBecauseOfErrorRecord(run_inner(Inner, "scenario_it"), "from the drain")

    def test_an_error_record_inside_assert_logs_fails_the_test(self):
        class Inner(AsyncTestCase):
            def scenario_by_name(self):
                with self.assertLogs("socks5", level="INFO"):
                    logging.getLogger("socks5").info("expected")
                    logging.getLogger("socks5").error("hidden by assertLogs")

            def scenario_default_level(self):
                with self.assertLogs("socks5"):
                    logging.getLogger("socks5").error("hidden at the default level")

            def scenario_child_logger(self):
                with self.assertLogs("socks5", level="INFO"):
                    logging.getLogger("socks5.child").error("hidden in a child logger")

            def scenario_logger_object(self):
                with self.assertLogs(logging.getLogger("socks5"), level="WARNING"):
                    logging.getLogger("socks5").error("hidden, logger passed as an object")

        for name, text in (("scenario_by_name", "hidden by assertLogs"),
                           ("scenario_default_level", "hidden at the default level"),
                           ("scenario_child_logger", "hidden in a child logger"),
                           ("scenario_logger_object", "hidden, logger passed as an object")):
            with self.subTest(name):
                self.assertFailsBecauseOfErrorRecord(run_inner(Inner, name), text)

    def test_assert_logs_asking_for_error_level_expects_the_error(self):
        class Inner(AsyncTestCase):
            def scenario_it(self):
                with self.assertLogs("socks5", level="ERROR") as captured:
                    logging.getLogger("socks5").error("expected")
                self.assertEqual([r.getMessage() for r in captured.records], ["expected"])

            def scenario_numeric(self):
                with self.assertLogs("socks5", level=logging.CRITICAL):
                    logging.getLogger("socks5").critical("expected")

        for name in ("scenario_it", "scenario_numeric"):
            with self.subTest(name):
                result = run_inner(Inner, name)
                self.assertEqual((result.errors, result.failures), ([], []))

    def test_assert_logs_still_captures_and_still_complains_about_silence(self):
        class Inner(AsyncTestCase):
            def scenario_captures(self):
                with self.assertLogs("socks5", level="INFO") as captured:
                    logging.getLogger("socks5").info("hello")
                    logging.getLogger("socks5").warning("careful")
                self.assertEqual(captured.output, ["INFO:socks5:hello", "WARNING:socks5:careful"])

            def scenario_nothing_logged(self):
                with self.assertLogs("socks5", level="INFO"):
                    pass

        self.assertEqual(run_inner(Inner, "scenario_captures").failures, [])
        self.assertEqual(len(run_inner(Inner, "scenario_nothing_logged").failures), 1)

    def test_the_collector_is_gone_after_the_test(self):
        before = list(logging.getLogger().handlers)

        class Inner(AsyncTestCase):
            def scenario_it(self):
                with self.assertLogs("socks5", level="INFO"):
                    logging.getLogger("socks5").info("x")

        run_inner(Inner, "scenario_it")
        self.assertEqual(logging.getLogger().handlers, before)
        self.assertEqual(logging.getLogger("socks5").handlers, [])

    def test_a_reader_that_is_read_without_end_fails_instead_of_hanging(self):
        async def spin(reader):
            while True:
                await reader.read(1)

        reader = FakeReader(b"")
        coroutine = spin(reader)
        with self.assertRaises(AssertionError) as caught:
            coroutine.send(None)
        coroutine.close()
        self.assertIn("spinning", str(caught.exception))
        self.assertEqual(len(reader.reads), FakeReader.MAX_CALLS + 1)


if __name__ == "__main__":
    unittest.main()
