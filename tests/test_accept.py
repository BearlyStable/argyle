"""Tests for the proxy's own accept loop (``_listen`` and ``Socks5Server._accept_loop``).

asyncio's server closes its listening socket for good as soon as one accept fails (CPython gh-93821)
and spins when the process is out of descriptors, so on every platform the proxy makes its listening
sockets and accepts by itself. The tests use real loopback sockets and a scripted ``loop.sock_accept``
that fails the way a Windows accept does.
The listeners are real but never wildcard (tests/loopback.py refuses that): where a test is about "all
interfaces" a stub resolver answers with 127.0.0.1 and ::1, so the family, port and rollback logic still run
on real sockets.
One class at the end only runs on Windows and provokes the real asyncio problem.

Run from the repository root:  python3 -m unittest tests.test_accept -v
"""

import asyncio
import contextlib
import errno
import gc
import io
import itertools
import logging
import os
import re
import socket
import struct
import sys
import threading
import time
import unittest
import warnings
from unittest import mock

from tests.netutil import (
    IntegrationTestCase, async_test, echo, greet, ipv6_loopback_available, pending_tasks, read_all, silent,
    stray_tasks, wait_until)
from tests.support import proxy


class ScriptedAccept(object):
    """A stand-in for ``loop.sock_accept`` that fails on demand and records what happens.

    ``outcomes`` is consumed one entry per call: a callable returning the exception to raise, or
    None to run the real accept. Once it is used up, ``then`` decides in the same way (None: real).
    ``times`` has the loop time of every call, ``conns`` every connection socket really accepted.
    """

    def __init__(self, loop, outcomes=(), then=None):
        self.loop = loop
        self.real = loop.sock_accept
        self.outcomes = list(outcomes)
        self.then = then
        self.times = []
        self.conns = []

    async def __call__(self, listener):
        self.times.append(self.loop.time())
        outcome = self.outcomes.pop(0) if self.outcomes else self.then
        if outcome is not None:
            raise outcome()
        conn, addr = await self.real(listener)
        self.conns.append(conn)
        return conn, addr

    @contextlib.contextmanager
    def installed(self):
        with mock.patch.object(self.loop, "sock_accept", self):
            yield self


def failing(exc_class, *args):
    """A factory for the exception ``ScriptedAccept`` raises."""
    return lambda: exc_class(*args)


def aborted():
    return ConnectionAbortedError(errno.ECONNABORTED, "software caused connection abort")


class PlannedAccept(object):
    """A stand-in for ``loop.sock_accept`` that plays a script per listener family and never touches the kernel.

    ``plans`` maps a socket family to a list of steps, used one per call on a listener of that family:
    ``"conn"`` returns a fresh, unconnected socket as the accepted connection (at once, without suspending:
    what the real accept does when a client is already queued), ``"emfile"`` raises EMFILE at once, a
    function is awaited (``await step(listener)``) and whatever it returns or raises is the outcome. When the
    list is used up the call waits for ever (until the accept loop is cancelled).
    ``calls`` has ``(family, loop time)`` of every call, ``conns`` every connection handed out and ``events``
    (shared with the test, optional) gets ``("accept", n)`` for the n-th connection handed out.
    """

    def __init__(self, loop, plans, events=None):
        self.loop = loop
        self.plans = dict((family, list(steps)) for family, steps in plans.items())
        self.events = [] if events is None else events
        self.calls = []
        self.conns = []

    def calls_on(self, family):
        return [when for kind, when in self.calls if kind == family]

    async def __call__(self, listener):
        self.calls.append((listener.family, self.loop.time()))
        steps = self.plans.get(listener.family)
        step = steps.pop(0) if steps else None
        if step == "conn":
            conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)  # never connected: a stand-in for a client
            self.conns.append(conn)
            self.events.append(("accept", len(self.conns) - 1))
            return conn, ("127.0.0.1", 40000 + len(self.conns) - 1)
        if step == "emfile":
            raise OSError(errno.EMFILE, "too many open files")
        if step is not None:
            return await step(listener)
        await self.loop.create_future()  # nothing more to accept: only a cancellation ends this


class IterationCounter(object):
    """Counts the iterations of an event loop: a callback that reschedules itself with ``call_soon`` runs exactly
    once in every iteration. ``start()`` begins at zero, ``stop()`` ends it (the loop must not spin on afterwards)."""

    def __init__(self, loop):
        self.loop = loop
        self.count = 0
        self._handle = None

    def start(self):
        self.count = 0
        self._handle = self.loop.call_soon(self._tick)

    def _tick(self):
        self.count += 1
        self._handle = self.loop.call_soon(self._tick)

    def stop(self):
        if self._handle is not None:
            self._handle.cancel()
            self._handle = None


class OwnAcceptCase(IntegrationTestCase):
    """Helpers for the tests of the own accept loop (every proxy accepts through it)."""

    def install(self, script):
        """Patch ``loop.sock_accept`` with ``script`` until the end of the test."""
        patcher = mock.patch.object(self.loop, "sock_accept", script)
        patcher.start()
        self.addCleanup(patcher.stop)
        return script

    def patch_constant(self, name, value):
        patcher = mock.patch.object(proxy, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stub_resolver(self, ipv6=True):
        """Make ``loop.getaddrinfo`` answer like a wildcard lookup would, but with loopback addresses only:
        ``::1`` and ``127.0.0.1`` for AF_UNSPEC (``::1`` first, to show that the proxy orders the addresses
        itself), only the one family that was asked for otherwise, and nothing for a type other than
        SOCK_STREAM. Returns the list in which every call is recorded as ``(host, port, kwargs)``; the real
        resolver is never asked."""
        calls = []

        async def getaddrinfo(host, port, family=0, type=0, proto=0, flags=0):
            calls.append((host, port, {"family": family, "type": type, "proto": proto, "flags": flags}))
            if type not in (0, socket.SOCK_STREAM):
                return []
            kind = socket.SOCK_STREAM
            infos = []
            if ipv6 and family in (socket.AF_UNSPEC, socket.AF_INET6):
                infos.append((socket.AF_INET6, kind, 6, "", ("::1", port, 0, 0)))
            if family in (socket.AF_UNSPEC, socket.AF_INET):
                infos.append((socket.AF_INET, kind, 6, "", ("127.0.0.1", port)))
            return infos

        patcher = mock.patch.object(self.loop, "getaddrinfo", getaddrinfo)
        patcher.start()
        self.addCleanup(patcher.stop)
        return calls

    async def assert_served(self, server, timeout=3.0, host="127.0.0.1", port=None):
        """A fresh client gets its method selection reply within ``timeout`` seconds."""
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port or server.port), timeout)
        self._writers.append(writer)
        self.assertEqual(await greet(reader, writer, timeout=timeout), b"\x05\x00")
        return reader, writer


class AcceptErrorTests(OwnAcceptCase):

    @async_test
    async def test_the_listener_survives_failed_accepts_and_the_next_client_is_served(self):
        """ConnectionAbortedError and friends from sock_accept (a client that reset before it was
        accepted) are skipped at once: no ACCEPT_RETRY_DELAY, the very same listening socket stays
        open, the next client is served and the errors are only logged at DEBUG, without traceback."""
        self.patch_constant("ACCEPT_RETRY_DELAY", 30.0)  # waiting for it would fail the test
        errors = [failing(ConnectionAbortedError, errno.ECONNABORTED, "software caused connection abort"),
                  failing(ConnectionResetError, errno.ECONNRESET, "reset by peer"),
                  failing(OSError, errno.EINVAL, "invalid argument"),  # what WSAECONNRESET maps to
                  failing(ConnectionAbortedError), failing(ConnectionResetError)]
        script = self.install(ScriptedAccept(self.loop, errors))
        with self.assertLogs("socks5", level="DEBUG") as captured:
            server = await self.start_proxy()
            listener = server._sockets[0]
            await self.assert_served(server)
        self.assertEqual(len(script.times), len(errors) + 1 + 1)  # the failures, the accept, the next wait
        self.assertIs(server._sockets[0], listener)
        self.assertNotEqual(listener.fileno(), -1)
        self.assertEqual(listener.getsockname()[1], server.port)
        self.assertFalse(server._accept_tasks[0].done())
        failures = [r for r in captured.records if "accept failed" in r.getMessage()]
        self.assertEqual(len(failures), len(errors))
        for record in failures:
            self.assertEqual(record.levelno, logging.DEBUG)
            self.assertFalse(record.exc_info)  # one line, no traceback
        self.assertEqual([r for r in captured.records if r.levelno >= logging.INFO
                          and "listening on" not in r.getMessage() and "dropped" not in r.getMessage()], [])

    @async_test
    async def test_out_of_resources_errors_make_the_loop_wait_for_the_retry_delay(self):
        """EMFILE, ENFILE, ENOBUFS and ENOMEM mean "try again later": the next accept happens about
        ACCEPT_RETRY_DELAY after the failure (not at once), and a client that connected meanwhile is
        served after that pause, not before."""
        delay = 0.4
        self.patch_constant("ACCEPT_RETRY_DELAY", delay)
        for name in ("EMFILE", "ENFILE", "ENOBUFS", "ENOMEM"):
            if not hasattr(errno, name):
                continue
            with self.subTest(errno=name):
                script = ScriptedAccept(self.loop, [failing(OSError, getattr(errno, name), name)])
                with script.installed():
                    server = await self.start_proxy()
                    await self.assert_served(server, timeout=5)  # connected while the loop pauses
                    served = self.loop.time()
                self.assertGreaterEqual(served - script.times[0], delay * 0.9)
                self.assertGreaterEqual(script.times[1] - script.times[0], delay * 0.9)
                self.assertLess(script.times[1] - script.times[0], delay + 3.0)  # not stuck forever
                self.assertEqual(len(script.conns), 1)

    @async_test
    async def test_a_long_run_of_unexpected_failures_is_paced_and_never_closes_the_listener(self):
        """After more than ACCEPT_ERROR_BURST consecutive unexpected failures (here EINVAL) the loop
        pauses ACCEPT_ERROR_DELAY between attempts, so a failing listener cannot spin the CPU; before
        that it only yields. When the failures stop the next client is served on the same listening
        socket."""
        burst, delay, window = 20, 0.2, 1.0
        self.patch_constant("ACCEPT_ERROR_BURST", burst)
        self.patch_constant("ACCEPT_ERROR_DELAY", delay)
        script = self.install(ScriptedAccept(self.loop, then=failing(OSError, errno.EINVAL, "invalid argument")))
        started = self.loop.time()
        server = await self.start_proxy()
        listener = server._sockets[0]
        await wait_until(lambda: len(script.times) > burst + 1, timeout=10, what="the burst to pass")
        # Mutation check: pausing from the first failure would need (burst + 1) * delay = 4.2 s for this.
        self.assertLess(self.loop.time() - started, (burst + 1) * delay / 2, "the burst was not free")
        before, t0 = len(script.times), self.loop.time()
        await asyncio.sleep(window)
        made, elapsed = len(script.times) - before, self.loop.time() - t0
        self.assertGreaterEqual(made, 1, "the loop gave up after the burst")
        self.assertLessEqual(made, elapsed / delay + 3, "the loop is spinning: %d calls in %.2f s" % (made, elapsed))
        self.assertFalse(server._accept_tasks[0].done())
        self.assertNotEqual(listener.fileno(), -1)
        script.then = None  # the failures stop
        await self.assert_served(server)
        self.assertIs(server._sockets[0], listener)

    @async_test
    async def test_a_successful_accept_resets_the_failure_count(self):
        """The burst allowance counts consecutive unexpected failures: 15 failures, one accepted
        client and 15 more failures never reach 20 in a row, so the next client is not delayed by
        ACCEPT_ERROR_DELAY."""
        self.patch_constant("ACCEPT_ERROR_BURST", 20)
        self.patch_constant("ACCEPT_ERROR_DELAY", 5.0)  # one pause would fail the test
        fail = failing(OSError, errno.EINVAL, "invalid argument")
        script = self.install(ScriptedAccept(self.loop, [fail] * 15 + [None] + [fail] * 15 + [None]))
        server = await self.start_proxy()
        await self.assert_served(server, timeout=3)
        await self.assert_served(server, timeout=3)
        self.assertEqual(len(script.conns), 2)
        self.assertEqual(script.outcomes, [])

    @async_test
    async def test_a_client_that_went_away_never_causes_a_pause_and_is_never_counted(self):
        """Errors that say the client left (ConnectionResetError, ConnectionAbortedError, or a
        winerror 59/64/1236/10054/10057) are retried at once however many come in a row, and they do
        not count towards ACCEPT_ERROR_BURST either: 100 of them followed by 15 unexpected errors never
        reach 20 counted failures, so no ACCEPT_ERROR_DELAY pause (5 s here) happens."""
        self.patch_constant("ACCEPT_ERROR_BURST", 20)
        self.patch_constant("ACCEPT_ERROR_DELAY", 5.0)
        self.patch_constant("ACCEPT_RETRY_DELAY", 5.0)

        def with_winerror(code):
            def make():
                exc = OSError(errno.EINVAL, "winerror %d" % code)
                exc.winerror = code  # as CPython sets it on Windows; set by hand to run everywhere
                return exc
            return make

        unexpected = failing(OSError, errno.EINVAL, "invalid argument")
        kinds = [("ConnectionAbortedError", failing(ConnectionAbortedError, errno.ECONNABORTED, "abort")),
                 ("ConnectionResetError", failing(ConnectionResetError, errno.ECONNRESET, "reset")),
                 ("no errno", failing(ConnectionAbortedError))]
        kinds += [("winerror %d" % code, with_winerror(code)) for code in (59, 64, 1236, 10054, 10057)]
        for label, gone in kinds:
            with self.subTest(label):
                script = ScriptedAccept(self.loop, [gone] * 100 + [unexpected] * 15)
                with script.installed():
                    server = await self.start_proxy()
                    await self.assert_served(server, timeout=3)
                self.assertEqual(len(script.conns), 1)
                self.assertEqual(script.outcomes, [])
                self.assertFalse(server._accept_tasks[0].done())

    @async_test
    async def test_other_errors_are_not_mistaken_for_a_client_going_away(self):
        """Unexpected errors keep counting: 30 EINVAL in a row (a winerror outside the list does not
        help) leave the loop in ACCEPT_ERROR_DELAY pauses, it does not spin."""
        self.patch_constant("ACCEPT_ERROR_BURST", 5)
        self.patch_constant("ACCEPT_ERROR_DELAY", 0.3)

        def odd():
            exc = OSError(errno.EINVAL, "some other winerror")
            exc.winerror = 995  # ERROR_OPERATION_ABORTED: not a client going away
            return exc

        script = self.install(ScriptedAccept(self.loop, then=odd))
        server = await self.start_proxy()
        await wait_until(lambda: len(script.times) > 6, what="the burst to pass")
        before, t0 = len(script.times), self.loop.time()
        await asyncio.sleep(0.9)
        self.assertLessEqual(len(script.times) - before, (self.loop.time() - t0) / 0.3 + 3)
        script.then = None
        await self.assert_served(server)


class ListeningSocketTests(OwnAcceptCase):

    @async_test
    async def test_stop_leaves_no_task_closes_the_listeners_and_frees_the_port(self):
        """stop() ends the accept loop and every client task, closes the listening socket (a new
        client is refused) and the port can be bound again right away."""
        target = await self.start_target(silent)
        before = pending_tasks()
        server = await self.start_proxy()
        port = server.port
        listeners = list(server._sockets)
        self.assertEqual(len(listeners), 1)
        reader, writer, reply = await self.socks_connect(server, "127.0.0.1", target.port)
        self.assertEqual(reply.rep, 0)
        idle_reader, idle_writer = await self.open_client(server)  # still in the handshake
        await wait_until(lambda: server.active_connections == 2, what="both clients to be accepted")
        await asyncio.wait_for(server.stop(), 5)
        self.assertEqual(server.active_connections, 0)
        self.assertTrue(all(task.done() for task in server._accept_tasks))
        self.assertEqual([t for t in pending_tasks() - before if "_accept_loop" in repr(t)
                          or "_serve" in repr(t)], [])
        for listener in listeners:
            self.assertEqual(listener.fileno(), -1)
        for stream in (reader, idle_reader):
            self.assertEqual(await read_all(stream, timeout=3, allow_reset=True), b"")
        with self.assertRaises(ConnectionRefusedError):
            await asyncio.open_connection("127.0.0.1", port)
        again = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if os.name == "posix":  # connections of the old listener may sit in TIME_WAIT
                again.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            again.bind(("127.0.0.1", port))
            again.listen(1)
        finally:
            again.close()

    @async_test
    async def test_stop_before_any_client_and_stop_twice(self):
        """A server that never saw a client stops at once, and a second stop() is harmless."""
        server = await self.start_proxy()
        listener = server._sockets[0]
        await asyncio.wait_for(server.stop(), 5)
        await asyncio.wait_for(server.stop(), 5)
        self.assertEqual(listener.fileno(), -1)
        self.assertTrue(all(task.done() for task in server._accept_tasks))

    @async_test
    async def test_all_addresses_give_one_socket_per_family_on_its_own_port(self):
        """host '' and host None (all interfaces) with port 0: the resolver is asked for the wildcard (host
        None, AI_PASSIVE), then there is one listening socket per address family it returns, each on a port
        of its own, each serving its clients; the IPv6 socket is IPv6-only so it does not claim the IPv4
        port. The resolver is a stub that answers 127.0.0.1 and ::1: nothing listens beyond loopback."""
        ipv6 = ipv6_loopback_available()
        expected = [int(socket.AF_INET)] + ([int(socket.AF_INET6)] if ipv6 else [])
        for host in ("", None):
            with self.subTest(host=host):
                calls = self.stub_resolver(ipv6)
                server = proxy.Socks5Server(host, 0)
                self._proxies.append(server)
                v6only_set = []  # IPV6_V6ONLY values set on each socket. Not read back with getsockopt: the
                real_setsockopt = socket.socket.setsockopt  # kernel reports 1 for any socket bound to ::1

                def recording_setsockopt(sock, level, option, *args):
                    if level == socket.IPPROTO_IPV6 and option == socket.IPV6_V6ONLY:
                        v6only_set.append((sock, args[0]))
                    return real_setsockopt(sock, level, option, *args)

                with mock.patch.object(socket.socket, "setsockopt", recording_setsockopt):
                    await server.start()
                self.assertEqual([(sock.family, bool(value)) for sock, value in v6only_set],
                                 [(socket.AF_INET6, True)] * int(ipv6),
                                 "IPV6_V6ONLY is set, on the IPv6 socket only")
                self.assertEqual(len(calls), 1)
                self.assertEqual((calls[0][0], calls[0][1]), (None, 0))
                self.assertEqual(calls[0][2]["family"], socket.AF_UNSPEC)  # every family, not just IPv4
                self.assertEqual(calls[0][2]["type"], socket.SOCK_STREAM)
                self.assertTrue(calls[0][2]["flags"] & socket.AI_PASSIVE)
                self.assertEqual(sorted(int(s.family) for s in server._sockets), expected)
                self.assertEqual(len(server._accept_tasks), len(expected))
                ports = [s.getsockname()[1] for s in server._sockets]
                self.assertEqual(len(set(ports)), len(ports), "every socket gets its own port")
                self.assertNotIn(0, ports)
                self.assertEqual(server.port, ports[0])
                for sock in server._sockets:
                    self.assertEqual(sock.gettimeout(), 0.0)  # non-blocking, like asyncio's
                    if sock.family == socket.AF_INET6:
                        await self.assert_served(server, host="::1", port=sock.getsockname()[1])
                    else:
                        await self.assert_served(server, host="127.0.0.1", port=sock.getsockname()[1])
                await asyncio.wait_for(server.stop(), 5)
                for sock in server._sockets:
                    self.assertEqual(sock.fileno(), -1)

    @async_test
    async def test_one_listener_failing_does_not_disturb_the_other(self):
        """Every listening socket has its own accept loop: failures on one do not stop the other."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback")
        real = self.loop.sock_accept
        bad = []

        async def sock_accept(listener):
            if bad and listener is bad[0]:
                raise aborted()
            return await real(listener)

        self.stub_resolver()  # "all interfaces", answered with 127.0.0.1 and ::1
        with mock.patch.object(self.loop, "sock_accept", sock_accept):
            server = proxy.Socks5Server("", 0)
            self._proxies.append(server)
            await server.start()
            self.assertEqual(len(server._sockets), 2)
            v4 = [s for s in server._sockets if s.family == socket.AF_INET][0]
            v6 = [s for s in server._sockets if s.family == socket.AF_INET6][0]
            bad.append(v4)
            await self.assert_served(server, host="::1", port=v6.getsockname()[1])
            await asyncio.sleep(0.1)
            self.assertNotEqual(v4.fileno(), -1)


class BindFailureTests(OwnAcceptCase):

    def occupy(self):
        """A listening loopback socket nobody can share; returns it (closed again at cleanup)."""
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(blocker.close)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        return blocker

    @async_test
    async def test_a_port_conflict_raises_the_same_oserror_as_asyncio(self):
        """main() reports startup failures from the OSError, so the own listener must fail exactly
        as asyncio.start_server() does: same class, errno and "error while attempting to bind" text."""
        port = self.occupy().getsockname()[1]
        with self.assertRaises(OSError) as asyncio_failure:
            await asyncio.start_server(lambda r, w: None, "127.0.0.1", port)
        server = proxy.Socks5Server("127.0.0.1", port)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with self.assertRaises(OSError) as own_failure:
                await server.start()
            gc.collect()
        self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])
        expected, got = asyncio_failure.exception, own_failure.exception
        self.assertIs(type(got), type(expected))
        self.assertEqual(got.errno, expected.errno)
        # Up to 3.11 asyncio gives only the lower-cased strerror after the colon; 3.12 added the
        # "[errno N] " (Windows: "[winerror N] ") prefix, and the proxy uses that wording everywhere.
        reason_prefix = re.compile(r": \[(?:errno|winerror) \d+\] ")
        self.assertEqual(reason_prefix.sub(": ", str(got)), reason_prefix.sub(": ", str(expected)))
        self.assertIn("error while attempting to bind on address", str(got))
        self.assertEqual(server._accept_tasks, [])

    @async_test
    async def test_a_failed_second_bind_closes_the_sockets_made_before_it(self):
        """With several addresses one conflict fails the whole start and releases the others. The stub
        resolver answers 127.0.0.1 and ::1 and ::1 is taken, so the IPv4 socket is made and bound first
        and must be closed again when the IPv6 bind fails."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback")
        for _ in range(20):  # a port that is free on IPv4 and IPv6 alike
            probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                probe.bind(("127.0.0.1", 0))
                port = probe.getsockname()[1]
            finally:
                probe.close()
            blocker = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            blocker.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
            try:
                blocker.bind(("::1", port))
                blocker.listen(1)
                break
            except OSError:
                blocker.close()
        else:
            self.skipTest("no port free on both families")
        self.addCleanup(blocker.close)
        self.stub_resolver()
        bound = []  # (socket, address) of every bind the proxy attempts
        guarded_bind = socket.socket.bind

        def recording_bind(sock, address, *args):
            bound.append((sock, address[0]))
            return guarded_bind(sock, address, *args)

        server = proxy.Socks5Server("", port)
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with mock.patch.object(socket.socket, "bind", recording_bind):
                with self.assertRaises(OSError):
                    await server.start()
            gc.collect()
        self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])
        self.assertEqual([host for _, host in bound], ["127.0.0.1", "::1"])
        self.assertEqual([sock.fileno() for sock, _ in bound], [-1, -1], "every socket made is closed again")
        self.assertEqual(server._accept_tasks, [])
        again = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            again.bind(("127.0.0.1", port))  # the IPv4 socket made first was closed again
        finally:
            again.close()


@contextlib.contextmanager
def stream_setup_raises(*outcomes):
    """Until the block ends, ``asyncio.open_connection(sock=...)``, which is how the proxy turns an accepted
    socket into a stream, raises the given exceptions one by one and then works again. The tests' own
    clients (no ``sock`` argument) are not touched."""
    real_open_connection = asyncio.open_connection
    pending = list(outcomes)

    async def open_connection(*args, **kwargs):
        if "sock" in kwargs and pending:
            raise pending.pop(0)
        return await real_open_connection(*args, **kwargs)

    with mock.patch.object(asyncio, "open_connection", open_connection):
        yield


@contextlib.contextmanager
def captured_records(name="socks5"):
    """Every record the logger emits inside the block, DEBUG up, as a list. Unlike assertLogs() it does not
    insist on one (a test of "nothing was logged"), and an ERROR record still reaches the test's collector."""

    class Collect(logging.Handler):
        def __init__(self):
            logging.Handler.__init__(self, logging.DEBUG)
            self.records = []

        def emit(self, record):
            self.records.append(record)

    handler, logger = Collect(), logging.getLogger(name)
    previous = logger.level
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        yield handler.records
    finally:
        logger.setLevel(previous)
        logger.removeHandler(handler)


class AcceptedConnectionTests(OwnAcceptCase):

    @async_test
    async def test_a_connection_accepted_while_the_server_is_closing_is_closed(self):
        """If stop() has begun when an accept completes, the new connection is closed at once:
        the client sees EOF without a greeting reply, no client task is created and the socket is
        not left behind."""
        script = self.install(ScriptedAccept(self.loop))
        server = await self.start_proxy()
        await wait_until(lambda: len(script.times) >= 1, what="the accept loop to wait for a client")
        server._closing = True  # white box: the accept loop is parked, so stop() is not needed to put it in this state
        reader, writer = await self.open_client(server)
        writer.write(b"\x05\x01\x00")
        self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
        self.assertEqual(len(script.conns), 1)
        self.assertEqual(script.conns[0].fileno(), -1)
        self.assertEqual(server.active_connections, 0)
        await wait_until(lambda: server._accept_tasks[0].done(), what="the accept loop to end")

    @async_test
    async def test_a_serving_task_cancelled_before_it_starts_closes_its_socket(self):
        """The accepted socket belongs to nobody until _serve_accepted runs; if that task is
        cancelled first, a done callback closes it (no ResourceWarning, the peer sees EOF)."""
        script = self.install(ScriptedAccept(self.loop))
        real_ensure_future = asyncio.ensure_future
        cancelled = []

        def ensure_future(coro, *args, **kwargs):
            task = real_ensure_future(coro, *args, **kwargs)
            if getattr(coro, "__name__", "") == "_serve_accepted":
                task.cancel()  # before its first step: the body never runs
                cancelled.append(task)
            return task

        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always")
            with mock.patch.object(proxy.asyncio, "ensure_future", ensure_future):
                server = await self.start_proxy()
                reader, writer = await self.open_client(server)
                self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
                await wait_until(lambda: server.active_connections == 0, what="the task to be discarded")
            gc.collect()
        self.assertEqual(len(cancelled), 1)
        self.assertEqual(len(script.conns), 1)
        self.assertEqual(script.conns[0].fileno(), -1)
        self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])

    @async_test
    async def test_an_unexpected_error_setting_up_a_stream_is_logged_at_error_and_the_socket_closed(self):
        """If asyncio.open_connection(sock=...) fails with something that is not a disconnect (a bug: RuntimeError,
        ValueError), the accepted socket is closed, exactly one ERROR record with the traceback says so, and the
        loop keeps accepting."""
        script = self.install(ScriptedAccept(self.loop))
        failures = (RuntimeError("transport refused"), ValueError("bad stream"))
        with stream_setup_raises(*failures):
            server = await self.start_proxy()
            for exc in failures:
                with self.subTest(exception=type(exc).__name__):
                    with self.assertLogs("socks5", level="ERROR") as captured:
                        reader, writer = await self.open_client(server)
                        client = "%s:%d" % writer.get_extra_info("sockname")[:2]
                        self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
                        await wait_until(lambda: server.active_connections == 0, what="the client task to end")
                    self.assertEqual(len(captured.records), 1, captured.output)
                    record = captured.records[0]
                    self.assertEqual(record.levelno, logging.ERROR)
                    self.assertIn("unexpected error while setting up the connection", record.getMessage())
                    self.assertIn(client, record.getMessage())  # who ...
                    self.assertIn(type(exc).__name__, record.getMessage())  # ... and what, also where no traceback follows
                    self.assertTrue(record.exc_info and record.exc_info[0] is type(exc), record.exc_info)
            self.assertEqual(len(script.conns), 2)
            for conn in script.conns:
                self.assertEqual(conn.fileno(), -1)
            await self.assert_served(server)  # still accepting and serving

    @async_test
    async def test_a_socket_that_resets_during_stream_setup_is_dropped_quietly_at_debug(self):
        """If the client is already gone when the socket becomes a stream (an OSError), that is routine: the socket
        is closed, one DEBUG record "dropped before the handshake" says so, nothing is logged at INFO or above
        and there is no traceback; the loop keeps accepting."""
        script = self.install(ScriptedAccept(self.loop))
        failures = (ConnectionResetError(errno.ECONNRESET, "reset"),
                    ConnectionAbortedError(errno.ECONNABORTED, "software caused connection abort"))
        with stream_setup_raises(*failures):
            server = await self.start_proxy()
            for exc in failures:
                with self.subTest(exception=type(exc).__name__):
                    with captured_records() as records:
                        reader, writer = await self.open_client(server)
                        client = "%s:%d" % writer.get_extra_info("sockname")[:2]
                        self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
                        await wait_until(lambda: server.active_connections == 0, what="the client task to end")
                    self.assertEqual([r.getMessage() for r in records if r.levelno >= logging.INFO], [])
                    self.assertEqual(len(records), 1, [r.getMessage() for r in records])
                    self.assertEqual(records[0].levelno, logging.DEBUG)
                    self.assertIn("dropped before the handshake", records[0].getMessage())
                    self.assertIn(client, records[0].getMessage())  # which client ...
                    self.assertIn(type(exc).__name__, records[0].getMessage())  # ... and how it went away
                    self.assertFalse(records[0].exc_info)
            self.assertEqual(len(script.conns), 2)
            for conn in script.conns:
                self.assertEqual(conn.fileno(), -1)
            await self.assert_served(server)  # still accepting and serving

    @async_test
    async def test_the_log_names_a_client_whose_transport_cannot_tell_its_address(self):
        """A Windows transport asks getpeername() for the client's address, which fails once the
        client has reset; the address accept returned is used instead, so the verbose log still says
        which client it was rather than '?'."""
        self.install(ScriptedAccept(self.loop))
        real_open_connection = asyncio.open_connection

        async def open_connection(*args, **kwargs):
            reader, writer = await real_open_connection(*args, **kwargs)
            if "sock" in kwargs:  # the proxy's side of an accepted connection
                real_get_extra_info = writer.get_extra_info

                def get_extra_info(name, default=None):
                    return default if name == "peername" else real_get_extra_info(name, default)

                writer.get_extra_info = get_extra_info
            return reader, writer

        with mock.patch.object(asyncio, "open_connection", open_connection):
            server = await self.start_proxy()
            with self.assertLogs("socks5", level="INFO") as logs:
                reader, writer = await self.open_client(server)
                client = "%s:%d" % writer.get_extra_info("sockname")[:2]
                writer.write(b"\x04\x01\x00\x50")  # SOCKS4: dropped without a reply, logged as rejected
                self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
                await wait_until(lambda: server.active_connections == 0, what="the client task to end")
        rejected = [line for line in logs.output if "rejected" in line]
        self.assertEqual(len(rejected), 1, logs.output)
        self.assertIn(client + ": rejected", rejected[0])


class ServedThroughOwnAcceptTests(OwnAcceptCase):
    """A smoke test of a whole relayed connection; the integration module covers the details."""

    @async_test
    async def test_connect_and_relay(self):
        target = await self.start_target(echo)
        server = await self.start_proxy()
        await self.check_echo(server, target)


class _LostAtStart(object):
    """A server stand-in for ``proxy._run``: its start() resolves ``_listeners_lost`` and/or sets the stop event
    (through the callback ``_run`` gave to ``loop.add_signal_handler``) before it returns."""

    def __init__(self, loop, stop_callbacks, lost, stop):
        self.loop = loop
        self.stop_callbacks = stop_callbacks
        self.lose = lost
        self.stop_now = stop
        self._listeners_lost = None

    async def start(self):
        self._listeners_lost = self.loop.create_future()
        if self.lose:
            self._listeners_lost.set_result(None)
        if self.stop_now:
            self.stop_callbacks[0]()


class LostListenerTests(OwnAcceptCase):
    """An accept loop that ends outside stop() ends the server (owner decision M4.3): the loss is logged
    once per listener, the future that ``_run`` waits for resolves at the first loss, and stop() still
    closes every listener. A listener's accept is made to fail with a gate: ``gates[listener]`` is
    ``[event, exception or None]``; the accept waits for the event, then raises (or hangs on, for None)."""

    def gate_accepts(self):
        gates = {}
        real = self.loop.sock_accept

        async def sock_accept(listener):
            gate = gates.get(listener)
            if gate is None:
                return await real(listener)
            await gate[0].wait()
            if gate[1] is None:
                await self.loop.create_future()  # never resolves: only a cancellation ends it
            raise gate[1]

        patcher = mock.patch.object(self.loop, "sock_accept", sock_accept)
        patcher.start()
        self.addCleanup(patcher.stop)
        return gates

    async def start_two(self):
        """A server on 127.0.0.1 and ::1 (stub resolver); returns it with its two listeners (v4, v6).
        Nothing yields after start() returns, so a gate set up at once is in place before any accept runs."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback")
        self.stub_resolver()
        server = proxy.Socks5Server("", 0)
        self._proxies.append(server)
        await server.start()
        self.assertEqual(len(server._sockets), 2)
        v4 = [s for s in server._sockets if s.family == socket.AF_INET][0]
        v6 = [s for s in server._sockets if s.family == socket.AF_INET6][0]
        return server, v4, v6

    def task_of(self, server, listener):
        return server._accept_tasks[server._sockets.index(listener)]

    @staticmethod
    def lost_records(captured):
        return [r for r in captured.records if "stopped accepting" in r.getMessage()]

    async def stop_and_check_closed(self, server, ports):
        await asyncio.wait_for(server.stop(), 5)
        for listener in server._sockets:
            self.assertEqual(listener.fileno(), -1)
        self.assertTrue(all(task.done() for task in server._accept_tasks))
        for host, port in ports:
            with self.assertRaises(OSError):
                await asyncio.open_connection(host, port)

    @async_test
    async def test_a_failing_accept_loop_is_logged_once_and_stop_closes_every_listener(self):
        """RuntimeError from the accept of one of two listeners: one ERROR record with the traceback, naming
        that listener; the loss future is resolved; the other listener is still open until stop(), which
        closes both (a connect is refused); a second stop() adds no record."""
        gates = self.gate_accepts()
        with self.assertLogs("socks5", level="ERROR") as captured:
            server, v4, v6 = await self.start_two()
            ports = [("127.0.0.1", v4.getsockname()[1]), ("::1", v6.getsockname()[1])]
            gates[v4] = [self.loop_event(True), RuntimeError("boom")]
            await wait_until(lambda: self.task_of(server, v4).done(), what="the accept loop to end")
            await asyncio.sleep(0.05)
            records = self.lost_records(captured)
            self.assertEqual(len(records), 1, captured.output)
            self.assertEqual(records[0].levelno, logging.ERROR)
            self.assertTrue(records[0].getMessage().startswith("stopped accepting on 127.0.0.1:%d" % ports[0][1]),
                            records[0].getMessage())
            self.assertIn("RuntimeError", records[0].getMessage())
            self.assertIn("boom", records[0].getMessage())
            self.assertTrue(records[0].exc_info and records[0].exc_info[0] is RuntimeError)
            self.assertNotEqual(v6.fileno(), -1)  # the loss does not close anything by itself
            self.assertFalse(self.task_of(server, v6).done())
            self.assertTrue(server._listeners_lost.done())
            await self.stop_and_check_closed(server, ports)
            await asyncio.wait_for(server.stop(), 5)
            self.assertEqual(len(self.lost_records(captured)), 1, captured.output)

    def loop_event(self, is_set=False):
        event = asyncio.Event()
        if is_set:
            event.set()
        return event

    @async_test
    async def test_the_first_loss_resolves_and_each_further_loss_is_logged(self):
        """The second listener fails after the first: the future is resolved by the first loss alone (not when
        all or the last one is gone), there are two records, and nothing goes wrong at the second."""
        gates = self.gate_accepts()
        with self.assertLogs("socks5", level="ERROR") as captured:
            server, v4, v6 = await self.start_two()
            ports = [("127.0.0.1", v4.getsockname()[1]), ("::1", v6.getsockname()[1])]
            gates[v4] = [self.loop_event(True), RuntimeError("first")]
            gates[v6] = [self.loop_event(False), ValueError("second")]
            await wait_until(lambda: self.task_of(server, v4).done(), what="the first accept loop to end")
            await asyncio.sleep(0.05)
            self.assertEqual(len(self.lost_records(captured)), 1, captured.output)
            self.assertTrue(server._listeners_lost.done())
            self.assertFalse(self.task_of(server, v6).done())
            gates[v6][0].set()
            await wait_until(lambda: self.task_of(server, v6).done(), what="the second accept loop to end")
            await asyncio.sleep(0.05)
            records = self.lost_records(captured)
            self.assertEqual(len(records), 2, captured.output)
            self.assertIn("RuntimeError", records[0].getMessage())
            self.assertIn("ValueError", records[1].getMessage())
            self.assertTrue(records[1].getMessage().startswith("stopped accepting on [::1]:%d" % ports[1][1]))
            self.assertTrue(all(r.levelno == logging.ERROR for r in records))
            self.assertTrue(server._listeners_lost.done())
            await self.stop_and_check_closed(server, ports)
            self.assertEqual(len(self.lost_records(captured)), 2, captured.output)

    @async_test
    async def test_an_exception_that_cannot_describe_itself_is_still_a_loss(self):
        """An exception whose __str__ raises must not keep the loss from being reported: the record is
        written (with a placeholder for the text) and the loss future is resolved all the same."""

        class Mute(Exception):
            def __str__(self):
                raise ValueError("no text")

        gates = self.gate_accepts()
        with self.assertLogs("socks5", level="ERROR") as captured:
            server, v4, v6 = await self.start_two()
            ports = [("127.0.0.1", v4.getsockname()[1]), ("::1", v6.getsockname()[1])]
            gates[v4] = [self.loop_event(True), Mute()]
            await wait_until(lambda: self.task_of(server, v4).done(), what="the accept loop to end")
            await asyncio.sleep(0.05)
            records = self.lost_records(captured)
            self.assertEqual(len(records), 1, captured.output)
            self.assertIn("Mute", records[0].getMessage())
            self.assertTrue(server._listeners_lost.done())
            await self.stop_and_check_closed(server, ports)

    @async_test
    async def test_an_accept_loop_cancelled_outside_stop_is_a_loss_without_traceback(self):
        """Cancelling an accept task by hand (not through stop()) ends accepting too: one WARNING, no
        traceback and no ERROR, and the loss future is resolved."""
        gates = self.gate_accepts()
        with self.assertLogs("socks5", level="INFO") as captured:
            server, v4, v6 = await self.start_two()
            ports = [("127.0.0.1", v4.getsockname()[1]), ("::1", v6.getsockname()[1])]
            gates[v4] = [self.loop_event(False), None]
            await asyncio.sleep(0.05)
            self.task_of(server, v4).cancel()
            await wait_until(lambda: self.task_of(server, v4).done(), what="the accept loop to end")
            await asyncio.sleep(0.05)
            records = self.lost_records(captured)
            self.assertEqual(len(records), 1, captured.output)
            self.assertEqual(records[0].levelno, logging.WARNING)
            self.assertTrue(records[0].getMessage().startswith("stopped accepting on 127.0.0.1:%d" % ports[0][1]))
            self.assertFalse(records[0].exc_info)
            self.assertEqual([r for r in captured.records if r.levelno >= logging.ERROR], [])
            self.assertTrue(server._listeners_lost.done())
            await self.stop_and_check_closed(server, ports)
            self.assertEqual(len(self.lost_records(captured)), 1, captured.output)

    @async_test
    async def test_a_normal_stop_is_quiet(self):
        """Control: stop() cancels the accept loops without a word (nothing at WARNING or above), ends every
        task and closes every listener."""
        with self.assertLogs("socks5", level="INFO") as captured:
            server, v4, v6 = await self.start_two()
            ports = [("127.0.0.1", v4.getsockname()[1]), ("::1", v6.getsockname()[1])]
            await asyncio.sleep(0.05)  # both loops are waiting in accept
            await self.stop_and_check_closed(server, ports)
            await asyncio.sleep(0.05)  # callbacks of the ended tasks have run
        self.assertEqual([r for r in captured.records if r.levelno >= logging.WARNING], [], captured.output)

    def accept_that_fails_when_cancelled(self):
        """Patch ``loop.sock_accept`` with one that waits for ever and answers the cancellation stop() sends by
        raising RuntimeError instead: an accept loop that ends with an exception after stop() has begun."""
        async def sock_accept(listener):
            try:
                await self.loop.create_future()
            except asyncio.CancelledError:
                raise RuntimeError("accept failed while stopping")

        patcher = mock.patch.object(self.loop, "sock_accept", sock_accept)
        patcher.start()
        self.addCleanup(patcher.stop)

    @async_test
    async def test_an_accept_loop_that_fails_during_shutdown_is_no_loss_but_leaves_a_debug_record(self):
        """An exception (not the cancellation) that ends an accept loop after stop() began is not a loss: no
        record at INFO or above and the loss future stays unresolved. It is not silently dropped either: one
        DEBUG record names the listener and the exception ("accept loop on <addr> ended during shutdown:
        <Type>: <text>"; the matcher is tolerant about the rest of the wording)."""
        self.accept_that_fails_when_cancelled()
        with self.assertLogs("socks5", level="DEBUG") as captured:
            server = await self.start_proxy()
            port = server.port
            await asyncio.sleep(0.05)  # the accept loop is waiting
            await asyncio.wait_for(server.stop(), 5)
            self.assertTrue(all(task.done() for task in server._accept_tasks))
            await asyncio.sleep(0.05)  # the callback of the ended task has run
            self.assertFalse(server._listeners_lost.done())
        self.assertEqual([r.getMessage() for r in captured.records if r.levelno >= logging.INFO
                          and "listening on" not in r.getMessage()], [], captured.output)
        ended = [r for r in captured.records if r.levelno == logging.DEBUG
                 and "RuntimeError" in r.getMessage() and "accept failed while stopping" in r.getMessage()]
        self.assertEqual(len(ended), 1, captured.output)
        message = ended[0].getMessage()
        self.assertIn("127.0.0.1:%d" % port, message)
        self.assertRegex(message.lower(), r"accept.*(shutdown|shutting|stopping|closing)")

    @async_test
    async def test_the_exception_that_ends_an_accept_loop_during_shutdown_is_retrieved(self):
        """The task's exception is fetched before the "are we closing" check: otherwise asyncio logs "Task
        exception was never retrieved" (an ERROR) when the task is collected. The test drops the server's
        reference to the task and collects, then looks at what the base class's collector saw."""
        self.accept_that_fails_when_cancelled()
        with self.assertLogs("socks5", level="DEBUG"):
            server = await self.start_proxy()
            await asyncio.sleep(0.05)
            await asyncio.wait_for(server.stop(), 5)
            await asyncio.sleep(0.05)
        del server._accept_tasks[:]
        gc.collect()
        self.assertEqual([r.getMessage() for r in self._error_records.records], [])

    @async_test
    async def test_stop_removes_the_reader_a_cancelled_accept_left_behind(self):
        """Python 3.6 leaves the reader of a cancelled sock_accept registered, and it would fail on the closed
        socket; stop() removes it before it closes the listener. Emulated here on any version: the accept
        registers a reader, and when stop() cancels it puts the reader back (it is cancelled by stop() only,
        which first removes the reader itself: a reader that is back after the cancellation can only be removed
        by the removal that comes after it). After stop(), no reader is left for the descriptor (remove_reader
        says whether one was)."""
        fds = []
        cancelled = []

        async def leaky_accept(listener):
            fd = listener.fileno()
            self.loop.add_reader(fd, lambda: None)
            fds.append(fd)
            try:
                await self.loop.create_future()
            except asyncio.CancelledError:
                cancelled.append(True)
                self.loop.add_reader(fd, lambda: None)  # what 3.6 leaves behind
                raise

        try:
            self.loop.add_reader(0, lambda: None)
        except NotImplementedError:
            self.skipTest("the loop has no readers (Proactor)")
        except (OSError, ValueError):
            pass
        else:
            self.loop.remove_reader(0)
        with mock.patch.object(self.loop, "sock_accept", leaky_accept):
            server = await self.start_proxy()
            await wait_until(lambda: len(fds) == 1, what="the accept to start")
            await asyncio.wait_for(server.stop(), 5)
        self.assertEqual(len(fds), 1)
        self.assertEqual(cancelled, [True], "stop() did not cancel the accept")
        self.assertFalse(self.loop.remove_reader(fds[0]), "stop() left the reader of the cancelled accept")


class RunLossTests(OwnAcceptCase):
    """``_run`` (without a real server): which end it reports when the loss and the stop come together."""

    async def run_with(self, lost, stop):
        callbacks = []

        def add_signal_handler(sig, callback, *args):
            callbacks.append(callback)

        stub = _LostAtStart(self.loop, callbacks, lost, stop)
        with mock.patch.object(self.loop, "add_signal_handler", add_signal_handler, create=True):
            return await asyncio.wait_for(proxy._run(stub), 3)

    @async_test
    async def test_a_loss_wins_over_a_stop_seen_at_the_same_time(self):
        """start() resolves the loss and sets the stop event before it returns: the status is
        EXIT_STARTUP_FAILED, not 0 (a loss is never reported as a clean stop)."""
        with self.assertLogs("socks5", level="ERROR") as captured:
            status = await self.run_with(True, True)
            self.assertEqual(status, proxy.EXIT_STARTUP_FAILED)
        self.assertIn("no longer accepting connections", captured.output[0])

    @async_test
    async def test_a_loss_alone_ends_run_with_failure_and_a_stop_alone_with_success(self):
        with self.assertLogs("socks5", level="ERROR"):
            self.assertEqual(await self.run_with(True, False), proxy.EXIT_STARTUP_FAILED)
        self.assertEqual(await self.run_with(False, True), 0)


# ---------------------------------------------------------------------------------------------
# M1.17: the own accept loop everywhere, and it retries when a descriptor may be free
# ---------------------------------------------------------------------------------------------

class WakeOnReleaseTests(OwnAcceptCase):
    """After an out-of-resources error the loop does not sleep the whole ACCEPT_RETRY_DELAY when a client
    connection closes meanwhile: the closing may have freed a descriptor, so it tries again at once."""

    @async_test
    async def test_a_finished_client_ends_the_wait_after_an_out_of_resources_error(self):
        """M1.17: ACCEPT_RETRY_DELAY is 30 s here. The second accept fails with EMFILE and the loop waits;
        nothing happens while the one client stays connected (it does not retry early at random); when
        that client's connection ends the next accept follows within a few seconds, not after 30 s.
        Control: test_out_of_resources_errors_make_the_loop_wait_for_the_retry_delay (nothing is released,
        so the full delay is observed)."""
        self.patch_constant("ACCEPT_RETRY_DELAY", 30.0)
        script = self.install(ScriptedAccept(self.loop, [None, failing(OSError, errno.EMFILE, "EMFILE")]))
        server = await self.start_proxy()
        reader, writer = await self.assert_served(server)  # accept 1 took it; accept 2 failed
        await wait_until(lambda: len(script.times) >= 2, what="the failing accept")
        await asyncio.sleep(0.3)
        self.assertEqual(len(script.times), 2, "the loop retried without waiting and without a release")
        self.assertEqual(server.active_connections, 1)
        writer.close()  # the client leaves: its task ends and its descriptor is free again
        await wait_until(lambda: server.active_connections == 0, what="the client task to finish")
        released = self.loop.time()
        await wait_until(lambda: len(script.times) >= 3, timeout=5, what="the accept after the release")
        self.assertLess(script.times[2] - released, 5.0)
        self.assertLess(script.times[2] - script.times[1], 10.0)  # far from the 30 s delay
        await self.assert_served(server, timeout=3)  # and the loop is accepting again

    @async_test
    async def test_the_early_retry_happens_on_every_release_not_only_the_first(self):
        """M1.17: two out-of-resources errors in a row, each time the loop waits (30 s) and each time a
        client ending wakes it: the wake-up is armed again after use."""
        self.patch_constant("ACCEPT_RETRY_DELAY", 30.0)
        full = failing(OSError, errno.EMFILE, "EMFILE")
        script = self.install(ScriptedAccept(self.loop, [None, full, None, full]))
        server = await self.start_proxy()
        for round_ in (1, 2):
            reader, writer = await self.assert_served(server)
            await wait_until(lambda: len(script.times) >= 2 * round_, what="the failing accept")
            await asyncio.sleep(0.2)
            self.assertEqual(len(script.times), 2 * round_, "round %d: no wait happened" % round_)
            writer.close()
            await wait_until(lambda: len(script.times) >= 2 * round_ + 1, timeout=5,
                             what="the accept after release %d" % round_)


# ---------------------------------------------------------------------------------------------
# M1.17 review: fairness, the lost wake-up, the wake-up shared by listeners, the race with stop()
# ---------------------------------------------------------------------------------------------

class PlannedAcceptCase(OwnAcceptCase):
    """Tests that script the accepts with ``PlannedAccept`` and replace what a client task does with a stub."""

    def plan(self, plans, events=None):
        return self.install(PlannedAccept(self.loop, plans, events))

    def stub_clients(self, events=None, release=None, on_start=None):
        """Replace ``Socks5Server._serve_accepted`` until the end of the test. The stub marks the task as started,
        records ``("serve", n)`` in ``events`` (n: the number of the accepted connection, from its address), calls
        ``on_start(n)``, waits for ``release`` if given (an asyncio.Event, or a dict n -> Event for the clients that
        are to wait; the others end at once), and closes the connection."""
        events = [] if events is None else events

        async def serving(server, conn, address, started):
            started.append(True)
            number = address[1] - 40000
            events.append(("serve", number))
            try:
                if on_start is not None:
                    on_start(number)
                event = release.get(number) if isinstance(release, dict) else release
                if event is not None:
                    await event.wait()
            finally:
                conn.close()

        patcher = mock.patch.object(proxy.Socks5Server, "_serve_accepted", serving)
        patcher.start()
        self.addCleanup(patcher.stop)
        return events

    def close_at_cleanup(self, script):
        self.addCleanup(lambda: [conn.close() for conn in script.conns])


class AcceptFairnessTests(PlannedAcceptCase):
    """M1.17 review: while clients are queued, the accept loop must not take every one of them before any
    client coroutine has run (asyncio's own server accepted at most backlog + 1 per loop iteration, and
    a client that only ever arrives behind a flood would wait for the whole flood). After every 100
    consecutive successful accepts (the listen backlog) the loop yields once."""

    TOTAL = 250

    @async_test
    async def test_a_long_queue_of_connections_lets_clients_run_after_every_hundred_accepts(self):
        """250 connections are ready at once (the scripted accept never suspends, as the real one does not when a
        client is queued): in the order of events there are never more than 100 accepts in a row without a
        client coroutine running, a client starts before the last connection is accepted, and in the end all 250
        were accepted and served, in order."""
        events = []
        script = self.plan({socket.AF_INET: ["conn"] * self.TOTAL}, events)
        self.close_at_cleanup(script)
        self.stub_clients(events)
        server = await self.start_proxy()
        await wait_until(lambda: len([e for e in events if e[0] == "serve"]) == self.TOTAL, timeout=5,
                         what="all clients to have started")
        kinds = [kind for kind, _ in events]
        self.assertEqual(kinds.count("accept"), self.TOTAL)
        longest = max(len(list(group)) for kind, group in itertools.groupby(kinds) if kind == "accept")
        self.assertLessEqual(longest, 100, "%d accepts in a row before any client coroutine ran" % longest)
        last_accept = len(kinds) - 1 - kinds[::-1].index("accept")
        self.assertLess(kinds.index("serve"), last_accept, "no client ran before the last accept")
        self.assertEqual([n for kind, n in events if kind == "serve"], list(range(self.TOTAL)))
        self.assertEqual(len(script.calls), self.TOTAL + 1)  # and then it waits for the next one
        self.assertFalse(server._accept_tasks[0].done())

    @async_test
    async def test_the_pause_comes_after_the_client_task_has_its_done_callback(self):
        """The pause is ``await asyncio.sleep(0)`` in ``_accept_loop``, after the 100th connection was handed to its
        client task (which has its done callback by then): a cancellation that arrives while the loop pauses (the one
        stop() sends to a loop that happens to be parked there) orphans nothing. White box, to hit that await at
        will: the loop task is cancelled by hand as it enters that pause. It has accepted 100 connections, each of
        them was handed to a client task and is closed, and no client task is left in the server's set (a task
        without a done callback never leaves it)."""
        events = []
        script = self.plan({socket.AF_INET: ["conn"] * self.TOTAL}, events)
        self.close_at_cleanup(script)
        self.stub_clients(events)
        real_sleep = asyncio.sleep
        pauses = []

        def sleep(delay, *args, **kwargs):
            if delay == 0 and not pauses and sys._getframe(1).f_code.co_name == "_accept_loop":
                pauses.append(len(script.conns))
                server._closing = True  # what stop() sets first, so that the loss is no WARNING
                server._accept_tasks[0].cancel()  # the loop is the running task: the cancellation arrives at the pause
            return real_sleep(delay, *args, **kwargs)

        with mock.patch.object(asyncio, "sleep", sleep):
            server = await self.start_proxy()
            await wait_until(lambda: pauses or len(script.conns) == self.TOTAL, what="the loop to pause or finish")
            self.assertEqual(pauses, [100], "the loop did not pause (asyncio.sleep(0)) after the 100th accept")
            await wait_until(lambda: server._accept_tasks[0].done(), what="the accept loop to end")
            await wait_until(lambda: server.active_connections == 0, what="the client tasks to end")
        self.assertEqual(len(script.conns), 100)
        self.assertEqual([n for kind, n in events if kind == "serve"], list(range(100)))
        self.assertEqual([conn.fileno() for conn in script.conns], [-1] * 100)


class AcceptBurstTests(PlannedAcceptCase):
    """A burst of clients that are already queued is accepted in a handful of loop iterations. Accepting costs the
    loop no iteration of its own (``await loop.sock_accept()`` of a queued connection does not suspend), only the
    pause after every ACCEPT_BATCH accepts does: 3 iterations for 100 connections, whereas an accept that is held
    in a task of its own and awaited through ``asyncio.shield`` costs 3 iterations *each* (100 queued clients took
    302 iterations, and 150 simultaneous connects a second instead of 20 ms)."""

    ITERATIONS = 10  # direct await: 3; asyncio's own server (2.0.0): 4

    async def iterations_until(self, condition, limit=10.0):
        """Loop iterations from now until ``condition()`` is true (checked once per iteration, polled for at most
        ``limit`` seconds)."""
        counter = IterationCounter(self.loop)
        counter.start()
        try:
            deadline = self.loop.time() + limit
            while not condition() and self.loop.time() < deadline:
                await asyncio.sleep(0)
        finally:
            counter.stop()
        return counter.count

    @async_test
    async def test_a_hundred_queued_connections_are_accepted_in_a_few_loop_iterations(self):
        """100 real loopback connections are queued on the listener before the accept loop has run (start() creates
        its task without a suspension, and the test connects without one): all 100 are accepted, each with its client
        task, within ITERATIONS loop iterations."""
        if sys.platform == "win32":
            self.skipTest("the iterations of accepting on the Proactor loop (IOCP) are not the selector loop's")
        server = await self.start_proxy()  # the accept loop has not had a step yet
        for _ in range(100):
            client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(client.close)
            client.settimeout(5)
            try:
                client.connect(("127.0.0.1", server.port))  # queued: loopback completes at once
            except socket.timeout:
                self.skipTest("this kernel does not queue 100 connections on a listener with a backlog of 100")
        iterations = await self.iterations_until(lambda: server.active_connections >= 100)
        self.assertEqual(server.active_connections, 100)
        self.assertLessEqual(iterations, self.ITERATIONS,
                             "100 queued connections took %d loop iterations to accept" % iterations)

    @async_test
    async def test_two_hundred_and_fifty_ready_connections_take_three_batches_of_iterations(self):
        """250 connections that are ready at once (the scripted accept never suspends, as the real one does not for a
        queued client; the kernel's backlog would not hold 250 real ones): the loop pauses once per 100 accepts, so
        all 250 are accepted and their clients have started within ITERATIONS loop iterations."""
        events = []
        script = self.plan({socket.AF_INET: ["conn"] * 250}, events)
        self.close_at_cleanup(script)
        self.stub_clients(events)
        server = await self.start_proxy()
        iterations = await self.iterations_until(lambda: len([e for e in events if e[0] == "serve"]) >= 250)
        self.assertEqual([n for kind, n in events if kind == "serve"], list(range(250)))
        self.assertLessEqual(iterations, self.ITERATIONS,
                             "250 ready connections took %d loop iterations to accept" % iterations)
        self.assertFalse(server._accept_tasks[0].done())


class LostWakeUpTests(PlannedAcceptCase):
    """M1.17 review: a client that ends after an accept has failed with EMFILE, but before the loop has begun to
    wait for that, frees a descriptor all the same: the loop must retry at once, not after ACCEPT_RETRY_DELAY.
    The wake-up is armed before every accept, and an armed wake-up that is already resolved when an accept has
    failed means "retry now"."""

    async def end_a_client_and_fail_the_accept(self, same_iteration):
        """Accept 1 is a client that stays connected, accept 2 is pending; then the client ends and accept 2 fails
        with EMFILE: in the same loop iteration (the client's done callback and the loop's resumption then both
        run in the next one, the callback first: the order of the real race) or the client ends well before.
        Returns the script and the time the failure was provoked."""
        self.patch_constant("ACCEPT_RETRY_DELAY", 30.0)  # waiting for it would fail the test
        pending = []

        async def second_accept_waits_for_a_failure(listener):
            pending.append(self.loop.create_future())
            return await pending[0]

        script = self.plan({socket.AF_INET: ["conn", second_accept_waits_for_a_failure, "emfile"]})
        self.close_at_cleanup(script)
        release = asyncio.Event()
        self.stub_clients(release=release)
        server = await self.start_proxy()
        await wait_until(lambda: pending, what="the second accept to be under way")
        self.assertEqual(server.active_connections, 1)
        failure = OSError(errno.EMFILE, "too many open files")
        if same_iteration:
            release.set()
            self.loop.call_soon(pending[0].set_exception, failure)
        else:
            release.set()
            await wait_until(lambda: server.active_connections == 0, what="the client task to end")
            await asyncio.sleep(0.05)
            pending[0].set_exception(failure)
        return script, self.loop.time()

    async def assert_retried_at_once_and_not_again(self, script, since):
        await wait_until(lambda: len(script.calls) >= 3, timeout=2.0, what="the retry (ACCEPT_RETRY_DELAY is 30 s)")
        self.assertLess(self.loop.time() - since, 1.0)
        # The wake-up is used up: the third accept fails too (EMFILE), and nobody has ended since, so now the loop waits.
        await asyncio.sleep(0.3)
        self.assertEqual(len(script.calls), 3, "the loop retried again without a client having ended")

    @async_test
    async def test_a_client_that_ends_in_the_iteration_of_the_failed_accept_is_not_missed(self):
        """The order in the trace of the review (lost_wake_trace.py): the accept fails in iteration 2, the client's
        done callback runs in iteration 3 before the loop is back, and the loop then waits with a fresh wake-up:
        the release is lost and the next accept comes after the whole ACCEPT_RETRY_DELAY."""
        script, since = await self.end_a_client_and_fail_the_accept(same_iteration=True)
        await self.assert_retried_at_once_and_not_again(script, since)

    @async_test
    async def test_a_client_that_ended_while_the_accept_was_pending_is_not_missed_either(self):
        """The wake-up is armed before the accept, not after it has failed: a client that ended while the accept
        was still pending has freed its descriptor before the failure, and the loop retries at once."""
        script, since = await self.end_a_client_and_fail_the_accept(same_iteration=False)
        await self.assert_retried_at_once_and_not_again(script, since)


class SharedWakeUpTests(PlannedAcceptCase):
    """M1.17: all listeners of a server share one wake-up, because they share the descriptors."""

    @async_test
    async def test_one_client_ending_wakes_the_accept_loops_of_every_listener(self):
        """Two listeners (127.0.0.1 and ::1), both loops waiting after EMFILE with ACCEPT_RETRY_DELAY at 30 s.
        Nothing happens while the one client stays connected; when it ends both loops retry within a second
        (a fresh future on every failure would leave the first one waiting: only the last future is resolved)."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback")
        self.patch_constant("ACCEPT_RETRY_DELAY", 30.0)
        script = self.plan({socket.AF_INET: ["conn", "emfile"], socket.AF_INET6: ["emfile"]})
        self.close_at_cleanup(script)
        release = asyncio.Event()
        self.stub_clients(release=release)
        self.stub_resolver()
        server = proxy.Socks5Server("", 0)
        self._proxies.append(server)
        await server.start()
        self.assertEqual(len(server._sockets), 2)
        await wait_until(lambda: len(script.calls_on(socket.AF_INET)) >= 2 and script.calls_on(socket.AF_INET6),
                         what="both accept loops to fail")
        await asyncio.sleep(0.3)
        self.assertEqual((len(script.calls_on(socket.AF_INET)), len(script.calls_on(socket.AF_INET6))), (2, 1),
                         "a loop retried without a release")
        self.assertEqual(server.active_connections, 1)
        released = self.loop.time()
        release.set()
        await wait_until(lambda: len(script.calls_on(socket.AF_INET)) >= 3 and len(script.calls_on(socket.AF_INET6)) >= 2,
                         timeout=2.0, what="both accept loops to retry (ACCEPT_RETRY_DELAY is 30 s)")
        self.assertLess(self.loop.time() - released, 1.0)

    @async_test
    async def test_the_wake_up_a_listener_armed_is_not_lost_when_another_listener_arms_again(self):
        """Two listeners, one shared wake-up. Listener A waits in an accept (armed), a client ends (the wake-up
        is resolved), listener B then completes an accept and arms the wake-up for its next one (a new
        future, the old one being resolved), and only then A's accept fails with EMFILE. A's wake-up is the
        resolved one: it retries at once, it does not wait on B's fresh future for ACCEPT_RETRY_DELAY."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback")
        self.patch_constant("ACCEPT_RETRY_DELAY", 30.0)
        pending = {}

        def waits_for_an_outcome(name):
            async def step(listener):
                pending[name] = self.loop.create_future()
                return await pending[name]
            return step

        script = self.plan({socket.AF_INET: ["conn", waits_for_an_outcome("a")],
                            socket.AF_INET6: [waits_for_an_outcome("b")]})
        self.close_at_cleanup(script)
        releases = {0: asyncio.Event(), 1: asyncio.Event()}
        self.stub_clients(release=releases)
        self.addCleanup(releases[1].set)
        self.stub_resolver()
        server = proxy.Socks5Server("", 0)
        self._proxies.append(server)
        await server.start()
        await wait_until(lambda: len(pending) == 2 and server.active_connections == 1, what="both accepts to wait")
        releases[0].set()  # the first client ends: whatever was armed is resolved
        await wait_until(lambda: server.active_connections == 0, what="the first client to end")
        second = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(second.close)
        pending["b"].set_result((second, ("127.0.0.1", 40001)))  # B accepts a client that stays, and arms again
        await wait_until(lambda: server.active_connections == 1 and len(script.calls_on(socket.AF_INET6)) >= 2,
                         what="the second client to be accepted and B to wait again")
        failed = self.loop.time()
        pending["a"].set_exception(OSError(errno.EMFILE, "too many open files"))
        await wait_until(lambda: len(script.calls_on(socket.AF_INET)) >= 3, timeout=2.0,
                         what="A's retry (ACCEPT_RETRY_DELAY is 30 s)")
        self.assertLess(self.loop.time() - failed, 1.0)


class StopRaceTests(PlannedAcceptCase):
    """M1.17 review: stop() against a connection that is being accepted in that very moment. stop() removes the
    listeners' readers (so no accept can complete from then on), yields once (an accept whose result has already
    been set is delivered, and the connection is closed like any other client's), cancels the accept loops and
    closes the listeners. Nothing may be dropped for the garbage collector to find ("ResourceWarning: unclosed
    socket", which ``make strict`` turns into a failure), and no client may be left connected to a server that has
    stopped. Cancelling the accept loop task by hand is not a way to stop (a connection whose result is set
    at that moment is lost): everything here goes through ``stop()``."""

    def listener_resource_warnings(self, caught, server):
        needle = "'127.0.0.1', %d" % server.port  # the laddr of every socket accepted by this server
        return [str(w.message) for w in caught
                if issubclass(w.category, ResourceWarning) and needle in str(w.message)]

    async def sees_close(self, client, timeout=1.0):
        """True if ``client`` sees its connection closed (EOF or reset) within ``timeout`` seconds."""
        client.setblocking(False)
        deadline = self.loop.time() + timeout
        while True:
            try:
                if client.recv(100) == b"":
                    return True
            except BlockingIOError:
                pass
            except ConnectionResetError:
                return True
            if self.loop.time() >= deadline:
                return False
            await asyncio.sleep(0.01)

    OFFSETS = range(-3, 8)

    @async_test
    async def test_a_client_connecting_around_the_stop_is_closed_or_refused_never_left_open(self):
        """Real sockets, the real accept: a client connects ``d`` loop iterations relative to the call of stop()
        (d = -3 to 0: it connected first and the test yielded -d iterations; d = 1 to 7: a callback makes it
        connect d iterations after stop() began, whichever of the steps of stop() that falls into). Whatever d is,
        when stop() has returned the client either was refused or sees its connection closed within a second (EOF
        or reset: not a socket held open by a dead task), and once the stopped server's finished tasks are let go
        and the garbage collector has run, no ResourceWarning about a socket of this server was raised (``make
        strict`` fails a test for the "Exception ignored" a finalizer prints). The connection that arrives one
        iteration after stop() begins is the one that a stop() that cancels first loses (the accept's result is
        set, the cancellation reaches the loop and drops it)."""
        for d in self.OFFSETS:
            with self.subTest(d=d):
                server = proxy.Socks5Server("127.0.0.1", 0)
                self._proxies.append(server)
                with warnings.catch_warnings(record=True) as caught:
                    warnings.simplefilter("always")
                    await server.start()
                    for _ in range(5):
                        await asyncio.sleep(0)  # the accept loop is waiting in sock_accept
                    client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    self.addCleanup(client.close)
                    outcome = []

                    def connect():
                        try:
                            client.connect(("127.0.0.1", server.port))  # queued at once on loopback
                            outcome.append("connected")
                        except OSError:  # the listener is closed already
                            outcome.append("refused")

                    def connect_in(iterations):
                        if iterations <= 0:
                            connect()
                        else:
                            self.loop.call_soon(connect_in, iterations - 1)

                    if d <= 0:
                        connect()
                        for _ in range(-d):
                            await asyncio.sleep(0)
                    else:
                        self.loop.call_soon(connect_in, d - 1)
                    await server.stop()  # not wrapped: wait_for would move the iteration stop() begins in
                    await wait_until(lambda: outcome, what="the client's connect to have run")
                    closed = outcome == ["refused"] or await self.sees_close(client)
                    del server._accept_tasks[:]  # a finished task keeps its traceback, and so what it held
                    gc.collect()
                self.assertTrue(closed, "the client's connection was still open after stop() had returned")
                self.assertEqual(self.listener_resource_warnings(caught, server), [])
                self.assertEqual(server.active_connections, 0)

    @async_test
    async def test_a_result_that_arrived_as_stop_begins_is_closed_not_dropped(self):
        """The accept's result is set and, in the same iteration, stop() begins: the loop is resumed with the
        connection before it is cancelled (the accept loop is not cancelled in the iteration the result was set
        in), and the connection is closed, one way or the other: by the loop that sees that the server is closing,
        or by the client task that stop() cancels. Nothing is left open, no client task is left."""
        accepts = []

        def sock_accept(listener):  # a plain function returning a future, like the 3.6 loop's
            accepts.append(self.loop.create_future())
            return accepts[-1]

        self.stub_clients()
        with mock.patch.object(self.loop, "sock_accept", sock_accept):
            server = await self.start_proxy()
            await wait_until(lambda: accepts, what="the accept loop to wait")
            conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(conn.close)
            accepts[0].set_result((conn, ("127.0.0.1", 40000)))
            await server.stop()  # begins in the iteration in which the result was set
        self.assertEqual(conn.fileno(), -1, "the connection was dropped open")
        self.assertEqual(server.active_connections, 0)
        self.assertTrue(all(task.done() for task in server._accept_tasks))

    @async_test
    async def test_an_accept_that_failed_as_stop_begins_is_retrieved_and_only_logged_at_debug(self):
        """Same moment, but what the accept ended with is an exception that is not an OSError: it ends the accept
        loop after stop() began, which is no loss (nothing at INFO or above, the loss future stays unresolved), one
        DEBUG record says what it was, and it is retrieved (no "Task exception was never retrieved" when the task
        is collected)."""
        accepts = []

        def sock_accept(listener):
            accepts.append(self.loop.create_future())
            return accepts[-1]

        with mock.patch.object(self.loop, "sock_accept", sock_accept):
            with self.assertLogs("socks5", level="DEBUG") as captured:
                server = await self.start_proxy()
                await wait_until(lambda: accepts, what="the accept loop to wait")
                accepts[0].set_exception(RuntimeError("accept broke"))
                await server.stop()
                await asyncio.sleep(0.05)  # the callback of the ended task has run
        self.assertTrue(all(task.done() for task in server._accept_tasks))
        self.assertFalse(server._listeners_lost.done())
        self.assertEqual([r.getMessage() for r in captured.records if r.levelno >= logging.INFO
                          and "listening on" not in r.getMessage()], [], captured.output)
        self.assertEqual(len([r for r in captured.records if "RuntimeError" in r.getMessage()
                              and "accept broke" in r.getMessage()]), 1, captured.output)
        del accepts[:], server._accept_tasks[:]
        gc.collect()  # a task whose exception nobody retrieved reports it when it is collected
        self.assertEqual([record.getMessage() for record in self._error_records.records], [])

    @async_test
    async def test_an_accept_that_swallows_the_cancellation_and_returns_a_connection_has_it_closed(self):
        """An accept that completes in spite of the cancellation (the cancellation reaches it, and it returns the
        connection it has accepted all the same: what a swallowed cancellation does, Python 3.8 to 3.11) hands over
        a connection after stop() began: it is closed, and no client keeps it."""
        conn = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(conn.close)
        entered = []

        async def sock_accept(listener):
            entered.append(True)
            try:
                await self.loop.create_future()
            except asyncio.CancelledError:
                return conn, ("127.0.0.1", 40000)  # accepted before the cancellation was noticed

        self.stub_clients()
        with mock.patch.object(self.loop, "sock_accept", sock_accept):
            server = await self.start_proxy()
            await wait_until(lambda: entered, what="the accept loop to wait")
            await asyncio.wait_for(server.stop(), 5)
            await asyncio.sleep(0.05)
        self.assertEqual(conn.fileno(), -1, "the connection was dropped open")
        self.assertEqual(server.active_connections, 0)
        self.assertTrue(all(task.done() for task in server._accept_tasks))

    @async_test
    async def test_an_accept_that_is_pending_when_stop_runs_leaves_no_task_and_nothing_unretrieved(self):
        """The ordinary case with real sockets: the accept loop waits for a client, stop() ends it. No task of
        the server is left pending (not the accept loop, not an accept the loop held), and when the finished
        tasks are let go and collected nothing is logged ("Task was destroyed but it is pending", "Task
        exception was never retrieved")."""
        server = await self.start_proxy()
        for _ in range(5):
            await asyncio.sleep(0)  # the accept loop is waiting in sock_accept
        await asyncio.wait_for(server.stop(), 5)
        await asyncio.sleep(0.05)
        self.assertEqual(stray_tasks(), [])
        del server._accept_tasks[:]
        gc.collect()
        self.assertEqual([record.getMessage() for record in self._error_records.records], [])

    @async_test
    async def test_a_second_stop_that_begins_while_the_first_is_under_way_leaves_nothing_pending(self):
        """stop() twice at once (a signal and a lost listener, say), the second ``k`` loop iterations after the
        first (k = 0 to 4: it is cancelling again at every step the first one takes): both return, no task is left
        pending and the listener is closed. (A second cancellation that reaches an accept loop which is settling
        the accept it held leaves that accept pending for ever.)"""
        for k in range(5):
            with self.subTest(k=k):
                server = await self.start_proxy()
                for _ in range(5):
                    await asyncio.sleep(0)  # the accept loop is waiting in sock_accept
                first = asyncio.ensure_future(server.stop())
                for _ in range(k):
                    await asyncio.sleep(0)
                second = asyncio.ensure_future(server.stop())
                await asyncio.wait_for(asyncio.gather(first, second), 5)
                await asyncio.sleep(0.05)
                self.assertEqual(stray_tasks(), [])
                self.assertEqual(server._sockets[0].fileno(), -1)
                self.assertTrue(all(task.done() for task in server._accept_tasks))


class DefaultAcceptPathTests(IntegrationTestCase):
    """What a plain ``Socks5Server`` does, with nothing patched."""

    @async_test
    async def test_the_default_is_the_own_accept_loop_on_every_platform(self):
        """M1.17: a Socks5Server started without any test seam makes its own listening sockets and runs
        one accept task per socket; asyncio.start_server() is never called and there is no asyncio Server
        object. (Before M1.17 only Windows did this.)"""
        started = []
        real_start_server = asyncio.start_server

        async def recording(*args, **kwargs):
            started.append(args)
            return await real_start_server(*args, **kwargs)

        with mock.patch.object(asyncio, "start_server", recording):
            server = await self.start_proxy()
            self.assertEqual(started, [], "start() went through asyncio.start_server()")
            self.assertTrue(server._sockets, "the server has no listening sockets of its own")
            self.assertEqual(len(server._accept_tasks), len(server._sockets))
            for sock, task in zip(server._sockets, server._accept_tasks):
                self.assertNotEqual(sock.fileno(), -1)
                self.assertEqual(sock.getsockname()[1], server.port)
                self.assertFalse(task.done())
            self.assertIsNone(getattr(server, "_server", None), "an asyncio Server object exists")
            reader, writer = await self.open_client(server)
            self.assertEqual(await greet(reader, writer), b"\x05\x00")


class StreamSetupEndingTests(OwnAcceptCase):
    """How a client task ends when its socket cannot become a stream: cancelled, or with an error and no --verbose.
    (The error cases themselves, and their log levels, are in AcceptedConnectionTests.)"""

    @async_test
    async def test_cancellation_during_stream_setup_closes_the_socket_and_propagates(self):
        """stop() cancels client tasks, also one that is still setting up its stream: the accepted socket is closed
        (the client sees EOF), the cancellation is not turned into a normal return, and nothing is logged as a failure."""
        script = self.install(ScriptedAccept(self.loop))
        real_open_connection = asyncio.open_connection
        entered = []

        async def open_connection(*args, **kwargs):
            if "sock" in kwargs:
                entered.append(True)
                await asyncio.sleep(3600)  # still here when the cancellation arrives
            return await real_open_connection(*args, **kwargs)

        with mock.patch.object(asyncio, "open_connection", open_connection):
            server = await self.start_proxy()
            with captured_records() as records:
                reader, writer = await self.open_client(server)
                await wait_until(lambda: entered and server._tasks, what="the stream setup to be under way")
                task, = server._tasks
                self.assertFalse(task.done())
                task.cancel()
                self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
                await wait_until(task.done, what="the cancelled task to end")
            self.assertTrue(task.cancelled(), "the task swallowed the cancellation instead of propagating it")
            self.assertEqual(len(script.conns), 1)
            self.assertEqual(script.conns[0].fileno(), -1)
            self.assertEqual([r.getMessage() for r in records if r.levelno >= logging.INFO], [])
            await wait_until(lambda: server.active_connections == 0, what="the task to be discarded")

    @async_test
    async def test_an_unexpected_error_setting_up_a_stream_is_silent_by_default(self):
        """Without --verbose main() disables logging, and then nothing may reach stdout or stderr either, whatever
        happens to a client: no print, no traceback written by hand. The next client is served."""
        previous = logging.root.manager.disable
        logging.disable(logging.CRITICAL)  # what main() does without --verbose
        self.addCleanup(logging.disable, previous)
        script = self.install(ScriptedAccept(self.loop))
        out, err = io.StringIO(), io.StringIO()
        with stream_setup_raises(RuntimeError("transport refused"), OSError(errno.EBADF, "bad file descriptor")):
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                server = await self.start_proxy()
                for _ in range(2):
                    reader, writer = await self.open_client(server)
                    self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
                await wait_until(lambda: server.active_connections == 0, what="all tasks to end")
                await self.assert_served(server)
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.assertEqual([conn.fileno() for conn in script.conns[:2]], [-1, -1])


# ---------------------------------------------------------------------------------------------
# Windows only: the real thing
# ---------------------------------------------------------------------------------------------

class _ConsumedAsyncioErrors(object):
    """Takes asyncio's own ERROR records out of the test's sight while the block runs.

    The base class fails a test that logs an ERROR. The reset race below makes asyncio itself log
    ("Task exception was never retrieved" for a failed IocpProactor accept, "Accept failed on a
    socket"), which is the reason the proxy accepts by itself. Only the "asyncio" logger is
    intercepted; every record of the "socks5" logger still reaches the base class. Records that are
    not one of the expected kinds are re-emitted so they fail the test as usual.
    """

    EXPECTED = ("Task exception was never retrieved", "Accept failed on a socket")

    def __init__(self):
        self.records = []
        self._logger = logging.getLogger("asyncio")

    def __enter__(self):
        outer = self

        class Collect(logging.Handler):
            def emit(self, record):
                outer.records.append(record)

        self._handler = Collect(level=logging.ERROR)
        self._propagate = self._logger.propagate
        self._logger.addHandler(self._handler)
        self._logger.propagate = False
        return self

    def __exit__(self, *exc_info):
        # Under -W error a ResourceWarning from a finalizer can only be printed ("Exception ignored");
        # recorded, the test can check what was left over (``resource_warnings``, "Category: message").
        with warnings.catch_warnings(record=True) as caught:
            warnings.simplefilter("always", ResourceWarning)
            gc.collect()  # "never retrieved" is logged when the failed future is collected
            self._logger.propagate = self._propagate
            self._logger.removeHandler(self._handler)
            self._handler = None
            unexpected = [record for record in self.records
                          if not any(text in record.getMessage() for text in self.EXPECTED)]
            # The expected records carry the failed accepts' tracebacks, and through them the
            # sockets IocpProactor made for those accepts (see _SPARE_ACCEPT_SOCKET). Dropped and
            # collected here, those sockets are finalized now, not during some later test.
            del self.records[:]
            gc.collect()
        self.resource_warnings = ["%s: %s" % (w.category.__name__, w.message) for w in caught]
        del caught[:]  # each entry holds the finalized object itself
        for record in unexpected:
            self._logger.handle(record)  # something else went wrong: let the test fail
        return False


# CPython's IocpProactor.accept() makes the socket for the next client before AcceptEx and closes it
# only when the accept is cancelled, not when it fails (a client that reset before it was accepted):
# such a socket is left to the garbage collector. Never bound or connected, its repr has no address.
_SPARE_ACCEPT_SOCKET = re.compile(
    r"ResourceWarning: unclosed <socket\.socket fd=\d+, family=[\w.]+, type=[\w.]+, proto=0>$")


def _reset_clients(port, count, started):
    """``count`` clients that connect and are dropped with a TCP reset (SO_LINGER 1, 0)."""
    started.set()
    for _ in range(count):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        try:
            sock.connect(("127.0.0.1", port))
        except OSError:
            pass
        sock.close()


@unittest.skipUnless(sys.platform == "win32", "CPython gh-93821 (the proactor closing its listener) is Windows only")
class ResetRaceTests(IntegrationTestCase):
    """The proxy accepts by itself on every platform; the proactor problem it avoids only exists on Windows."""

    @async_test(timeout=30)
    async def test_clients_that_reset_while_the_loop_is_busy_do_not_end_the_service(self):
        """Serve a few clients (one stays connected), block the loop for 0.3 s while ~30 clients
        connect and reset: with asyncio's server one failed accept closes the listening socket for
        good (gh-93821). Here the listener is the same, still open socket, a new client gets its
        greeting answered within 3 s and the connection that stayed open still relays."""
        target = await self.start_target(echo)
        server = await self.start_proxy()
        self.assertEqual(len(server._sockets), 1)
        listener = server._sockets[0]
        port = server.port
        kept = None
        for number in range(3):
            reader, writer, reply = await self.socks_connect(server, "127.0.0.1", target.port)
            self.assertEqual(reply.rep, 0)
            writer.write(b"warm-up")
            self.assertEqual(await asyncio.wait_for(reader.readexactly(7), 5), b"warm-up")
            if number == 0:
                kept = (reader, writer)
            else:
                writer.close()
        started = threading.Event()
        thread = threading.Thread(target=_reset_clients, args=(port, 30, started))

        def block_the_loop():
            thread.start()
            started.wait(5)
            time.sleep(0.3)  # connects and resets pile up while no accept can run

        with _ConsumedAsyncioErrors() as consumed:
            self.loop.call_soon(block_the_loop)
            await asyncio.sleep(0.6)
            await self.loop.run_in_executor(None, thread.join, 10)
            self.assertFalse(thread.is_alive())
            await asyncio.sleep(0.2)
            self.assertIs(server._sockets[0], listener)
            self.assertNotEqual(listener.fileno(), -1)
            self.assertFalse(server._accept_tasks[0].done())
            await self.assert_served(server, timeout=3)
            await self.check_echo(server, target)
            reader, writer = kept
            writer.write(b"still here")
            self.assertEqual(await asyncio.wait_for(reader.readexactly(10), 5), b"still here")
        # The failed accepts leave at most one spare socket each (none once CPython closes them);
        # any other leftover is a leak of this test or of the proxy.
        others = [text for text in consumed.resource_warnings if not _SPARE_ACCEPT_SOCKET.match(text)]
        self.assertEqual(others, [])
        self.assertLessEqual(len(consumed.resource_warnings), 30)

    async def assert_served(self, server, timeout=3.0):
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", server.port), timeout)
        self._writers.append(writer)
        self.assertEqual(await greet(reader, writer, timeout=timeout), b"\x05\x00")


# --- stream setup that fails at a known place ------------------------------------------------------------------
#
# The raise site of an error is the file and line of the innermost frame of its traceback; each stub raises on a
# line of its own. Do not merge or reflow them.

async def _setup_fails_here():
    raise RuntimeError("same text")


async def _setup_fails_there():
    raise RuntimeError("same text")


async def _setup_type_error():
    raise TypeError("same text")


@contextlib.contextmanager
def stream_setup_failing_at(*stubs):
    """Like stream_setup_raises(), but each failure is ``await stub()``: the exception is raised by that stub's own
    line, so the test decides which failures share a raise site by choosing the stubs."""
    real_open_connection = asyncio.open_connection
    pending = list(stubs)

    async def open_connection(*args, **kwargs):
        if "sock" in kwargs and pending:
            await pending.pop(0)()
        return await real_open_connection(*args, **kwargs)

    with mock.patch.object(asyncio, "open_connection", open_connection):
        yield


class StreamSetupRepeatedErrorTests(OwnAcceptCase):
    """Traceback once per place, for the errors that stop an accepted socket from becoming a stream.

    Same rule as for the connect step (tests.test_protocol.RepeatedInternalErrorTests): one Socks5Server logs the
    traceback of an unexpected error the first time it sees that (exception type, raise site) and afterwards the
    same ERROR line without it; a different type or raise site is a new place; servers do not share the memory.
    """

    async def fail_clients(self, server, count):
        """``count`` clients in a row, each ending in a failed stream setup; returns their ERROR records and the
        client address of each (``host:port``)."""
        records, clients = [], []
        for _ in range(count):
            with self.assertLogs("socks5", level="ERROR") as captured:
                reader, writer = await self.open_client(server)
                clients.append("%s:%d" % writer.get_extra_info("sockname")[:2])
                self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
                await wait_until(lambda: server.active_connections == 0, what="the client task to end")
            self.assertEqual(len(captured.records), 1, captured.output)
            self.assertEqual(captured.records[0].levelno, logging.ERROR)
            records.append(captured.records[0])
        return records, clients

    def assert_tracebacks(self, records, expected):
        """``expected``: a string of T (the record carries a traceback) and - (it does not), one per record."""
        got = "".join("T" if record.exc_info else "-" for record in records)
        self.assertEqual(got, expected, [record.getMessage() for record in records])

    @async_test
    async def test_the_same_error_from_the_same_line_gets_its_traceback_only_the_first_time(self):
        """Three RuntimeErrors from one line: three ERROR records, each naming its client and the type, the
        message otherwise the same, a traceback on the first only; every socket closed, the loop still serving."""
        script = self.install(ScriptedAccept(self.loop))
        with stream_setup_failing_at(_setup_fails_here, _setup_fails_here, _setup_fails_here):
            server = await self.start_proxy()
            records, clients = await self.fail_clients(server, 3)
            self.assert_tracebacks(records, "T--")
            for record, client in zip(records, clients):
                self.assertIn("unexpected error while setting up the connection", record.getMessage())
                self.assertIn(client, record.getMessage())
                self.assertIn("RuntimeError", record.getMessage())
            self.assertEqual(len(set(r.getMessage().replace(c, "PEER") for r, c in zip(records, clients))), 1)
            self.assertEqual(len(script.conns), 3)
            for conn in script.conns:
                self.assertEqual(conn.fileno(), -1)
            await self.assert_served(server)

    @async_test
    async def test_another_type_or_another_line_gets_its_traceback_again(self):
        """RuntimeError (here), RuntimeError (here), TypeError (its own line), RuntimeError (there), RuntimeError
        (there), RuntimeError (here again): a traceback for the first of each place, none for the repeats."""
        self.install(ScriptedAccept(self.loop))
        with stream_setup_failing_at(_setup_fails_here, _setup_fails_here, _setup_type_error, _setup_fails_there,
                                     _setup_fails_there, _setup_fails_here):
            server = await self.start_proxy()
            records, _ = await self.fail_clients(server, 6)
            self.assert_tracebacks(records, "T-TT--")
            self.assertEqual([r.exc_info[0] for r in records if r.exc_info],
                             [RuntimeError, TypeError, RuntimeError])

    @async_test
    async def test_servers_do_not_share_what_they_have_seen(self):
        """A second Socks5Server (its own listener) logs the traceback of the very error the first one has already
        logged and then stopped repeating."""
        self.install(ScriptedAccept(self.loop))
        with stream_setup_failing_at(_setup_fails_here, _setup_fails_here, _setup_fails_here):
            first = await self.start_proxy()
            second = await self.start_proxy()
            self.assertNotEqual(first.port, second.port)
            self.assert_tracebacks((await self.fail_clients(first, 2))[0], "T-")
            self.assert_tracebacks((await self.fail_clients(second, 1))[0], "T")


if __name__ == "__main__":
    unittest.main()
