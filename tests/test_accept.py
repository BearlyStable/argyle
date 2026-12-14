"""Tests for the proxy's own accept loop (``Socks5Server._own_accept``).

On Windows asyncio's server closes its listening socket for good as soon as one accept fails
(CPython gh-93821), so there the proxy makes its listening sockets and accepts by itself; this is
the default there (``proxy._OWN_ACCEPT``). The tests below force the same code on every platform
through the ``server._own_accept = True`` seam (``IntegrationTestCase.OWN_ACCEPT``), with real loopback
sockets and a scripted ``loop.sock_accept`` that fails the way a Windows accept does.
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
    IntegrationTestCase, async_test, echo, greet, ipv6_loopback_available, pending_tasks, read_all,
    silent, wait_until)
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


class OwnAcceptCase(IntegrationTestCase):
    """Every proxy a test starts accepts through the own accept loop, on any platform."""

    OWN_ACCEPT = True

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
                server._own_accept = True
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
            server._own_accept = True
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
        server._own_accept = True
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
        server._own_accept = True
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


class AcceptedConnectionTests(OwnAcceptCase):

    @async_test
    async def test_a_connection_accepted_while_the_server_is_closing_is_closed(self):
        """If stop() has begun when an accept completes, the new connection is closed at once:
        the client sees EOF without a greeting reply, no client task is created and the socket is
        not left behind."""
        script = self.install(ScriptedAccept(self.loop))
        server = await self.start_proxy()
        await wait_until(lambda: len(script.times) >= 1, what="the accept loop to wait for a client")
        server._closing = True  # white box: stop() cancels the accept loop first, so this is the only way in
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
    async def test_a_socket_that_cannot_become_a_stream_is_closed(self):
        """If asyncio.open_connection(sock=...) fails (OSError or any other Exception) or is
        cancelled, the accepted socket is closed, nothing is logged as an error and the loop keeps
        accepting."""
        script = self.install(ScriptedAccept(self.loop))
        real_open_connection = asyncio.open_connection
        outcomes = [OSError(errno.EBADF, "bad file descriptor"), asyncio.CancelledError(),
                    RuntimeError("transport refused")]

        async def open_connection(*args, **kwargs):
            if "sock" in kwargs and outcomes:
                raise outcomes.pop(0)
            return await real_open_connection(*args, **kwargs)

        with mock.patch.object(asyncio, "open_connection", open_connection):
            server = await self.start_proxy()
            for _ in range(3):
                reader, writer = await self.open_client(server)
                self.assertEqual(await read_all(reader, timeout=3, allow_reset=True), b"")
            await wait_until(lambda: server.active_connections == 0, what="all tasks to end")
            for conn in script.conns:
                self.assertEqual(conn.fileno(), -1)
            self.assertEqual(len(script.conns), 3)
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
    """A smoke test of a whole relayed connection; the integration module re-runs its classes
    through this path (OtherAccept* classes) for the details."""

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
        server._own_accept = True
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

    @async_test
    async def test_stop_removes_the_reader_a_cancelled_accept_left_behind(self):
        """Python 3.6 leaves the reader of a cancelled sock_accept registered, and it would fail on the closed
        socket; stop() removes it before it closes the listener. Emulated here on any version: the accept
        registers a reader and then never removes it. After a loss by cancellation and stop(), no reader is
        left for the descriptor (remove_reader says whether one was)."""
        fds = []

        async def leaky_accept(listener):
            self.loop.add_reader(listener.fileno(), lambda: None)
            fds.append(listener.fileno())
            await self.loop.create_future()

        try:
            self.loop.add_reader(0, lambda: None)
        except NotImplementedError:
            self.skipTest("the loop has no readers (Proactor)")
        except (OSError, ValueError):
            pass
        else:
            self.loop.remove_reader(0)
        with mock.patch.object(self.loop, "sock_accept", leaky_accept):
            with self.assertLogs("socks5", level="INFO"):
                server = await self.start_proxy()
                await wait_until(lambda: len(fds) == 1, what="the accept to start")
                server._accept_tasks[0].cancel()
                await wait_until(lambda: server._accept_tasks[0].done(), what="the accept loop to end")
                await asyncio.wait_for(server.stop(), 5)
        self.assertEqual(len(fds), 1)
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


class DefaultAcceptPathTests(IntegrationTestCase):
    """No ``OWN_ACCEPT`` override: this is what a plain ``Socks5Server`` does."""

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
    """On Windows the proxy accepts by itself by default (no OWN_ACCEPT override here)."""

    @async_test(timeout=30)
    async def test_clients_that_reset_while_the_loop_is_busy_do_not_end_the_service(self):
        """Serve a few clients (one stays connected), block the loop for 0.3 s while ~30 clients
        connect and reset: with asyncio's server one failed accept closes the listening socket for
        good (gh-93821). Here the listener is the same, still open socket, a new client gets its
        greeting answered within 3 s and the connection that stayed open still relays."""
        target = await self.start_target(echo)
        server = await self.start_proxy()
        self.assertTrue(server._own_accept)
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


if __name__ == "__main__":
    unittest.main()
