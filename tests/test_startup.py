"""M4.4: a stop signal is honoured while the proxy is still starting.

``_run`` used to ``await server.start()`` and only then wait for the stop event, so a SIGINT or SIGTERM
that arrived while start() was pending (a bind-address lookup stuck on a dead resolver) did nothing until
the lookup finished: then the proxy bound its sockets, noticed the stop, and exited. The required behaviour
(ROADMAP M4.4, README "Usage"):

* a stop that comes first ends the process promptly and silently with status 0, binds nothing, and under
  ``--verbose`` logs one INFO line, "stopped before listening";
* a startup error that is already there wins over a stop that arrives together with it (status 1), and a
  genuine bind failure still exits 1;
* a start() cancelled at any point leaves no listening socket behind;
* a lookup thread that never returns does not hold the exit.

The lookup is stalled through ``socket.getaddrinfo`` (what asyncio calls in its executor) or
``loop.getaddrinfo``, always for a name (``localhost``) or a zoned IPv6 literal (``::1%lo``): a plain IP
literal is listened on without any lookup (M1.17, see ``ListenWithoutLookupTests``), so it cannot be stalled.
Sockets are recorded by patching ``socket.socket``.

Standard library only; nothing newer than Python 3.6.
"""

import asyncio
import errno
import functools
import gc
import logging
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import _thread
import textwrap
import threading
import time
import unittest
import warnings
from unittest import mock

try:
    import resource
except ImportError:  # Windows
    resource = None

from tests import loopback, test_hardening
from tests.test_cli import ProxyProcess
from tests.netutil import async_test, current_task, ipv6_loopback_available, stray_tasks, wait_until
from tests.support import (ROOT, WINDOWS, AsyncTestCase, child_env, popen_kwargs, proxy, scaled, send_stop)

PROXY_PY = os.path.join(ROOT, "proxy.py")
HOST = "localhost"  # a name, so the lookup runs (a plain IP literal, with no zone, is not looked up at all)


def loopback_answer(port):
    """What a resolver would say for ``localhost``: one IPv4 loopback address (no dependence on /etc/hosts)."""
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", int(port or 0)))]


class SocketRecorder(object):
    """Context manager: every ``socket.socket`` made inside it is kept in ``created``.

    ``socket.socket`` is replaced by a subclass for the duration (asyncio and the proxy both look the name up
    at call time), so a socket that was made but never bound or never handed on is seen too.
    """

    def __init__(self):
        self.created = []
        self._patcher = None

    def __enter__(self):
        created = self.created
        base = socket.socket

        class Recorded(base):
            def __init__(self, *args, **kwargs):
                base.__init__(self, *args, **kwargs)
                created.append(self)

        self._patcher = mock.patch.object(socket, "socket", Recorded)
        self._patcher.start()
        return self

    def __exit__(self, *exc_info):
        self._patcher.stop()

    @property
    def open_sockets(self):
        return [sock for sock in self.created if sock.fileno() != -1]

    def close_leftovers(self, loop=None):
        """Close what is still open (so a failing test does not leak it); returns how many there were."""
        leftovers = self.open_sockets
        for sock in leftovers:
            if loop is not None:
                try:
                    loop.remove_reader(sock.fileno())
                except (NotImplementedError, OSError, ValueError):
                    pass
            sock.close()
        return len(leftovers)


# --------------------------------------------------------------------------------------------- main()

class GatedLookup(object):
    """A ``socket.getaddrinfo`` that waits on a gate (in the executor thread asyncio runs it in).

    ``entered`` is set when a lookup has started, ``release`` lets it go (it then answers with
    ``localhost`` = 127.0.0.1), ``finished`` is set when the lookup function has returned.
    """

    def __init__(self):
        self.entered = threading.Event()
        self.release = threading.Event()
        self.finished = threading.Event()
        self.hosts = []

    def __call__(self, host, port, *args, **kwargs):
        self.hosts.append(host)
        self.entered.set()
        try:
            self.release.wait(60)  # bounded, so that nothing in the test run can wait for ever
        finally:
            self.finished.set()
        return loopback_answer(port)


def deliver_sigint():
    """A SIGINT for this process, as the user's Ctrl-C: a real signal on POSIX, a simulated one on Windows."""
    if WINDOWS:
        _thread.interrupt_main()  # os.kill(getpid(), SIGINT) would be TerminateProcess here
    else:
        # To the main thread, where the Python-level handler runs (a process-wide signal may be given to
        # any thread, and one that lands on the sender leaves the main thread asleep in select()).
        signal.pthread_kill(threading.main_thread().ident, signal.SIGINT)


class StalledLookupMainCase(test_hardening.InProcessMainCase):
    """``proxy.main()`` in this process while the lookup for the bind address is stuck.

    A thread waits until the lookup has been entered, then sends the stop (so the stop certainly comes
    while start() is pending). If the proxy does not end by itself, the same thread opens the gate after
    ``STALL`` seconds (a watchdog: the unfixed proxy then binds, sees the stop and exits late, so it fails
    the assertions below instead of hanging the suite) and sends the stop once more after that.
    """

    fallback = False  # the test of the signal.signal() fallback sets it
    STALL = 4.0  # seconds from the stop to the watchdog opening the gate
    LIMIT = 2.0  # what "promptly" means: seconds from the stop to main() returning (a passing run needs ms)

    def setUp(self):
        super().setUp()
        self.gate = GatedLookup()
        self.binds = []  # addresses passed to socket.bind
        self.main_done = threading.Event()
        self.stop_sent_at = None
        self.returned_at = None
        patcher = mock.patch.object(socket, "getaddrinfo", self.gate)
        patcher.start()
        self.addCleanup(patcher.stop)
        real_bind = socket.socket.bind  # the loopback guard's wrapper, which refuses a non-loopback address
        real_socketpair = socket.socketpair
        binds = self.binds
        inside = threading.local()  # per thread: is it in the middle of socket.socketpair()?

        def bind(sock, address, *args):
            if not getattr(inside, "socketpair", False):
                binds.append(address)
            return real_bind(sock, address, *args)

        def socketpair(*args, **kwargs):
            # Windows has no socketpair(): the standard library emulates it with a listener on 127.0.0.1 (bind,
            # listen, connect, accept), and every event loop makes one for its self-pipe. That bind is the loop's
            # own, made before the proxy looks anything up, and it is not a socket the proxy bound.
            outer = getattr(inside, "socketpair", False)
            inside.socketpair = True
            try:
                return real_socketpair(*args, **kwargs)
            finally:
                inside.socketpair = outer

        for target, name, replacement in ((socket.socket, "bind", bind), (socket, "socketpair", socketpair)):
            patcher = mock.patch.object(target, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        # Registered last, so it runs first: before the loops are closed (a lookup that returns after that
        # would hand its answer to a closed loop) and before the signal handlers are given back.
        self.addCleanup(self._release_and_join)

    def _release_and_join(self):
        self.main_done.set()
        sender = getattr(self, "sender", None)
        if sender is not None:
            sender.join(15)
        self.gate.release.set()
        if self.gate.entered.is_set():
            self.gate.finished.wait(15)
        for loop in self.loops:  # the worker thread that ran the lookup has delivered its result when this returns
            executor = getattr(loop, "_default_executor", None)
            if executor is not None:
                executor.shutdown(wait=True)

    def _send_the_stop(self):
        self.gate.entered.wait(15)
        self.stop_sent_at = time.monotonic()
        deliver_sigint()
        if not self.main_done.wait(self.STALL):
            self.gate.release.set()  # the watchdog
            if not self.main_done.wait(5):
                deliver_sigint()

    def run_stopped_while_starting(self, *argv):
        """``(status, stdout, stderr)`` of ``main(argv)`` with a stop sent once its lookup has been entered."""
        self.sender = threading.Thread(target=self._send_the_stop)
        self.sender.daemon = True
        self.sender.start()
        try:
            return self.run_main(*argv)
        finally:
            self.returned_at = time.monotonic()
            self.main_done.set()

    def assert_stopped_before_listening(self, result):
        self.assertTrue(self.gate.entered.is_set(), "start() never looked the bind address up: nothing was tested")
        self.assertEqual(self.gate.hosts, [HOST])
        waited = self.returned_at - self.stop_sent_at
        self.assertLess(waited, self.LIMIT,
                        "main() returned %.1f s after the stop (the watchdog opened the gate after %.1f s): "
                        "the stop was not honoured while start() was pending" % (waited, self.STALL))
        self.assertEqual(self.binds, [], "a socket was bound although the stop came first")
        return result


class StopDuringStartupTests(StalledLookupMainCase):

    def test_a_stop_while_the_bind_address_lookup_is_stuck_exits_0_silently(self):
        """M4.4: SIGINT while start() waits for the lookup: status 0, nothing on stdout or stderr, promptly,
        and no socket was ever bound."""
        result = self.run_stopped_while_starting("--host", HOST, "--port", "0")
        self.assert_stopped_before_listening(result)
        self.assertEqual(result, (0, "", ""))

    def test_verbose_logs_one_line_and_neither_listening_nor_errors(self):
        """M4.4: under --verbose the stop that came first is one INFO line, "stopped before listening";
        there is no "listening on", no ERROR and no traceback."""
        status, out, err = self.assert_stopped_before_listening(
            self.run_stopped_while_starting("--host", HOST, "--port", "0", "--verbose"))
        self.assertEqual((status, out), (0, ""))
        self.assertEqual(err.count("stopped before listening"), 1, err)
        self.assertIn(" INFO stopped before listening", err)
        self.assertNotIn("listening on", err)
        self.assertNotIn("ERROR", err)
        self.assertNotIn("Traceback", err)

    def test_the_stop_is_honoured_through_the_signal_fallback_too(self):
        """M4.4: where the loop has no add_signal_handler (Windows) the stop comes through signal.signal()
        and call_soon_threadsafe(): the same promptness (here forced on every platform)."""
        self.fallback = True
        result = self.run_stopped_while_starting("--host", HOST, "--port", "0")
        self.assert_stopped_before_listening(result)
        self.assertEqual(result, (0, "", ""))

    def prepare_loop(self, loop):
        if not self.fallback:
            return

        def add_signal_handler(sig, callback, *args):
            raise NotImplementedError("this loop has no signal support")

        loop.add_signal_handler = add_signal_handler
        if not WINDOWS:
            # What the Proactor loop does (3.8+): the wakeup fd points at the loop's self-pipe, so that a signal
            # arriving just before the loop blocks still wakes it.
            previous = signal.set_wakeup_fd(loop._csock.fileno())
            self.addCleanup(signal.set_wakeup_fd, previous)  # runs before the loop is closed
        # a SIGTERM or SIGBREAK that nobody handles would end the test run: not sent here (SIGINT only)


class StartupFailureMainTests(test_hardening.InProcessMainCase):
    """A start that fails is still exit status 1 (it must not be mistaken for a stop)."""

    def setUp(self):
        super().setUp()
        self.held = socket.socket()
        self.addCleanup(self.held.close)
        self.held.bind(("127.0.0.1", 0))
        self.held.listen(1)
        self.port = self.held.getsockname()[1]

    def test_a_bind_conflict_exits_1_silently(self):
        """M4.4 (pin): the address is in use: (1, "", "")."""
        self.assertEqual(self.run_main("--host", "127.0.0.1", "--port", str(self.port)), (1, "", ""))

    def test_a_bind_conflict_is_reported_under_verbose_without_a_traceback(self):
        """M4.4 (pin): under --verbose one "cannot listen" ERROR line, no traceback, and not the stop's INFO line."""
        status, out, err = self.run_main("--host", "127.0.0.1", "--port", str(self.port), "--verbose")
        self.assertEqual((status, out), (1, ""))
        self.assertIn("cannot listen", err)
        self.assertNotIn("Traceback", err)
        self.assertNotIn("stopped before listening", err)

    def test_a_lookup_that_fails_exits_1_silently(self):
        """M4.4 (pin): the bind address does not resolve: (1, "", "") (a failed start is not a stop)."""
        failing = mock.Mock(side_effect=socket.gaierror(socket.EAI_NONAME, "Name or service not known"))
        with mock.patch.object(socket, "getaddrinfo", failing):
            self.assertEqual(self.run_main("--host", HOST, "--port", "0"), (1, "", ""))
        self.assertTrue(failing.called, "the lookup was not even tried")


# ---------------------------------------------------------------------------------------- _run, no signals

class _Stub(object):
    """A server for ``proxy._run`` whose start() sets the stop event (the callback ``_run`` handed to
    ``loop.add_signal_handler``) and then fails with ``error``, in the same step."""

    def __init__(self, loop, stop_callbacks, error, stop_how):
        self.loop = loop
        self.stop_callbacks = stop_callbacks
        self.error = error
        self.stop_how = stop_how
        self._listeners_lost = None

    def stop_now(self):
        for callback in self.stop_callbacks:
            callback()

    async def start(self):
        self._listeners_lost = self.loop.create_future()
        if self.stop_how == "same step":
            self.stop_now()
        else:  # "next iteration": runs before the loop wakes anybody up for this task's end
            self.loop.call_soon(self.stop_now)
        raise self.error


class LogCollector(object):
    """Context manager: the records the proxy's logger (``proxy.log``) makes inside the block, at any level."""

    def __init__(self):
        self.records = []
        self._handler = None
        self._saved = None

    def __enter__(self):
        records = self.records

        class Handler(logging.Handler):
            def emit(self, record):
                records.append(record)

        logger = proxy.log
        self._handler = Handler()
        self._saved = (logger.level, logger.propagate)
        logger.addHandler(self._handler)
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        return self

    def __exit__(self, *exc_info):
        logger = proxy.log
        logger.removeHandler(self._handler)
        logger.setLevel(self._saved[0])
        logger.propagate = self._saved[1]

    def messages(self, level=None):
        return [record.getMessage() for record in self.records if level is None or record.levelno == level]


class _HandlesCancellation(object):
    """A server for ``proxy._run`` whose start() waits on ``gate`` and decides itself what a cancellation means.

    ``entered`` is true once start() runs, ``task`` is its task, ``cancellations`` counts the CancelledError
    it received. The subclasses are the behaviours M4.4's cleanup has to cope with.
    """

    def __init__(self, loop):
        self.loop = loop
        self.gate = loop.create_future()
        self.release = loop.create_future()  # lets a start() that is stuck in its cleanup go
        self.entered = False
        self.task = None
        self.cancellations = 0
        self._listeners_lost = None

    async def start(self):
        self.task = current_task()
        self._listeners_lost = self.loop.create_future()
        self.entered = True
        await self.wait_for_the_gate()

    async def wait_for_the_gate(self):
        try:
            await self.gate
        except asyncio.CancelledError:
            self.cancellations += 1
            await self.cleanup()
            raise

    async def cleanup(self):
        pass

    def let_go(self):
        if not self.release.done():
            self.release.set_result(None)


class _SlowCleanup(_HandlesCancellation):
    """Cancelled, it needs a few loop iterations to clean up (a socket being closed, say) before it ends."""

    cleaned = False

    async def cleanup(self):
        for _ in range(5):
            await asyncio.sleep(0)
        self.cleaned = True


class _SwallowsTheFirstCancellation(_HandlesCancellation):
    """The first cancellation is lost (asyncio.wait_for() did that on 3.8-3.11) and start() waits on: only
    a second one ends it."""

    async def wait_for_the_gate(self):
        try:
            await self.gate
        except asyncio.CancelledError:
            self.cancellations += 1
        await self.loop.create_future()  # never answered: a second cancel() ends it


class _IgnoresEveryCancellation(_HandlesCancellation):
    """Never ends by a cancellation, only when ``release`` is resolved."""

    async def wait_for_the_gate(self):
        while not self.release.done():
            try:
                await asyncio.shield(self.release)
            except asyncio.CancelledError:
                self.cancellations += 1


class _CancelsTheRunInItsCleanup(_HandlesCancellation):
    """Cancelled, it cancels the task that runs ``_run`` (the caller's second cancellation, which comes while
    ``_run``'s finally block waits for this very task) and then stays in its cleanup until ``release``."""

    run = None

    async def cleanup(self):
        self.run.cancel()
        try:
            await self.release
        except asyncio.CancelledError:
            self.cancellations += 1  # cancelled once more: ``_run``'s cleanup carried on after the caller's cancel
            raise


class RunTests(AsyncTestCase):
    """``_run`` driven directly; the stop is the callback it registered for the signals."""

    def setUp(self):
        super().setUp()
        self.callbacks = []

        def add_signal_handler(sig, callback, *args):
            self.callbacks.append(callback)

        patcher = mock.patch.object(self.loop, "add_signal_handler", add_signal_handler, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def stop(self):
        self.assertTrue(self.callbacks, "_run registered no stop callback")
        for callback in self.callbacks:
            callback()

    async def run_ends(self, run, limit=2.0):
        """Wait for the ``_run`` task to be done (any way); the test fails if it is not within ``limit`` seconds.
        The real ones take milliseconds, or one cancellation interval (0.25 s) for a start() that ignores a cancel."""
        done, _ = await asyncio.wait([run], timeout=limit)
        if not done:
            self.fail("_run was still not over %.1f s after the stop: it waits for a start() that does not end" % limit)

    async def let_go_and_wait(self, server):
        """Cleanup of a test: a start() the test left behind is released and ends."""
        server.let_go()
        if server.task is not None:
            await asyncio.wait([server.task], timeout=5)

    @async_test
    async def test_a_startup_error_wins_over_a_stop_that_arrives_with_it(self):
        """M4.4 (pin): start() fails with EADDRINUSE in the very step the stop is set (or one iteration
        later, before anybody has seen either): _run raises the error, which main() turns into status 1; a
        genuine bind failure is never reported as a clean stop."""
        for how in ("same step", "next iteration"):
            with self.subTest(stop=how):
                error = OSError(errno.EADDRINUSE, "Address already in use")
                stub = _Stub(self.loop, self.callbacks, error, how)
                del self.callbacks[:]
                with self.assertRaises(OSError) as caught:
                    await asyncio.wait_for(proxy._run(stub), 3)
                self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
                self.assertTrue(self.callbacks)

    @async_test
    async def test_a_stop_with_a_start_that_succeeds_in_the_same_step_exits_0_and_stop_closes_everything(self):
        """M4.4 (pin): start() has bound its sockets when the stop is seen: _run returns 0 (and logs no
        "stopped before listening": it did listen) and the server's stop(), which main() calls next, closes
        every socket that was made."""
        server = proxy.Socks5Server("127.0.0.1", 0)
        real_start = proxy.Socks5Server.start
        test = self

        async def start(self):
            await real_start(self)
            test.stop()  # in the same step as the end of start()

        with SocketRecorder() as recorder, LogCollector() as logs, mock.patch.object(proxy.Socks5Server, "start", start):
            try:
                status = await asyncio.wait_for(proxy._run(server), 3)
                self.assertEqual(status, 0)
                self.assertTrue(recorder.open_sockets, "start() made no listening socket: nothing was tested")
                await asyncio.wait_for(server.stop(), 5)
                self.assertEqual(recorder.open_sockets, [], "stop() left a socket open")
            finally:
                recorder.close_leftovers(self.loop)
        self.assertTrue([msg for msg in logs.messages() if msg.startswith("listening on")],
                        "the log was not captured: %r" % logs.messages())
        self.assertEqual([msg for msg in logs.messages() if "stopped before listening" in msg], [],
                         "the proxy listened: it did not stop 'before listening'")

    @async_test
    async def test_a_stop_while_start_is_pending_ends_run_at_once_and_cancels_the_start(self):
        """M4.4: start() waits for a lookup that never answers; the stop comes: _run returns 0 within a
        moment, the lookup was cancelled (not left pending), no socket was made and no task is left."""
        gate = self.loop.create_future()
        entered = []

        async def lookup(host, port, *args, **kwargs):
            entered.append(host)
            await gate  # cancelled together with start(): nothing resolves it
            return loopback_answer(port)

        server = proxy.Socks5Server(HOST, 0)
        with SocketRecorder() as recorder, mock.patch.object(self.loop, "getaddrinfo", lookup, create=True):
            try:
                run = asyncio.ensure_future(proxy._run(server))
                await wait_until(lambda: entered, what="start() to reach the lookup")
                self.stop()
                try:
                    status = await asyncio.wait_for(asyncio.shield(run), 2)
                except asyncio.TimeoutError:
                    self.fail("_run kept waiting for start() after the stop")
                self.assertEqual(status, 0)
                self.assertTrue(gate.cancelled(), "start() was not cancelled: the lookup is still pending")
                self.assertEqual(recorder.created, [], "a socket was made after the stop")
                self.assertEqual(stray_tasks(), [],
                                 "_run left a task behind")
            finally:
                recorder.close_leftovers(self.loop)
                run.cancel()
                await asyncio.gather(run, return_exceptions=True)


    # -- how _run ends a start() that is still pending ------------------------------------------------

    @async_test
    async def test_run_returns_only_when_the_cancelled_start_has_finished_its_cleanup(self):
        """M4.4: the stop comes while start() is pending and start() needs several loop iterations to end once
        cancelled: _run returns 0 after that, not before. The start task is done by then, not just asked to
        stop: nothing of it runs on (or is destroyed pending) after main() has closed its loop."""
        server = _SlowCleanup(self.loop)
        run = asyncio.ensure_future(proxy._run(server))
        try:
            await wait_until(lambda: server.entered, what="start() to be entered")
            self.stop()
            await self.run_ends(run)
            self.assertEqual(run.result(), 0)
            self.assertTrue(server.cleaned, "_run returned while start() was still cleaning up")
            self.assertTrue(server.task.done(), "_run returned while the start task was still running")
            self.assertTrue(server.task.cancelled())
            self.assertEqual(stray_tasks(), [])
        finally:
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)

    @async_test
    async def test_a_start_that_swallows_the_first_cancellation_is_cancelled_again(self):
        """M4.4: on Python 3.8-3.11 asyncio.wait_for() could swallow a cancellation, and the task carried on:
        a start() that does that once is cancelled a second time and ends; _run returns 0 within a moment,
        with the start task done and no warning (it did end)."""
        server = _SwallowsTheFirstCancellation(self.loop)
        run = asyncio.ensure_future(proxy._run(server))
        try:
            with LogCollector() as logs:
                await wait_until(lambda: server.entered, what="start() to be entered")
                self.stop()
                await self.run_ends(run)
            self.assertEqual(run.result(), 0)
            self.assertTrue(server.task.done(), "_run returned with a start task that had swallowed a cancellation")
            self.assertTrue(server.task.cancelled())
            self.assertEqual(server.cancellations, 1)
            self.assertEqual([msg for msg in logs.messages(logging.WARNING)], [])
            self.assertEqual(stray_tasks(), [])
        finally:
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)

    @async_test
    async def test_cancelling_run_while_start_is_pending_cancels_the_lookup_too(self):
        """M4.4: _run itself is cancelled (not stopped) while start() waits for the lookup: it ends cancelled
        within a moment, and the start task and its lookup were cancelled with it, not left pending."""
        gate = self.loop.create_future()
        entered = []

        async def lookup(host, port, *args, **kwargs):
            entered.append(host)
            await gate
            return loopback_answer(port)

        server = proxy.Socks5Server(HOST, 0)
        with SocketRecorder() as recorder, mock.patch.object(self.loop, "getaddrinfo", lookup, create=True):
            run = asyncio.ensure_future(proxy._run(server))
            try:
                await wait_until(lambda: entered, what="start() to reach the lookup")
                run.cancel()
                await self.run_ends(run)
                self.assertTrue(run.cancelled(), "_run did not end cancelled")
                self.assertTrue(gate.cancelled(), "the lookup was left pending: start() was not cancelled with _run")
                self.assertEqual(recorder.created, [])
                self.assertEqual(stray_tasks(), [],
                                 "_run left a task behind")
            finally:
                recorder.close_leftovers(self.loop)
                run.cancel()
                await asyncio.gather(run, return_exceptions=True)

    @async_test
    async def test_a_second_cancellation_of_run_during_its_cleanup_is_not_swallowed(self):
        """M4.4: _run is cancelled while start() is pending; while it waits in its finally block for start()
        to end, it is cancelled once more: it ends cancelled at once (the caller's cancellation is never
        swallowed, README "Shutdown cancels until everything has ended") and start() is not cancelled again,
        by a cleanup that goes on in spite of the caller. Once it is let go the start task ends cancelled and
        no task is left."""
        server = _CancelsTheRunInItsCleanup(self.loop)
        run = server.run = asyncio.ensure_future(proxy._run(server))
        try:
            await wait_until(lambda: server.entered, what="start() to be entered")
            run.cancel()
            await self.run_ends(run)
            self.assertGreaterEqual(server.cancellations, 1, "start() was never cancelled: _run did not clean up "
                                                             "after being cancelled itself")
            self.assertTrue(run.cancelled(), "_run swallowed a cancellation")
            self.assertEqual(server.cancellations, 1, "_run kept cancelling start() after it was cancelled itself")
            server.let_go()
            await wait_until(server.task.done, what="the start task to end")
            self.assertTrue(server.task.cancelled())
            self.assertEqual(stray_tasks(), [])
        finally:
            await self.let_go_and_wait(server)
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)

    @async_test
    async def test_a_start_that_ignores_every_cancellation_is_logged_and_does_not_hold_the_exit(self):
        """M4.4 (finding 2): start() ignores every cancellation: _cancel_until_done gives up after its rounds
        and _run returns 0 all the same, with one WARNING saying that startup did not end (the start task is
        still there, and nothing else says so). The rounds and the interval are made small here by wrapping
        the helper, which _run calls as ``_cancel_until_done([stopping, starting])``; the wording is not pinned
        beyond "startup" and "did not end"."""
        server = _IgnoresEveryCancellation(self.loop)
        quick = functools.partial(proxy._cancel_until_done, rounds=3, interval=0.01)
        run = asyncio.ensure_future(proxy._run(server))
        try:
            with LogCollector() as logs, mock.patch.object(proxy, "_cancel_until_done", quick):
                await wait_until(lambda: server.entered, what="start() to be entered")
                self.stop()
                await self.run_ends(run)
            self.assertEqual(run.result(), 0)
            self.assertFalse(server.task.done(), "the stub ended: nothing was tested")
            self.assertGreaterEqual(server.cancellations, 2, "start() was not cancelled repeatedly")
            warned = [msg for msg in logs.messages(logging.WARNING)
                      if "startup" in msg.lower() and "did not end" in msg.lower()]
            self.assertEqual(len(warned), 1, "expected one 'startup did not end' WARNING, the log is %r"
                             % [(r.levelname, r.getMessage()) for r in logs.records])
            self.assertEqual(len(logs.messages(logging.WARNING)), 1)
            self.assertEqual(len(logs.messages(logging.ERROR)), 0)
        finally:
            await self.let_go_and_wait(server)
            run.cancel()
            await asyncio.gather(run, return_exceptions=True)


class CancelledStartTests(AsyncTestCase):
    """start() cancelled at every point at which it can be cancelled leaves nothing listening."""

    def setUp(self):
        super().setUp()

        async def lookup(host, port, *args, **kwargs):
            await asyncio.sleep(0)  # one suspension, as every lookup has; no thread, so the count is exact
            return loopback_answer(port)

        patcher = mock.patch.object(self.loop, "getaddrinfo", lookup, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)

    @async_test
    async def test_cancelling_start_after_any_number_of_loop_iterations_leaves_no_socket_open(self):
        """M4.4: start() is cancelled after N loop iterations for every N from 0 to 30, then stop() is called
        (as main() does): every socket that was made is closed, and nothing is reported by the garbage
        collector. There must be no await once a socket exists: a cancellation in such a window would drop
        the sockets unclosed."""
        gc.collect()  # what earlier tests left to the collector is not this test's
        outcomes = {"cancelled": [], "finished": []}
        leaks = []
        with warnings.catch_warnings(record=True) as caught, SocketRecorder() as recorder:
            warnings.simplefilter("always")
            try:
                for iterations in range(31):
                    server = proxy.Socks5Server(HOST, 0)
                    task = asyncio.ensure_future(server.start())
                    for _ in range(iterations):
                        await asyncio.sleep(0)
                    if task.done():
                        task.result()  # a start that fails for another reason is a failure of this test
                        outcomes["finished"].append(iterations)
                    else:
                        task.cancel()
                        try:
                            await task
                        except asyncio.CancelledError:
                            outcomes["cancelled"].append(iterations)
                        else:
                            outcomes["finished"].append(iterations)
                    await asyncio.wait_for(server.stop(), 5)
                    left = recorder.close_leftovers(self.loop)
                    if left:
                        leaks.append((iterations, left))
            finally:
                recorder.close_leftovers(self.loop)
            del server, task
            recorder.created[:] = []
            gc.collect()
        self.assertTrue(outcomes["cancelled"], "no start() was cancelled in flight: the sweep tested nothing")
        self.assertTrue(outcomes["finished"], "no start() ever finished: the sweep stopped too early")
        self.assertEqual(leaks, [], "(iterations, sockets) still open after cancel + stop(): a listener leaked")
        self.assertEqual([str(w.message) for w in caught if issubclass(w.category, ResourceWarning)], [])


class IgnoredCancellationMainTests(test_hardening.InProcessMainCase):
    """``proxy.main()`` with a start() that no cancellation ends, stopped by SIGINT: the same status, and the
    warning that startup did not end is a log line: only --verbose shows it."""

    SAFETY = 5.0  # seconds after which the stop is sent again, should the first one have been lost

    def setUp(self):
        super().setUp()
        self.cancellations = 0
        self.release = None
        real_stop = proxy.Socks5Server.stop
        test = self

        async def start(server):
            loop = asyncio.get_event_loop()
            test.release = loop.create_future()
            server._listeners_lost = loop.create_future()
            loop.call_soon(deliver_sigint)  # the stop comes while start() is pending
            loop.call_later(test.SAFETY, deliver_sigint)
            while not test.release.done():
                try:
                    await asyncio.shield(test.release)
                except asyncio.CancelledError:
                    test.cancellations += 1

        async def stop(server):
            await real_stop(server)
            if test.release is not None and not test.release.done():
                test.release.set_result(None)  # main() leaves no task behind: let the stub's start() end
                for _ in range(5):
                    await asyncio.sleep(0)

        quick = functools.partial(proxy._cancel_until_done, rounds=3, interval=0.01)  # not 20 rounds of 0.25 s
        for target, name, replacement in ((proxy.Socks5Server, "start", start), (proxy.Socks5Server, "stop", stop),
                                          (proxy, "_cancel_until_done", quick)):
            patcher = mock.patch.object(target, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_the_exit_is_0_and_silent_without_verbose(self):
        """M4.4 (finding 2): nothing on stdout or stderr, status 0, although start() ended no cancellation."""
        self.assertEqual(self.run_main("--host", "127.0.0.1", "--port", "0"), (0, "", ""))
        self.assertGreaterEqual(self.cancellations, 2, "start() was not cancelled repeatedly: nothing was tested")

    def test_the_exit_is_0_and_one_warning_under_verbose(self):
        """M4.4 (finding 2): under --verbose one WARNING line says that startup did not end, no traceback, no
        ERROR, and the exit status is still 0 (the stop was asked for, and every connection is closed)."""
        status, out, err = self.run_main("--host", "127.0.0.1", "--port", "0", "--verbose")
        self.assertEqual((status, out), (0, ""))
        warned = [line for line in err.splitlines()
                  if " WARNING " in line and "startup" in line.lower() and "did not end" in line.lower()]
        self.assertEqual(len(warned), 1, err)
        self.assertNotIn("ERROR", err)
        self.assertNotIn("Traceback", err)
        self.assertGreaterEqual(self.cancellations, 2, "start() was not cancelled repeatedly: nothing was tested")


# ----------------------------------------------------------------------------- a listener without a lookup (M1.17)

class ListenWithoutLookupTests(AsyncTestCase):
    """A plain IP literal is listened on without asking a resolver: ``loop.getaddrinfo`` runs in an executor
    thread, and where threads cannot be started (a process limit: systemd TasksMax=, docker --pids-limit) the
    proxy could not start at all, although there is nothing to resolve. A name, and an IPv6 literal with a
    zone (``::1%lo``: the interface name has to be resolved), still go through the lookup.
    """

    def setUp(self):
        super().setUp()
        self.lookups = []
        self.executor_jobs = []

        async def lookup(host, port, *args, **kwargs):
            self.lookups.append(host)
            return loopback_answer(port)

        def run_in_executor(executor, func, *args):
            self.executor_jobs.append(getattr(func, "__name__", repr(func)))
            raise AssertionError("a job was handed to the executor (a thread): %r" % (func,))

        for name, replacement in (("getaddrinfo", lookup), ("run_in_executor", run_in_executor)):
            patcher = mock.patch.object(self.loop, name, replacement, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)

    async def listen_and_greet(self, host):
        """Start a server on ``host`` and an ephemeral port, greet it as a client would, stop it."""
        server = proxy.Socks5Server(host, 0)
        with SocketRecorder() as recorder:
            try:
                await server.start()
                self.assertNotEqual(server.port, 0)
                reader, writer = await asyncio.open_connection(host, server.port)
                try:
                    writer.write(b"\x05\x01\x00")
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(2), 5), b"\x05\x00")
                finally:
                    writer.close()
            finally:
                await asyncio.wait_for(server.stop(), 5)
                recorder.close_leftovers(self.loop)
        return server

    @async_test
    async def test_an_ipv4_literal_is_listened_on_without_a_lookup(self):
        """M1.17: Socks5Server("127.0.0.1", 0).start() listens, and serves a greeting, without
        loop.getaddrinfo and without anything handed to the executor."""
        await self.listen_and_greet("127.0.0.1")
        self.assertEqual(self.lookups, [], "loop.getaddrinfo (an executor thread) was used for an IP literal")
        self.assertEqual(self.executor_jobs, [])

    @async_test
    async def test_an_ipv6_literal_is_listened_on_without_a_lookup(self):
        """M1.17: the same for ::1 (and the socket really is an IPv6 one)."""
        if not ipv6_loopback_available():
            self.skipTest("no IPv6 loopback in this environment")
        server = proxy.Socks5Server("::1", 0)
        with SocketRecorder() as recorder:
            try:
                await server.start()
                self.assertEqual(self.lookups, [], "loop.getaddrinfo (an executor thread) was used for an IP literal")
                families = [sock.family for sock in recorder.open_sockets]
                self.assertEqual(families, [socket.AF_INET6])
                self.assertEqual(recorder.open_sockets[0].getsockname()[0], "::1")
                reader, writer = await asyncio.open_connection("::1", server.port)
                try:
                    writer.write(b"\x05\x01\x00")
                    self.assertEqual(await asyncio.wait_for(reader.readexactly(2), 5), b"\x05\x00")
                finally:
                    writer.close()
            finally:
                await asyncio.wait_for(server.stop(), 5)
                recorder.close_leftovers(self.loop)
        self.assertEqual(self.lookups, [], "loop.getaddrinfo (an executor thread) was used for an IP literal")
        self.assertEqual(self.executor_jobs, [])

    @async_test
    async def test_a_zoned_ipv6_literal_and_a_name_still_go_through_the_lookup(self):
        """M1.17: "::1%lo" (the zone is an interface name, which has to be resolved) and "localhost" are looked
        up with loop.getaddrinfo, as before (the stub answers 127.0.0.1 for both)."""
        for host in ("::1%lo", "localhost"):
            with self.subTest(host=host):
                del self.lookups[:]
                server = proxy.Socks5Server(host, 0)
                with SocketRecorder() as recorder:
                    try:
                        await server.start()
                    finally:
                        await asyncio.wait_for(server.stop(), 5)
                        recorder.close_leftovers(self.loop)
                self.assertEqual(self.lookups, [host])


# ----------------------------------------------------------------------------------------- a real process

@unittest.skipUnless(sys.platform.startswith("linux"),
                     "needs a loopback --host that still goes through getaddrinfo (an IPv6 literal with a "
                     "zone, '::1%lo') and a SIGTERM that can be sent to a child: Linux only")
class StopDuringStartupProcessTests(unittest.TestCase):
    """The same through a real process, SIGTERM, and a resolver thread that is still stuck at the exit."""

    STALLED = "::1%lo"  # loopback (so the child is vetted); with a zone it is not a plain literal: the lookup runs
    SLEEP = 8  # seconds the stub's lookup takes: far beyond the deadline, so waiting for it fails the test

    def test_a_stop_while_the_lookup_is_stuck_exits_0_silently_without_waiting_for_it(self):
        """M4.4: the child's lookup of the bind address sleeps 8 s; SIGTERM after it started: exit 0, empty
        stdout and stderr, within 3 s, and not held up by the resolver thread that is still asleep."""
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        marker = os.path.join(directory, "entered")
        with open(os.path.join(directory, "sitecustomize.py"), "w") as handle:
            handle.write(textwrap.dedent("""\
                import socket, time
                _real = socket.getaddrinfo
                def getaddrinfo(host, *args, **kwargs):
                    if host == %r:
                        open(%r, "w").close()
                        time.sleep(%d)  # a resolver that is slow to answer
                    return _real(host, *args, **kwargs)
                socket.getaddrinfo = getaddrinfo
                """ % (self.STALLED, marker, self.SLEEP)))
        env = child_env(PYTHONPATH=os.pathsep.join(filter(None, [directory, os.environ.get("PYTHONPATH")])))
        args = ["--host", self.STALLED, "--port", "0"]
        loopback.check_child_argv(args)
        process = subprocess.Popen([sys.executable, PROXY_PY] + args, stdin=subprocess.DEVNULL,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, **popen_kwargs())
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.stderr.close)

        def reap():
            if process.poll() is None:
                process.kill()
            process.wait()

        self.addCleanup(reap)
        deadline = time.monotonic() + scaled(15)
        while not os.path.exists(marker):
            if process.poll() is not None:
                self.fail("the proxy ended (status %s) before it looked the address up: %r"
                          % (process.returncode, process.communicate()))
            if time.monotonic() > deadline:
                self.fail("the proxy never reached the lookup")
            time.sleep(0.02)
        sent = time.monotonic()
        send_stop(process)
        try:
            out, err = process.communicate(timeout=scaled(20))
        except subprocess.TimeoutExpired:
            self.fail("the proxy did not end within %d s of the stop" % scaled(20))
        waited = time.monotonic() - sent
        self.assertLess(waited, 3.0, "the proxy took %.1f s to end (its lookup sleeps %d s)" % (waited, self.SLEEP))
        self.assertEqual((process.returncode, out, err), (0, b"", b""))


LAUNCHER = """\
import os, resource, runpy, sys, threading
resource.setrlimit(resource.RLIMIT_NPROC, (1, 1))   # no process or thread more for this user (unless root)
probe = threading.Thread(target=lambda: None)
try:
    probe.start()
except RuntimeError:
    pass                      # "can't start new thread": the limit holds
else:
    probe.join()
    os._exit(%(not_enforced)d)   # something exempts this process from the limit (a capability, a user namespace)
sys.argv[0] = %(script)r
runpy.run_path(%(script)r, run_name="__main__")
"""


@unittest.skipUnless(sys.platform.startswith("linux"), "RLIMIT_NPROC limits threads on Linux (and only there)")
@unittest.skipIf(resource is None, "no resource module")
@unittest.skipIf(not hasattr(os, "geteuid") or os.geteuid() == 0,
                 "root is exempt from RLIMIT_NPROC (CAP_SYS_RESOURCE): the limit cannot be tested as root")
class ThreadLimitProcessTests(unittest.TestCase):
    """M1.17: a proxy that cannot start any thread (RLIMIT_NPROC, as with systemd TasksMax= or docker
    --pids-limit) still starts on an IP literal and serves a client; it used to ask the resolver's thread pool
    to look the address up, and died with "can't start new thread". The child sets the limit itself, in its own
    first lines (before the proxy has used a single thread), through a launcher that then runs proxy.py as
    ``__main__``; if the system does not enforce the limit on it the test is skipped."""

    NOT_ENFORCED = 97

    def test_the_proxy_starts_and_serves_when_no_thread_can_be_started(self):
        """RLIMIT_NPROC is 1 in the child: ``--host 127.0.0.1 --port 0 --verbose`` logs "listening on", answers a
        greeting and a CONNECT to a loopback listener, and a SIGTERM ends it with status 0 and no error."""
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory, True)
        launcher = os.path.join(directory, "limited_proxy.py")
        with open(launcher, "w") as handle:
            handle.write(LAUNCHER % {"script": PROXY_PY, "not_enforced": self.NOT_ENFORCED})
        target = socket.socket()
        self.addCleanup(target.close)
        target.bind(("127.0.0.1", 0))
        target.listen(5)
        process = ProxyProcess(["--host", "127.0.0.1", "--port", "0", "--verbose"], script=launcher)
        self.addCleanup(process.close)
        try:
            port = int(process.wait_for_stderr(r"listening on 127\.0\.0\.1:(\d+)", scaled(15)).group(1))
        except AssertionError:
            process.proc.poll()
            if process.proc.returncode == self.NOT_ENFORCED:
                self.skipTest("RLIMIT_NPROC is not enforced on this process (a user namespace or a capability)")
            raise AssertionError("the proxy did not start with a thread limit (RLIMIT_NPROC=1); it needs no "
                                 "thread to listen on an IP literal: %s" % process._describe())
        with socket.create_connection(("127.0.0.1", port), timeout=scaled(10)) as client:
            client.sendall(b"\x05\x01\x00")
            self.assertEqual(self.read_exactly(client, 2), b"\x05\x00")
            client.sendall(b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1")
                           + target.getsockname()[1].to_bytes(2, "big"))
            reply = self.read_exactly(client, 10)
            self.assertEqual(reply[:2], b"\x05\x00", "CONNECT to a loopback IP literal failed: %r" % (reply,))
            target.accept()[0].close()
        status, out, err = process.stop()
        text = err.decode("utf-8", "replace")
        self.assertEqual((status, out), (0, b""), text)
        self.assertNotIn("Traceback", text)
        self.assertNotIn("can't start new thread", text)
        self.assertNotIn("ERROR", text)

    @staticmethod
    def read_exactly(sock, count):
        data = b""
        while len(data) < count:
            chunk = sock.recv(count - len(data))
            if not chunk:
                break
            data += chunk
        return data


if __name__ == "__main__":
    unittest.main()
