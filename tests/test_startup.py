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

The tests do not depend on how the server accepts (asyncio's ``start_server`` or the proxy's own accept
loop) and use no name that M1.17 removes: the lookup is stalled through ``socket.getaddrinfo`` (what asyncio
calls in its executor) or ``loop.getaddrinfo``, always for the name ``localhost`` (a numeric host skips the
lookup in ``start_server``), and sockets are recorded by patching ``socket.socket``.

Standard library only; nothing newer than Python 3.6.
"""

import asyncio
import errno
import gc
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

from tests import loopback, test_hardening
from tests.netutil import async_test, current_task, pending_tasks, wait_until
from tests.support import (ROOT, WINDOWS, AsyncTestCase, child_env, popen_kwargs, proxy, scaled, send_stop)

PROXY_PY = os.path.join(ROOT, "proxy.py")
HOST = "localhost"  # not a numeric host: asyncio's start_server skips the lookup for those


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
        binds = self.binds

        def bind(sock, address, *args):
            binds.append(address)
            return real_bind(sock, address, *args)

        patcher = mock.patch.object(socket.socket, "bind", bind)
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
        """M4.4 (pin): start() has bound its sockets when the stop is seen: _run returns 0 and the server's
        stop(), which main() calls next, closes every socket that was made."""
        server = proxy.Socks5Server("127.0.0.1", 0)
        real_start = proxy.Socks5Server.start
        test = self

        async def start(self):
            await real_start(self)
            test.stop()  # in the same step as the end of start()

        with SocketRecorder() as recorder, mock.patch.object(proxy.Socks5Server, "start", start):
            try:
                status = await asyncio.wait_for(proxy._run(server), 3)
                self.assertEqual(status, 0)
                self.assertTrue(recorder.open_sockets, "start() made no listening socket: nothing was tested")
                await asyncio.wait_for(server.stop(), 5)
                self.assertEqual(recorder.open_sockets, [], "stop() left a socket open")
            finally:
                recorder.close_leftovers(self.loop)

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
                self.assertEqual([task for task in pending_tasks() if task is not current_task()], [],
                                 "_run left a task behind")
            finally:
                recorder.close_leftovers(self.loop)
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
        collector. The path with asyncio's start_server has a window after its sockets exist (an await in
        create_server) in which a cancellation drops the server unclosed; the proxy's own accept loop has
        none (no await once a socket exists)."""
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


# ----------------------------------------------------------------------------------------- a real process

@unittest.skipUnless(sys.platform.startswith("linux"),
                     "needs a numeric --host that still goes through getaddrinfo (an IPv6 literal with a "
                     "zone, '::1%lo') and a SIGTERM that can be sent to a child: Linux only")
class StopDuringStartupProcessTests(unittest.TestCase):
    """The same through a real process, SIGTERM, and a resolver thread that is still stuck at the exit."""

    STALLED = "::1%lo"  # loopback (so the child is vetted), and not shortcut by asyncio: a zone forces the lookup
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


if __name__ == "__main__":
    unittest.main()
