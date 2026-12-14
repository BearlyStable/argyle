"""tests/loopback.py: the guards that keep the whole suite on loopback (ROADMAP M4.1).

Nothing here opens a wildcard socket: the guard refuses before the system call, and the tests check that the
socket stayed unbound. Standard library only, Python 3.6 compatible.
"""

import asyncio
import contextlib
import socket
import subprocess
import sys
import unittest
from unittest import mock

from tests import loopback, test_hardening
from tests.support import AsyncTestCase, proxy
from tests.test_cli import ProxyProcess
from tests.test_hardening import Running, run_proxy

LAN_ADDRESS = "192.0.2.1"  # TEST-NET-1: never assigned to this host, so the guard must be what refuses it
WSAEINVAL = 10022


def ipv6_socket():
    try:
        return socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    except (OSError, AttributeError):
        return None


def never_bound(sock):
    """True if ``sock`` has no address yet: getsockname() says port 0, or (Winsock) raises."""
    try:
        return sock.getsockname()[1] == 0
    except OSError:
        return True


@contextlib.contextmanager
def winsock_getsockname():
    """getsockname() of a socket that was never bound raises WSAEINVAL (10022), as on Windows."""
    real = socket.socket.getsockname

    def getsockname(sock):
        address = real(sock)
        if address[1] == 0:
            raise OSError(WSAEINVAL, "An invalid argument was supplied")
        return address

    with mock.patch.object(socket.socket, "getsockname", getsockname):
        yield


class AddressTests(unittest.TestCase):

    def test_which_addresses_count_as_loopback(self):
        for host in ("127.0.0.1", "127.0.0.2", "127.255.255.254", "::1", "::1%lo", "::1%1", b"127.0.0.1"):
            with self.subTest(host=host):
                self.assertTrue(loopback.is_loopback_address(host))
        for host in ("", "0.0.0.0", "::", "192.0.2.1", "10.0.0.1", "2001:db8::1", "fe80::1%eth0", "localhost",
                     "example.com", None, 0):
            with self.subTest(host=host):
                self.assertFalse(loopback.is_loopback_address(host))


class SocketGuardTests(unittest.TestCase):

    def test_the_guard_is_installed_and_installing_again_changes_nothing(self):
        bind, listen, run = socket.socket.bind, socket.socket.listen, unittest.TestCase.run
        popen_init = subprocess.Popen.__init__
        self.assertTrue(getattr(bind, "_loopback_guard", False))
        self.assertTrue(getattr(listen, "_loopback_guard", False))
        loopback.install()
        self.assertIs(socket.socket.bind, bind)
        self.assertIs(socket.socket.listen, listen)
        self.assertIs(unittest.TestCase.run, run)
        self.assertIs(subprocess.Popen.__init__, popen_init)

    def test_binding_a_non_loopback_ipv4_address_is_refused_and_remembered(self):
        for host in ("0.0.0.0", "", LAN_ADDRESS):
            with self.subTest(host=host):
                with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                    with self.assertRaises(loopback.NonLoopbackBind):
                        sock.bind((host, 0))
                    self.assertTrue(never_bound(sock), "the socket must not have been bound")
                self.assertEqual(len(loopback.take_violations()), 1)

    def test_binding_a_non_loopback_ipv6_address_is_refused_and_remembered(self):
        for host in ("::", "2001:db8::1"):
            sock = ipv6_socket()
            if sock is None:
                self.skipTest("no IPv6 sockets")
            with self.subTest(host=host), sock:
                with self.assertRaises(loopback.NonLoopbackBind):
                    sock.bind((host, 0, 0, 0))
                self.assertTrue(never_bound(sock), "the socket must not have been bound")
                self.assertEqual(len(loopback.take_violations()), 1)

    def test_a_datagram_socket_on_all_interfaces_is_refused_too(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            with self.assertRaises(loopback.NonLoopbackBind):
                sock.bind(("0.0.0.0", 0))
        self.assertEqual(len(loopback.take_violations()), 1)

    def test_listening_on_an_unbound_socket_is_refused(self):
        """listen() without bind() makes the system bind every interface, so it is as bad as binding one."""
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            with self.assertRaises(loopback.NonLoopbackBind):
                sock.listen(1)
        self.assertEqual(len(loopback.take_violations()), 1)

    def test_the_refusals_hold_where_getsockname_fails_on_an_unbound_socket(self):
        """Winsock raises WSAEINVAL from getsockname() on a socket that was never bound (simulated here): listen()
        on it is still refused, a refused bind leaves it unbound, and a loopback socket works as before."""
        with winsock_getsockname():
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                with self.assertRaises(OSError):
                    sock.getsockname()  # the simulation is in effect
                with self.assertRaises(loopback.NonLoopbackBind):
                    sock.listen(1)
                self.assertEqual(len(loopback.take_violations()), 1)
                with self.assertRaises(loopback.NonLoopbackBind):
                    sock.bind(("0.0.0.0", 0))
                self.assertTrue(never_bound(sock))
                self.assertEqual(len(loopback.take_violations()), 1)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
                server.bind(("127.0.0.1", 0))
                server.listen(1)
                with socket.create_connection(server.getsockname(), timeout=5):
                    pass

    def test_loopback_sockets_work_as_before(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            with socket.create_connection(server.getsockname(), timeout=5):
                pass
        sock = ipv6_socket()
        if sock is not None:
            with sock:
                try:
                    sock.bind(("::1", 0))
                except OSError:  # IPv6 loopback switched off in this container
                    pass
                else:
                    sock.listen(1)

    def test_sockets_of_other_families_are_not_looked_at(self):
        left, right = socket.socketpair()  # AF_UNIX on POSIX, loopback TCP on Windows
        left.close()
        right.close()

    def test_the_refusal_is_not_an_oserror(self):
        """Code under test that catches OSError (a bind failure) must not be able to swallow it."""
        self.assertTrue(issubclass(loopback.NonLoopbackBind, AssertionError))
        self.assertFalse(issubclass(loopback.NonLoopbackBind, OSError))
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            try:
                sock.bind(("0.0.0.0", 0))
            except OSError:
                self.fail("caught as an OSError")
            except loopback.NonLoopbackBind:
                pass
        loopback.take_violations()


class AsyncGuardTests(AsyncTestCase):

    def test_asyncio_servers_on_all_interfaces_are_refused(self):
        """start_server() with '' / None / 0.0.0.0 would listen on every interface; none of them gets to."""
        async def attempt(host):
            with self.assertRaises(loopback.NonLoopbackBind):
                await asyncio.start_server(lambda reader, writer: writer.close(), host, 0)

        for host in ("0.0.0.0", "", None):
            with self.subTest(host=host):
                self.run_async(attempt(host))
                self.assertGreaterEqual(len(loopback.take_violations()), 1)

    def test_the_proxys_own_listener_on_all_interfaces_is_refused(self):
        server = proxy.Socks5Server("0.0.0.0", 0)
        server._own_accept = True
        with self.assertRaises(loopback.NonLoopbackBind):
            self.run_async(server.start())
        self.assertEqual(len(loopback.take_violations()), 1)


def bind_everywhere_and_swallow():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("0.0.0.0", 0))
    except BaseException:
        pass


class EveryTestIsCoveredTests(unittest.TestCase):
    """A violation fails the test that caused it, whatever it derives from and however it was swallowed."""

    def run_inner(self, case):
        result = unittest.TestResult()
        case("test_it").run(result)
        self.assertEqual(loopback.take_violations(), [], "the record was not drained")
        return result

    def assert_reported(self, result):
        messages = [text for _, text in result.failures + result.errors]
        self.assertTrue(any("beyond loopback" in text for text in messages), messages)

    def test_a_plain_testcase_that_swallows_the_refusal_fails(self):
        class Plain(unittest.TestCase):
            def test_it(self):
                bind_everywhere_and_swallow()

        self.assert_reported(self.run_inner(Plain))

    def test_an_async_testcase_that_swallows_the_refusal_fails(self):
        class Async(AsyncTestCase):
            def test_it(self):
                bind_everywhere_and_swallow()

        self.assert_reported(self.run_inner(Async))

    def test_main_turns_the_refusal_into_exit_status_1_and_the_test_still_fails(self):
        """proxy.main() reports any startup error as a silent status 1: only the record shows what happened."""
        statuses = []

        class InProcess(test_hardening.InProcessMainCase):
            def test_it(self):
                statuses.append(self.run_main("--host", "0.0.0.0", "--port", "0"))

        result = self.run_inner(InProcess)
        self.assertEqual(statuses, [(1, "", "")])
        self.assert_reported(result)

    def test_the_record_is_drained_even_when_tearDown_fails_first(self):
        class FailsFirst(unittest.TestCase):
            def tearDown(self):
                raise AssertionError("tearDown failed first")

            def test_it(self):
                bind_everywhere_and_swallow()

        result = self.run_inner(FailsFirst)
        self.assert_reported(result)

    def test_a_test_that_took_its_violations_passes(self):
        class Takes(unittest.TestCase):
            def test_it(self):
                bind_everywhere_and_swallow()
                assert len(loopback.take_violations()) == 1

        result = self.run_inner(Takes)
        self.assertEqual((result.failures, result.errors), ([], []))


class ChildCommandLineTests(unittest.TestCase):

    def tearDown(self):
        del loopback._vetted[:]

    def test_loopback_hosts_and_no_host_are_allowed(self):
        for argv in ([], ["--port", "0"], ["--host", "127.0.0.1"], ["--host=127.0.0.1", "--verbose"],
                     ["--host", "::1"], ["--host=::1%lo"], ["--host", "127.0.0.2"],
                     ["--host", "0.0.0.0", "--host", "127.0.0.1"]):  # the last --host wins
            with self.subTest(argv=argv):
                loopback.check_child_argv(argv)

    def test_children_that_cannot_listen_are_allowed(self):
        for argv in (["--version"], ["--host", "0.0.0.0", "--version"], ["--help"], ["--host=::", "-h"],
                     ["--host", "a..b", "--port", "0"]):
            with self.subTest(argv=argv):
                loopback.check_child_argv(argv)

    def test_wildcard_lan_named_and_empty_hosts_are_refused(self):
        for argv in (["--host", "0.0.0.0"], ["--host=0.0.0.0", "--port", "0"], ["--host", "::"],
                     ["--host", LAN_ADDRESS], ["--host", "example.com"], ["--host", "localhost"],
                     ["--host", ""], ["--host="], ["--host", "127.0.0.1", "--host", "::"],
                     ["--port", "0", "--host", "0.0.0.0", "--verbose", "--auth"]):
            with self.subTest(argv=argv):
                with self.assertRaises(loopback.NonLoopbackBind):
                    loopback.check_child_argv(argv)
                self.assertEqual(len(loopback.take_violations()), 1)

    def test_a_child_with_a_fake_listener_may_have_any_host(self):
        loopback.check_child_argv(["--host", ""], binds=False)
        loopback.check_child_argv(["--host", "0.0.0.0"], binds=False)

    def test_every_way_the_suite_starts_a_proxy_checks_the_command_line_before_it_spawns(self):
        starters = (lambda: ProxyProcess(["--host", "0.0.0.0"]), lambda: run_proxy(["--host", "0.0.0.0"]),
                    lambda: Running(["--host", "0.0.0.0"]))
        for start in starters:
            with self.subTest(start=start):
                with mock.patch("subprocess.Popen", side_effect=AssertionError("a child was started")):
                    with self.assertRaises(loopback.NonLoopbackBind):
                        start()
                self.assertEqual(len(loopback.take_violations()), 1)


class PopenGuardTests(unittest.TestCase):
    """No Python child starts without its command line having been vetted, so a fourth way of starting
    a proxy cannot slip past ``check_child_argv`` unnoticed."""

    def tearDown(self):
        del loopback._vetted[:]

    def start(self, *argv):
        process = subprocess.Popen([sys.executable] + list(argv), stdout=subprocess.PIPE)
        process.communicate()
        self.assertEqual(process.returncode, 0)

    def test_an_unvetted_python_child_is_refused_and_remembered(self):
        # Harmless commands (each prints the version and exits): were the guard missing they would really start.
        for argv in (["-V"], ["-VV"], ["--version"], ["-E", "-V"]):
            with self.subTest(argv=argv):
                with self.assertRaises(loopback.NonLoopbackBind):
                    subprocess.Popen([sys.executable] + argv)
                self.assertEqual(len(loopback.take_violations()), 1)

    def test_a_vetted_child_starts_once(self):
        loopback.check_child_argv(["-V"])
        self.start("-V")
        with self.assertRaises(loopback.NonLoopbackBind):  # the permission was used up
            subprocess.Popen([sys.executable, "-V"])
        self.assertEqual(len(loopback.take_violations()), 1)

    def test_vetting_one_command_line_does_not_allow_another(self):
        loopback.check_child_argv(["--port", "0"])
        with self.assertRaises(loopback.NonLoopbackBind):
            subprocess.Popen([sys.executable, "-V"])
        self.assertEqual(len(loopback.take_violations()), 1)

    def test_inline_code_needs_no_vetting(self):
        self.start("-c", "pass")


if __name__ == "__main__":
    unittest.main()
