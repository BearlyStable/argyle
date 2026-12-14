"""Keeps the test suite on loopback (ROADMAP M4.1): no test may open a listener that other hosts can reach.

A proxy under test has no authentication unless the test asks for it, so a listener on 0.0.0.0, on ``::`` or
on a LAN address would be an open proxy for as long as the test runs, however politely the test client only
dials 127.0.0.1. Three guards keep that from happening again; ``install()`` (called once, from
``tests/__init__.py``) sets them all up:

* ``socket.socket.bind`` and ``listen`` are wrapped in this process. An AF_INET or AF_INET6 socket (any type,
  so UDP too) that is bound to, or would listen on, an address that is not loopback raises ``NonLoopbackBind``
  (an AssertionError, so no ``except OSError`` in the code under test swallows it) *before* the system call, and
  the violation is remembered. ``listen()`` on a socket whose address cannot be read (Winsock raises for a
  socket that was never bound) is refused too: it would listen on every interface.
* ``unittest.TestCase.run`` registers a cleanup that fails the test if a violation was recorded and empties
  the record. It sits in the base class, so every test is covered whatever it derives from, a swallowed
  refusal (``proxy.main()`` turns it into exit status 1) still fails the test that caused it, and the record
  is drained even when an earlier assertion or tearDown failed. ``take_violations()`` is for the tests of
  this module, which provoke violations on purpose.
* A child process is out of reach of the wrappers above, so ``subprocess.Popen`` is wrapped too: starting
  a Python child (anything but ``python -c``) is refused unless ``check_child_argv()`` vetted the command line
  just before. ``check_child_argv(argv)`` accepts a ``--host`` that is a loopback address (or no ``--host``,
  the proxy's loopback default). A child that cannot bind because the test replaces the listener with a fake
  (see test_cli) is vetted with ``binds=False``.

Tests of the wildcard *warning* and of the *families* of a wildcard bind use fake bound addresses and a
stub resolver instead of real wildcard sockets (see test_protocol, test_accept and test_cli).

Standard library only, Python 3.6 compatible.
"""

import ipaddress
import socket
import subprocess
import sys
import unittest

__all__ = ["NonLoopbackBind", "install", "is_loopback_address", "take_violations", "check_child_argv"]

# --host values of children that never get as far as a bind: a name that cannot even be encoded.
UNBINDABLE_HOSTS = ("a..b",)

_INET_FAMILIES = (socket.AF_INET, socket.AF_INET6)
_violations = []
_vetted = []  # command lines vetted by check_child_argv() and not yet started


class NonLoopbackBind(AssertionError):
    """A test tried to bind or listen on an address that is not loopback."""


def is_loopback_address(host):
    """True for an IPv4/IPv6 literal (an IPv6 scope such as ``%lo`` is ignored) that is loopback.

    The empty string (INADDR_ANY), ``0.0.0.0``, ``::`` and every name are not.
    """
    if isinstance(host, bytes):
        host = host.decode("ascii", "replace")
    if not isinstance(host, str):
        return False
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def take_violations():
    """The violations recorded so far (a list of strings); the record is emptied."""
    found = list(_violations)
    del _violations[:]
    return found


def _refuse(sock, action, host):
    message = "%s on %r (%s socket): not a loopback address; use 127.0.0.1 or ::1, or a fake bound address" \
              % (action, host, "IPv6" if sock.family == socket.AF_INET6 else "IPv4")
    _violations.append(message)
    raise NonLoopbackBind(message)


def _assert_no_violations(test):
    found = take_violations()  # drained first: the record is empty again whatever happens next
    if found:
        raise AssertionError("the test bound a socket beyond loopback (or started a child that could): %s"
                             % "; ".join(found))


def _is_python_child(argv):
    """True for a command that runs Python code from a file, a module or stdin (not ``python -c CODE``)."""
    argv = [str(arg) for arg in argv]
    return bool(argv) and argv[0] == sys.executable and argv[1:2] != ["-c"]


def install():
    """Install the guards described in the module docstring (once; calling it again does nothing)."""
    if getattr(socket.socket.bind, "_loopback_guard", False):
        return
    real_bind, real_listen = socket.socket.bind, socket.socket.listen

    def bind(self, address, *args):
        if self.family in _INET_FAMILIES and not is_loopback_address(address[0]):
            _refuse(self, "bind", address[0])
        return real_bind(self, address, *args)

    def listen(self, *args):
        # An unbound socket that listens is bound to every interface by the system.
        if self.family in _INET_FAMILIES:
            try:
                host = self.getsockname()[0]
            except OSError:  # Winsock: WSAEINVAL for a socket that was never bound
                host = None
            if not is_loopback_address(host):
                _refuse(self, "listen", "an unbound socket" if host is None else host)
        return real_listen(self, *args)

    bind._loopback_guard = listen._loopback_guard = True
    socket.socket.bind = bind
    socket.socket.listen = listen

    real_run = unittest.TestCase.run

    def run(self, result=None):
        self.addCleanup(_assert_no_violations, self)  # the first cleanup added is the last one run
        return real_run(self, result)

    unittest.TestCase.run = run

    real_popen_init = subprocess.Popen.__init__

    def popen_init(self, args, *more, **kwargs):
        command = [str(arg) for arg in (args if isinstance(args, (list, tuple)) else [args])]
        if _is_python_child(command):
            for vetted in _vetted:  # the command must end with the arguments that were vetted
                if command[len(command) - len(vetted):] == vetted:
                    _vetted.remove(vetted)
                    break
            else:
                message = "a Python child was started without check_child_argv(): %r" % (command,)
                _violations.append(message)
                raise NonLoopbackBind(message)
        return real_popen_init(self, args, *more, **kwargs)

    subprocess.Popen.__init__ = popen_init


def _host_option(argv):
    """The value argparse would give ``--host`` (the last one wins), or None if there is none."""
    host = None
    args = list(argv)
    for index, arg in enumerate(args):
        if arg == "--host" and index + 1 < len(args):
            host = args[index + 1]
        elif arg.startswith("--host="):
            host = arg[len("--host="):]
    return host


def check_child_argv(argv, binds=True):
    """Vet the command line of a proxy child that is about to start; ``NonLoopbackBind`` if it could listen
    beyond loopback. The next ``Popen`` of a Python child is allowed (see the module docstring).

    No ``--host`` means the proxy's own default (127.0.0.1). ``--help`` and ``--version`` never listen, and
    ``--host a..b`` fails to encode before any lookup. An empty ``--host`` is *not* waved through: it is a usage
    error only as long as the proxy says so, so a test of it runs a child whose listener is fake and passes
    ``binds=False`` (the child cannot listen whatever its arguments are).
    """
    argv = [str(arg) for arg in argv]
    if binds and not ("--help" in argv or "-h" in argv or "--version" in argv):
        host = _host_option(argv)
        if host is not None and host not in UNBINDABLE_HOSTS and not is_loopback_address(host):
            message = "proxy started with --host %r: not a loopback address" % (host,)
            _violations.append(message)
            raise NonLoopbackBind(message)
    _vetted.append(argv)
