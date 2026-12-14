"""The suite does not depend on what the person running it has exported (ROADMAP M4.9).

Unit tests of the helpers in tests/support.py, and one end-to-end check: the test classes that read the
environment (in-process main(), argparse, the CLI children) are run in a child interpreter with each of the
variables exported, and must still pass. Standard library only, Python 3.6 compatible.
"""

import os
import subprocess
import sys
import unittest
import unittest.mock

from tests import loopback
from tests.support import (ISOLATED_VARIABLES, ROOT, child_env, isolate_environment, isolated_environ, popen_kwargs,
                           scaled)

# Test classes that read SOCKS5_USER/SOCKS5_PASS (main(), _parse_args()) or the colour settings (argparse's
# help and usage errors, in this process and in children), and the one that must not be killed by a late SIGINT.
TARGETS = ("tests.test_protocol.ParseArgsTests", "tests.test_cli.HelpTests", "tests.test_cli.VersionTests",
           "tests.test_hardening.MainInProcessTests", "tests.test_hardening.SignalFallbackTests")

EXPORTS = (("SOCKS5_USER", "fixture"), ("SOCKS5_PASS", "fixture"), ("SOCKS5_USER", ""), ("SOCKS5_PASS", ""),
           ("FORCE_COLOR", "1"), ("PYTHON_COLORS", "1"))


class HelperTests(unittest.TestCase):

    def setUp(self):
        patcher = unittest.mock.patch.dict(os.environ, {name: "caller" for name in ISOLATED_VARIABLES})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.original = dict(os.environ)

    def test_the_list_covers_credentials_python_behaviour_and_colour(self):
        for name in ("SOCKS5_USER", "SOCKS5_PASS", "PYTHONWARNINGS", "PYTHONDEVMODE", "PYTHONASYNCIODEBUG",
                     "FORCE_COLOR", "NO_COLOR", "PYTHON_COLORS"):
            self.assertIn(name, ISOLATED_VARIABLES)

    def test_child_env_drops_the_variables_keeps_the_rest_and_adds_extra(self):
        os.environ["SOME_OTHER_VARIABLE"] = "kept"
        env = child_env(SOCKS5_USER="alice", COLUMNS="200")
        for name in ISOLATED_VARIABLES:
            if name != "SOCKS5_USER":
                self.assertNotIn(name, env)
        self.assertEqual(env["SOCKS5_USER"], "alice")  # a test can ask for one
        self.assertEqual(env["COLUMNS"], "200")
        self.assertEqual(env["SOME_OTHER_VARIABLE"], "kept")
        self.assertEqual(env.get("PATH"), os.environ.get("PATH"))
        self.assertEqual(dict(os.environ), dict(self.original, SOME_OTHER_VARIABLE="kept"))  # untouched

    def test_isolated_environ_removes_sets_and_restores_even_empty_values(self):
        os.environ["SOCKS5_USER"] = ""  # exported but empty is the awkward case: present, and falsy
        before = dict(os.environ)
        with isolated_environ(SOCKS5_PASS="inside", COLUMNS="12"):
            for name in ISOLATED_VARIABLES:
                if name != "SOCKS5_PASS":
                    self.assertNotIn(name, os.environ)
            self.assertEqual(os.environ["SOCKS5_PASS"], "inside")
            self.assertEqual(os.environ["COLUMNS"], "12")
            os.environ["ADDED_INSIDE"] = "x"
        self.assertEqual(dict(os.environ), before)
        self.assertEqual(os.environ["SOCKS5_USER"], "")

    def test_isolated_environ_restores_after_an_exception(self):
        before = dict(os.environ)
        with self.assertRaises(RuntimeError):
            with isolated_environ():
                raise RuntimeError("boom")
        self.assertEqual(dict(os.environ), before)

    def test_isolate_environment_lasts_until_the_tests_cleanups_have_run(self):
        before = dict(os.environ)
        seen = []

        class Inner(unittest.TestCase):
            def setUp(self):
                isolate_environment(self)

            def test_it(self):
                seen.append([name for name in ISOLATED_VARIABLES if name in os.environ])

        result = unittest.TestResult()
        Inner("test_it").run(result)
        self.assertEqual((result.failures, result.errors), ([], []))
        self.assertEqual(seen, [[]])
        self.assertEqual(dict(os.environ), before)


class EndToEndTests(unittest.TestCase):
    """The classes in TARGETS pass with each variable exported, in one child interpreter per variable
    (all started together: the time is that of the slowest)."""

    def start(self, name, value):
        env = dict(os.environ)
        env[name] = value
        loopback.check_child_argv(list(TARGETS), binds=False)  # the proxies this child starts are vetted in it
        return subprocess.Popen([sys.executable, "-B", "-m", "unittest"] + list(TARGETS), cwd=ROOT, env=env,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, **popen_kwargs())

    def test_the_environment_classes_pass_with_each_variable_exported(self):
        children = []
        try:
            for name, value in EXPORTS:
                children.append((name, value, self.start(name, value)))
            for name, value, process in children:
                try:
                    output = process.communicate(timeout=scaled(120))[0]
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.communicate()
                    self.fail("%s=%r: the child did not finish" % (name, value))
                with self.subTest(**{name: value}):
                    text = output.decode("utf-8", "replace")
                    self.assertEqual(process.returncode, 0, "%s=%r broke the suite:\n%s" % (name, value, text[-3000:]))
        finally:
            for _, _, process in children:
                if process.poll() is None:
                    process.kill()
                    process.communicate()


if __name__ == "__main__":
    unittest.main()
