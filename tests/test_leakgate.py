"""tests/leakgate.py: the one place that fails a run which printed "Exception ignored"."""

import contextlib
import io
import sys
import unittest

from tests import leakgate


def _child(code):
    return [sys.executable, "-c", code]


class LeakGateTests(unittest.TestCase):
    def _run(self, code):
        out, err = io.BytesIO(), io.StringIO()
        status = leakgate.run(_child(code), out, err)
        # A text-mode pipe writes \r\n on Windows; the gate copies the child's bytes as they are.
        return status, out.getvalue().replace(b"\r\n", b"\n"), err.getvalue()

    def test_clean_run_passes_and_its_output_is_copied(self):
        status, out, err = self._run("print('fine')")
        self.assertEqual((status, out, err), (0, b"fine\n", ""))

    def test_marker_on_stdout_or_stderr_fails_a_run_that_exited_0(self):
        for stream in ("stdout", "stderr"):
            with self.subTest(stream=stream):
                code = "import sys; sys.%s.write('Exception ignored in: <x>\\n')" % stream
                status, out, err = self._run(code)
                self.assertEqual(status, 1)
                self.assertIn(b"Exception ignored in: <x>", out)
                self.assertIn("1:Exception ignored in: <x>", err)
                self.assertIn("leaked outside a test", err)

    def test_failing_command_keeps_its_own_status(self):
        status, _, _ = self._run("import sys; print('Exception ignored'); sys.exit(3)")
        self.assertEqual(status, 3)

    def test_missing_command_is_reported_not_raised(self):
        err = io.StringIO()
        self.assertEqual(leakgate.run(["/nonexistent/command"], io.BytesIO(), err), 127)
        self.assertIn("cannot run", err.getvalue())

    def test_no_command_is_a_usage_error(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(leakgate.main([]), 2)


if __name__ == "__main__":
    unittest.main()
