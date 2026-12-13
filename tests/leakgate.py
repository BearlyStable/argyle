"""Run a command, pass its output through, and fail when the output says "Exception ignored".

`-W error` cannot fail a test for a warning raised in a finalizer (an unclosed socket or transport found by the
garbage collector, a coroutine never awaited): Python prints "Exception ignored ..." and the run still says OK.
`make strict` and every CI job run the suite through this script, so the check exists once.

    python3 tests/leakgate.py COMMAND [ARGS ...]

The exit status is the command's, or 1 when it was 0 but the output held the marker. Standard library only, and
Python 3.6 compatible like everything under tests/.
"""

import subprocess
import sys

MARKER = b"Exception ignored"


def run(argv, out=None, err=None):
    """Run `argv`, copy its stdout and stderr (merged) to `out`; return the exit status the gate wants."""
    out = out if out is not None else sys.stdout.buffer
    err = err if err is not None else sys.stderr
    try:
        proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    except OSError as exc:
        err.write("leakgate: cannot run %s: %s\n" % (argv[0], exc))
        return 127
    hits = []
    for number, line in enumerate(proc.stdout, 1):
        out.write(line)
        out.flush()
        if MARKER in line:
            hits.append((number, line.rstrip(b"\r\n")))
    proc.stdout.close()
    status = proc.wait()
    for number, line in hits:
        err.write("%d:%s\n" % (number, line.decode("utf-8", "replace")))
    if hits and status == 0:
        err.write('leakgate: FAILED: something leaked outside a test ("%s" above)\n' % MARKER.decode())
        return 1
    return status


def main(argv):
    if not argv:
        sys.stderr.write("usage: leakgate.py COMMAND [ARGS ...]\n")
        return 2
    return run(argv)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
