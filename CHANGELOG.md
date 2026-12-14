# Changelog

All notable changes to `proxy.py`. Versions follow [semantic versioning](https://semver.org/); the version is in
`proxy.py` itself (`python3 proxy.py --version`), and each release is a `vX.Y.Z` tag on the commit that sets it.

## Unreleased

### Fixed

- **An empty `SOCKS5_USER` or `SOCKS5_PASS` without `--auth` is a usage error** (exit status 2), as the README
  already promised for credentials set without `--auth`. Until now a variable that was present but empty counted
  as unset, so `SOCKS5_USER= SOCKS5_PASS= python3 proxy.py` started an open proxy. Launch scripts that export
  empty placeholders and run without `--auth` must now remove the variables from the environment instead.
- **A target name that resolves to a link-local IPv6 address keeps its interface.** On Python 3.7 and later the
  scope id that the resolver returned was dropped, so `fe80::` targets were connected without the interface they
  were found on (on Linux: `REP 01`, "Invalid argument"). Each address is now tried with its own scope id (needs
  3.7.4 or later; 3.6 was not affected).
- **`--version` prints one line at any terminal width.** argparse wrapped it like help text, so with an exported
  `COLUMNS` of 15 or less (or in a narrow terminal, when stdout is the terminal) it printed `proxy.py` and the
  version on two lines, and a script comparing the exact line failed.
- **A proxy that can no longer accept connections exits with status 1 instead of running on.** On Windows (the
  proxy's own accept loop), an accept that failed with an error other than a socket error ended accepting on that
  listening socket without a word, and with one listener the process kept running and served nothing. Now every
  listening socket is closed, open connections are cancelled, the error is logged with its traceback (with
  `--verbose`), and the proxy exits with status 1. Socket errors are retried as before.

## 2.0.0 (2026-12-13)

Prepared as 1.1.0 in October and never released. Renamed to 2.0.0 on 2026-12-02 because it now refuses an empty
`--host`, which 1.0.0 documented.

### Changed (incompatible)

- **An empty `--host` is a usage error** (exit status 2). 1.0.0 documented `--host ''` as "listens on both" (every
  IPv4 and IPv6 interface), so `--host "$BIND_ADDR"` with the variable unset opened the proxy on every interface,
  without a word in the default silent mode. Spell the wildcards `0.0.0.0` (IPv4) or `::` (IPv6 only). One process
  no longer listens on both families: for both, run two, one with each wildcard, on the same port (checked on Linux).
- **Options must be spelled out in full.** `--verb`, `--po 9050` and `--au` are usage errors now. Abbreviations
  were never documented: `--au` was silently taken as `--auth`, and adding `--version` had already made `--ver`
  ambiguous. Spelling options in full means that a later option can never change what a command line means.

### Added

- **Windows support, Python 3.10 and later.** Tested in CI on `windows-latest` (3.10, 3.11, 3.14, 3.15). Python 3.8
  and 3.9 are not supported there: their Windows event loop ignores `abort()` on a closing socket, so a peer that
  has stopped reading could keep a socket open indefinitely (found by the leak gate on 2026-12-13).
  - Ctrl-C and Ctrl-Break stop the proxy with status 0 and no output, also when pressed repeatedly.
  - Overlapped-connect errors get their proper reply code (`ERROR_NETWORK_UNREACHABLE` REP 03, `ERROR_HOST_UNREACHABLE`
    REP 04, `ERROR_SEM_TIMEOUT` REP 06) instead of REP 01.
  - `SOCKS5_USER`/`SOCKS5_PASS` are compared as UTF-8.
  - The proxy accepts connections itself instead of through asyncio's server, whose Proactor accept path closes the
    listening socket for good after one failed accept (CPython gh-93821: a client that resets at the wrong moment, as
    a port scan does, would otherwise end service silently).
- `--version` prints `proxy.py 2.0.0`.
- The MIT licence (`LICENSE`, and a notice at the top of `proxy.py`).
- Python 3.15 is tested in CI.

### Fixed

- In the `--verbose` log, host names and connect error texts are escaped, so U+0085, U+2028, U+2029 and U+202E can no
  longer split or reorder log lines (found by the security review).
- The `--help` text no longer claims that credentials "never appear in the process list"; they are not on the
  command line, but the process environment is readable by the same user.

### Tests and tooling

- Seeded, structure-aware fuzz tests for the parsers; a regression test for descriptor exhaustion (`EMFILE`); tests
  that pin the `01 01` answer to empty credentials and the close after every error reply.
- The test base class also fails a test on ERROR log records inside `assertLogs` blocks and during teardown.
- CI covers Python 3.6 to 3.15 on Linux and 3.10 to 3.15 on Windows, and checks that a release tag matches
  `--version`. `make py36` uses a local `python3.6` when there is one, otherwise Docker.
- The pre-commit hook checks the staged content, not the working tree; a Claude Code hook blocks commits that skip the
  hooks and force-pushes in any spelling.
- `make strict` and every CI job also fail when the output contains "Exception ignored": a leak that the garbage
  collector finds after a test (an unclosed socket, a coroutine never awaited), which `-W error` alone cannot fail.
- On Linux no test needs DNS any more (Windows and macOS not checked): the unresolvable-`--host` test used a name that went to the nameserver (25 s when it
  does not answer). The log escaping is checked for every code point from U+0080 to U+00FF and a seeded sample of the
  rest; the `--version` tests no longer depend on the terminal width.

### Documentation

- RFC 1928/1929 conformance matrix (`docs/CONFORMANCE.md`), a "Known limits" section from the security review, and
  corrected figures (suite timing, the `--verbose` flood under descriptor exhaustion, test counts).
- Corrected on 2026-12-02: asyncio's retries after `EMFILE` grow the longer the exhaustion lasts, and `--verbose` with
  an unread stderr pipe blocks the proxy. A reset is not seen on a side paused by backpressure. A stalled tunnel also
  holds several MiB in kernel socket buffers. A chain through the proxy to itself stays open after its client leaves
  while the far end stays open. The CI description now covers Windows and 3.15, and the test runs are dated.

## 1.0.0 (2026-10-09)

First release of `proxy.py`, the asyncio rewrite of the earlier thread-per-connection `s5.py` (still in the git
history).

- SOCKS5 (RFC 1928) negotiation and `CONNECT` for IPv4, IPv6 and domain names, with precise reply codes.
- Optional RFC 1929 username/password authentication (`--auth`, credentials from the environment only).
- Bidirectional forwarding with half-close, backpressure, handshake/connect/idle timeouts and clean shutdown.
- Silent by default, loopback by default, standard library only, one file, Python 3.6 and later; runs from stdin.
- `unittest` suite and a GitHub Actions workflow for Python 3.6 to 3.14.
