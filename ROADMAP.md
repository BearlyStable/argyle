# Roadmap

Last reviewed on 2026-12-14. See [the team workflow](docs/TEAM.md) and [project constraints](CLAUDE.md).
Tick an item only with evidence in the repo (a commit, a test, a file); `docs-keeper` checks that.

**Open first: M1.17.** CI has to run green on the next push, and one manual macOS run is needed, before 2.1.0 is tagged (details in M1.17). The 2.0.0 code review (M4) is done. The dated audits below describe earlier results.

## Goals and non-goals

Taken from the README; this is what the project is measured against.

| # | Goal |
|---|------|
| G1 | A correct SOCKS5 `CONNECT` server (RFC 1928): negotiation, requests, reply codes |
| G2 | Optional RFC 1929 username/password authentication |
| G3 | One file, standard library only, nothing written to disk |
| G4 | Python 3.6 to current |
| G5 | Safe by default: loopback listener, silent, no way to run open while believing it is protected |
| G6 | Robust: timeouts, backpressure, clean shutdown, no leaked descriptors |
| G7 | Well tested, and the tests are trustworthy |
| G8 | Fit for development, testing, homelab and CTF use |

**Non-goals** (README: "Not implemented (deliberately)"): SOCKS4/4a, `BIND`, `UDP ASSOCIATE`, GSSAPI, ACLs,
rate limiting, a connection cap, and any tunnelling, obfuscation or evasion. Changing this list is an
owner decision (milestone M2), never a side effect of another change.

## Status against the goals (audit of 2026-10-14)

Checked by reading all of `proxy.py`, running the suite and exercising a live instance with `curl` and raw sockets.

| Goal | Verdict | Evidence |
|------|---------|----------|
| G1 | Met | `curl --proxy socks5h://` fetched a page through it. Raw probes: `UDP ASSOCIATE` and `BIND` get `REP 07`, unknown `ATYP` gets `REP 08`, a refused port gets `REP 05`, zero offered methods gets `05 FF`, a SOCKS4 greeting is dropped without a reply. All as documented. |
| G2 | Met | With `--auth`: correct credentials work; wrong credentials fail (`curl: (97) User was rejected`); a client offering no authentication gets "no acceptable method". |
| G3 | Met | Only standard-library imports; `test_compat` guards `proxy.py` and, since 2026-10-15, `tests/` (on 3.10+ through `sys.stdlib_module_names`, below that by where the module lives). |
| G4 | Met | 2026-10-14: only 3.13.9 could be run here. 2026-10-15: the full suite was run at commit 42d0a04 on CPython 3.6.15, 3.7.12 (conda-forge), 3.8.20 to 3.14.8 (python-build-standalone) and 3.15.0, without Docker; all passed except one load-sensitive concurrency test on four versions, since fixed (M0.7). The release candidate was run the same way. Ubuntu 18.04's own 3.6.9 runs the proxy end to end in a VM. On GitHub, CI was green on 3.6 to 3.14 (M0.1). Windows: CI. 2026-12-02: `make strict` on 3.13.15 and 3.14.10 here (M1.13 to M1.16). |
| G5 | Met | Defaults, `--auth` checks and the non-loopback warning behave as documented. Accepted and documented risks: clear-text RFC 1929, no rate limit, no cap. 2026-12-02: the claim was false for an empty `--host` (`--host "$BIND_ADDR"` with the variable unset bound every interface, open and silent); now a usage error (M1.11). |
| G6 | Met | With `ulimit -n 64` and 150 idle clients the proxy stayed up and served again as soon as descriptors were free; pinned by a test (M1.1). With `--verbose` that situation floods stderr: asyncio logs one traceback per failed `accept` (re-measured 2026-10-15: about 7,000 to 8,000 tracebacks, over 40,000 lines, in 20 s; the first figure, 1,800 lines, was about 20 times too low); silent mode is unaffected (M1.2). Since 2026-12-14 (M1.17): the proxy's own accept loop replaces asyncio's under descriptor exhaustion, so the retries are bounded and `--verbose` writes one line per failed accept, not a traceback. |
| G7 | Met | Counts match the README table (`make counts`). The M0.7 review found the fuzz tests rarely got past the first byte and the ERROR-record guard had two blind spots; both fixed with mutation evidence (see M0.7). 2026-12-02: `-W error` cannot fail a leak found by the garbage collector after a test; `make strict` and CI now fail on "Exception ignored" (M1.14). |
| G8 | Met | No evasion features. MIT licence since 2026-10-17 (M0.4). |

Conclusion (2026-10-15): the project matches its goals on Linux, and Windows support was added (M1.6). Open: the
release itself (M3.2); the licence is MIT (M0.4, 2026-10-17). The non-goals stay non-goals (M2, decided).

Update (2026-12-02): this work had sat unmerged on `origin/release-1.1.0`; `main` was fast-forwarded to it. A second
review found G5 false for an empty `--host`, a test that needed DNS, and a gap in the strict gate (M1.11 to M1.16).
Because the empty `--host` change breaks what 1.0.0 documented, the release is 2.0.0. Open: the release (M3.2) and
the Linux `EMFILE` retries (M1.17).

Update (2026-12-14): the Linux `EMFILE` retries are done (M1.17), and M4.1 to M4.10 are done (M4.7 too), and F1 (`--print-address`)
is done; F2 is not started. Open: the CI run for M1.17 (M0.8 is done since). The next release is 2.1.0 (Decisions).

Reviews: M1.17, M4.3, M4.4, M4.8 and F1 each had a `/challenge` (devils-advocate) pass with "accept with changes".
Their findings are fixed: M4.3 (the status is decided after the stop, a loss after a stop is logged, the stop and
cancel paths are tested); M4.4 (a WARNING when startup ignores repeated cancellation, stop-during-startup pins);
M4.8 (one traceback per place, escaped and indented tracebacks, an empty resolver answer is REP 04 at INFO);
F1 (the launcher snippet with the EXIT trap and `|| :`, the Popen example, the exit-status caveat, the lost-listener
guard, wildcard output). M1.17's accept loop is described in its item (design B).

Update (2026-12-13): 2.0.0 is released (M3.2). The leak gate's first Windows run found two leaks (M1.18); one of
them made Windows require Python 3.10. Open: the Linux `EMFILE` retries (M1.17) and minor tooling gaps (M0.8).

## M0: verify and tidy (do first)

- [x] **M0.1** CI is green on GitHub: run 38555764046 at 42d0a04 (2026-10-14), all nine jobs (3.6 to 3.14) ran the
  full 231 tests and passed; the only skips are the two version-gated static guards in `test_compat` (on 3.6 to 3.9).
  The suite takes 32 to 38 s there. Every commit since is checked the same way (`gh run list`).
- [x] **M0.2** The `actions/checkout` and `actions/setup-python` v7 bumps are on main (42d0a04, applied directly rather
  than by merging the Dependabot PRs, whose own CI runs were green). Both v7 releases exist (published 2026-07-20).
  Dependabot closed PRs #1 and #2 itself when main got the versions (2026-10-14 11:19).
- [x] **M0.3** Re-measure the suite time and fix the README ("about 35 s"). *docs-keeper.* (README, Tests section: now "about 90 s", measured with `make test` on a small Linux VM.)
- [x] **M0.4** Choose and add a `LICENSE`. Owner decision 2026-10-17: MIT (`LICENSE`, and a notice in the first lines
  of `proxy.py`, which is released as a single file).
- [x] **M0.5** The tooling is committed (1c04af1 and later); `make hooks` was run in this clone on 2026-10-15. The
  pre-commit hook now checks the staged content, exported to a temporary directory (a broken staged `proxy.py` with
  a good working copy is refused; tested in a scratch clone).
- [x] **M0.6** All nine agents load (2026-10-15: listed as agent types in a session, and each was run at least once;
  `devils-advocate` completed five reviews on the `fable` model). The `/agents` wizard no longer exists in Claude
  Code; `docs/TEAM.md` says how to check instead.
- [x] **M0.7** The setup was challenged in four pieces on 2026-10-15 (tooling and guard rails; recent tests; the
  documentation's claims; the Windows design). Outcome, all addressed:
  - Guard rails: the glob deny rules missed `git commit -n`, `--no-verify` first, `--force-with-lease` and `+refspec`.
    Now a PreToolUse hook (`.claude/hooks/guard_git.py`, tested in `make check`) blocks them. `/ship` re-verifies after
    its own edits and needs `py36: PASS` or a green CI run when code changed; `make py36` can use a local `python3.6`.
  - Tests: the fuzzing rarely got past the first byte (now structure-aware: RFC 1929 reached 2,946 times in 6,000
    inputs instead of 0; 9 surviving mutants now killed); the ERROR-record guard missed `assertLogs` blocks and the
    teardown drain (fixed, 7 harness tests); a spinning parser hung instead of failing (fixed).
  - Claims: the "passed on nine versions" sentence had no evidence (replaced by dated runs), the log-flood figure was
    about 20 times too low, the conformance matrix's "untested" items were in fact tested, timings were stale, and
    the `--help` text claimed credentials never appear in the process list (all corrected).
  - Windows design: see M1.6.

## M1: close the gaps inside the current scope (no new features)

- [x] **M1.1** Regression test: the listener survives file-descriptor exhaustion (`EMFILE` on accept) and serves again once descriptors are free. *test-engineer.* (tests/test_hardening.py, `DescriptorExhaustionTests`)
- [x] **M1.2** Document the `--verbose` log flood under descriptor exhaustion (README), or coalesce it. Lean: document only; it is a debug mode and the flood comes from asyncio. *architect, then devils-advocate.* (README, Timeouts and connection lifecycle)
- [x] **M1.3** Seeded, deterministic fuzz test for the parsers (`negotiate`, `read_request`): arbitrary and mutated input never raises anything but `ProtocolError`/`IncompleteReadError` and never hangs. *test-engineer.* (tests/test_fuzz.py)
- [x] **M1.4** Baseline security review of `proxy.py` (all four threat actors in `security-auditor`). *security-auditor.* The review report itself is not in the repository; its findings and their fixes are M1.8 (log forging, fixed with a test) and M1.9 (self-chaining, the resolver pool, memory per stalled tunnel, credentials in the environment: documented). A second review, of the 1.1.0 changes (2026-10-15), found nothing high; its medium finding (a resetting client kept the first Windows listener design closed) and four lows were resolved by the own accept loop (M1.6).
- [x] **M1.8** Escape non-ASCII characters of host names in the verbose log. The review showed that U+0085, U+2028, U+2029 and U+202E get past the control-character guard and split or reorder log lines, contradicting the README. The `/challenge` round added the error text of a failed connect (an IDNA error quotes printable characters raw) and doubled backslashes, so a name cannot imitate an escape. (`_loggable` in `proxy.py`; `VerboseLogTests` in `tests/test_hardening.py`, red before and green after, and it checks that no name reaches the resolver.)
- [x] **M1.9** Document the remaining review findings (README, "Known limits" and "Optional authentication"): a client can chain through the proxy to itself, name lookups share one fixed thread pool, a stalled tunnel holds up to about 0.5 MiB per stalled direction, credentials stay readable in `/proc/PID/environ` and in shell history.
- [x] **M1.5** Baseline RFC 1928/1929 conformance matrix; every deviation documented. *rfc-conformance.* (`docs/CONFORMANCE.md`: no undocumented wire deviation; one README inaccuracy fixed, see M1.7 for the rest)
- [x] **M1.7** README rows for the reserved byte, the RFC 1929 failure reply (`01 01`, then close) and empty
  credentials; tests `test_zero_length_username_or_password_on_the_wire_gets_01_01_and_a_close` and
  `test_every_error_reply_is_followed_by_eof_within_the_rfc_limit` (each red against a mutant, green on the code).
- [x] **M1.6** Windows is supported on Python 3.8+ (3.10+ since 2026-12-13, M1.18) and tested in CI (`windows` job: 3.8, 3.11, 3.14, 3.15); macOS is
  best effort. Designed by `architect`, challenged by `devils-advocate` (3.6/3.7 dropped on Windows: their `select()`
  loop crashes at about 255 clients), reviewed by `security-auditor` (the first listener watchdog was replaced by an
  own accept loop: a client resetting in a loop kept the watched listener closed most of the time). CPython gh-93821
  was reproduced under Wine with Windows Python 3.13.16 (the listener closes after the first burst of resets).
- [x] **M1.10** Python 3.15.0 (released 2026-10-01) passes the suite in strict mode; added to CI (Linux and Windows).
- [x] **M1.11** An empty `--host` is a usage error (owner decision 2026-12-02, goal G5): it bound every interface, open
  and silent, e.g. with `--host "$BIND_ADDR"` and the variable unset. Command line only; `Socks5Server(host="")`
  is unchanged. Tests: `ParseArgsTests.test_empty_host_is_a_usage_error*` and `UsageErrorTests.test_empty_host_is_a_usage_error`
  (red before, green after; the subprocess test showed the proxy listening on a wildcard before).
- [x] **M1.12** Options must be spelled out in full (`allow_abbrev=False`; owner decision 2026-12-02): `--au` was taken
  as `--auth`, and `--version` had made `--ver` ambiguous. Tests: `ParseArgsTests.test_abbreviated_*`,
  `UsageErrorTests.test_abbreviated_option_is_not_accepted`.
- [x] **M1.13** No test needs DNS (constraint 7): `test_unresolvable_host_exits_1_silently` used `--host 300.300.300.300`,
  which glibc sends to the nameserver (25 s here, where it does not answer: the test timed out). It now uses
  `::1%nosuchif0`, which glibc refuses locally with the same `gaierror` (a scope on a non-link-local address). No
  guard catches the next such test; a machine whose nameserver does not answer shows it as a 20 s hang. Windows: CI.
- [x] **M1.14** `make strict`, CI and `compat-runner` also fail on "Exception ignored" in the output: a warning raised
  in a finalizer (an unclosed socket found by the garbage collector after a test) is printed, not raised, so
  `-W error` alone passed three leaking scratch tests. Shown in a scratch copy: a leaking test fails the gate, a
  clean run and a real failure behave as before; the current suite prints no such line on 3.13 or 3.14.
- [x] **M1.15** Test quality: `_loggable` is checked for every code point U+0080 to U+00FF and 2,000 seeded others
  (a mutant escaping only the five characters of the end-to-end test now fails); the `--version` tests set
  `COLUMNS` (with `COLUMNS=12` exported, argparse wrapped the line and 9 tests failed).
- [x] **M1.16** README corrections from the 2026-12-02 review: `EMFILE` retries grow, and `--verbose` with an
  unread stderr pipe blocks; a reset on a side paused by backpressure is seen late; kernel socket memory per stalled
  tunnel; a self-chain outlives its client while the far end stays open; the thread pool on 3.13+; the CI
  paragraph (Windows, 3.15) and dated test runs.
- [x] **M1.17** On Linux, asyncio's accept loop does not stop at the first `EMFILE`: one wake-up makes up to 101
  attempts and each schedules its own retry, so the attempts per second (and with `--verbose` the tracebacks) grow
  the longer the exhaustion lasts (measured: 91, 303, 505, 606, 808, 1,111 records per second). Silent mode used about
  1 to 3% of one CPU over two minutes, without growing. Recovery is slow with few free descriptors: connections
  abandoned in the queue are accepted first (one free descriptor, about 55 queued: a new client waited 28 s). Lean: use the proxy's own accept loop (`_accept_loop`, already tested on Linux) there too,
  or accept and document. *architect, then devils-advocate; behaviour change.*
  Done 2026-12-14: the proxy's own accept loop on every platform (`_accept_loop`, `_listen`); `asyncio.start_server()`
  is no longer called (test_accept `DefaultAcceptPathTests`). After an out-of-resources error the loop waits for a client
  connection to end, at most `ACCEPT_RETRY_DELAY` (test_accept `WakeOnReleaseTests`; test_hardening `AcceptExhaustionTests`).
  Only CPython 3.14 on Linux has run this code here. Python 3.6 to 3.13, 3.15 and Windows run in CI on the next
  push; do not tag 2.1.0 before that CI run is green. macOS has no CI: one manual run before the tag. The accept loop in the tree is design B (the lead's decision after a `/challenge` pass): `_accept_loop` awaits `loop.sock_accept` directly and yields once per `ACCEPT_BATCH` (100) accepts; the wake-up is armed before each accept; `stop()` removes the readers, yields once, then cancels the accept loops and closes the listeners. An intermediate version, one held task per accept, was dropped because each accept cost three loop iterations: 150 simultaneous connects took about 1 s instead of 0.02 s. CI run 49316979167 (commit 7b52487) failed on 3.6 to 3.11 and on Windows for reasons the local runs did not show: the harness's inner task of `wait_for` before 3.12, the Windows socketpair emulation seen by the bind recorders, and `_run`'s pending stop-waiter on 3.6 and 3.7. These fixes are in the working tree and not yet verified by CI: CI has to be green on the next push before 2.1.0 is tagged, and the manual macOS run is still to be done.
- [x] **M1.18** Windows leaks found by the leak gate's first Windows run (2026-12-13; it had only run on Linux). All
  tests passed, but every Windows job printed about 29 "unclosed socket" warnings; the October runs had them too.
  Located with `-X tracemalloc=25 -W always::ResourceWarning` on the branch `diag-windows-leaks`:
  (1) CPython's `IocpProactor.accept()` closes the socket it makes for an `AcceptEx` only when the accept is cancelled,
  not when it fails, so each client that resets before it is accepted leaves a socket to the garbage collector; the
  30 resetting clients of `ResetRaceTests` (Windows only) left 29. The test now collects and checks them itself
  (839e1ab; a mutant leaking a connected socket fails it), README "Windows" documents it. Upstream report: open.
  (2) On 3.8 and 3.9 the Proactor transport ignores `abort()` after `close()` (`_force_close` returns when
  `_closing`; fixed in 3.10), so `close_writer()`'s `CLOSE_GRACE` abort does nothing and a peer that stopped reading
  keeps the proxy's socket open (`test_a_sender_is_stalled_while_the_target_does_not_read` on 3.8). Owner decision:
  Windows needs 3.10+ (see Decisions; 8088b1b). CI run 49120908217 on 8088b1b: all 14 jobs green, each log read
  (348 tests everywhere, no "Exception ignored", the reset test ran and passed on Windows 3.10 and 3.14).
- [x] **M0.8** Tooling gaps from the 2026-12-02 review (minor): the static 3.6 guard misses
  `subprocess.run(capture_output=...)`, `from asyncio import create_task`, `wait_closed()` and some post-3.6 grammar;
  the ask list misses `rm -fr`, `git checkout -- .` and `git restore .`; the read-only git allow rules permit
  `git log --output=FILE`; actions are pinned by tag, not by commit. From the final 2.0.0 review: `FORCE_COLOR=1` on 3.14 fails
  `test_help_lists_the_options_and_defaults` (coloured usage); the "nothing listens" connects in the two new CLI
  usage-error tests run after the process has exited, so they cannot fail for their stated reason; with `-v`, CI
  would also match "Exception ignored" in the first line of a test docstring, `make strict` would not (one shared
  gate script would remove the five copies of the gate: done, `tests/leakgate.py` is used by `make strict` and CI,
  and `compat-runner` runs it; CI and `make strict` now match the same way; a `-v` docstring line with the phrase would still trip both).
  Done 2026-12-14: the static guards for `create_task`, `wait_closed`, `capture_output` and post-3.6
  grammar (test_compat); the ask rules for `rm -fr`, `git checkout -- .` and `git restore`, and `git log --output` (`.claude/settings.json`);
  Actions pinned by commit (`.github/workflows/tests.yml`); `FORCE_COLOR`/`NO_COLOR` isolated (test_environment; the colour test
  passes with `FORCE_COLOR=1`). The two test_cli usage-error tests (`test_abbreviated_option_is_not_accepted`, `test_empty_host_is_a_usage_error`) now record
  socket binds in the child while it runs (`BIND_RECORDER`, tests/test_cli.py), and `AcceptExhaustionTests` (tests/test_hardening.py)
  show the child's stderr tail on failure. Not yet run in CI (see M1.17).

## M2: owner decisions on the non-goals

Decided by the owner on 2026-10-15: all five stay non-goals, as the leans below propose (see Decisions). Reopen one
only with a concrete user need.

| ID | Question | Lean |
|----|----------|------|
| D-1 | A connection cap (`--max-connections`)? | Yes if the proxy is ever exposed beyond loopback: small, and the README already tells people to use `ulimit`. Review input: count tunnels, not clients (a client can chain through the proxy to itself), and a stalled tunnel costs up to about 0.5 MiB per stalled direction, about 1 MiB if both stall. Added 2026-12-02: plus about 4 to 13 MiB of kernel socket buffers per stalled tunnel on loopback, which `ulimit -n` does not limit; a self-chain keeps its descriptors after its client leaves while the far end stays open. |
| D-2 | Throttle failed authentication attempts? | Only with D-1; a fixed delay on failure is the smallest version. |
| D-3 | An opt-in switch that refuses targets on the proxy host's own loopback/private ranges? | Defer. Firewall rules do this today; revisit if real users trip over it. A narrower variant, refusing the proxy's own listening sockets, would stop self-chaining but not chains through a second instance or a forwarder. |
| D-4 | `UDP ASSOCIATE`? | No. It changes what the project is ("exactly four things") and adds attack surface. |
| D-5 | SOCKS4/4a, `BIND`, GSSAPI? | No, unless a concrete user need appears. |

## M3: release readiness

- [x] **M3.1** `LICENSE` (M0.4: MIT). No `SECURITY.md`: owner decision 2026-10-15 (the repository is private).
- [x] **M3.2** `--version` and `CHANGELOG.md` are done (2.0.0, renamed from the unreleased 1.1.0 on 2026-12-02). Before
  the tag: read the logs of the Windows and 3.6 to 3.12 jobs, not only the tick (done 2026-12-13: the leak gate's first
  Windows run found M1.18; all 14 jobs green on 8088b1b, logs read); and decide whether one process should listen on
  both families again, as 1.0.0's `--host ''` did (decided 2026-12-13: no, see Decisions). `origin/packaging-pypi`
  (9d5ff4b, 2026-10-17: `pyproject.toml` and a publishing workflow) is not merged: PR #3 was closed on 2026-12-13 (no PyPI package, see Decisions).
  Done 2026-12-13: CI green on f9ff813 (run 49121522065, every log read), CHANGELOG dated, annotated tag `v2.0.0` on
  f9ff813 (tag run 49122357312: all 15 jobs green, including "Tag matches --version"), and the GitHub release
  "proxy.py 2.0.0" with `proxy.py` and `proxy.py.sha256` (downloaded again and checked against the tag). `v1.0.0` already exists at cdb074b (2026-10-09) and is not moved.

## M4 Review of 2.0.0

Reviewed the changes Claude co-authored through `e0c9acf` against the README and the initial commit
`8498355`. Items marked *inherited* were already present in that commit.
On Linux with CPython 3.14.10, `make check` passed and `make strict` ran 348 tests with two Windows-only
skips and no failures. The review also used isolated stubs. Windows and the other Python versions
were not rerun. Keep the single file, standard library and silent defaults.

### Fix first

- [x] **M4.1 Keep the test suite on loopback (G7).** [The new accept tests](tests/test_accept.py#L295)
  start unauthenticated servers on all interfaces with `""` and `None`. The older
  [CLI warning test](tests/test_cli.py#L476) briefly does the same with `0.0.0.0`. Other hosts could use
  the proxy during those tests even though the test clients only dial loopback. Use fake bound addresses
  to test wildcard warnings and return `127.0.0.1` and `::1` from a stub resolver for real two-family tests.
  Cover the control and bind-conflict sockets too. Verify that every real TCP listener in the suite,
  including subprocesses, binds only to loopback and that the warning and bind rollback tests still work.
  Done 2026-12-14: `tests/loopback.py` (the guard, installed by `tests/__init__.py`) and `tests/test_loopback.py` (26 tests).
- [x] **M4.2 Distinguish unset credentials from empty values (G5, inherited).**
  Without `--auth`, [`_parse_args`](proxy.py#L713) returned `credentials=None` when `SOCKS5_USER`,
  `SOCKS5_PASS` or both were present but empty, with no other credentials set. This allows unauthenticated
  startup where the README promises exit 2. Check for variable presence and test rejection before any bind.
  Keep the 1–255 byte checks with `--auth` and the open loopback default when both variables are absent.
  Call out the change for launch scripts that export empty placeholders.
  Done 2026-12-14: `_parse_args` refuses present-but-empty `SOCKS5_USER`/`SOCKS5_PASS` without `--auth` (exit 2, before any bind);
  tests `test_empty_environment_credentials_without_the_flag_refuse_to_start` (test_cli) and the "present but empty" test in test_protocol.

### Reliability and compatibility

- [x] **M4.3 Notice a failed accept task (G6).** [`start`](proxy.py#L517) stores each accept task but
  [`_run`](proxy.py#L749) only waits for a signal. Injecting a `RuntimeError` into `sock_accept` on the
  Windows path under Linux ended the only accept task while the process kept waiting. Observe task
  completion, report unexpected failures in verbose mode and exit nonzero if no listener can serve.
  Test one failed listener alongside a healthy one, loss of the last listener and normal cancellation.
  Keep the existing retry policy for transient errors. Resolve this before any switch to that path on Linux (M1.17).
  Done 2026-12-14: an accept loop that ends outside `stop()` closes every listener and the proxy exits with status 1
  (`_accept_ended`, `_run`, `main`; tests in test_accept `LostListenerTests` and `RunLossTests`, test_hardening `LostListenerMainTests`).
  Not as worded above: a socket error that never stops is retried for ever (decision 2026-12-14), so no listener loss is
  declared for it, and the proxy does not keep serving on the other listener.
- [x] **M4.4 Honour stop signals during startup (G6, inherited).** With `server.start()` held pending,
  invoking the registered stop callback left [`_run`](proxy.py#L728) blocked until startup completed.
  The [stuck resolver test](tests/test_hardening.py#L915) covers an upstream lookup after startup.
  Race listener startup against the stop event and clean up both tasks and any partially bound sockets.
  A stalled bind-address lookup plus a stop signal should exit promptly and silently with status 0.
  A genuine bind failure should still exit 1.
  Done 2026-12-14: `_run` races the startup against the stop event and `_cancel_until_done` ends the startup task
  (tests/test_startup.py, 22 tests: `StopDuringStartupTests`, `RunTests`, `CancelledStartTests`, `StopDuringStartupProcessTests`).
- [x] **M4.5 Preserve IPv6 interface selection (G1, inherited).** [`connect_upstream`](proxy.py#L305)
  slices each resolved address to two fields. When a stub returned `('fe80::1', 123, 0, 7)`, the connector
  received only `('fe80::1', 123)`, losing the interface for a link-local address. Extend the
  [zero-scope test](tests/test_protocol.py#L905) with two scopes for the same address. Pass each scope to
  its connection attempt. Retain the shared deadline, error ranking and current wire reply format.
  Done 2026-12-14: `_scoped_host` keeps the zone of each address (proxy.py); tests
  `test_each_scope_of_a_link_local_address_is_kept_for_its_attempt` (test_protocol) and
  `test_the_scope_of_a_resolved_address_reaches_the_connecting_socket` (test_hardening).
- [x] **M4.6 Make `--version` stable for scripts (G8).** `COLUMNS=12 python3 proxy.py --version` printed
  two lines. [The tests](tests/test_cli.py#L517) force a wide terminal while the
  [release job](.github/workflows/tests.yml#L101) compares one exact line. Emit the version independently
  of help wrapping. Check narrow and wide terminals, file and stdin invocation, empty stderr and exit 0.
  Done 2026-12-14: `_VersionAction` prints one line on stdout; test_cli `test_version_is_one_line_at_any_terminal_width`
  and the other `VersionTests`; checked by hand with `COLUMNS=12`, `COLUMNS=15` and stdin (`python3 - --version`).

### Refactoring and test coverage

- [x] **M4.7 Share task cleanup within [`Socks5Server`](proxy.py#L545).** The two accept paths each
  register and discard client tasks. [`stop`](proxy.py#L569) repeats the 20-round cancellation loop.
  Extract task tracking with an explicit cleanup callback and one bounded cancellation helper. Keep
  ownership of raw sockets and stream writers distinct. Run the pre-start cancellation, repeated stop,
  swallowed cancellation and port-reuse tests on both paths where applicable.
  Done 2026-12-14: `stop()` cancels the accept loops, closes the listeners and then cancels the client tasks; each
  phase goes through `_cancel_until_done` (proxy.py, 20 rounds of 0.25 s), which `_run` uses as well. The helper takes a
  task list or a callable that is re-read each round. Pinned by test_integration `ShutdownTests` (stop twice:
  `test_stop_twice_in_a_row_is_quick_and_leaves_nothing_behind`; port re-bound:
  `test_the_port_can_be_bound_again_right_after_stop`; stop returns after every cleanup:
  `test_stop_returns_only_after_every_client_was_cleaned_up`; accept loops cancelled before the listeners close:
  `test_stop_cancels_the_accept_loops_before_closing_the_listeners`), test_hardening `ShutdownTests` (swallowed
  cancellations: `test_stop_finishes_when_tasks_swallow_several_cancellations`,
  `test_stop_finishes_whatever_moment_the_cancellation_arrives`) and test_startup `CancelledStartTests` (pre-start
  cancellation). The duplicated registration across the two accept paths ended with M1.17. The separate `_track` helper
  was not added: one path is left, and the architect judged it not worth it.
- [x] **M4.8 Separate network failures from internal errors (G7).** An injected `RuntimeError` in
  [`connect_upstream`](proxy.py#L638) produced only an INFO record. [`_serve_accepted`](proxy.py#L556)
  discards the same exception during stream setup. Both escape the [test error collector](tests/support.py#L111).
  Keep expected disconnects quiet and log unexpected errors at ERROR with safe context. Extend the
  [connect](tests/test_protocol.py#L1269) and [stream setup](tests/test_accept.py#L477) tests to check
  the log level, socket cleanup and unchanged numeric replies. Preserve cancellation and default silence.
  Done 2026-12-14: `_NETWORK_FAILURES` decides INFO or ERROR in `_serve`; `_serve_accepted` logs DEBUG or ERROR
  (tests: test_protocol `InternalErrorLoggingTests`; test_integration `ErrorReplyTests`; test_accept `StreamSetupEndingTests`).
- [x] **M4.9 Isolate test environments (G7, inherited).** [CLI subprocesses](tests/test_cli.py#L42) and
  [hardening subprocesses](tests/test_hardening.py#L516) each clean the environment separately.
  [In-process tests](tests/test_hardening.py#L639) inherit it. With `SOCKS5_USER=fixture`,
  `MainInProcessTests.test_an_unexpected_startup_error_exits_1_silently` raised `SystemExit(2)` before
  reaching its stub. Share a helper in `tests/support.py` and restore the caller's environment afterwards.
  Verify with either credential exported and with the colour settings from M0.8.
  Done 2026-12-14: `child_env` and `isolated_environ` in `tests/support.py`, used by the CLI, hardening and in-process
  tests; `tests/test_environment.py` (6 tests), which runs the classes with each credential and colour variable exported.
- [x] **M4.10 Cover multiline commands in the Git hook (G7).** [`_words`](.claude/hooks/guard_git.py#L31)
  drops newlines before `_simple_commands` can see them. The first blocked fixture in
  [`test_hooks.py`](.claude/hooks/test_hooks.py) passed the guard when placed on the second line of a
  string. Test command boundaries and quoted multiline data without executing the commands. Describe
  the hook's parsing limits in `docs/TEAM.md`. Run the hook tests in one CI job too, since CI
  currently discovers only `tests/` and the hooks run separately under `make check`.
  Done 2026-12-14: `.claude/hooks/guard_git.py` reads command lines the way a POSIX shell splits them; its tests
  (`.claude/hooks/test_hooks.py`) run in `make check` and in the CI job "Claude Code hooks"; the limits are in `docs/TEAM.md`.

### Optional features for owner review

These are proposals. M2 and the decisions on packaging, wildcard listeners and timeout flags still stand.

| Candidate | User need | Acceptance criteria if approved |
|-----------|-----------|---------------------------------|
| **[x] F1. Report bound addresses on request** | With `--port 0`, a launcher must parse verbose logs to learn the assigned ports. [`server.port`](proxy.py#L516) exposes only the first one. | An opt-in startup report lists every bound address and port once after successful startup. Test multiple addresses, a failed bind with no report, and unchanged default silence. |
| **F2. Validate configuration without listening** | A deployment script cannot check the final arguments and credential environment without starting the proxy. | A proposed `--check-config` uses the same validation as startup, exits 0 or 2, never prints secrets and performs no DNS lookup or bind. Document that it cannot check port availability. |

Done 2026-12-14: F1 is `--print-address` (Decisions, 2026-12-14). `_print_address` and `_run` in proxy.py, the option in
`_parse_args`; tests in tests/test_print_address.py (38); README "Reading the address from a script"; CHANGELOG
Unreleased. No public `Socks5Server` attribute. F2 is not started.

## Decisions

| Date | Decision | Reason |
|------|----------|--------|
| 2026-10-14 | Adopt the agent team in `.claude/agents/` and the tooling around it; model and effort per agent as in `docs/TEAM.md` | Owner request; different models per role to balance cost and judgement |
| 2026-10-14 | Do not touch the README's "deliberately not implemented" list without an owner decision (M2) | Keeps the project's identity from drifting |
| 2026-10-15 | M2: keep all non-goals (no connection cap or auth throttling for now, D-3 deferred, no `UDP ASSOCIATE`, no SOCKS4/`BIND`/GSSAPI) | Owner, accepting the team's leans: loopback by default, `ulimit` and firewalls cover the rest |
| 2026-10-15 | No `SECURITY.md` | Owner: the repository is private |
| 2026-10-15 | Next release is 1.1.0; `v1.0.0` stays at cdb074b; each release is a `vX.Y.Z` tag on the commit that sets `__version__`, and CI checks that they match | Moving a published tag needs a force-push, which the project never does |
| 2026-10-15 | `__version__` and `--version`; hard constraint 4 reworded: a running proxy is silent without `--verbose`, and `--help`/`--version` (stdout, exit 0) and usage errors (stderr, exit 2) are the only other output | Owner asked to finish the project, which M3.2 includes; `--help` already printed, so the old wording was not literally true |
| 2026-10-15 | Windows supported on Python 3.8+ (CI on windows-latest); macOS best effort. On Windows: `signal.signal()` handlers for SIGINT/SIGBREAK, Win32 connect errors mapped by `winerror`, UTF-8 credentials, and an own accept loop (`_listen`, `_accept_loop`) instead of `start_server()` because of CPython gh-93821 | Owner: Linux required, Windows welcome. Rejected: Windows 3.6/3.7 (512-socket `select()`), a listener watchdog that re-binds (a repeating client keeps it closed; port can be taken in the gap), SelectorEventLoop on Windows, a macOS CI job (10x minutes, no need) |
| 2026-10-15 | Guard git in Claude Code with a PreToolUse hook rather than glob deny rules | Glob rules cannot parse git options; the hook's tests run in `make check` |
| 2026-10-17 | MIT licence | Owner |
| 2026-12-02 | Fast-forward `main` to `origin/release-1.1.0`, which had sat unmerged since 2026-10-17. The October decisions stand (MIT, no `SECURITY.md`, Windows supported) | Owner. That session's work on the old `main` (duplicate `--version`, CHANGELOG, licence and platform answers given without knowing the branch) is in `git stash`, and what was still needed was ported (M1.13 to M1.16) |
| 2026-12-02 | An empty `--host` is a usage error | Owner, for G5: an unset variable must not open the proxy on every interface. Wildcards are spelled `0.0.0.0` / `::` |
| 2026-12-02 | Options must be spelled out in full (`allow_abbrev=False`) | Owner: the command line is a semver interface, and an abbreviation that works today breaks when a new option shares its prefix |
| 2026-12-02 | Keep semantic versioning; the next release is 2.0.0, not 1.1.0 | Owner: refusing an empty `--host` breaks what 1.0.0 documented (`--host ''` listens on both) |
| 2026-12-02 | `make strict`, CI and `compat-runner` fail on "Exception ignored" | Tooling review: `-W error` cannot fail a warning raised in a finalizer, so leaks passed silently |
| 2026-12-13 | Windows needs Python 3.10+ (was 3.8+); the Windows CI job runs 3.10, 3.11, 3.14, 3.15 | Owner, after the leak gate's first Windows run: on 3.8 and 3.9 the Proactor transport ignores `abort()` after `close()` (fixed in CPython 3.10), so `close_writer()` cannot drop data for a peer that stopped reading and its socket stays open. Both versions are past end of life, and 2.0.0 is a major release anyway (M1.18) |
| 2026-12-13 | 2.0.0 keeps one process per address family: no option to listen on IPv4 and IPv6 at once, `--host '*'` stays undocumented | Owner, before the `v2.0.0` tag: run two processes (`--host 0.0.0.0`, `--host ::`) if both are needed; an explicit option can come later in a minor release without breaking anything |
| 2026-12-13 | No PyPI package: PR #3 (`packaging-pypi`, 9d5ff4b: `pyproject.toml` and a publishing workflow) closed without merging; the branch was deleted the same day, the commit stays in PR #3 (`refs/pull/3/head`) | Owner: a package conflicts with "one file, nothing to install", and the single file is already published as the asset of each GitHub release, with its SHA-256 |
| 2026-12-14 | M4.3: an accept loop that ends outside `stop()` (any non-`OSError`, or a cancellation not made by `stop()`) closes every listener and the proxy exits with status 1, the status of a failed start; reported at ERROR with `--verbose` only. Non-`OSError`s from accept are not retried (this includes a one-off `MemoryError` that asyncio's server would survive); the `OSError` retry policy is unchanged, so an `OSError` that never stops is retried forever | Owner, after the design review: the first choice (keep serving on the other listener, exit 0) freed the dead listener's port while the proxy looked healthy (another local process bound it and took a client in a test), was invisible in silent mode, and differed from startup, where one bind conflict fails the whole start. Rejected: keep serving with a later exit 1 (port still freed), a new exit status 3 (one more number for the same advice) |
| 2026-12-14 | M1.17: the proxy's own accept loop (`_listen`, `_accept_loop`) on every platform; `asyncio.start_server()` is no longer used. After an out-of-resources error the loop retries when a client connection closes, at the latest after `ACCEPT_RETRY_DELAY` | Owner. Measured on Linux (3.14): under sustained descriptor exhaustion asyncio's server climbed to a full CPU core within about 3 minutes in silent mode and wrote about 5,500 tracebacks per second with `--verbose`; the own loop makes 1 attempt per second at 0 % CPU and, with the early retry, answered a new client 0.02 s after a descriptor was freed (14 to 55 s before). Rejected: own loop on Linux only (macOS has the same asyncio code, two paths stay), documenting it (contradicts G6), patching asyncio internals. Known cost: bursts of about 1,000 simultaneous connects overflow the 100-connection backlog more often; no fallback path; macOS has no CI. Revised later that day: a burst costs no more than with asyncio's server (M1.17), so the backlog cost above no longer holds |
| 2026-12-14 | The next release is 2.1.0 | Owner: M4.2 (empty credential variables are a usage error) and M1.17 (the accept implementation on Linux and macOS) are changes a user can notice, without removing documented behaviour |
| 2026-12-14 | F1 (report the bound addresses on request) is approved for design and implementation; F2 (`--check-config`) is not started | Owner. F1 is opt-in output the user asks for, so it keeps "silent by default"; the option's name and format come from the design and its review |
| 2026-12-14 | F1 is `--print-address`: once every socket listens, one line on stdout with every listening address (`host:port`, IPv6 in brackets with a numeric zone, IPv4 first, separated by spaces), flushed; no line on a usage error, a failed bind or a stop during startup; a line that cannot be written is a startup failure (exit 1). No public `Socks5Server.addresses`. Hard constraint 4 in `CLAUDE.md` gains the wording "`--print-address` writes one line with the listening addresses to stdout once the proxy listens; nothing else ever goes to stdout while it runs" when F1 lands | Owner, after the architect's design and the devils-advocate review. One line: a launcher reads one line and has everything. Stdout, not a file: nothing on disk, no stale file after `os._exit`. The name is permanent (`allow_abbrev=False`). Rejected: parsing `--verbose`, `--ready-file`, one line per address, printing only the first port, ignoring a failed write, a public attribute (not asked for, a semver commitment, stale after `stop()`) |
