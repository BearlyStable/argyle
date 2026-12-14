# The agent team

Nine agents live in `.claude/agents/`. They are different on purpose: the model and the reasoning effort
follow the kind of work, so the expensive models make decisions and the cheap ones run commands.

| Agent | Role | Model | Effort | Can edit | Use it when |
|-------|------|-------|--------|----------|-------------|
| `lead` | Orchestrates a whole session through the workflow below | opus | xhigh | everything (delegates) | `claude --agent lead` to work through the roadmap |
| `architect` | Options, recommendation, test plan, ADR entry | opus | high | nothing | before any change to behaviour or surface |
| `implementer` | Production code in `proxy.py` | sonnet | medium | `proxy.py` | the design is settled and the tests exist |
| `test-engineer` | Tests from the spec; proves they can fail | sonnet | high | `tests/` | new behaviour, regressions, flaky tests |
| `security-auditor` | Attack-surface review with loopback reproductions | opus | high | nothing | parsing, auth, sockets, limits or logging changed |
| `devils-advocate` | The sceptic: best case against a plan, diff or claim | fable | xhigh | nothing | every plan and every "done" before it is accepted |
| `rfc-conformance` | RFC 1928/1929 requirement-by-requirement check | sonnet | medium | nothing | wire behaviour changed |
| `compat-runner` | Runs `make check/strict/py36`, reports facts | haiku | low | nothing | after any change; before "done" |
| `docs-keeper` | Syncs README/ROADMAP/CLAUDE.md numbers and tables | haiku | medium | `*.md` | after any change; before a commit |

Why this mix: the devil's advocate gets the strongest model at high effort because finding what everyone else
missed is the hardest job and the cheapest place to catch a mistake. `compat-runner` and `docs-keeper` execute
commands and copy numbers, which a small model does well and cheaply. The reviewers in between use opus or
sonnet depending on how much judgement the job needs. To change a choice, edit `model:` / `effort:` in the
agent's frontmatter (`sonnet`, `opus`, `haiku`, `fable` or a full model id; `low` to `max`). Not every model
supports every effort level, and a level a model does not support may be ignored or mapped to the nearest one.

## Workflow

```
pick item ─► architect ─► devils-advocate (plan) ─► test-engineer (red) ─► implementer (green)
          └─► security-auditor ┐
              rfc-conformance  ├─ in parallel ─► devils-advocate (diff) ─► compat-runner ─► docs-keeper ─► owner
              (as needed)      ┘
```

- Tests are written from the spec before the implementation, by a different agent than the one who writes the code.
- The devil's advocate sees the plan *and* the diff, max two rounds per item. Whatever is still disputed after
  round two goes to the owner as a short memo, not to a third round.
- Writers run one after another; reviewers run in parallel.
- Anything the README lists under "Not implemented (deliberately)" is an owner decision, never a drive-by change.

## Using it

| You want | Do |
|----------|----|
| Run a whole session as the orchestrator | `claude --agent lead` |
| What should we do next? | `/next` or `/next M1.1` |
| Is everything still green? | `/verify` (runs in `compat-runner`) |
| Attack this plan / diff / claim | `/challenge <what>` (empty = the uncommitted diff) |
| Ready to commit | `/ship` (gate: verify, review, challenge, docs; never pushes) |
| One specialist directly | "Use the security-auditor agent to review the auth path" |

Subagents cannot start other subagents, so orchestration happens in the main session: `lead` when started with
`--agent lead`, otherwise the session you are in. Claude Code loads the files in `.claude/agents/` at session start
(the `/agents` wizard no longer exists); ask Claude which agent types it has, and restart the session after changing
a file there.

## Guard rails (`.claude/settings.json`)

- After every edit of `proxy.py` or `tests/*.py` with the Edit or Write tool, a hook checks that the file compiles
  and runs the static Python 3.6 guards (`tests/test_compat.py`, a few seconds). Failure goes back to the agent that
  made the edit. Edits made through Bash (`sed -i`, heredocs) do not trigger it; `make check` and the pre-commit
  hook catch those later. The static guards cannot prove 3.6 compatibility (`continue` inside `finally`, or a 3.7
  function they do not list such as `contextlib.nullcontext()`, passes them): only `make py36` or CI can.
- Before every Bash command, `.claude/hooks/guard_git.py` reads the command line the way a POSIX shell splits it
  and blocks git commits that skip the hooks (`-n` in any short-option group, any abbreviation of `--no-verify`,
  `-c core.hooksPath=...`) and force-pushes (`-f`, `--force*`, `--mirror`, `+refspec`). Glob permission rules
  alone cannot do this; they missed `git commit -n` and `--force-with-lease`. Its tests run in `make check` and in
  the CI job "Claude Code hooks". What it reads:
  - Unquoted `;`, `&`, `&&`, `|`, `||`, `|&`, `(`, `)` and newlines end a command. Quotes (`'...'`, `"..."`,
    `$'...'`), backslashes, line continuations and `#` comments are honoured, so a quoted newline or `;` (a
    multi-line commit message) is data, and a redirection such as `2>&1` is not a separator.
  - Reserved words (`if`, `then`, `do`, `!`, `{` ...) and the wrappers `env`, `command`, `exec`, `nohup`, `time`
    and `sudo` in front of a command are skipped.
  - The commands inside `$(...)`, backquotes and `<(...)` are checked wherever they stand, also inside double
    quotes and in a here-document whose delimiter is not quoted, because the shell runs them there too.
  - Here-document and here-string bodies are data (`git commit -F - <<EOF`), unless a shell reads its script from
    them (`bash <<EOF`). The scripts of `sh -c`, `bash -lc` and the like and of `eval` are checked the same way;
    more than three levels of them inside each other are blocked, not waved through.

  Its limits: it expands nothing, so it does not see a command built from variables (`$g push -f`, `git push
  $FLAGS`), shell aliases or functions, or a git alias (`git config alias.p 'push -f'`). It does not see a
  script piped into a shell (`echo ... | sh`) or read from a file (`sh script.sh`, a Makefile), or git started by
  another program (`xargs`, `find -exec`, `timeout`, `python -c` ...) or by a wrapper with options (`env -i`,
  `sudo -u x`). A `)` that does not close anything inside `$(...)` (a `case` pattern) or a separator inside
  `${...}` can make it misread the rest of the line. An unterminated quote takes the rest of the text as one word
  (the lines before it are still checked). It is a guard against mistakes, not a sandbox.
- Allowed without asking: `make` targets, `unittest` runs, read-only git (`git status`, `git diff`, `git log`,
  `git show`); an `ask` rule takes `--output` (writes a file) out of the last three. Asked: `git push`,
  `git reset --hard`, `git clean`, `git checkout -- ...`, `git checkout .`, `git restore`, `rm -rf` and the
  spellings `-fr`, `-Rf`, `-fR`, `-r`, `-R`. Rules match the command as written (after Claude Code splits compound
  commands and strips a few wrappers): `rm -r -f` or `/bin/rm -rf` is not matched. Denied by rule: reading `.env`,
  SSH keys and Claude credentials with the Read tool (a `cat` through Bash is asked, not denied).
- `make hooks` makes git run `make check` before every commit (this clone only), on the staged content exported to
  a temporary directory, so unstaged edits cannot make a broken commit pass.
- The "Can edit" column above is enforced by each agent's instructions and tool list, not by a permission rule.
