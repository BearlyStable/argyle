#!/usr/bin/env python3
"""PreToolUse hook for Bash: refuse commits that skip the git hooks, and force-pushes.

Glob permission rules cannot parse git options (`git commit -n`, `--no-veri`, `-anm x`, `git -C . push -f`,
`git push origin +main` all slip past patterns such as `git commit * --no-verify*`), so this hook reads the
command line the way a POSIX shell splits it and looks at the options of every git invocation, including ones
nested in `sh -c '...'`, `eval ...` or a here-document fed to a shell. Exit 2 blocks the call and hands the
reason back to Claude; anything else is silent. Standard library only, like the rest of the project.

The reader knows quoting ('...', "...", $'...', backslashes), comments, line continuations, redirections
(so the & of 2>&1 is not a separator), here-documents, here-strings and the commands inside $( ... ), `...`
and <( ... ), also within double quotes and unquoted here-documents. It does not expand anything: it cannot
see a command built from variables, aliases or functions, a script piped into a shell or read from a file,
or git started by a program other than the shells, eval and the wrappers in PREFIXES.
docs/TEAM.md lists these limits.
"""

import json
import os
import re
import sys

SHELLS = {"sh", "bash", "zsh", "dash", "ksh"}
MAX_NESTING = 3  # sh -c / eval inside each other; deeper is blocked, not waved through
# Unquoted, each of these ends a simple command: ; ;; & && | || |& ( ) and a newline.
SEPARATOR_CHARS = ";&|()\n"
REDIRECTIONS = ("<<<", "<<-", "<<", "&>>", "&>", ">>", ">&", ">|", "<&", "<>", ">", "<")  # longest first
# Words that may come before the command itself: reserved words of the shell grammar and simple wrappers.
PREFIXES = {"!", "{", "if", "then", "else", "elif", "do", "while", "until",
            "env", "command", "exec", "nohup", "time", "sudo"}
ANSI_C_ESCAPE = re.compile(r"\\(x[0-9A-Fa-f]{1,2}|[0-7]{1,3}|.)", re.S)
ANSI_C_LETTERS = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v", "e": "\x1b",
                  "E": "\x1b", "\\": "\\", "'": "'", '"': '"', "?": "?"}
# git's own options before the subcommand that take a separate value
GIT_VALUE_OPTIONS = {"-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--config-env",
                     "--super-prefix", "--list-cmds", "--attr-source"}
# options of `git commit` / `git push` that take a separate value, so the token after them is data
COMMIT_VALUE_OPTIONS = {"-m", "--message", "-F", "--file", "-C", "--reuse-message", "-c", "--reedit-message",
                        "--author", "--date", "-t", "--template", "--cleanup", "--fixup", "--squash",
                        "--trailer", "--pathspec-from-file", "-S", "--gpg-sign"}
COMMIT_SHORT_WITH_VALUE = set("mFCct")  # in a group such as -am, the rest of the group is that option's value
PUSH_VALUE_OPTIONS = {"-o", "--push-option", "--repo", "--receive-pack", "--exec"}
PUSH_SHORT_WITH_VALUE = set("o")
FORCE_OPTIONS = ("--force", "--force-with-lease", "--force-if-includes", "--mirror")  # --mirror force-updates


def _ansi_c(match):
    escape = match.group(1)
    if escape[0] == "x":
        return chr(int(escape[1:], 16))
    if escape[0] in "01234567":
        return chr(int(escape, 8))
    return ANSI_C_LETTERS.get(escape, "\\" + escape)


class _Reader(object):
    """Splits a command line into simple commands without running or expanding anything.

    ``read()`` returns ``(words, stdin)`` for every simple command, including the ones inside ``$( )``, backquotes
    and ``<( )``, wherever those stand (in double quotes and unquoted here-documents too, where the shell runs
    them as well). ``words`` are the words after quote removal, with redirections left out; a substitution stays
    in its word unexpanded. ``stdin`` holds the bodies of the command's here-documents and here-strings, which
    are data unless the command is a shell reading its script from standard input. An unterminated quote takes
    the rest of the text into one word: the shell refuses that line, but it has already run the lines before it.
    """

    def __init__(self, text, pos=0, closer=None):
        self.text = text
        self.pos = pos
        self.closer = closer  # ")" for the inside of $( ... ) or <( ... ): stop at the unmatched ")"
        self.depth = 0  # parentheses opened inside it
        self.commands = []
        self.words = []
        self.stdin = []
        self.word = None  # pieces of the current word; None between words ('' is a word, so not "")
        self.quoted = False  # the current word had quotes or backslashes (for a here-document delimiter)
        self.expect = None  # the next word is a redirection "target", a "herestring", or a "<<" / "<<-" delimiter
        self.heredocs = []  # (delimiter, strip_tabs, expands, stdin) whose bodies start after the next newline

    def read(self):
        text = self.text
        while self.pos < len(text):
            char = text[self.pos]
            if char == ")" and self.closer and not self.depth:
                break  # the caller steps over it
            if char in " \t":
                self.end_word()
                self.pos += 1
            elif char == "#" and self.word is None:  # a comment runs to the end of the line
                end = text.find("\n", self.pos)
                self.pos = len(text) if end < 0 else end
            elif char == "\\":
                if not text.startswith("\n", self.pos + 1):  # backslash-newline continues the line
                    self.add(text[self.pos + 1:self.pos + 2], quoted=True)
                self.pos += 2
            elif char == "'":
                end = text.find("'", self.pos + 1)
                end = len(text) if end < 0 else end
                self.add(text[self.pos + 1:end], quoted=True)
                self.pos = end + 1
            elif char == '"':
                self.pos += 1
                self.double_quoted('"')
            elif char == "$" and text.startswith("'", self.pos + 1):
                self.ansi_c_quoted()
            elif char == "$" and text.startswith('"', self.pos + 1):
                self.pos += 1  # $"..." is "..." translated
            elif char == "$" and text.startswith("(", self.pos + 1):
                self.substitution(2)
            elif char == "`":
                self.backquoted()
            elif text.startswith(("<(", ">("), self.pos):
                self.end_word()
                self.substitution(2)  # process substitution: a file name argument whose commands run
            elif char in "<>" or text.startswith("&>", self.pos):
                self.redirection()
            elif char in SEPARATOR_CHARS:
                self.end_command()
                self.pos += 1
                if char == "(":
                    self.depth += 1
                elif char == ")" and self.depth:
                    self.depth -= 1
                elif char == "\n":
                    self.heredoc_bodies()
            else:
                self.add(char)
                self.pos += 1
        self.end_command()
        return self.commands

    def add(self, piece, quoted=False):
        if self.word is None:
            self.word = []
        self.word.append(piece)
        self.quoted = self.quoted or quoted

    def double_quoted(self, terminator):
        """Reads up to ``terminator`` (None: the end of the text) with the rules of "...", running substitutions."""
        text = self.text
        self.add("", quoted=True)
        while self.pos < len(text) and text[self.pos] != terminator:
            char = text[self.pos]
            if char == "\\" and text[self.pos + 1:self.pos + 2] in ("$", "`", '"', "\\", "\n"):
                if text[self.pos + 1] != "\n":
                    self.add(text[self.pos + 1])
                self.pos += 2
            elif char == "$" and text.startswith("(", self.pos + 1):
                self.substitution(2)
            elif char == "`":
                self.backquoted()
            else:
                self.add(char)
                self.pos += 1
        self.pos += 1

    def ansi_c_quoted(self):
        text, end = self.text, self.pos + 2
        while end < len(text) and text[end] != "'":
            end += 2 if text[end] == "\\" else 1
        self.add(ANSI_C_ESCAPE.sub(_ansi_c, text[self.pos + 2:end]), quoted=True)
        self.pos = end + 1

    def substitution(self, opener):
        """$( ... ) or <( ... ) at ``self.pos``: its commands run, and it stays in the word as it is written."""
        inner = _Reader(self.text, self.pos + opener, ")")
        self.commands.extend(inner.read())
        self.add(self.text[self.pos:inner.pos + 1])
        self.pos = inner.pos + 1

    def backquoted(self):
        text, end = self.text, self.pos + 1
        while end < len(text) and text[end] != "`":
            end += 2 if text[end] == "\\" else 1
        script = re.sub(r"\\([\\`$])", r"\1", text[self.pos + 1:end])
        self.commands.extend(_Reader(script).read())
        self.add(text[self.pos:end + 1])
        self.pos = end + 1

    def redirection(self):
        if self.word is not None and not self.quoted and "".join(self.word).isdigit():
            self.word = None  # the 2 of 2>&1 is a file descriptor, not an argument
        self.end_word()
        operator = next(op for op in REDIRECTIONS if self.text.startswith(op, self.pos))
        self.pos += len(operator)
        self.expect = {"<<": "<<", "<<-": "<<-", "<<<": "herestring"}.get(operator, "target")

    def end_word(self):
        if self.word is None:
            return
        word, quoted, expect = "".join(self.word), self.quoted, self.expect
        self.word, self.quoted, self.expect = None, False, None
        if expect in ("<<", "<<-"):
            self.heredocs.append((word, expect == "<<-", not quoted, self.stdin))
        elif expect == "herestring":
            self.stdin.append(word)
        elif expect is None:
            self.words.append(word)  # a redirection target is neither an argument nor the command

    def end_command(self):
        self.end_word()
        if self.words:
            self.commands.append((self.words, self.stdin))
        self.words, self.stdin, self.expect = [], [], None

    def heredoc_bodies(self):
        text = self.text
        for delimiter, strip_tabs, expands, stdin in self.heredocs:
            lines = []
            while self.pos < len(text):
                end = text.find("\n", self.pos)
                end = len(text) if end < 0 else end
                line = text[self.pos:end]
                self.pos = end + 1
                if (line.lstrip("\t") if strip_tabs else line) == delimiter:
                    break
                lines.append(line)
            stdin.append("\n".join(lines))
            if expands:  # with an unquoted delimiter the shell runs the body's $( ) and backquotes
                body = _Reader(stdin[-1])
                body.double_quoted(None)
                self.commands.extend(body.commands)
        self.heredocs = []


def _short_group_has(token, letter, takes_value):
    """True if the short-option group ``token`` (such as ``-anm``) sets ``letter`` as a flag."""
    if not token.startswith("-") or token.startswith("--") or len(token) < 2:
        return False
    for char in token[1:]:
        if char == letter:
            return True
        if char in takes_value:
            return False  # the rest of the group is that option's value
    return False


def _hooks_path_override(value):
    return value.split("=", 1)[0].strip().lower() == "core.hookspath"


def _check_git(args):
    """``args`` follows the word ``git``; returns a reason to block, or None."""
    index = 0
    while index < len(args) and args[index].startswith("-"):
        option = args[index]
        name = option.split("=", 1)[0]
        if option.startswith("-c") and not option.startswith("--"):  # -c key=value or -ckey=value
            value = option[2:] if len(option) > 2 else (args[index + 1] if index + 1 < len(args) else "")
            if _hooks_path_override(value):
                return "overriding core.hooksPath skips the project's git hooks"
        if name in GIT_VALUE_OPTIONS and "=" not in option and len(option) == len(name):
            index += 1
        index += 1
    if index >= len(args):
        return None
    subcommand, rest = args[index], args[index + 1:]
    if subcommand == "commit":
        return _check_options(rest, COMMIT_VALUE_OPTIONS, COMMIT_SHORT_WITH_VALUE, _commit_reason)
    if subcommand == "push":
        return _check_options(rest, PUSH_VALUE_OPTIONS, PUSH_SHORT_WITH_VALUE, _push_reason)
    return None


def _check_options(args, value_options, short_with_value, judge):
    index = 0
    while index < len(args):
        token = args[index]
        if token == "--":
            for operand in args[index + 1:]:
                reason = judge(operand, short_with_value, operand_only=True)
                if reason:
                    return reason
            return None
        reason = judge(token, short_with_value, operand_only=False)
        if reason:
            return reason
        if token in value_options:
            index += 1  # skip the option's value: a commit message may well contain "-n" or "--force"
        index += 1
    return None


def _commit_reason(token, short_with_value, operand_only):
    if operand_only:
        return None
    if len(token) >= len("--no-v") and "--no-verify".startswith(token):
        return "git commit --no-verify skips the pre-commit hook"
    if _short_group_has(token, "n", short_with_value):
        return "git commit -n is --no-verify and skips the pre-commit hook"
    return None


def _push_reason(token, short_with_value, operand_only):
    if token.startswith("+") and len(token) > 1:
        return "a '+refspec' force-pushes"
    if operand_only:
        return None
    name = token.split("=", 1)[0]
    # git accepts any unambiguous abbreviation of a long option, so match prefixes, not exact names
    if len(name) >= len("--for") and any(full.startswith(name) for full in FORCE_OPTIONS):
        return "git push %s force-pushes" % name
    if _short_group_has(token, "f", short_with_value):
        return "git push -f force-pushes"
    return None


def reason_to_block(command, depth=0):
    try:
        commands = _Reader(command).read()
    except RecursionError:  # thousands of nested $( ... ): nothing anyone types by hand
        return "the command is nested too deeply to check"
    for simple, stdin in commands:
        # skip leading VAR=value assignments, reserved words such as `if` or `!`, and common wrappers
        while simple and ("=" in simple[0] and not simple[0].startswith("-") or simple[0] in PREFIXES):
            simple = simple[1:]
        if not simple:
            continue
        program = os.path.basename(simple[0])
        scripts = []
        if program == "git":
            reason = _check_git(simple[1:])
            if reason:
                return reason
        elif program in SHELLS:
            for index, word in enumerate(simple[1:], 1):
                if word == "-c" or (word.startswith("-") and not word.startswith("--") and "c" in word):
                    # the script is the first operand after the options; check every later word as one
                    scripts = simple[index + 1:]
                    break
            else:
                scripts = stdin  # no -c: the shell reads its script from a here-document or here-string
        elif program == "eval":
            scripts = [" ".join(simple[1:])]
        if scripts and depth >= MAX_NESTING:
            return "shells and eval nested more than %d deep are not checked" % MAX_NESTING
        for script in scripts:
            reason = reason_to_block(script, depth + 1)
            if reason:
                return reason
    return None


def main():
    try:
        event = json.load(sys.stdin)
    except ValueError:
        return 0
    if not isinstance(event, dict):
        return 0
    command = (event.get("tool_input") or {}).get("command")
    if not isinstance(command, str):
        return 0
    reason = reason_to_block(command)
    if reason:
        sys.stderr.write("Blocked by .claude/hooks/guard_git.py: %s. CLAUDE.md: never --no-verify, never "
                         "force-push. Fix the failing hook or ask the owner instead.\n" % reason)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
