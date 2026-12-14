"""Tests for the Claude Code hooks in this directory (run by `make check` and by the CI job "Claude Code hooks").

    python3 -m unittest discover -s .claude/hooks -t .claude/hooks
"""

import json
import os
import subprocess
import sys
import unittest

import guard_git

HERE = os.path.dirname(os.path.abspath(__file__))


class GuardGitTests(unittest.TestCase):

    BLOCKED = [
        "git commit --no-verify -m x",
        "git commit -m x --no-verify",
        "git commit --no-veri -m x",
        "git commit --no-v -m x",
        "git commit -n -m x",
        "git commit -m x -n",
        "git commit -nm x",
        "git commit -anm x",
        "git commit -an",
        "git -c core.hooksPath=/dev/null commit -m x",
        "git -c core.hookspath=/dev/null commit -m x",
        "git -ccore.hooksPath=/dev/null commit -m x",
        "git -C . commit -n -m x",
        "/usr/bin/git commit -n -m x",
        "cd repo && git commit --no-verify -m x",
        "make check; git commit -n -m x",
        "GIT_AUTHOR_NAME=x git commit -n -m x",
        "env FOO=1 git commit -n -m x",
        "sh -c 'git commit -n -m x'",
        "bash -lc \"git push --force\"",
        "eval git push -f",
        "git push --force",
        "git push --force origin main",
        "git push origin main --force",
        "git push --force-with-lease origin main",
        "git push --force-with-lease=main:abc origin main",
        "git push --force-w origin main",
        "git push --force-if-includes --force-with-lease",
        "git push --mirror",
        "git push -f",
        "git push -uf origin main",
        "git push origin +main",
        "git push origin +HEAD:main",
        "git -C . push --force",
        "git push origin -- +main",
    ]

    ALLOWED = [
        "git commit -m 'Handle the -n flag in tests'",
        "git commit -m \"Deny git commit --no-verify in settings\"",
        "git commit -m x",
        "git commit -am x",
        "git commit -m -n",
        "git commit -F msg.txt",
        "git commit --amend --no-edit",
        "git commit -S -m x",
        "git commit --verbose -m x",
        "git commit -mn",
        "git push",
        "git push origin main",
        "git push -u origin main",
        "git push --tags origin",
        "git push origin v1.1.0",
        "git push -o ci.skip origin main",
        "git push --dry-run origin main",
        "git -c user.name=x commit -m x",
        "git log --oneline -n 5",
        "git status",
        "echo git push --force",
        "grep -n -- '--force' README.md",
        "python3 -m unittest discover -s tests -t .",
        "git show HEAD:proxy.py | grep -n force",
        "git commit -m 'unbalanced",
    ]

    # Command boundaries (M4.10). The guard only parses these strings; no test here runs a command.
    SEPARATED = [
        "git push \\\n  --force",  # a continued line is one command
        "git commit -m ';' --no-verify",  # a quoted ';' is data, not a separator
        "git commit -m 'a\nb' -n",  # so is a quoted newline: the command goes on after it
        "git push 2>&1 -f",  # the '&' of a redirection is not a separator
        "git push origin main >/dev/null 2>&1 --force",
        "git push &>/dev/null --force",
        ">out.txt git push -f",
        "if git push -f; then echo ok; fi",
        "if true\nthen\n  git push -f\nfi",
        "while false; do git push --force; done",
        "! git push -f",
        "{ git push -f; }",
        "echo `git push -f`",
        "echo $(git push -f)",
        "git status &\ngit push -f",
        "bash -c -x 'git push -f'",
        "bash <<EOF\ngit push -f\nEOF",  # a here-document is the script of a shell that reads stdin
        "sh <<'EOF'\necho hi\n\ngit push --force\nEOF",
        "bash <<< 'git push -f'",
        "bash -c $'echo hi\\ngit push -f'",
        "git push -f\necho 'unbalanced",  # the shell runs the first line before it fails on the second
        "git commit -m $(date) -n",  # a substitution is part of its word: the command goes on after it
        "git commit -F <(echo msg) -n",
        "echo \"$(git push -f)\"",  # substitutions run inside double quotes
        "echo \"`git push -f`\"",
        "cat <<EOF\n$(git push -f)\nEOF",  # and inside a here-document whose delimiter is not quoted
        "eval eval eval eval git push -f",  # nested deeper than the guard follows: blocked, not waved through
    ]

    # Quoted multi-line data, comments and here-document bodies are not commands.
    QUOTED_DATA = [
        "git commit -m 'Block force pushes\n\ngit push --force is refused now.'",
        "git commit -m \"Subject\n\ngit commit -n skips the hooks\"",
        "git commit -m \"$(cat <<'EOF'\nBlock force pushes\n\ngit push --force and git commit -n are refused\nEOF\n)\"",
        "git commit -m \"$(cat <<'EOF'\nQuote \"-n\" (and close a paren))\n\ngit push --force\nEOF\n)\"",
        "cat <<'EOF'\n$(git push -f)\nEOF",  # a quoted delimiter: the body is not expanded
        "echo '$(git push -f)' \"\\$(git push -f)\"",
        "git commit -F - <<EOF\ngit push --force is refused\nEOF",
        "cat <<'EOF' > notes.txt\ngit push -f\nEOF\ngit status",
        "cat <<-EOF\n\tgit push -f\n\tEOF\necho done",
        "cat <<A <<B\ngit push -f\nA\ngit commit -n -m x\nB",
        "git commit -m 'a; git push -f' && echo 'b && git push --force'",
        "git log --oneline -n 5  # not --force",
        "echo one\necho two\ngit status",
        "git push origin main 2>&1 | tail -n 3",
        "git commit -m x <<< 'git push -f'",
    ]

    def test_hook_skipping_and_force_pushing_commands_are_blocked(self):
        for command in self.BLOCKED:
            with self.subTest(command=command):
                self.assertIsNotNone(guard_git.reason_to_block(command))

    def test_ordinary_git_and_other_commands_pass(self):
        for command in self.ALLOWED:
            with self.subTest(command=command):
                self.assertIsNone(guard_git.reason_to_block(command))

    def test_a_blocked_command_on_a_later_line_is_blocked(self):
        """A newline ends a command like ';' does (M4.10: the parser used to drop newlines, so the second line
        read as more arguments of the first)."""
        for command in self.BLOCKED:
            for text in ("true\n" + command, "make check\n\n    " + command + "\n", "echo 'one\ntwo'\n" + command,
                         "cat <<EOF\nnotes\nEOF\n" + command, "# don't\n" + command):
                with self.subTest(text=text):
                    self.assertIsNotNone(guard_git.reason_to_block(text))

    def test_separators_and_redirections_are_command_boundaries_where_the_shell_has_them(self):
        for command in self.SEPARATED:
            with self.subTest(command=command):
                self.assertIsNotNone(guard_git.reason_to_block(command))

    def test_quoted_multiline_data_and_here_documents_are_not_commands(self):
        for command in self.QUOTED_DATA:
            with self.subTest(command=command):
                self.assertIsNone(guard_git.reason_to_block(command))

    def run_hook(self, payload):
        return subprocess.run([sys.executable, os.path.join(HERE, "guard_git.py")], input=payload,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                              timeout=30)

    def test_the_hook_exits_2_with_a_reason_for_a_blocked_command(self):
        for command in ("git push -f", "git status\ngit push -f"):
            with self.subTest(command=command):
                result = self.run_hook(json.dumps({"tool_input": {"command": command}}))
                self.assertEqual(result.returncode, 2)
                self.assertIn("force-push", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_the_hook_is_silent_for_allowed_and_malformed_input(self):
        for payload in (json.dumps({"tool_input": {"command": "git status"}}), "not json", "[1, 2]",
                        json.dumps({"tool_input": None}), json.dumps({"tool_input": {"command": 5}}), ""):
            with self.subTest(payload=payload):
                result = self.run_hook(payload)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))


class PostEditCheckTests(unittest.TestCase):

    def test_non_object_json_is_ignored_silently(self):
        for payload in ("[1, 2]", "5", "null"):
            with self.subTest(payload=payload):
                result = subprocess.run([sys.executable, os.path.join(HERE, "post_edit_check.py")],
                                        input=payload, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                        universal_newlines=True, timeout=30)
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))


if __name__ == "__main__":
    unittest.main()
