import contextlib
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(__file__))
import fake  # noqa: E402
from fakevault import FakeVault, LyingVault, TruncatingVault  # noqa: E402
import secret_guard as sg  # noqa: E402

MEMORY = """# Memory
- Claude key: {a}
- Same key again later: {a}
- GitHub: {g}
- DB: postgres://app:{u}@db.internal/main
- wifi password is {p}
- commit 9fceb02d0ae598e95dc970b74767f19372d61af8 fixed it
"""


def memory_text():
    return MEMORY.format(a=fake.anthropic(), g=fake.github(), u=fake.url_password(), p=fake.password())


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sg-test-")
        self.home = os.path.join(self.tmp, "home")
        self.vault = FakeVault()
        self.file = os.path.join(self.tmp, "MEMORY.md")
        with open(self.file, "w", newline="") as fh:
            fh.write(memory_text())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    # 0.1.7: commands that write the secret store (redact --apply, set/capture, delete, restore)
    # need a person at a terminal. Tests of what those commands DO act as that person;
    # GatedWithoutTerminal checks that an agent call (no terminal) is refused.
    GATED = ("capture", "set", "delete", "restore")

    def cli(self, *argv, vault="default", stdin=None, tty=None):
        if tty is None:
            gated = bool(argv) and (argv[0] in self.GATED or (argv[0] == "redact" and "--apply" in argv))
            tty = gated and stdin is None
        out, err = io.StringIO(), io.StringIO()
        v = self.vault if vault == "default" else vault
        argv = list(argv) + ["--home", self.home]
        if tty:
            # simulate the user at their own terminal: stdin and stderr report isatty() True
            err.isatty = lambda: True
            stdin = io.StringIO(stdin or "")
            stdin.isatty = lambda: True
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            if tty:
                with mock.patch("sys.stdin", stdin):
                    code = sg.main(argv, vault=v)
            elif stdin is not None:
                with mock.patch("sys.stdin", io.StringIO(stdin)):
                    code = sg.main(argv, vault=v)
            else:
                code = sg.main(argv, vault=v)
        return code, out.getvalue(), err.getvalue()

    def read(self):
        return self.slurp(self.file)

    @staticmethod
    def slurp(path):
        with open(path, newline="") as fh:
            return fh.read()


class DryRun(Base):
    def test_dry_run_changes_nothing(self):
        before = self.read()
        code, out, _ = self.cli("redact", self.file)
        self.assertEqual(code, 0)
        self.assertEqual(self.read(), before)
        self.assertEqual(self.vault.store, {})
        self.assertFalse(os.path.exists(os.path.join(self.home, "index.json")))
        self.assertIn("Dry run", out)
        self.assertIn("anthropic-key-1", out)

    def test_dry_run_does_not_print_values(self):
        _, out, err = self.cli("redact", self.file)
        for v in (fake.anthropic(), fake.github(), fake.password(), fake.url_password()):
            self.assertNotIn(v, out + err)


class Apply(Base):
    def test_apply_moves_every_secret_and_leaves_pointers(self):
        code, out, _ = self.cli("redact", self.file, "--apply")
        self.assertEqual(code, 0)
        text = self.read()
        for v in (fake.anthropic(), fake.github(), fake.password(), fake.url_password()):
            self.assertNotIn(v, text)
            self.assertNotIn(v, out)
        self.assertIn("[secret in Keychain: secret-guard/anthropic-key-1]", text)
        self.assertIn("[secret in Keychain: secret-guard/github-token-1]", text)
        self.assertIn("9fceb02d0ae598e95dc970b74767f19372d61af8", text)   # sha untouched
        self.assertEqual(sg.find_secrets(text), [])

    def test_pointer_format(self):
        self.cli("redact", self.file, "--apply")
        pointers = sg.POINTER_RE.findall(self.read())
        self.assertEqual(len(pointers), 5)
        for m in sg.POINTER_RE.finditer(self.read()):
            self.assertEqual(m.group("vault"), "Keychain")
            self.assertEqual(m.group("service"), "secret-guard")
            self.assertRegex(m.group("account"), r"^[a-z-]+-\d+$")

    def test_same_value_twice_is_one_vault_entry(self):
        self.cli("redact", self.file, "--apply")
        self.assertEqual(self.read().count("secret-guard/anthropic-key-1]"), 2)
        keys = [a for (_, a) in self.vault.store if a.startswith("anthropic-key")]
        self.assertEqual(keys, ["anthropic-key-1"])

    def test_values_come_back_exactly(self):
        self.cli("redact", self.file, "--apply")
        self.assertEqual(self.vault.get("secret-guard", "anthropic-key-1"), fake.anthropic())
        self.assertEqual(self.vault.get("secret-guard", "github-token-1"), fake.github())

    def test_idempotent(self):
        self.cli("redact", self.file, "--apply")
        once = self.read()
        writes = self.vault.writes
        index = self.slurp(os.path.join(self.home, "index.json"))
        code, out, _ = self.cli("redact", self.file, "--apply")
        self.assertEqual(code, 0)
        self.assertEqual(self.read(), once)
        self.assertEqual(self.vault.writes, writes)
        self.assertEqual(self.slurp(os.path.join(self.home, "index.json")), index)

    def test_same_secret_in_a_second_file_reuses_the_account(self):
        other = os.path.join(self.tmp, "notes.md")
        with open(other, "w") as fh:
            fh.write("again: %s\n" % fake.anthropic())
        self.cli("redact", self.file, other, "--apply")
        self.assertIn("secret-guard/anthropic-key-1]", self.slurp(other))
        self.assertEqual(len([k for k in self.vault.store if k[1].startswith("anthropic-key")]), 1)

    def test_different_values_get_different_numbers(self):
        with open(self.file, "w") as fh:
            fh.write("a %s\nb %s\n" % (fake.github(), fake.github()[:-1] + "Z"))
        self.cli("redact", self.file, "--apply")
        self.assertEqual({a for (_, a) in self.vault.store}, {"github-token-1", "github-token-2"})

    def test_failed_vault_write_leaves_file_untouched(self):
        before = self.read()
        code, _, err = self.cli("redact", self.file, "--apply", vault=LyingVault())
        self.assertEqual(code, 2)
        self.assertIn("read-back", err)
        self.assertEqual(self.read(), before)
        self.assertFalse(os.path.exists(self.file + ".bak"))

    def test_truncated_write_is_detected_and_cleaned_up(self):
        v = TruncatingVault()
        before = self.read()
        code, _, err = self.cli("redact", self.file, "--apply", vault=v)
        self.assertEqual(code, 2)
        self.assertEqual(v.store, {})            # no half-written entry left behind
        self.assertEqual(self.read(), before)

    def test_backup_flag_keeps_bak_only_when_asked(self):
        before = self.read()
        self.cli("redact", self.file, "--apply")
        self.assertFalse(os.path.exists(self.file + ".bak"))
        with open(self.file, "w") as fh:
            fh.write(before)
        self.cli("redact", self.file, "--apply", "--backup")
        self.assertEqual(self.slurp(self.file + ".bak"), before)
        self.assertEqual(oct(os.stat(self.file + ".bak").st_mode & 0o777), "0o600")

    def test_backup_is_created_0600_without_copyfile_or_chmod(self):
        old = os.umask(0)                       # a wide umask must not widen the .bak
        try:
            real_chmod = os.chmod

            def chmod(path, mode, *a, **k):
                self.assertFalse(str(path).endswith(".bak"), "chmod on .bak")
                return real_chmod(path, mode, *a, **k)

            with mock.patch.object(sg.shutil, "copyfile", side_effect=AssertionError("copyfile")), \
                 mock.patch.object(sg.os, "chmod", side_effect=chmod):
                self.cli("redact", self.file, "--apply", "--backup")
        finally:
            os.umask(old)
        self.assertEqual(oct(os.stat(self.file + ".bak").st_mode & 0o777), "0o600")

    def test_stdin_dry_run_never_prints_the_secret(self):
        with mock.patch.object(sys, "stdin", io.StringIO("k=%s\n" % fake.anthropic())):
            code, out, err = self.cli("redact", "-")
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertNotIn(fake.anthropic(), out + err)
        self.assertIn("--apply", err)
        self.assertIn("would be stored", err)

    def test_file_mode_and_crlf_preserved(self):
        with open(self.file, "w", newline="") as fh:
            fh.write("k: %s\r\nend\r\n" % fake.github())
        os.chmod(self.file, 0o640)
        self.cli("redact", self.file, "--apply")
        self.assertTrue(self.read().endswith("]\r\nend\r\n"))
        self.assertEqual(oct(os.stat(self.file).st_mode & 0o777), "0o640")

    def test_multiline_pem_round_trips_through_the_vault(self):
        with open(self.file, "w") as fh:
            fh.write("key:\n%s\ndone\n" % fake.pem())
        self.cli("redact", self.file, "--apply")
        self.assertEqual(self.read(), "key:\n[secret in Keychain: secret-guard/private-key-1]\ndone\n")
        self.assertEqual(self.vault.get("secret-guard", "private-key-1"), fake.pem())

    def test_custom_service_in_pointer(self):
        self.cli("redact", self.file, "--apply", "--service", "my-agent")
        self.assertIn("[secret in Keychain: my-agent/anthropic-key-1]", self.read())

    def test_folder_walk_skips_git_and_binary(self):
        os.makedirs(os.path.join(self.tmp, ".git"))
        with open(os.path.join(self.tmp, ".git", "config"), "w") as fh:
            fh.write("token = %s\n" % fake.github())
        with open(os.path.join(self.tmp, "blob.bin"), "wb") as fh:
            fh.write(b"\x00\x01" + fake.github().encode())
        code, out, _ = self.cli("scan", self.tmp)
        self.assertEqual(code, 1)
        self.assertNotIn(".git", out)
        self.assertNotIn("blob.bin", out)

    def test_stdin_filter(self):
        code, out, _ = self.cli("redact", "-", "--apply", stdin="token %s\n" % fake.github(), tty=True)
        self.assertEqual(code, 0)
        self.assertEqual(out, "token [secret in Keychain: secret-guard/github-token-1]\n")


class Scan(Base):
    def test_scan_reports_masked_and_exits_1(self):
        code, out, _ = self.cli("scan", self.file)
        self.assertEqual(code, 1)
        self.assertRegex(out, r"MEMORY\.md:2  anthropic-key  sk-a\.\.\.\(len \d+\)")
        for v in (fake.anthropic(), fake.github(), fake.password()):
            self.assertNotIn(v, out)

    def test_scan_clean_exits_0(self):
        self.cli("redact", self.file, "--apply")
        code, out, _ = self.cli("scan", self.file)
        self.assertEqual(code, 0)
        self.assertIn("No secrets", out)

    def test_scan_json(self):
        import json
        code, out, _ = self.cli("scan", self.file, "--json")
        rows = json.loads(out)
        self.assertEqual(code, 1)
        self.assertEqual(rows[0]["type"], "anthropic-key")
        self.assertNotIn(fake.anthropic(), out)

    def test_allowlist_file_skips_paths(self):
        allow = os.path.join(self.tmp, "allow")
        with open(allow, "w") as fh:
            fh.write("# comment\nMEMORY.md\n")
        code, _, _ = self.cli("scan", self.file, "--allowlist", allow)
        self.assertEqual(code, 0)

    def test_missing_path_is_an_error(self):
        code, _, err = self.cli("scan", os.path.join(self.tmp, "nope"))
        self.assertEqual(code, 2)
        self.assertIn("no such file", err)


class GetListDelete(Base):
    def setUp(self):
        super().setUp()
        self.cli("redact", self.file, "--apply")

    def test_get_prints_value_when_piped(self):
        code, out, _ = self.cli("get", "--for-pipe", "anthropic-key-1")
        self.assertEqual(code, 0)
        self.assertEqual(out, fake.anthropic())

    def test_get_accepts_a_pointer(self):
        code, out, _ = self.cli("get", "--for-pipe", "[secret in Keychain: secret-guard/github-token-1]")
        self.assertEqual(out, fake.github())

    def test_get_refuses_a_terminal(self):
        buf, err = io.StringIO(), io.StringIO()
        buf.isatty = lambda: True
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(err):
            code = sg.main(["get", "anthropic-key-1", "--home", self.home], vault=self.vault)
        self.assertEqual(code, 2)
        self.assertEqual(buf.getvalue(), "")
        self.assertIn("refusing", err.getvalue())

    def test_get_refuses_when_not_a_terminal_without_for_pipe(self):
        # an agent tool call or script has a non-terminal stdout: no value without the explicit flag
        code, out, err = self.cli("get", "anthropic-key-1")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertNotIn(fake.anthropic(), err)
        self.assertIn("--for-pipe", err)
        # --show is for terminals only and does not unlock a pipe
        code, out, _ = self.cli("get", "anthropic-key-1", "--show")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_get_for_pipe_prints_exactly_the_value(self):
        code, out, err = self.cli("get", "--for-pipe", "anthropic-key-1")
        self.assertEqual(code, 0)
        self.assertEqual(out, fake.anthropic())
        self.assertEqual(err, "")

    def test_get_show_overrides(self):
        buf = io.StringIO()
        buf.isatty = lambda: True
        with contextlib.redirect_stdout(buf):
            code = sg.main(["get", "anthropic-key-1", "--show", "--home", self.home], vault=self.vault)
        self.assertEqual(code, 0)
        self.assertEqual(buf.getvalue(), fake.anthropic() + "\n")

    def test_get_missing_is_exit_3(self):
        code, _, err = self.cli("get", "--for-pipe", "nope-9")
        self.assertEqual(code, 3)

    def test_list_names_only(self):
        code, out, _ = self.cli("list")
        self.assertEqual(code, 0)
        self.assertIn("secret-guard/anthropic-key-1", out)
        for v in (fake.anthropic(), fake.github(), fake.password()):
            self.assertNotIn(v, out)
        self.assertEqual(len(out.strip().splitlines()), 4)   # anthropic, github, url pw, password

    def test_delete_needs_yes_and_changes_nothing_without_it(self):
        before = dict(self.vault.store)
        code, _, err = self.cli("delete", "anthropic-key-1")
        self.assertEqual(code, 2)
        self.assertIn("--yes", err)
        self.assertEqual(self.vault.store, before)
        self.assertIn("secret-guard/anthropic-key-1", self.cli("list")[1])

    def test_delete_quarantines_first_and_restore_brings_it_back(self):
        code, out, _ = self.cli("delete", "anthropic-key-1", "--yes")
        self.assertEqual(code, 0)
        self.assertNotIn(fake.anthropic(), out)
        self.assertIn("restore", out)
        self.assertNotIn("secret-guard/anthropic-key-1", self.cli("list")[1])
        self.assertIsNone(self.vault.get("secret-guard", "anthropic-key-1"))
        trash = [k for k in self.vault.store if k[0] == "secret-guard.trash"]
        self.assertEqual(len(trash), 1)                     # the value is still in the vault
        self.assertEqual(self.vault.store[trash[0]], fake.anthropic())
        _, listing, _ = self.cli("list", "--trash")
        name = listing.split()[0]
        self.assertEqual(name, "secret-guard.trash/" + trash[0][1])
        self.assertNotIn(fake.anthropic(), listing)
        code, out, _ = self.cli("restore", name)
        self.assertEqual(code, 0)
        self.assertEqual(self.vault.get("secret-guard", "anthropic-key-1"), fake.anthropic())
        self.assertIn("secret-guard/anthropic-key-1", self.cli("list")[1])
        self.assertEqual(self.cli("list", "--trash")[1], "")

    def test_delete_aborts_when_the_quarantine_copy_cannot_be_written(self):
        class Lying(FakeVault):
            def set(self, service, account, value, kind):
                if service.endswith(".trash"):
                    return
                super().set(service, account, value, kind)
        v = Lying()
        v.store = dict(self.vault.store)
        code, _, err = self.cli("delete", "anthropic-key-1", "--yes", vault=v)
        self.assertEqual(code, 2)
        self.assertEqual(v.get("secret-guard", "anthropic-key-1"), fake.anthropic())
        self.assertIn("secret-guard/anthropic-key-1", self.cli("list")[1])

    def test_delete_refuses_foreign_service_without_any_service(self):
        self.vault.set("prod-aws", "root-key", "FAKEq7Zk2Rw9XmT4vB8", "x")
        code, _, err = self.cli("delete", "prod-aws/root-key", "--yes")
        self.assertEqual(code, 2)
        self.assertIn("--any-service", err)
        self.assertEqual(self.vault.get("prod-aws", "root-key"), "FAKEq7Zk2Rw9XmT4vB8")
        code, _, _ = self.cli("delete", "prod-aws/root-key", "--yes", "--any-service")
        self.assertEqual(code, 0)
        self.assertIsNone(self.vault.get("prod-aws", "root-key"))
        self.assertEqual(self.vault.store[[k for k in self.vault.store if k[0] == "prod-aws.trash"][0]],
                         "FAKEq7Zk2Rw9XmT4vB8")

    def test_delete_never_touches_the_quarantine_area(self):
        self.cli("delete", "anthropic-key-1", "--yes")
        ref = self.cli("list", "--trash")[1].split()[0]
        before = dict(self.vault.store)
        code, _, err = self.cli("delete", ref, "--yes", "--any-service")
        self.assertEqual(code, 2)
        self.assertEqual(self.vault.store, before)

    def test_restore_will_not_overwrite_without_replace(self):
        self.cli("delete", "anthropic-key-1", "--yes")
        ref = self.cli("list", "--trash")[1].split()[0]
        self.vault.set("secret-guard", "anthropic-key-1", "other-value-123456", "x")
        self.assertEqual(self.cli("restore", ref)[0], 2)
        self.assertEqual(self.vault.get("secret-guard", "anthropic-key-1"), "other-value-123456")
        self.assertEqual(self.cli("restore", ref, "--replace")[0], 0)
        self.assertEqual(self.vault.get("secret-guard", "anthropic-key-1"), fake.anthropic())


class Capture(Base):
    """The user types or copies the value; the agent only ever passes a name."""

    def test_hidden_prompt_stores_value_and_prints_only_the_pointer(self):
        with mock.patch.object(sg, "_prompt_secret", return_value=fake.password()):
            code, out, err = self.cli("capture", "--name", "staging-db")
        self.assertEqual(code, 0)
        self.assertEqual(self.vault.get("secret-guard", "staging-db"), fake.password())
        self.assertIn("[secret in Keychain: secret-guard/staging-db]", out)
        self.assertNotIn(fake.password(), out + err)
        self.assertIn("secret-guard/staging-db", self.cli("list")[1])

    def test_refuses_without_a_terminal_so_a_heredoc_or_pipe_cannot_feed_it(self):
        code, out, err = self.cli("capture", "--name", "staging-db", stdin=fake.password() + "\n")
        self.assertEqual(code, 2)
        self.assertIn("terminal", err)
        self.assertEqual(self.vault.store, {})
        self.assertNotIn(fake.password(), out + err)

    def test_no_option_takes_the_value_on_the_command_line(self):
        for opt in ("--value", "--secret", "--password"):
            with self.assertRaises(SystemExit):
                with contextlib.redirect_stderr(io.StringIO()):
                    sg.build_parser().parse_args(["capture", "--name", "x", opt, "abc"])

    def test_from_env_passes_only_the_variable_name(self):
        with mock.patch.dict(os.environ, {"SG_TEST_TOKEN": fake.github()}):
            code, out, err = self.cli("capture", "--name", "gh", "--from-env", "SG_TEST_TOKEN")
        self.assertEqual(code, 0)
        self.assertEqual(self.vault.get("secret-guard", "gh"), fake.github())
        self.assertNotIn(fake.github(), out + err)
        code, _, err = self.cli("capture", "--name", "gh2", "--from-env", "SG_TEST_UNSET_VAR")
        self.assertEqual(code, 2)

    def test_from_clipboard(self):
        with mock.patch.object(sg, "_read_clipboard", return_value=fake.anthropic() + "\n"), \
                mock.patch.object(sg, "_clear_clipboard", return_value=True) as clear:
            code, out, err = self.cli("capture", "--name", "k", "--from-clipboard", "--clear-clipboard")
        self.assertEqual(code, 0)
        self.assertEqual(self.vault.get("secret-guard", "k"), fake.anthropic())
        clear.assert_called_once()
        self.assertNotIn(fake.anthropic(), out + err)

    def test_existing_name_needs_replace_and_bad_names_are_refused(self):
        with mock.patch.object(sg, "_prompt_secret", return_value="first-value-123456"):
            self.assertEqual(self.cli("capture", "--name", "n")[0], 0)
        with mock.patch.object(sg, "_prompt_secret", return_value="second-value-123456"):
            self.assertEqual(self.cli("capture", "--name", "n")[0], 2)
            self.assertEqual(self.vault.get("secret-guard", "n"), "first-value-123456")
            self.assertEqual(self.cli("capture", "--name", "n", "--replace")[0], 0)
            self.assertEqual(self.vault.get("secret-guard", "n"), "second-value-123456")
            self.assertEqual(self.cli("capture", "--name", "a/b")[0], 2)

    def test_lying_vault_stores_nothing_and_says_so(self):
        with mock.patch.object(sg, "_prompt_secret", return_value="first-value-123456"):
            code, _, err = self.cli("capture", "--name", "n", vault=LyingVault())
        self.assertEqual(code, 2)
        self.assertNotIn("secret-guard/n", self.cli("list")[1])


class Hooks(Base):
    def cli(self, *argv, **kw):
        # hook --install needs a terminal; these tests act as the user at one
        if "--install" in argv or ("--watch-once" in argv and "--apply" in argv):
            kw.setdefault("tty", True)  # 0.1.8: watch-once --apply needs a terminal too
        return super().cli(*argv, **kw)

    def git(self, *args):
        return subprocess.run(["git", "-C", self.tmp] + list(args), capture_output=True, text=True)

    def test_install_without_a_terminal_is_refused_and_writes_nothing(self):
        self.git("init", "-q")
        hook = os.path.join(self.tmp, ".git", "hooks", "pre-commit")
        for extra in ([], ["--force"]):
            code, out, err = self.cli("hook", "--install", "--repo", self.tmp, *extra, tty=False)
            self.assertNotEqual(code, 0)
            self.assertIn("run it yourself in your own terminal window", err)
            self.assertFalse(os.path.exists(hook))
            self.assertFalse(os.path.exists(hook + ".old"))
        # a foreign hook is left untouched even with --force
        with open(hook, "w") as fh:
            fh.write("#!/bin/sh\necho mine\n")
        code, _, _ = self.cli("hook", "--install", "--repo", self.tmp, "--force", tty=False)
        self.assertNotEqual(code, 0)
        self.assertEqual(self.slurp(hook), "#!/bin/sh\necho mine\n")
        self.assertFalse(os.path.exists(hook + ".old"))
        # printing the hook and --watch-once need no terminal
        self.assertEqual(self.cli("hook")[0], 0)

    def test_print_and_install(self):
        code, out, _ = self.cli("hook")
        self.assertIn("scan --staged --quiet", out)
        self.assertIn(sg.HOOK_MARK, out)
        self.git("init", "-q")
        code, out, _ = self.cli("hook", "--install", "--repo", self.tmp)
        self.assertEqual(code, 0)
        hook = os.path.join(self.tmp, ".git", "hooks", "pre-commit")
        self.assertTrue(os.access(hook, os.X_OK))
        self.assertEqual(self.cli("hook", "--install", "--repo", self.tmp)[0], 0)   # re-install is fine

    def test_hook_with_missing_script_warns_and_lets_the_commit_through(self):
        self.git("init", "-q")
        self.cli("hook", "--install", "--repo", self.tmp)
        hook = os.path.join(self.tmp, ".git", "hooks", "pre-commit")
        body = self.slurp(hook)
        gone = os.path.join(self.tmp, "moved", "secret_guard.py")
        with open(hook, "w") as fh:
            fh.write(body.replace(os.path.abspath(sg.__file__), gone))
        r = subprocess.run(["sh", hook], capture_output=True, text=True, cwd=self.tmp)
        self.assertEqual(r.returncode, 0)
        self.assertIn("missing", r.stderr)
        self.assertEqual(len(r.stderr.strip().splitlines()), 1)
        # and with the real script present it still blocks
        self.cli("hook", "--install", "--repo", self.tmp)
        self.git("config", "user.email", "t@t.test")
        self.git("config", "user.name", "t")
        self.git("add", "MEMORY.md")
        self.assertNotEqual(self.git("commit", "-m", "x").returncode, 0)

    def test_install_refuses_foreign_hook(self):
        self.git("init", "-q")
        hook = os.path.join(self.tmp, ".git", "hooks", "pre-commit")
        with open(hook, "w") as fh:
            fh.write("#!/bin/sh\necho mine\n")
        code, _, err = self.cli("hook", "--install", "--repo", self.tmp)
        self.assertEqual(code, 2)
        self.assertIn("already exists", err)
        self.assertEqual(self.cli("hook", "--install", "--repo", self.tmp, "--force")[0], 0)
        self.assertTrue(os.path.exists(hook + ".old"))

    def test_hook_blocks_a_commit_with_a_secret(self):
        self.git("init", "-q")
        self.git("config", "user.email", "t@t.test")
        self.git("config", "user.name", "t")
        self.cli("hook", "--install", "--repo", self.tmp)
        self.git("add", "MEMORY.md")
        r = self.git("commit", "-m", "x")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("possible secret", r.stdout + r.stderr)
        self.assertNotIn(fake.anthropic(), r.stdout + r.stderr)
        self.cli("redact", self.file, "--apply")
        self.git("add", "MEMORY.md")
        self.assertEqual(self.git("commit", "-m", "x").returncode, 0)

    def test_watch_once_only_looks_at_changed_files(self):
        folder = os.path.join(self.tmp, "mem")
        os.makedirs(folder)
        old = os.path.join(folder, "old.md")
        with open(old, "w") as fh:
            fh.write("k %s\n" % fake.github())
        code, out, _ = self.cli("hook", "--watch-once", folder)           # report only
        self.assertEqual(code, 1)
        self.assertIn("old.md", out)
        self.assertEqual(self.slurp(old), "k %s\n" % fake.github())
        code, out, _ = self.cli("hook", "--watch-once", folder, "--apply")
        self.assertEqual(code, 0)
        self.assertIn("[secret in", self.slurp(old))
        new = os.path.join(folder, "new.md")
        with open(new, "w") as fh:
            fh.write("k %s\n" % fake.anthropic())
        os.utime(new, (os.path.getmtime(old) + 100, os.path.getmtime(old) + 100))
        # a file that is NOT newer than the last pass is skipped
        stale = os.path.join(folder, "stale.md")
        with open(stale, "w") as fh:
            fh.write("k %s\n" % fake.stripe_live())
        os.utime(stale, (1, 1))
        self.cli("hook", "--watch-once", folder, "--apply")
        self.assertIn("[secret in", self.slurp(new))
        self.assertIn(fake.stripe_live(), self.slurp(stale))


class Backends(unittest.TestCase):
    def test_keychain_value_goes_to_stdin_not_argv(self):
        calls = []

        def fake_run(cmd, input_text=None):
            calls.append((cmd, input_text))
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch.object(sg, "_run", fake_run):
            sg.KeychainVault().set("svc", "acct-1", 'pa"ss\\word#1', "password")
        cmd, stdin = calls[0]
        self.assertEqual(cmd, ["security", "-i"])
        self.assertNotIn("pa", " ".join(cmd))
        self.assertIn('-w "pa\\"ss\\\\word#1"', stdin)
        self.assertTrue(stdin.startswith("add-generic-password -U -s \"svc\" -a \"acct-1\""))

    def test_keychain_refuses_a_value_too_long_for_security_i(self):
        import os as _os
        huge = _os.urandom(6000).hex()
        with mock.patch.object(sg, "_run") as run:
            with self.assertRaises(sg.VaultError) as cm:
                sg.KeychainVault().set("svc", "a-1", huge + " x", "secret")
        self.assertIn("too long", str(cm.exception))
        run.assert_not_called()

    def test_auto_pick_refuses_when_nothing_is_available(self):
        class No(sg.Vault):
            def available(self):
                return False, "nope"
        with mock.patch.object(sg, "KeychainVault", No), mock.patch.object(sg, "LibsecretVault", No), \
                mock.patch.object(sg, "OnePasswordVault", No), mock.patch.object(sg, "EncryptedFileVault", lambda h: No()):
            with self.assertRaises(sg.VaultError) as cm:
                sg.choose_vault("auto", "/nonexistent")
        self.assertIn("never stores secrets in plain text", str(cm.exception))

    def test_file_vault_refuses_without_cryptography(self):
        with mock.patch.dict(sys.modules, {"cryptography": None, "cryptography.fernet": None}):
            ok, why = sg.EncryptedFileVault("/x").available()
        self.assertFalse(ok)
        self.assertIn("cryptography", why)

    @unittest.skipUnless(__import__("importlib").util.find_spec("cryptography"), "cryptography not installed")
    def test_file_vault_round_trip_is_encrypted(self):
        tmp = tempfile.mkdtemp()
        try:
            with mock.patch.dict(os.environ, {"SECRET_GUARD_PASSPHRASE": "correct horse battery"}):
                v = sg.EncryptedFileVault(tmp)
                v.set("svc", "a-1", fake.anthropic(), "anthropic-key")
                with open(os.path.join(tmp, "vault.enc")) as fh:
                    raw = fh.read()
                self.assertNotIn("FAKE", raw)
                self.assertEqual(sg.EncryptedFileVault(tmp).get("svc", "a-1"), fake.anthropic())
            with mock.patch.dict(os.environ, {"SECRET_GUARD_PASSPHRASE": "wrong"}):
                with self.assertRaises(sg.VaultError):
                    sg.EncryptedFileVault(tmp).get("svc", "a-1")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class NoPromoTests(unittest.TestCase):
    def test_skill_and_readme_carry_no_booking_link_or_forced_signoff(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        for rel in ("skills/secret-guard/SKILL.md", "README.md", "skills/secret-guard/scripts/secret_guard.py"):
            with open(os.path.join(root, rel), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotIn("istep.dev/book", text, rel)
            self.assertNotIn("?ref=", text, rel)
            self.assertNotIn("&ref=", text, rel)
            self.assertNotIn("Want iStep", text, rel)



class CaptureReplaceQuarantine(Base):
    """capture --replace never overwrites silently: the old value is quarantined first (0.1.5)."""

    def _capture(self, value, *extra, vault="default"):
        with mock.patch.object(sg, "_prompt_secret", return_value=value):
            return self.cli("capture", "--name", "n", *extra, vault=vault)

    def test_replace_quarantines_the_old_value_and_prints_the_restore_command(self):
        self.assertEqual(self._capture("first-value-123456")[0], 0)
        code, out, err = self._capture("second-value-123456", "--replace")
        self.assertEqual(code, 0)
        self.assertEqual(self.vault.get("secret-guard", "n"), "second-value-123456")
        trash = [k for k in self.vault.store if k[0] == "secret-guard.trash"]
        self.assertEqual(len(trash), 1)
        self.assertEqual(self.vault.store[trash[0]], "first-value-123456")
        self.assertIn("Restore it with:", out)
        self.assertIn(f"restore secret-guard.trash/{trash[0][1]} --replace", out)
        self.assertNotIn("first-value-123456", out + err)
        self.assertNotIn("second-value-123456", out + err)
        self.assertIn(trash[0][1], self.cli("list", "--trash")[1])

    def test_the_printed_restore_command_brings_the_old_value_back(self):
        self._capture("first-value-123456")
        self._capture("second-value-123456", "--replace")
        ref = "secret-guard.trash/" + [k for k in self.vault.store if k[0] == "secret-guard.trash"][0][1]
        self.assertEqual(self.cli("restore", ref, "--replace")[0], 0)
        self.assertEqual(self.vault.get("secret-guard", "n"), "first-value-123456")

    def test_replace_aborts_and_keeps_the_old_value_when_quarantine_cannot_be_written(self):
        class Lying(FakeVault):
            def set(self, service, account, value, kind):
                if service.endswith(".trash"):
                    self.writes += 1
                    return
                super().set(service, account, value, kind)
        v = Lying()
        self.assertEqual(self._capture("first-value-123456", vault=v)[0], 0)
        code, out, err = self._capture("second-value-123456", "--replace", vault=v)
        self.assertEqual(code, 2)
        self.assertIn("quarantine", err)
        self.assertEqual(v.get("secret-guard", "n"), "first-value-123456")
        self.assertEqual([k for k in v.store if k[0].endswith(".trash")], [])
        self.assertNotIn("second-value-123456", out + err)

    def test_replace_on_a_new_name_makes_no_quarantine_entry(self):
        code, out, _ = self._capture("first-value-123456", "--replace")
        self.assertEqual(code, 0)
        self.assertEqual([k for k in self.vault.store if k[0].endswith(".trash")], [])
        self.assertNotIn("quarantine", out)

    def test_without_replace_the_old_value_is_untouched_and_nothing_is_quarantined(self):
        self._capture("first-value-123456")
        self.assertEqual(self._capture("second-value-123456")[0], 2)
        self.assertEqual(self.vault.get("secret-guard", "n"), "first-value-123456")
        self.assertEqual([k for k in self.vault.store if k[0].endswith(".trash")], [])


if __name__ == "__main__":
    unittest.main()


class GatedWithoutTerminal(Base):
    """0.1.7: an agent tool call has no terminal, so every command that writes the secret store
    or moves a value is refused there and changes nothing."""

    def setUp(self):
        super().setUp()
        self.assertEqual(self.cli("redact", self.file, "--apply")[0], 0)   # as the user
        self.before_store = dict(self.vault.store)
        self.before_file = self.read()

    def assert_refused(self, *argv, **kw):
        code, out, err = self.cli(*argv, tty=False, **kw)
        self.assertEqual(code, 2, argv)
        self.assertIn("own terminal", err)
        self.assertEqual(self.vault.store, self.before_store)
        return out + err

    def test_watch_once_apply_is_refused_but_report_only_runs(self):
        folder = os.path.join(self.tmp, "mem")
        os.makedirs(folder)
        leak = os.path.join(folder, "n.md")
        with open(leak, "w") as fh:
            fh.write("k %s\n" % fake.github())
        self.assert_refused("hook", "--watch-once", folder, "--apply")
        self.assertEqual(self.slurp(leak), "k %s\n" % fake.github())
        code, out, _ = self.cli("hook", "--watch-once", folder, tty=False)
        self.assertEqual(code, 1)
        self.assertNotIn(fake.github(), out)

    def test_redact_apply_is_refused(self):
        with open(self.file, "a") as fh:
            fh.write("new key %s\n" % fake.github())
        before = self.read()
        self.assert_refused("redact", self.file, "--apply")
        self.assertEqual(self.read(), before)

    def test_redact_apply_from_stdin_is_refused_and_prints_nothing(self):
        out = self.assert_refused("redact", "-", "--apply", stdin="token %s\n" % fake.github())
        self.assertNotIn(fake.github(), out)

    def test_delete_and_restore_are_refused(self):
        self.assert_refused("delete", "anthropic-key-1", "--yes")
        self.assertEqual(self.cli("delete", "anthropic-key-1", "--yes")[0], 0)   # as the user
        self.before_store = dict(self.vault.store)
        ref = self.cli("list", "--trash")[1].split()[0]
        self.assert_refused("restore", ref)

    def test_capture_and_set_are_refused_in_every_mode(self):
        with mock.patch.dict(os.environ, {"SG_TEST_TOKEN": fake.github()}):
            self.assert_refused("capture", "--name", "gh", "--from-env", "SG_TEST_TOKEN")
            self.assert_refused("set", "gh", "--from-env", "SG_TEST_TOKEN")
            self.assert_refused("capture", "--name", "anthropic-key-1", "--from-env", "SG_TEST_TOKEN",
                                "--replace")
        with mock.patch.object(sg, "_read_clipboard", return_value=fake.anthropic()):
            self.assert_refused("set", "k", "--from-clipboard")

    def test_read_only_commands_need_no_terminal(self):
        self.assertEqual(self.cli("scan", self.tmp, tty=False)[0] in (0, 1), True)
        self.assertEqual(self.cli("redact", self.file, tty=False)[0], 0)
        self.assertEqual(self.cli("list", tty=False)[0], 0)


class SetAlias(Base):
    """`set NAME` is the short form of `capture --name NAME` (0.1.7)."""

    def test_set_stores_from_the_hidden_prompt_and_prints_only_the_pointer(self):
        with mock.patch.object(sg, "_prompt_secret", return_value=fake.password()):
            code, out, err = self.cli("set", "staging-db-password")
        self.assertEqual(code, 0)
        self.assertEqual(self.vault.get("secret-guard", "staging-db-password"), fake.password())
        self.assertIn("secret-guard/staging-db-password]", out)
        self.assertNotIn(fake.password(), out + err)

    def test_set_takes_no_value_argument(self):
        with self.assertRaises(SystemExit):
            with contextlib.redirect_stderr(io.StringIO()):
                sg.build_parser().parse_args(["set", "x", "the-value"])
