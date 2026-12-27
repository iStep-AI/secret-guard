import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import fake  # noqa: E402
import fakevault  # noqa: F401,E402  (puts the script on sys.path)
import secret_guard as sg  # noqa: E402


def kinds(text):
    return [f.kind for f in sg.find_secrets(text)]


class Positives(unittest.TestCase):
    def check(self, value, kind, template="note: {v} was pasted here"):
        found = sg.find_secrets(template.format(v=value))
        self.assertEqual([f.kind for f in found], [kind], value[:6])
        self.assertEqual(found[0].value, value)

    def test_anthropic(self):
        self.check(fake.anthropic(), "anthropic-key")

    def test_openai_project_key(self):
        self.check(fake.openai_proj(), "openai-key")

    def test_openai_legacy_key(self):
        self.check(fake.openai_legacy(), "openai-key")

    def test_github_classic(self):
        self.check(fake.github(), "github-token")

    def test_github_fine_grained(self):
        self.check(fake.github_pat(), "github-token")

    def test_slack(self):
        self.check(fake.slack(), "slack-token")

    def test_aws_access_key(self):
        self.check(fake.aws_id(), "aws-access-key")

    def test_aws_secret_next_to_access_key(self):
        text = "aws creds\nid: %s\nthe other half: %s\n" % (fake.aws_id(), fake.aws_secret())
        self.assertEqual(kinds(text), ["aws-access-key", "aws-secret-key"])

    def test_aws_secret_alone_is_not_flagged(self):
        self.assertEqual(kinds("random: %s" % fake.aws_secret()), [])

    def test_google(self):
        self.check(fake.google(), "google-api-key")

    def test_stripe_live_and_restricted(self):
        self.check(fake.stripe_live(), "stripe-key")
        self.check(fake.stripe_restricted(), "stripe-key")

    def test_discord_bot_token(self):
        self.check(fake.discord(), "discord-token")

    def test_jwt(self):
        self.check(fake.jwt(), "jwt")

    def test_pem_block_is_one_finding(self):
        text = "before\n%s\nafter\n" % fake.pem()
        found = sg.find_secrets(text)
        self.assertEqual([f.kind for f in found], ["private-key"])
        self.assertEqual(found[0].line, 2)
        self.assertTrue(found[0].value.endswith("PRIVATE KEY-----"))

    def test_pem_with_escaped_newlines_in_json(self):
        one_line = fake.pem().replace("\n", "\\n")
        self.assertEqual(kinds('{"key": "%s"}' % one_line), ["private-key"])

    def test_bearer_header(self):
        v = fake.anthropic()[:0] + "Zk2Rw9XmT4vB8nLc3HdYp6sJf1UeGa5oVt0Ki"
        found = sg.find_secrets("Authorization: Bearer %s" % v)
        self.assertEqual([f.kind for f in found], ["bearer-token"])
        self.assertEqual(found[0].value, v)

    def test_password_in_url(self):
        text = "DB is postgres://app:%s@db.internal:5432/main" % fake.url_password()
        found = sg.find_secrets(text)
        self.assertEqual([f.kind for f in found], ["url-password"])
        self.assertEqual(found[0].value, fake.url_password())

    def test_generic_assignments(self):
        cases = [
            'password = "%s"' % fake.password(),
            "PASSWORD=%s" % fake.password(),
            '"password": "%s",' % fake.password(),
            "password: %s" % fake.password(),
            "**Password:** %s" % fake.password(),
            "export API_TOKEN='Zk2Rw9XmT4vB8nLc3HdYp6sJf1'",
            'client_secret = "w3Rt9Zq4Lm7Xk2Vb8NcHdYp6sJf1UeGa"',
            'admin_password = "pa\\"ss w\\\\ord#9 Qz!"',      # escaped quote and backslash inside
        ]
        for c in cases:
            found = sg.find_secrets(c)
            self.assertEqual(len(found), 1, c)

    def test_password_in_a_sentence(self):
        found = sg.find_secrets("The wifi password is %s. Do not share." % fake.password())
        self.assertEqual([f.kind for f in found], ["password"])
        self.assertEqual(found[0].value, fake.password())

    def test_generic_kind_names(self):
        self.assertEqual(kinds('db_password = "%s"' % fake.password()), ["password"])
        self.assertEqual(kinds('auth_token = "Zk2Rw9XmT4vB8nLc3HdYp6sJf1"'), ["token"])
        self.assertEqual(kinds('api_key = "Zk2Rw9XmT4vB8nLc3HdYp6sJf1"'), ["api-key"])

    def test_line_numbers(self):
        text = "a\nb\nc %s\n" % fake.github()
        self.assertEqual(sg.find_secrets(text)[0].line, 3)

    def test_masking_shows_prefix_and_length_only(self):
        f = sg.find_secrets(fake.anthropic())[0]
        self.assertTrue(f.masked.startswith("sk-a"))
        self.assertIn("len %d" % len(fake.anthropic()), f.masked)
        self.assertNotIn(fake.anthropic()[:20], f.masked)
        self.assertNotIn(fake.anthropic(), str(f.as_dict()))


class MustNotFlag(unittest.TestCase):
    def none(self, text):
        self.assertEqual(sg.find_secrets(text), [], text)

    def test_uuid(self):
        self.none("id: 550e8400-e29b-41d4-a716-446655440000")
        self.none('api_key = "550e8400-e29b-41d4-a716-446655440000"')

    def test_git_sha_and_hashes(self):
        self.none("commit 9fceb02d0ae598e95dc970b74767f19372d61af8")
        self.none("sha256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
        self.none('token = "9fceb02d0ae598e95dc970b74767f19372d61af8"')

    def test_lockfile_integrity_hashes(self):
        lock = ('"node_modules/left-pad": {\n  "version": "1.3.0",\n'
                '  "resolved": "https://registry.npmjs.org/left-pad/-/left-pad-1.3.0.tgz",\n'
                '  "integrity": "sha512-XI5MPzVNApjAyhQzphX8BkmKsKUxD4LdyK24iZeQGinBN9yTQT3bFlCBy/aVx2HrNcqQGsdot8ghrjyrvMCoEA=="\n}')
        self.none(lock)
        self.none("checksum = 5d41402abc4b2a76b9719d911017c592")

    def test_placeholders(self):
        for text in [
            "OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
            'api_key = "your-api-key-here"',
            "token: <your-token>",
            'password = "changeme"',
            'password: "********"',
            "ANTHROPIC_API_KEY=sk-ant-xxxxxxxxxxxxxxxxxxxxxxxx",
            "key = AKIAIOSFODNN7EXAMPLE",
            'secret = "${SECRET_FROM_ENV}"',
            "GITHUB_TOKEN={{ secrets.GITHUB_TOKEN }}",
            "token = REPLACE_WITH_YOUR_TOKEN_1234",
            "sk-1234567890abcdef1234567890abcdef1234",
        ]:
            self.none(text)

    def test_code_that_reads_secrets_from_somewhere_else(self):
        for text in [
            'password = os.environ["DB_PASSWORD"]',
            "const token = process.env.GITHUB_TOKEN;",
            "password = get_password_from_vault(user)",
            "token = settings.API_TOKEN",
            "password = password_input",
            "password: string;",
            "secret_name = my-long-secret-name-here",
            "max_tokens = 4096",
            "token_count: 1234567890123",
        ]:
            self.none(text)

    def test_things_found_scanning_the_python_stdlib(self):
        for text in [
            "    'secrets': 'secrets#module-secrets',",             # doc anchors keyed by module name
            "    'pwd': 'pwd#module-pwd',",
            "ctx.load_cert_chain(CERTFILE, password=KEY_PASSWORD)",  # a constant's name, not a value
            "z.extractall(tmpdir, pwd=DISTRUSTED_SPKI_CHOSEN_KNIGHT)",
            'INCORRECT_PASSWD = "Incorrect"',                        # an ordinary word
        ]:
            self.none(text)

    def test_references_to_secrets_are_not_secrets(self):
        for text in [
            'botToken: "env:TELEGRAM_PRIMARY_BOT_TOKEN",',
            "--target models.providers.openai.apiKey=op://Automation/OpenAI/credential",
            'XAI_API_KEY: "file:secrets/xai-api-key.txt"',
            "api_key: os.environ/ANTHROPIC_API_KEY",
            "--target models.providers.openai.headers.x-api-key=providers/openai/proxyKey",
            "{ passphrase: SecretInput } or the encryption settings",
            "Service account credentials: `serviceAccountFile` (path)",
            "const pageToken = data?.nextPageToken ?? data?.next_page_token;",
            'send({type: "init", token: "__sandboxInnerPortToken__"})',
            'profileId: "ghp_fedcba9876543210fedcba9876543210"',    # the docs' descending-digits sample
        ]:
            self.none(text)

    def test_minified_code_is_skipped_but_prefixed_keys_still_found(self):
        minified = "var a=1;" + "".join("x%d={token:`Zk2Rw9XmT4vB8n%dLc3HdYp6sJf1UeGa`};" % (i, i) for i in range(60))
        self.assertGreater(len(minified), 400)
        self.assertEqual(sg.find_secrets(minified, path="bundle.mjs"), [])
        self.assertTrue(sg.find_secrets(minified, path="notes.md"))             # same text elsewhere is checked
        self.assertEqual([f.kind for f in sg.find_secrets(minified + " " + fake.github(), path="bundle.mjs")],
                         ["github-token"])

    def test_ordinary_prose_and_words(self):
        for text in [
            "The password is required to log in.",
            "Reset your password from the settings page.",
            "sk-learn is a library; task-based planning works.",
            "see https://example.com/docs/token-auth for the token flow",
            "def make_token(user): return None",
            "A very long identifier AbstractSingletonProxyFactoryBeanImplementation is fine.",
            "Call 843-555-0142 or email team@company.test",
        ]:
            self.none(text)

    def test_public_keys_are_not_secrets(self):
        self.none("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKEq7Zk2Rw9XmT4vB8nLc3HdYp6sJf1UeGa5oVt0Ki user@host")
        self.none("-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAFAKE\n-----END PUBLIC KEY-----")

    def test_pem_placeholder(self):
        self.none("-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----")

    def test_existing_pointer_is_left_alone(self):
        self.none("password: [secret in Keychain: secret-guard/password-1]")
        self.none("[secret in Keychain: secret-guard/anthropic-key-2]")

    def test_inline_ignore_comment(self):
        self.none("key = %s  # secret-guard:ignore" % fake.github())
        self.none("# secret-guard:ignore-next-line\nkey = %s" % fake.github())
        self.assertEqual(len(sg.find_secrets("# unrelated\nkey = %s" % fake.github())), 1)

    def test_allowlist_value_and_path(self):
        import hashlib
        sha = hashlib.sha256(fake.github().encode()).hexdigest()[:12]
        allow = sg.Allowlist(sha_prefixes=[sha])
        self.assertEqual(sg.find_secrets("t = %s" % fake.github(), allow), [])
        allow = sg.Allowlist(value_regexes=[r"^FAKE|ghp_FAKE"])
        self.assertEqual(sg.find_secrets("t = %s" % fake.github(), allow), [])
        allow = sg.Allowlist(path_globs=["tests/fixtures/*", "*.example"])
        self.assertTrue(allow.path_ignored("tests/fixtures/a.txt"))
        self.assertTrue(allow.path_ignored("deploy/.env.example"))
        self.assertFalse(allow.path_ignored("src/app.py"))


class Encoding(unittest.TestCase):
    def test_round_trip(self):
        for v in ["plain-token_123", 'has "quotes" and \\ slash', "multi\nline", "  padded ",
                  "unicodé", "b64:looks-encoded", fake.pem()]:
            self.assertEqual(sg.decode_value(sg.encode_value(v)), v)

    def test_big_keys_are_compressed_to_fit_keychain(self):
        import random
        import string
        random.seed(3)
        body = "\n".join("".join(random.choice(string.ascii_letters + string.digits + "+/") for _ in range(64))
                         for _ in range(51))
        big = "-----BEGIN PRIVATE KEY-----\n" + body + "\n-----END PRIVATE KEY-----"     # ~3.3 KB like RSA 4096
        enc = sg.encode_value(big)
        self.assertTrue(enc.startswith("z64:"))
        self.assertLess(len(enc), sg.KEYCHAIN_MAX_CHARS)
        self.assertEqual(sg.decode_value(enc), big)
        self.assertEqual(sg.decode_value(sg.encode_value("z64:not-really")), "z64:not-really")

    def test_plain_values_stay_readable(self):
        self.assertEqual(sg.encode_value("abc DEF 123"), "abc DEF 123")
        self.assertTrue(sg.encode_value("a\nb").startswith("b64:"))


if __name__ == "__main__":
    unittest.main()
