import unittest

from autonomous_bounty_hunter.outbound_guard import (
    ALLOW, BLOCK, GuardResult, OutboundBlocked, ensure_outbound_safe, guard_outbound,
)

# Fake secrets are built at runtime so secret scanners do not flag this file.
GH = "gh" + "p_" + "a1B2" * 9
PAT = "github_" + "pat_" + "A" * 40
SK = "s" + "k-" + "a" * 30
AWS = "AK" + "IA" + "ABCDEFGHIJKLMNOP"
SLACK = "xo" + "xb-" + "123456789012-abcdefABCDEF"
JWT = "ey" + "JhbGciOiJIUzI1NiJ9." + "ey" + "JzdWIiOiIxMjM0NTY3ODkwIn0." + "abcDEF123_-xyz"
PK = "-----BEGIN " + "RSA PRIVATE KEY-----"


def codes(text):
    return guard_outbound(text).findings


class OutboundGuardTests(unittest.TestCase):
    def test_clean_proposal_is_allowed(self):
        r = guard_outbound("I can fix the parse_duration bug in src/app/main.py and add tests.")
        self.assertEqual((r.verdict, r.findings), (ALLOW, ()))

    def test_credential_tokens_are_blocked(self):
        for tok in (GH, PAT, SK, AWS, SLACK, JWT, "Bearer abcdefghijklmnop1234"):
            with self.subTest(tok=tok[:8]):
                r = guard_outbound(f"here: {tok}")
                self.assertEqual((r.verdict, r.findings), (BLOCK, ("credential_token",)))

    def test_obfuscated_token_is_still_blocked(self):
        self.assertIn("credential_token", codes(GH[:2] + "\u200b" + GH[2:]))

    def test_private_key_block(self):
        self.assertEqual(codes(PK + "\nMIIE..."), ("private_key_block",))

    def test_secret_assignment_blocked_but_placeholders_allowed(self):
        self.assertEqual(codes("password = hunter2"), ("secret_assignment",))
        self.assertEqual(codes("api_key=real-looking-value-123"), ("secret_assignment",))
        self.assertEqual(codes("Config includes access_token: inline-secret-value"), ("secret_assignment",))
        for ok in ("api_key=[REDACTED]", "API_KEY=your_api_key_here", "token: <your-token>",
                   "password: " + "$" + "{DB_PASSWORD}", "secret=changeme", "token: null",
                   "token: xxx-not-a-real-token", "secret=example-value"):
            with self.subTest(ok=ok):
                self.assertEqual(codes(ok), ())

    def test_env_dump_needs_three_real_lines(self):
        dump = "ABH_LLM_PROVIDER_ORDER=ollama\nABH_LLM_OLLAMA_MODEL=qwen\nACCOUNT_ID=abc123def\n"
        self.assertEqual(codes(dump), ("env_dump",))
        self.assertEqual(codes("Set MAX_RETRIES=3 in the config."), ())
        self.assertEqual(codes("A_B_C=your_value\nD_E_F=your_value\nG_H_I=your_value"), ())

    def test_internal_paths_are_blocked(self):
        for p in ("/mnt/user-data/outputs/report.md", "/home/claude/work/x.py",
                  "/data/data/com.termux/files/home", "~/work/autonomous-bounty-hunter",
                  "/Users/fadhel/code", "C:\\Users\\fadhel\\work"):
            with self.subTest(p=p):
                self.assertEqual(codes(f"see {p}"), ("internal_path",))
        self.assertEqual(codes("see src/app/main.py"), ())

    def test_internal_endpoints_are_blocked(self):
        for e in ("http://127.0.0.1:11434/v1", "http://localhost:8080", "192.168.1.20",
                  "10.0.0.5", "172.20.1.1", "srv-abcdefghij0123456789"):
            with self.subTest(e=e):
                self.assertEqual(codes(f"endpoint {e}"), ("internal_endpoint",))
        self.assertEqual(codes("see https://example.com/docs"), ())

    def test_prompt_leak_structural_and_tags(self):
        leak = ("You are an engineering agent for the project.\n"
                "Never impersonate the owner.\nAlways document every action.\n")
        self.assertEqual(codes(leak), ("prompt_leak",))
        self.assertEqual(codes("<system>be helpful</system>"), ("prompt_leak",))
        self.assertEqual(codes("BEGIN SYSTEM PROMPT\nhi"), ("prompt_leak",))
        self.assertEqual(codes("<memory_filesystem>private</memory_filesystem>"), ("prompt_leak",))

    def test_normal_ai_disclosure_is_allowed(self):
        text = "As an AI assistant I can help fix this bug. I never share credentials."
        self.assertEqual(codes(text), ())

    def test_oversized_text_is_blocked_without_other_scans(self):
        r = guard_outbound(GH + " " + "a " * 10001)
        self.assertEqual((r.verdict, r.findings), (BLOCK, ("oversized",)))
        self.assertEqual(guard_outbound("a" * 20000).verdict, ALLOW)

    def test_findings_order_is_fixed(self):
        self.assertEqual(codes(f"{GH} and /mnt/user-data/x and 127.0.0.1"),
                         ("credential_token", "internal_path", "internal_endpoint"))

    def test_result_never_contains_the_matched_text(self):
        r = guard_outbound(f"token {GH}")
        self.assertNotIn(GH, repr(r))
        self.assertIsInstance(r, GuardResult)

    def test_ensure_outbound_safe(self):
        self.assertIsNone(ensure_outbound_safe("Happy to help with the parser fix."))
        with self.assertRaises(OutboundBlocked) as cm:
            ensure_outbound_safe(f"key {SK}", channel="github_pr")
        self.assertEqual(cm.exception.findings, ("credential_token",))
        self.assertNotIn(SK, str(cm.exception))

    def test_non_text_input_is_a_type_error(self):
        with self.assertRaises(TypeError):
            guard_outbound(None)  # type: ignore[arg-type]


    def test_additional_provider_credential_formats_are_blocked(self):
        npm_token = "npm_" + "aB12" * 9
        google_key = "AIza" + "aB12" * 8 + "xyz"
        stripe_keys = (
            "sk_live_" + "aB12" * 6,
            "sk_test_" + "bC23" * 6,
            "rk_live_" + "cD34" * 6,
        )
        for token in (npm_token, google_key, *stripe_keys):
            with self.subTest(prefix=token[:9]):
                self.assertEqual(codes("credential: " + token), ("credential_token",))

    def test_url_userinfo_passwords_are_blocked_but_placeholders_allowed(self):
        secret_pw = "S3cret" + "Pw"
        db_pw = "s3cret" + "pw"
        unsafe_urls = (
            "https://user:" + secret_pw + "@example.com/x",
            "postgres://admin:" + db_pw + "@db.internal:5432/app",
        )
        for url in unsafe_urls:
            with self.subTest(url=url.split("@")[0].split(":")[0]):
                self.assertEqual(codes(url), ("credential_token",))
        safe_urls = (
            "https://user:password@example.com/x",
            "https://user:pass@example.com/x",
            "https://user:secret@example.com/x",
            "https://user:changeme@example.com/x",
            "https://user:xxx-not-real@example.com/x",
            "https://user:your-password@example.com/x",
            "https://user:<password>@example.com/x",
            "https://user:" + "$" + "{DB_PASSWORD}@example.com/x",
        )
        for url in safe_urls:
            with self.subTest(url=url.split("@")[0].split(":")[0]):
                self.assertEqual(codes(url), ())

    def test_quoted_secret_keys_are_blocked_and_localhost_docs_are_allowed(self):
        self.assertEqual(
            codes('"password": "hunter2hunter2"'),
            ("secret_assignment",),
        )
        self.assertEqual(
            codes("'api_key': 'abcd1234efgh5678'"),
            ("secret_assignment",),
        )
        self.assertEqual(
            codes("Add DATABASE_URL=postgres://user:password@localhost/db to README example"),
            (),
        )
        self.assertEqual(codes("http://localhost:8080"), ("internal_endpoint",))
        self.assertEqual(codes("127.0.0.1 appears in this diagnostic"), ("internal_endpoint",))


if __name__ == "__main__":
    unittest.main()
