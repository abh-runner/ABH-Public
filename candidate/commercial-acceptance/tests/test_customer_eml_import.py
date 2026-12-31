import hashlib
import unittest
from datetime import datetime, timedelta, timezone

from customer_eml_import import (
    DEFAULT_MAX_BODY_CHARS,
    EmlImportError,
    IMPORT_STATE,
    PARSER_VERSION,
    parse_eml_bytes,
)


NOW = datetime(2026, 12, 22, 12, 0, tzinfo=timezone.utc)


class CustomerEmlImportTests(unittest.TestCase):
    def test_basic_message_is_explicitly_unverified(self):
        raw = (
            b"From: Client Example <client@example.com>\r\n"
            b"To: owner@example.com\r\n"
            b"Subject: Project question\r\n"
            b"Message-ID: <abc@example.com>\r\n"
            b"Date: Tue, 22 Dec 2026 12:00:00 +0000\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Hello, can you help with an audit?\r\n"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertEqual(record["import_state"], IMPORT_STATE)
        self.assertEqual(record["parser_version"], PARSER_VERSION)
        self.assertEqual(record["trust_status"], "UNVERIFIED_REQUIRES_OWNER_REVIEW")
        self.assertEqual(record["from"], [{"name": "Client Example", "address": "client@example.com"}])
        self.assertEqual(record["subject"], "Project question")
        self.assertIn("help with an audit", record["body_text"])
        self.assertEqual(record["source_file_sha256"], hashlib.sha256(raw).hexdigest())

    def test_import_time_is_normalized_to_utc(self):
        local = timezone(timedelta(hours=2))
        record = parse_eml_bytes(b"Subject: x\r\n\r\ny", imported_at=NOW.astimezone(local))
        self.assertEqual(record["imported_at"], NOW.isoformat())

    def test_multipart_keeps_plain_text_and_skips_html_and_attachments(self):
        raw = (
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=\"b\"\r\n\r\n"
            b"--b\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nPlain body\r\n"
            b"--b\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<script>unsafe</script>\r\n"
            b"--b\r\nContent-Type: text/plain\r\n"
            b"Content-Disposition: attachment; filename=\"secret.txt\"\r\n\r\n"
            b"attachment bytes\r\n--b--\r\n"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertIn("Plain body", record["body_text"])
        self.assertNotIn("unsafe", record["body_text"])
        self.assertNotIn("attachment bytes", record["body_text"])

    def test_attached_forwarded_message_body_is_not_extracted(self):
        raw = (
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="outer"\r\n\r\n'
            b"--outer\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Visible message body\r\n"
            b"--outer\r\nContent-Type: message/rfc822\r\n"
            b'Content-Disposition: attachment; filename="forwarded.eml"\r\n\r\n'
            b"From: forwarded@example.com\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"SECRET ATTACHED MESSAGE BODY\r\n"
            b"--outer--\r\n"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertIn("Visible message body", record["body_text"])
        self.assertNotIn("SECRET ATTACHED MESSAGE BODY", record["body_text"])
        self.assertNotIn("forwarded@example.com", record["body_text"])

    def test_body_is_bounded(self):
        raw = b"Content-Type: text/plain\r\n\r\n" + (b"x" * 100)
        record = parse_eml_bytes(raw, imported_at=NOW, max_body_chars=12)
        self.assertEqual(len(record["body_text"]), 12)

    def test_zero_body_limit_is_valid(self):
        record = parse_eml_bytes(b"Subject: x\r\n\r\nbody", imported_at=NOW, max_body_chars=0)
        self.assertEqual(record["body_text"], "")

    def test_oversized_file_is_rejected(self):
        with self.assertRaisesRegex(EmlImportError, "eml_file_too_large"):
            parse_eml_bytes(b"x" * 11, imported_at=NOW, max_file_bytes=10)

    def test_empty_or_non_bytes_input_is_rejected(self):
        for raw in (b"", "Subject: x"):
            with self.subTest(raw=raw):
                with self.assertRaises(EmlImportError):
                    parse_eml_bytes(raw, imported_at=NOW)

    def test_naive_import_time_is_rejected(self):
        with self.assertRaisesRegex(EmlImportError, "timezone_aware"):
            parse_eml_bytes(b"Subject: x", imported_at=datetime(2026, 12, 22))

    def test_invalid_size_limits_are_rejected(self):
        for kwargs in ({"max_file_bytes": 0}, {"max_file_bytes": True}, {"max_body_chars": -1}):
            with self.subTest(kwargs=kwargs):
                with self.assertRaises(EmlImportError):
                    parse_eml_bytes(b"x", imported_at=NOW, **kwargs)

    def test_limits_cannot_be_raised_above_hard_caps(self):
        with self.assertRaisesRegex(EmlImportError, "max_file_bytes_invalid"):
            parse_eml_bytes(b"x", imported_at=NOW, max_file_bytes=DEFAULT_MAX_BODY_CHARS * 1024)
        with self.assertRaisesRegex(EmlImportError, "max_body_chars_invalid"):
            parse_eml_bytes(b"x", imported_at=NOW, max_body_chars=DEFAULT_MAX_BODY_CHARS + 1)

    def test_authentication_results_are_extracted_but_never_trusted(self):
        raw = (
            b"Authentication-Results: mx.example; dkim=pass\r\n"
            b"From: spoofable@example.com\r\n\r\nbody"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertEqual(record["authentication_headers_unverified"], ["mx.example; dkim=pass"])
        self.assertEqual(record["trust_status"], "UNVERIFIED_REQUIRES_OWNER_REVIEW")

    def test_parser_never_emits_consent_or_send_authority(self):
        record = parse_eml_bytes(b"From: a@example.com\r\n\r\nhello", imported_at=NOW)
        for forbidden in ("recipient_approved", "contact_basis", "opt_out", "suppressed",
                          "owner_verified", "send_authorized", "consent_granted"):
            self.assertNotIn(forbidden, record)

    def test_multiple_addresses_are_extracted_without_inference(self):
        raw = (
            b"From: One <one@example.com>, Two <two@example.com>\r\n"
            b"To: Owner <owner@example.com>\r\n\r\nbody"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertEqual([x["address"] for x in record["from"]], ["one@example.com", "two@example.com"])
        self.assertEqual(record["to"][0]["address"], "owner@example.com")

    def test_message_id_and_reply_headers_are_observations_only(self):
        raw = (
            b"Message-ID: <fake@example.com>\r\n"
            b"In-Reply-To: <prior@example.com>\r\n"
            b"References: <prior@example.com>\r\n\r\nbody"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertEqual(record["message_id"], "<fake@example.com>")
        self.assertEqual(record["in_reply_to"], "<prior@example.com>")
        self.assertEqual(record["trust_status"], "UNVERIFIED_REQUIRES_OWNER_REVIEW")

    def test_unknown_charset_falls_back_without_trusting_content(self):
        raw = (
            b"Content-Type: text/plain; charset=x-not-a-real-codec\r\n\r\n"
            b"Fallback text\r\n"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertIn("Fallback text", record["body_text"])
        self.assertEqual(record["trust_status"], "UNVERIFIED_REQUIRES_OWNER_REVIEW")

    def test_missing_and_malformed_critical_headers_are_flagged(self):
        raw = (
            b"From: client@example.com\\r\\n"
            b"Message-ID: malformed-id\\r\\n"
            b"Date: not a valid date\\r\\n\\r\\nbody"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertIn("message_id_missing_or_malformed", record["review_warnings"])
        self.assertIn("date_missing_or_invalid", record["review_warnings"])
        self.assertEqual(record["trust_status"], "UNVERIFIED_REQUIRES_OWNER_REVIEW")

    def test_missing_from_and_duplicate_message_id_are_flagged(self):
        raw = (
            b"Message-ID: <one@example.com>\\r\\n"
            b"Message-ID: <two@example.com>\\r\\n"
            b"Date: Tue, 22 Dec 2026 12:00:00 +0000\\r\\n\\r\\nbody"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertIn("from_missing_or_ambiguous", record["review_warnings"])
        self.assertIn("duplicate_sensitive_headers", record["review_warnings"])
        self.assertIn("message-id", record["duplicate_review_headers"])

    def test_duplicate_sensitive_headers_are_flagged_for_owner_review(self):
        raw = (
            b"From: first@example.com\r\n"
            b"From: second@example.com\r\n"
            b"Subject: first subject\r\n"
            b"Subject: second subject\r\n\r\nbody"
        )
        record = parse_eml_bytes(raw, imported_at=NOW)
        self.assertEqual(record["duplicate_review_headers"], ["from", "subject"])
        self.assertEqual(record["trust_status"], "UNVERIFIED_REQUIRES_OWNER_REVIEW")

    def test_deeply_nested_multipart_body_is_walked_without_recursive_visitor(self):
        depth = 80
        chunks = [
            b'MIME-Version: 1.0\r\n',
            b'Content-Type: multipart/mixed; boundary="b0"\r\n\r\n',
        ]
        for index in range(depth):
            chunks.extend([
                f"--b{index}\r\n".encode(),
                f'Content-Type: multipart/mixed; boundary="b{index + 1}"\r\n\r\n'.encode(),
            ])
        chunks.extend([
            f"--b{depth}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n".encode(),
            b"Deep body marker\r\n",
        ])
        for index in reversed(range(depth + 1)):
            chunks.append(f"--b{index}--\r\n".encode())
        record = parse_eml_bytes(b"".join(chunks), imported_at=NOW)
        self.assertIn("Deep body marker", record["body_text"])

if __name__ == "__main__":
    unittest.main()
