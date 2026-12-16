import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.email_reports import (
    EmailConfigurationError,
    EmailRecipientError,
    EmailReportPayload,
    _gmail_credentials,
    send_gmail_report,
)
from app.main import app


def report_payload():
    return {
        "target": "https://scanner.example/private/path?token=not-for-email",
        "scan_mode": "standard",
        "scan_status": "completed",
        "finding_count": 1,
        "tested_endpoints": 3,
        "eligible_endpoints": 4,
        "report_html": "<!doctype html><html><body>sanitized report</body></html>",
    }


class EmailReportTests(unittest.TestCase):
    @patch("app.email_reports.load_dotenv")
    def test_missing_gmail_configuration_is_reported(self, _load_dotenv):
        with patch.dict(os.environ, {}, clear=True):
            with self.assertRaises(EmailConfigurationError):
                _gmail_credentials()

    @patch("app.email_reports.load_dotenv")
    @patch("app.email_reports.smtplib.SMTP")
    def test_sends_to_configured_account_with_tls_and_html_attachment(
        self, smtp_factory, _load_dotenv
    ):
        address = "student@gmail.com"
        smtp = smtp_factory.return_value.__enter__.return_value
        payload = EmailReportPayload.model_validate(report_payload())
        with patch.dict(
            os.environ,
            {
                "MICROSCAN_GMAIL_ADDRESS": address,
                "MICROSCAN_GMAIL_APP_PASSWORD": "abcd efgh ijkl mnop",
            },
            clear=True,
        ):
            send_gmail_report(payload)

        smtp_factory.assert_called_once_with(
            "smtp.gmail.com",
            587,
            timeout=20,
        )
        smtp.starttls.assert_called_once()
        smtp.login.assert_called_once_with(address, "abcdefghijklmnop")
        message = smtp.send_message.call_args.args[0]
        self.assertEqual(message["To"], address)
        self.assertEqual(message["From"], address)
        body = message.get_body(preferencelist=("plain",)).get_content()
        self.assertIn("https://scanner.example", body)
        self.assertIn("Phát hiện: 1", body)
        self.assertNotIn("Một số phát hiện", body)
        self.assertNotIn("1.", body)
        self.assertNotIn("/private/path", body)
        self.assertNotIn("not-for-email", body)
        attachment = next(message.iter_attachments())
        self.assertEqual(attachment.get_content_type(), "text/html")
        self.assertIn(
            "sanitized report",
            attachment.get_content(),
        )

    @patch("app.email_reports.load_dotenv")
    @patch("app.email_reports.smtplib.SMTP")
    def test_sends_to_multiple_requested_recipients(self, smtp_factory, _load_dotenv):
        sender = "student@gmail.com"
        recipients = ["one@example.com", "two@example.org"]
        smtp = smtp_factory.return_value.__enter__.return_value
        payload_data = report_payload()
        payload_data["recipients"] = recipients
        payload = EmailReportPayload.model_validate(payload_data)
        with patch.dict(
            os.environ,
            {
                "MICROSCAN_GMAIL_ADDRESS": sender,
                "MICROSCAN_GMAIL_APP_PASSWORD": "abcdefghijklmnop",
            },
            clear=True,
        ):
            send_gmail_report(payload)

        message = smtp.send_message.call_args.args[0]
        self.assertEqual(message["To"], ", ".join(recipients))
        self.assertEqual(
            smtp.send_message.call_args.kwargs["to_addrs"],
            recipients,
        )
        self.assertEqual(smtp.send_message.call_args.kwargs["from_addr"], sender)

    @patch("app.email_reports.load_dotenv")
    @patch("app.email_reports.smtplib.SMTP")
    def test_rejects_invalid_recipient_before_smtp_send(
        self, smtp_factory, _load_dotenv
    ):
        payload_data = report_payload()
        payload_data["recipients"] = ["not-an-email"]
        payload = EmailReportPayload.model_validate(payload_data)
        with patch.dict(
            os.environ,
            {
                "MICROSCAN_GMAIL_ADDRESS": "student@gmail.com",
                "MICROSCAN_GMAIL_APP_PASSWORD": "abcdefghijklmnop",
            },
            clear=True,
        ):
            with self.assertRaises(EmailRecipientError):
                send_gmail_report(payload)

        smtp_factory.assert_not_called()

    @patch("app.main.send_gmail_report")
    def test_email_route_accepts_local_requests(self, send_report):
        with TestClient(app, client=("127.0.0.1", 50000)) as client:
            response = client.post("/email/report", json=report_payload())

        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.json()["sent"])
        send_report.assert_called_once()

    @patch("app.main.send_gmail_report")
    def test_email_route_rejects_non_local_requests(self, send_report):
        with TestClient(app, client=("192.0.2.10", 50000)) as client:
            response = client.post("/email/report", json=report_payload())

        self.assertEqual(response.status_code, 403)
        send_report.assert_not_called()


if __name__ == "__main__":
    unittest.main()
