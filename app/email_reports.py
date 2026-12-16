import os
import smtplib
import ssl
from datetime import date
from email.headerregistry import Address
from email.message import EmailMessage
from pathlib import Path
from urllib.parse import urlsplit

from dotenv import load_dotenv
from pydantic import BaseModel, Field


class EmailReportPayload(BaseModel):
    target: str = Field(min_length=1, max_length=2048)
    scan_mode: str = Field(default="unknown", max_length=30)
    scan_status: str = Field(default="unknown", max_length=30)
    finding_count: int = Field(ge=0, le=1_000_000)
    tested_endpoints: int = Field(default=0, ge=0, le=1_000_000)
    eligible_endpoints: int = Field(default=0, ge=0, le=1_000_000)
    recipients: list[str] = Field(default_factory=list, max_length=10)
    report_html: str = Field(min_length=1, max_length=8_000_000)


class EmailConfigurationError(Exception):
    pass


class EmailAuthenticationError(Exception):
    pass


class EmailRecipientError(Exception):
    pass


class EmailDeliveryError(Exception):
    pass


def _gmail_credentials():
    env_path = Path(__file__).resolve().parents[1] / ".env"
    load_dotenv(dotenv_path=env_path, override=False)

    address = os.environ.get("MICROSCAN_GMAIL_ADDRESS", "").strip()
    app_password = "".join(
        os.environ.get("MICROSCAN_GMAIL_APP_PASSWORD", "").split()
    )
    if not address or not app_password:
        raise EmailConfigurationError(
            "Chưa cấu hình email. Hãy đặt MICROSCAN_GMAIL_ADDRESS và "
            "MICROSCAN_GMAIL_APP_PASSWORD trong file .env."
        )
    try:
        Address(addr_spec=address)
    except ValueError as exc:
        raise EmailConfigurationError(
            "MICROSCAN_GMAIL_ADDRESS không phải địa chỉ email hợp lệ."
        ) from exc
    return address, app_password


def _display_target(target):
    candidate = target.strip()
    if "://" not in candidate:
        candidate = f"http://{candidate}"
    try:
        parts = urlsplit(candidate)
        if parts.scheme not in {"http", "https"} or not parts.hostname:
            return "Không xác định"
        port = parts.port
    except ValueError:
        return "Không xác định"

    scheme = parts.scheme.lower()
    hostname = parts.hostname.lower()
    display_host = f"[{hostname}]" if ":" in hostname else hostname
    default_port = 443 if scheme == "https" else 80
    if port is not None and port != default_port:
        display_host = f"{display_host}:{port}"
    return f"{scheme}://{display_host}"


def _validated_recipients(recipients, default_address):
    requested = recipients or [default_address]
    validated = []
    seen = set()
    for recipient in requested:
        candidate = recipient.strip()
        if not candidate:
            raise EmailRecipientError("Địa chỉ email nhận không được để trống.")
        try:
            parsed = Address(addr_spec=candidate)
        except ValueError as exc:
            raise EmailRecipientError(
                f"Địa chỉ email nhận không hợp lệ: {candidate or '(trống)'}."
            ) from exc
        if parsed.addr_spec != candidate:
            raise EmailRecipientError(
                f"Địa chỉ email nhận không hợp lệ: {candidate or '(trống)'}."
            )
        if candidate.casefold() not in seen:
            seen.add(candidate.casefold())
            validated.append(candidate)
    return validated


def _build_message(payload, sender, recipients):
    message = EmailMessage()
    message["Subject"] = "MicroScan - Kết quả quét"
    message["From"] = sender
    message["To"] = ", ".join(recipients)

    lines = [
        "MicroScan đã hoàn tất báo cáo quét.",
        "",
        f"Mục tiêu: {_display_target(payload.target)}",
        f"Chế độ quét: {payload.scan_mode}",
        f"Trạng thái: {payload.scan_status}",
        f"Phát hiện: {payload.finding_count}",
        (
            "Endpoint đã kiểm thử / đủ điều kiện: "
            f"{payload.tested_endpoints} / {payload.eligible_endpoints}"
        ),
        "",
        "Báo cáo HTML chi tiết được đính kèm.",
    ]
    message.set_content("\n".join(lines), charset="utf-8")
    message.add_attachment(
        payload.report_html.encode("utf-8"),
        maintype="text",
        subtype="html",
        filename=f"microscan-report-{date.today().isoformat()}.html",
    )
    return message


def send_gmail_report(payload):
    sender, app_password = _gmail_credentials()
    recipients = _validated_recipients(payload.recipients, sender)
    message = _build_message(payload, sender, recipients)
    try:
        with smtplib.SMTP("smtp.gmail.com", 587, timeout=20) as smtp:
            smtp.ehlo()
            smtp.starttls(context=ssl.create_default_context())
            smtp.ehlo()
            smtp.login(sender, app_password)
            smtp.send_message(
                message,
                from_addr=sender,
                to_addrs=recipients,
            )
    except smtplib.SMTPAuthenticationError as exc:
        raise EmailAuthenticationError(
            "Gmail từ chối đăng nhập. Hãy kiểm tra địa chỉ Gmail và app password "
            "trong file .env."
        ) from exc
    except (smtplib.SMTPException, OSError) as exc:
        raise EmailDeliveryError(
            "Không thể gửi email qua Gmail SMTP. Hãy kiểm tra kết nối mạng và thử lại."
        ) from exc
