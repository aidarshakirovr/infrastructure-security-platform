"""Сервис уведомлений и интеграций (Telegram, Email, Webhook, Jira, SIEM Syslog/JSON).

Принципы безопасности:
- Все каналы отключены по умолчанию и включаются только переменными окружения.
- Передаются только поля из строгого allowlist (без паролей, токенов, cookies и внутренних конфигов).
- Идемпотентность по (channel, event_key): повторная отправка того же события не создаёт дубль или вторую задачу Jira.
- Защита от SSRF для исходящих HTTP URL (блокируются метаданные облака и приватные адреса, кроме локальных тестов при INTEGRATIONS_ALLOW_LOCAL_URLS=true).
- Ошибки доставки фиксируются в таблице integration_deliveries и не ломают основной процесс.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import smtplib
import socket
import uuid
from datetime import datetime, timezone
from email.message import EmailMessage
from typing import Any
from urllib.parse import urlparse

import httpx
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from isp_platform.config import settings
from isp_platform.models import FindingCase, IntegrationDelivery

logger = logging.getLogger("isp_platform.integrations")

SIEM_SCHEMA_VERSION = "isp.siem.v1"

# Строгий allowlist полей, разрешённых для отправки во внешние каналы
ALLOWED_EVENT_FIELDS: frozenset[str] = frozenset({
    "schema_version",
    "event_id",
    "event_key",
    "event_type",
    "timestamp_utc",
    "severity",
    "hostname",
    "server_id",
    "environment",
    "check_id",
    "case_id",
    "actor_id",
    "summary",
    "finding_url",
    "score_before",
    "score_after",
    "expires_at",
    "due_at",
})

_BLOCKED_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "metadata.google.internal",
    "metadata.internal",
    "100.100.100.200",
})


def build_finding_url(case_id: int | None = None, server_id: int | None = None) -> str:
    base = settings.public_base_url.rstrip("/")
    if case_id is not None:
        return f"{base}/#finding-{case_id}"
    if server_id is not None:
        return f"{base}/#server-{server_id}"
    return f"{base}/"


def validate_outbound_url(url: str) -> str:
    """Базовая защита исходящих webhook/Jira/SIEM URL от SSRF."""
    parsed = urlparse(url.strip())
    if parsed.scheme not in {"http", "https"}:
        raise ValueError(f"Недопустимая схема URL: {parsed.scheme or '<empty>'}")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("В URL не указан хост")
    if host in _BLOCKED_METADATA_HOSTS:
        raise ValueError(f"Доступ к адресу метаданных запрещён: {host}")

    # Проверяем IP напрямую или через DNS
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = []
    try:
        ips.append(ipaddress.ip_address(host))
    except ValueError:
        if host in {"localhost", "localhost.localdomain"}:
            ips.append(ipaddress.ip_address("127.0.0.1"))
        else:
            try:
                infos = socket.getaddrinfo(host, parsed.port or (443 if parsed.scheme == "https" else 80))
                for info in infos:
                    sockaddr = info[4]
                    if sockaddr:
                        ips.append(ipaddress.ip_address(sockaddr[0]))
            except OSError:
                # Если DNS недоступен (например, тестовый/недостижимый хост), сам HTTP-клиент зафиксирует ошибку доставки
                return url.strip()

    for ip in ips:
        if str(ip) in _BLOCKED_METADATA_HOSTS or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            raise ValueError(f"Исходящий запрос к запрещённому IP ({ip}) заблокирован политикой SSRF")
        if not settings.integrations_allow_local_urls and (ip.is_private or ip.is_loopback or ip.is_reserved):
            raise ValueError(
                f"Исходящий запрос к приватному/локальному IP ({ip}) заблокирован политикой SSRF"
            )
    return url.strip()


def sanitize_outbound_payload(raw: dict[str, Any]) -> dict[str, Any]:
    """Оставляет только разрешённые поля (allowlist) и исключает любые секреты."""
    clean: dict[str, Any] = {}
    for key in ALLOWED_EVENT_FIELDS:
        if key in raw and raw[key] is not None:
            val = raw[key]
            if isinstance(val, (str, int, float, bool)):
                clean[key] = val
            else:
                clean[key] = str(val)
    clean.setdefault("schema_version", SIEM_SCHEMA_VERSION)
    clean.setdefault("event_id", uuid.uuid4().hex)
    clean.setdefault("timestamp_utc", datetime.now(timezone.utc).isoformat())
    return clean


def format_syslog_rfc5424(payload: dict[str, Any]) -> str:
    """Форматирует SIEM-событие в RFC 5424 Syslog (facility local0=16)."""
    sev_map = {"critical": 2, "high": 3, "medium": 4, "low": 6}
    sev_code = sev_map.get(str(payload.get("severity", "medium")).lower(), 5)
    pri = 16 * 8 + sev_code
    ts = str(payload.get("timestamp_utc") or datetime.now(timezone.utc).isoformat())
    host = str(payload.get("hostname") or "isp-platform").replace(" ", "_")
    msgid = str(payload.get("event_type") or "security_event").replace(" ", "_")
    msg_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    return f"<{pri}>1 {ts} {host} isp-platform - {msgid} - {msg_json}"


def _send_telegram(payload: dict[str, Any]) -> tuple[str, int | None, str | None, str]:
    base = validate_outbound_url(settings.telegram_api_base_url).rstrip("/")
    if not settings.telegram_bot_token or not settings.telegram_chat_id:
        return "failed", None, None, "Не заданы TELEGRAM_BOT_TOKEN или TELEGRAM_CHAT_ID"
    text = (
        f"[ISP {str(payload.get('severity', 'info')).upper()}] {payload.get('event_type')}\n"
        f"Сервер: {payload.get('hostname', '-')} ({payload.get('environment', '-')})\n"
        f"Проверка: {payload.get('check_id', '-')}\n"
        f"{payload.get('summary', '')}\n"
        f"Карточка: {payload.get('finding_url', '')}"
    )
    url = f"{base}/bot{settings.telegram_bot_token}/sendMessage"
    with httpx.Client(timeout=8.0) as client:
        resp = client.post(url, json={"chat_id": settings.telegram_chat_id, "text": text})
    if 200 <= resp.status_code < 300:
        return "delivered", resp.status_code, None, ""
    return "failed", resp.status_code, None, f"Telegram HTTP {resp.status_code}"


def _send_email(payload: dict[str, Any]) -> tuple[str, int | None, str | None, str]:
    if not settings.smtp_host or not settings.smtp_to:
        return "failed", None, None, "Не заданы SMTP_HOST или SMTP_TO"
    msg = EmailMessage()
    msg["From"] = settings.smtp_from
    msg["To"] = settings.smtp_to
    msg["Subject"] = f"[ISP {str(payload.get('severity', 'info')).upper()}] {payload.get('event_type')} — {payload.get('hostname', 'cluster')}"
    msg.set_content(
        f"Событие: {payload.get('event_type')}\n"
        f"Критичность: {payload.get('severity')}\n"
        f"Сервер: {payload.get('hostname', '-')} ({payload.get('environment', '-')})\n"
        f"Проверка: {payload.get('check_id', '-')}\n"
        f"Описание: {payload.get('summary', '')}\n"
        f"Карточка: {payload.get('finding_url', '')}\n"
        f"Время (UTC): {payload.get('timestamp_utc')}\n"
    )
    with smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=8.0) as server:
        if settings.smtp_use_tls:
            try:
                server.starttls()
            except smtplib.SMTPNotSupportedError:
                pass
        if settings.smtp_username and settings.smtp_password:
            server.login(settings.smtp_username, settings.smtp_password)
        server.send_message(msg)
    return "delivered", 250, None, ""


def _send_webhook(payload: dict[str, Any]) -> tuple[str, int | None, str | None, str]:
    if not settings.webhook_url:
        return "failed", None, None, "Не задан WEBHOOK_URL"
    url = validate_outbound_url(settings.webhook_url)
    body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    headers = {
        "Content-Type": "application/json",
        "X-ISP-Event-Type": str(payload.get("event_type", "")),
        "X-ISP-Event-Key": str(payload.get("event_key", "")),
        "X-ISP-Schema-Version": SIEM_SCHEMA_VERSION,
    }
    if settings.webhook_secret:
        sig = hmac.new(settings.webhook_secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
        headers["X-ISP-Signature-256"] = f"sha256={sig}"
    with httpx.Client(timeout=8.0) as client:
        resp = client.post(url, content=body, headers=headers)
    if 200 <= resp.status_code < 300:
        return "delivered", resp.status_code, None, ""
    return "failed", resp.status_code, None, f"Webhook HTTP {resp.status_code}"


def _send_jira(payload: dict[str, Any]) -> tuple[str, int | None, str | None, str]:
    if not settings.jira_base_url or not settings.jira_project_key:
        return "failed", None, None, "Не заданы JIRA_BASE_URL или JIRA_PROJECT_KEY"
    base = validate_outbound_url(settings.jira_base_url).rstrip("/")
    url = f"{base}/rest/api/3/issue"
    issue_body = {
        "fields": {
            "project": {"key": settings.jira_project_key},
            "issuetype": {"name": settings.jira_issue_type},
            "summary": f"[ISP {str(payload.get('severity', 'medium')).upper()}] {payload.get('hostname', '-')}: {payload.get('check_id', payload.get('event_type'))}",
            "description": (
                f"{payload.get('summary', '')}\n"
                f"Сервер: {payload.get('hostname', '-')} ({payload.get('environment', '-')})\n"
                f"Карточка нарушения: {payload.get('finding_url', '')}\n"
                f"Event Key: {payload.get('event_key', '')}"
            ),
            "labels": ["isp", str(payload.get("severity", "medium")), str(payload.get("event_type", "event"))],
        }
    }
    with httpx.Client(timeout=8.0) as client:
        if settings.jira_user_email and settings.jira_api_token:
            resp = client.post(url, json=issue_body, auth=(settings.jira_user_email, settings.jira_api_token))
        else:
            resp = client.post(url, json=issue_body)
    if 200 <= resp.status_code < 300:
        ext_key = None
        try:
            data = resp.json()
            if isinstance(data, dict) and data.get("key"):
                ext_key = str(data["key"])
        except Exception:
            pass
        return "delivered", resp.status_code, ext_key, ""
    return "failed", resp.status_code, None, f"Jira HTTP {resp.status_code}"


def _send_siem(payload: dict[str, Any]) -> tuple[str, int | None, str | None, str]:
    mode = settings.siem_mode.strip().lower()
    if mode == "json_http":
        if not settings.siem_endpoint:
            return "failed", None, None, "Не задан SIEM_ENDPOINT"
        url = validate_outbound_url(settings.siem_endpoint)
        with httpx.Client(timeout=8.0) as client:
            resp = client.post(url, json=payload, headers={"X-ISP-Schema-Version": SIEM_SCHEMA_VERSION})
        if 200 <= resp.status_code < 300:
            return "delivered", resp.status_code, None, ""
        return "failed", resp.status_code, None, f"SIEM HTTP {resp.status_code}"

    if mode in {"syslog_udp", "syslog_tcp"}:
        if not settings.siem_syslog_host:
            return "failed", None, None, "Не задан SIEM_SYSLOG_HOST"
        line = format_syslog_rfc5424(payload).encode("utf-8")
        if mode == "syslog_udp":
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                sock.settimeout(5.0)
                sock.sendto(line, (settings.siem_syslog_host, settings.siem_syslog_port))
        else:
            with socket.create_connection((settings.siem_syslog_host, settings.siem_syslog_port), timeout=5.0) as sock:
                sock.sendall(line + b"\n")
        return "delivered", 200, None, ""

    return "failed", None, None, f"Неизвестный SIEM_MODE: {mode}"


def get_enabled_channels() -> list[str]:
    channels: list[str] = []
    if settings.telegram_enabled:
        channels.append("telegram")
    if settings.email_enabled:
        channels.append("email")
    if settings.webhook_enabled:
        channels.append("webhook")
    if settings.jira_enabled:
        channels.append("jira")
    if settings.siem_enabled:
        channels.append("siem_syslog" if settings.siem_mode.startswith("syslog") else "siem_json")
    return channels


def dispatch_security_event(
    db: Session,
    *,
    event_key: str,
    event_type: str,
    severity: str,
    object_type: str,
    object_id: str,
    raw_payload: dict[str, Any],
    case_id: int | None = None,
) -> list[IntegrationDelivery]:
    """Отправляет событие во все включённые каналы с идемпотентностью по (channel, event_key)."""
    channels = get_enabled_channels()
    if not channels:
        return []

    payload = sanitize_outbound_payload({
        **raw_payload,
        "event_key": event_key,
        "event_type": event_type,
        "severity": severity,
        "case_id": case_id,
        "finding_url": raw_payload.get("finding_url") or build_finding_url(case_id=case_id, server_id=raw_payload.get("server_id")),
    })
    payload_str = json.dumps(payload, ensure_ascii=False)
    results: list[IntegrationDelivery] = []

    for channel in channels:
        existing = db.scalar(
            select(IntegrationDelivery).where(
                IntegrationDelivery.channel == channel,
                IntegrationDelivery.event_key == event_key,
            )
        )
        if existing is not None:
            # Идемпотентность: повторная отправка того же события не создаёт дубль / вторую задачу Jira
            results.append(existing)
            continue

        now = datetime.now(timezone.utc)
        try:
            if channel == "telegram":
                status_val, http_code, ext_ref, err = _send_telegram(payload)
            elif channel == "email":
                status_val, http_code, ext_ref, err = _send_email(payload)
            elif channel == "webhook":
                status_val, http_code, ext_ref, err = _send_webhook(payload)
            elif channel == "jira":
                status_val, http_code, ext_ref, err = _send_jira(payload)
            else:
                status_val, http_code, ext_ref, err = _send_siem(payload)
        except Exception as exc:
            status_val = "failed"
            http_code = None
            ext_ref = None
            err = f"{type(exc).__name__}: {exc}"
            logger.warning("Ошибка доставки уведомления в %s: %s", channel, err)

        row = IntegrationDelivery(
            event_key=event_key,
            event_type=event_type,
            channel=channel,
            severity=severity,
            object_type=object_type,
            object_id=str(object_id),
            external_ref=ext_ref,
            status=status_val,
            http_status=http_code,
            error_message=err[:1000],
            payload_json=payload_str,
            attempts=1,
            created_at=now,
            delivered_at=now if status_val == "delivered" else None,
        )
        db.add(row)

        # Привязываем созданную задачу Jira к карточке нарушения
        if channel == "jira" and status_val == "delivered" and ext_ref and case_id is not None:
            fc = db.get(FindingCase, case_id)
            if fc is not None and not fc.external_ticket_ref:
                fc.external_ticket_ref = ext_ref
                fc.external_ticket_url = f"{settings.jira_base_url.rstrip('/')}/browse/{ext_ref}"

        db.commit()
        db.refresh(row)
        results.append(row)

    return results


def get_integration_channel_statuses(db: Session) -> list[dict[str, Any]]:
    counts_rows = db.execute(
        select(IntegrationDelivery.channel, IntegrationDelivery.status, func.count(IntegrationDelivery.id))
        .group_by(IntegrationDelivery.channel, IntegrationDelivery.status)
    ).all()
    counts: dict[tuple[str, str], int] = {(ch, st): int(cnt) for ch, st, cnt in counts_rows}

    siem_ch = "siem_syslog" if settings.siem_mode.startswith("syslog") else "siem_json"
    defs = [
        (
            "telegram",
            settings.telegram_enabled,
            bool(settings.telegram_bot_token and settings.telegram_chat_id),
            f"chat:{settings.telegram_chat_id}" if settings.telegram_chat_id else "не настроен",
        ),
        (
            "email",
            settings.email_enabled,
            bool(settings.smtp_host and settings.smtp_to),
            f"{settings.smtp_host}:{settings.smtp_port} -> {settings.smtp_to}" if settings.smtp_host else "не настроен",
        ),
        (
            "webhook",
            settings.webhook_enabled,
            bool(settings.webhook_url),
            settings.webhook_url or "не настроен",
        ),
        (
            "jira",
            settings.jira_enabled,
            bool(settings.jira_base_url and settings.jira_project_key),
            f"{settings.jira_base_url} ({settings.jira_project_key})" if settings.jira_base_url else "не настроен",
        ),
        (
            siem_ch,
            settings.siem_enabled,
            bool(settings.siem_endpoint if siem_ch == "siem_json" else settings.siem_syslog_host),
            (settings.siem_endpoint if siem_ch == "siem_json" else f"{settings.siem_syslog_host}:{settings.siem_syslog_port}")
            or "не настроен",
        ),
    ]
    return [
        {
            "channel": ch,
            "enabled": en,
            "configured": cfg,
            "target_summary": summary,
            "delivered_count": counts.get((ch, "delivered"), 0),
            "failed_count": counts.get((ch, "failed"), 0),
        }
        for ch, en, cfg, summary in defs
    ]
