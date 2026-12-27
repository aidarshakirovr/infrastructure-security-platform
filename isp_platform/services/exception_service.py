"""Управление временными исключениями из политик ИБ (срок действия, отзыв, просрочка)."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.models import PolicyException, Server
from isp_platform.schemas import PolicyExceptionCreate, PolicyExceptionOut, PolicyExceptionUpdate


def ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def compute_effective_state(exc: PolicyException, now: datetime | None = None) -> str:
    now_utc = ensure_utc(now or datetime.now(timezone.utc))
    if exc.status == "revoked":
        return "revoked"
    if ensure_utc(exc.expires_at) <= now_utc:
        return "expired"
    return "active"


def serialize_exception(exc: PolicyException, server_map: dict[int, str], now: datetime | None = None) -> PolicyExceptionOut:
    state = compute_effective_state(exc, now)
    return PolicyExceptionOut(
        id=exc.id,
        server_id=exc.server_id,
        hostname=server_map.get(exc.server_id) if exc.server_id is not None else None,
        check_id=exc.check_id,
        reason=exc.reason,
        approved_by=exc.approved_by,
        ticket_ref=exc.ticket_ref,
        created_at=ensure_utc(exc.created_at),
        expires_at=ensure_utc(exc.expires_at),
        status=exc.status,
        effective_state=state,  # type: ignore[arg-type]
        revoked_at=ensure_utc(exc.revoked_at) if exc.revoked_at else None,
    )


def get_active_exception_lookup(db: Session, now: datetime | None = None) -> dict[tuple[int | None, str], int]:
    """Возвращает карту (server_id | None, check_id) -> exception_id только для действующих исключений."""
    now_utc = ensure_utc(now or datetime.now(timezone.utc))
    rows = db.scalars(select(PolicyException).where(PolicyException.status == "active")).all()
    lookup: dict[tuple[int | None, str], int] = {}
    for exc in rows:
        if ensure_utc(exc.expires_at) > now_utc:
            lookup[(exc.server_id, exc.check_id.upper())] = exc.id
    return lookup


def find_waiver(lookup: dict[tuple[int | None, str], int], server_id: int, check_id: str) -> int | None:
    key_cid = check_id.upper()
    if (server_id, key_cid) in lookup:
        return lookup[(server_id, key_cid)]
    return lookup.get((None, key_cid))


def list_exceptions(
    db: Session,
    state: str | None = None,
    server_id: int | None = None,
    check_id: str | None = None,
) -> list[PolicyExceptionOut]:
    now = datetime.now(timezone.utc)
    stmt = select(PolicyException).order_by(PolicyException.expires_at.asc(), PolicyException.id.desc())
    if server_id is not None:
        stmt = stmt.where((PolicyException.server_id == server_id) | (PolicyException.server_id.is_(None)))
    if check_id:
        stmt = stmt.where(PolicyException.check_id == check_id.upper())
    rows = db.scalars(stmt).all()
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    out = [serialize_exception(r, servers, now) for r in rows]
    if state:
        out = [x for x in out if x.effective_state == state]
    return out


def create_exception(db: Session, payload: PolicyExceptionCreate) -> PolicyExceptionOut:
    server_id = payload.server_id
    if server_id is None and payload.hostname:
        srv = db.scalar(select(Server).where(Server.hostname == payload.hostname))
        if not srv:
            raise ValueError(f"Сервер '{payload.hostname}' не найден")
        server_id = srv.id
    elif server_id is not None:
        srv = db.get(Server, server_id)
        if not srv:
            raise ValueError(f"Сервер id={server_id} не найден")

    exc = PolicyException(
        server_id=server_id,
        check_id=payload.check_id.strip().upper(),
        reason=payload.reason.strip(),
        approved_by=payload.approved_by.strip(),
        ticket_ref=payload.ticket_ref.strip() if payload.ticket_ref else None,
        expires_at=ensure_utc(payload.expires_at),
        status="active",
    )
    db.add(exc)
    db.commit()
    db.refresh(exc)
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)


def update_exception(db: Session, exception_id: int, payload: PolicyExceptionUpdate) -> PolicyExceptionOut | None:
    exc = db.get(PolicyException, exception_id)
    if not exc:
        return None
    if payload.reason is not None:
        exc.reason = payload.reason.strip()
    if payload.expires_at is not None:
        exc.expires_at = ensure_utc(payload.expires_at)
    if payload.status is not None:
        exc.status = payload.status
        exc.revoked_at = datetime.now(timezone.utc) if payload.status == "revoked" else None
    db.commit()
    db.refresh(exc)
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)


def revoke_exception(db: Session, exception_id: int) -> PolicyExceptionOut | None:
    exc = db.get(PolicyException, exception_id)
    if not exc:
        return None
    exc.status = "revoked"
    exc.revoked_at = datetime.now(timezone.utc)
    db.commit()
    db.refresh(exc)
    servers = {s.id: s.hostname for s in db.scalars(select(Server)).all()}
    return serialize_exception(exc, servers)
