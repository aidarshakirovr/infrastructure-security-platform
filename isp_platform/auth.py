"""Аутентификация, RBAC, Keycloak OIDC, сессии и сервисные учётные записи."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import threading
import time
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any
from urllib.parse import urlencode

import httpx
import jwt
from fastapi import Depends, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.config import settings
from isp_platform.database import get_db
from isp_platform.models import ServiceAccount, User, UserServerAssignment, UserSession
from isp_platform.services.audit_log_service import record_audit_event

TOKEN_HEADER = "X-API-Token"  # noqa: S105
_PRODUCTION_ENVS = {"production", "prod"}

# Роли RBAC
ROLE_ADMINISTRATOR = "administrator"
ROLE_SECURITY_ANALYST = "security_analyst"
ROLE_SECURITY_AUDITOR = "security_auditor"
ROLE_READ_ONLY = "read_only"
ROLE_INFRASTRUCTURE_OWNER = "infrastructure_owner"
ROLE_SERVICE_ACCOUNT = "service_account"

ALL_USER_ROLES = (
    ROLE_ADMINISTRATOR,
    ROLE_SECURITY_ANALYST,
    ROLE_SECURITY_AUDITOR,
    ROLE_READ_ONLY,
    ROLE_INFRASTRUCTURE_OWNER,
)

ROLE_LABELS = {
    ROLE_ADMINISTRATOR: "Administrator",
    ROLE_SECURITY_ANALYST: "Security Analyst",
    ROLE_SECURITY_AUDITOR: "Security Auditor",
    ROLE_READ_ONLY: "Read Only",
    ROLE_INFRASTRUCTURE_OWNER: "Infrastructure Owner",
    ROLE_SERVICE_ACCOUNT: "Service Account",
}

ALL_PERMISSIONS = frozenset({
    "servers:read",
    "scans:ingest",
    "scans:run",
    "findings:read",
    "findings:triage",
    "findings:resolve",
    "drift:read",
    "exceptions:read",
    "exceptions:request",
    "exceptions:approve",
    "exceptions:manage",
    "exports:read",
    "audit_log:read",
    "admin:users",
    "admin:service_accounts",
    "admin:policies",
    "schedules:read",
    "schedules:manage",
    "integrations:read",
    "integrations:manage",
    "metrics:read",
})

ROLE_PERMISSIONS: dict[str, frozenset[str]] = {
    ROLE_ADMINISTRATOR: ALL_PERMISSIONS,
    ROLE_SECURITY_ANALYST: frozenset({
        "servers:read",
        "scans:ingest",
        "scans:run",
        "findings:read",
        "findings:triage",
        "findings:resolve",
        "drift:read",
        "exceptions:read",
        "exceptions:request",
        "exceptions:approve",
        "exceptions:manage",
        "exports:read",
        "audit_log:read",
        "schedules:read",
        "schedules:manage",
        "integrations:read",
        "metrics:read",
    }),
    ROLE_SECURITY_AUDITOR: frozenset({
        "servers:read",
        "findings:read",
        "drift:read",
        "exceptions:read",
        "exports:read",
        "audit_log:read",
        "schedules:read",
        "integrations:read",
        "metrics:read",
    }),
    ROLE_READ_ONLY: frozenset({
        "servers:read",
        "findings:read",
        "drift:read",
        "exceptions:read",
        "schedules:read",
    }),
    ROLE_INFRASTRUCTURE_OWNER: frozenset({
        "servers:read",
        "findings:read",
        "findings:triage",
        "drift:read",
        "exceptions:read",
        "exceptions:request",
        "exports:read",
        "schedules:read",
    }),
}

_OIDC_ROLE_PRIORITY = (
    ROLE_ADMINISTRATOR,
    ROLE_SECURITY_ANALYST,
    ROLE_SECURITY_AUDITOR,
    ROLE_INFRASTRUCTURE_OWNER,
    ROLE_READ_ONLY,
)

_OIDC_STATE_LOCK = threading.Lock()
_OIDC_STATES: dict[str, tuple[str, float]] = {}
_JWKS_CACHE: dict[str, tuple[dict[str, Any], float]] = {}
_JWKS_LOCK = threading.Lock()


@dataclass(frozen=True)
class Principal:
    actor_id: str
    username: str
    display_name: str
    role: str
    auth_method: str
    user_id: int | None
    session_id: str | None
    service_account_id: int | None
    permissions: frozenset[str]
    scoped_server_ids: frozenset[int] | None

    @property
    def authenticated(self) -> bool:
        return self.auth_method not in {"anonymous_read", "local_demo"}

    @property
    def is_server_scoped(self) -> bool:
        return self.scoped_server_ids is not None

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions

    def can_access_server(self, server_id: int) -> bool:
        if self.scoped_server_ids is None:
            return True
        return server_id in self.scoped_server_ids


def is_production() -> bool:
    return settings.app_env.strip().lower() in _PRODUCTION_ENVS


ALLOWED_OIDC_ALGS: tuple[str, ...] = (
    "RS256",
    "RS384",
    "RS512",
    "ES256",
    "ES384",
    "ES512",
    "PS256",
    "PS384",
    "PS512",
)
CSRF_HEADER = "X-CSRF-Token"
_CSRF_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})


def is_auth_enforced_for_reads() -> bool:
    return bool(settings.oidc_enabled or settings.auth_required or is_production())


def cookie_is_secure(request: Request) -> bool:
    forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
    return bool(
        settings.session_cookie_secure
        or is_production()
        or request.url.scheme == "https"
        or forwarded_proto == "https"
    )


def verify_csrf(request: Request, db: Session, principal: Principal) -> None:
    """Защита от CSRF для операций записи при cookie-аутентификации (double-submit + проверка Origin)."""
    if principal.auth_method != "session" or request.method.upper() not in _CSRF_METHODS:
        return

    cookie_token = request.cookies.get(settings.csrf_cookie_name, "").strip()
    header_token = request.headers.get(CSRF_HEADER, "").strip()
    if not cookie_token or not header_token or not hmac.compare_digest(cookie_token, header_token):
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role,
            action="auth.csrf_denied",
            object_type="api",
            object_id=request.url.path,
            result="denied",
            request=request,
            details={"reason": "csrf_token_mismatch", "method": request.method},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Отсутствует или недействительный CSRF-токен (заголовок X-CSRF-Token)",
        )

    origin = request.headers.get("origin", "").strip()
    if origin:
        forwarded_proto = request.headers.get("x-forwarded-proto", "").split(",")[0].strip().lower()
        req_scheme = forwarded_proto or request.url.scheme
        self_origin = f"{req_scheme}://{request.url.netloc}".rstrip("/")
        allowed = {self_origin, *(o.rstrip("/") for o in settings.cors_origins_list)}
        if origin.rstrip("/") not in allowed:
            record_audit_event(
                db,
                actor_id=principal.actor_id,
                actor_role=principal.role,
                action="auth.csrf_denied",
                object_type="api",
                object_id=request.url.path,
                result="denied",
                request=request,
                details={"reason": "origin_mismatch", "origin": origin},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Недопустимый заголовок Origin для операции записи",
            )


def hash_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt.encode("utf-8"), 200_000)
    return "pbkdf2_sha256$200000$" + salt + "$" + dk.hex()


def verify_password(password: str, stored_hash: str | None) -> bool:
    if not stored_hash or not stored_hash.startswith("pbkdf2_sha256$"):
        return False
    try:
        _, iters_s, salt, digest_hex = stored_hash.split("$", 3)
        dk = hashlib.pbkdf2_hmac(
            "sha256", password.encode("utf-8"), salt.encode("utf-8"), int(iters_s)
        )
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False


def generate_service_token() -> tuple[str, str, str]:
    raw = f"isp_sa_{secrets.token_urlsafe(32)}"
    return raw, raw[:16], hash_token(raw)


def _extract_token(request: Request) -> tuple[str, str]:
    token = request.headers.get(TOKEN_HEADER, "").strip()
    if token:
        return token, "x-api-token"
    authorization = request.headers.get("Authorization", "")
    scheme, _, value = authorization.partition(" ")
    if scheme.lower() == "bearer" and value.strip():
        return value.strip(), "bearer"
    return "", ""


def _configured_bootstrap_token() -> str:
    configured = (settings.isp_api_token or "").strip()
    if configured.startswith("CHANGE_ME"):
        return ""
    return configured


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _user_scoped_server_ids(db: Session, user: User) -> frozenset[int] | None:
    assigned = list(
        db.scalars(select(UserServerAssignment.server_id).where(UserServerAssignment.user_id == user.id)).all()
    )
    if user.role == ROLE_INFRASTRUCTURE_OWNER:
        return frozenset(assigned)
    if user.role == ROLE_READ_ONLY and assigned:
        return frozenset(assigned)
    return None


def _principal_from_user(
    db: Session,
    user: User,
    *,
    auth_method: str,
    session_id: str | None = None,
) -> Principal:
    perms = ROLE_PERMISSIONS.get(user.role, frozenset())
    scoped = _user_scoped_server_ids(db, user)
    return Principal(
        actor_id=f"user:{user.id}:{user.username}",
        username=user.username,
        display_name=user.display_name or user.username,
        role=user.role,
        auth_method=auth_method,
        user_id=user.id,
        session_id=session_id,
        service_account_id=None,
        permissions=perms,
        scoped_server_ids=scoped,
    )


def create_user_session(
    db: Session,
    user: User,
    *,
    auth_method: str = "local",
    id_token_hint: str | None = None,
    ttl_minutes: int | None = None,
) -> tuple[UserSession, str]:
    raw_token = secrets.token_urlsafe(32)
    ttl = ttl_minutes if ttl_minutes is not None else settings.session_ttl_minutes
    now = datetime.now(timezone.utc)
    sess = UserSession(
        id=uuid.uuid4().hex,
        user_id=user.id,
        token_hash=hash_token(raw_token),
        auth_method=auth_method,
        token_version=user.token_version,
        id_token_hint=id_token_hint,
        created_at=now,
        expires_at=now + timedelta(minutes=max(1, ttl)),
    )
    db.add(sess)
    db.commit()
    db.refresh(sess)
    return sess, raw_token


def revoke_session(db: Session, session_id: str) -> bool:
    sess = db.get(UserSession, session_id)
    if not sess or sess.revoked_at is not None:
        return False
    sess.revoked_at = datetime.now(timezone.utc)
    db.commit()
    return True


def revoke_user_sessions(db: Session, user: User) -> int:
    now = datetime.now(timezone.utc)
    user.token_version += 1
    active = db.scalars(
        select(UserSession).where(UserSession.user_id == user.id, UserSession.revoked_at.is_(None))
    ).all()
    for sess in active:
        sess.revoked_at = now
    db.commit()
    return len(active)


# --- Keycloak OIDC ---

def normalize_role_name(raw: str) -> str | None:
    key = raw.strip().lower().replace("-", "_").replace(" ", "_")
    if key in ROLE_PERMISSIONS:
        return key
    aliases = {
        "admin": ROLE_ADMINISTRATOR,
        "analyst": ROLE_SECURITY_ANALYST,
        "auditor": ROLE_SECURITY_AUDITOR,
        "readonly": ROLE_READ_ONLY,
        "viewer": ROLE_READ_ONLY,
        "owner": ROLE_INFRASTRUCTURE_OWNER,
        "infra_owner": ROLE_INFRASTRUCTURE_OWNER,
    }
    return aliases.get(key)


def map_oidc_claims_to_role(claims: dict[str, Any]) -> str:
    raw_roles: list[str] = []
    realm_access = claims.get("realm_access")
    if isinstance(realm_access, dict) and isinstance(realm_access.get("roles"), list):
        raw_roles.extend(str(r) for r in realm_access["roles"])
    resource_access = claims.get("resource_access")
    if isinstance(resource_access, dict):
        client_access = resource_access.get(settings.oidc_client_id)
        if isinstance(client_access, dict) and isinstance(client_access.get("roles"), list):
            raw_roles.extend(str(r) for r in client_access["roles"])
    if isinstance(claims.get("roles"), list):
        raw_roles.extend(str(r) for r in claims["roles"])

    matched = {norm for r in raw_roles if (norm := normalize_role_name(r)) is not None}
    for candidate in _OIDC_ROLE_PRIORITY:
        if candidate in matched:
            return candidate
    return ROLE_READ_ONLY


def _fetch_oidc_discovery() -> dict[str, Any]:
    issuer = settings.effective_oidc_internal_issuer
    if not issuer:
        raise HTTPException(status_code=503, detail="OIDC_ISSUER_URL не настроен")
    url = f"{issuer}/.well-known/openid-configuration"
    with httpx.Client(timeout=10.0) as client:
        resp = client.get(url)
        resp.raise_for_status()
        return resp.json()


def _fetch_jwks(jwks_uri: str) -> dict[str, Any]:
    now = time.monotonic()
    with _JWKS_LOCK:
        cached = _JWKS_CACHE.get(jwks_uri)
        if cached and now - cached[1] < 300:
            return cached[0]
    with httpx.Client(timeout=10.0) as client:
        resp = client.get(jwks_uri)
        resp.raise_for_status()
        data = resp.json()
    with _JWKS_LOCK:
        _JWKS_CACHE[jwks_uri] = (data, now)
    return data


def verify_oidc_jwt(token: str, *, expected_nonce: str | None = None, verify_aud: bool = True) -> dict[str, Any]:
    allowed_issuers = [s.rstrip("/") for s in (settings.oidc_issuer_url, settings.oidc_internal_issuer_url) if s.strip()]
    if not allowed_issuers:
        raise ValueError("OIDC_ISSUER_URL не настроен")
    if verify_aud and not settings.oidc_client_id.strip():
        raise ValueError("OIDC_CLIENT_ID не настроен")

    header = jwt.get_unverified_header(token)
    alg = str(header.get("alg") or "")
    if alg not in ALLOWED_OIDC_ALGS:
        raise ValueError(f"Недопустимый алгоритм подписи JWT: {alg or '<empty>'}")
    kid = header.get("kid")

    discovery = _fetch_oidc_discovery()
    jwks_uri = discovery.get("jwks_uri")
    if not jwks_uri:
        raise ValueError("В OIDC discovery отсутствует jwks_uri")
    jwks = _fetch_jwks(jwks_uri)
    key_dict = next((k for k in jwks.get("keys", []) if not kid or k.get("kid") == kid), None)
    if not key_dict:
        with _JWKS_LOCK:
            _JWKS_CACHE.pop(jwks_uri, None)
        jwks = _fetch_jwks(jwks_uri)
        key_dict = next((k for k in jwks.get("keys", []) if not kid or k.get("kid") == kid), None)
    if not key_dict:
        raise ValueError("Ключ подписи OIDC не найден в JWKS")
    if key_dict.get("alg") and key_dict.get("alg") != alg:
        raise ValueError("Несовпадение алгоритма заголовка JWT и ключа JWKS")

    public_key = jwt.PyJWK.from_dict(key_dict).key
    claims: dict[str, Any] = jwt.decode(
        token,
        public_key,
        algorithms=list(ALLOWED_OIDC_ALGS),
        audience=settings.oidc_client_id if verify_aud else None,
        options={
            "require": ["exp", "iss", "sub"],
            "verify_signature": True,
            "verify_exp": True,
            "verify_aud": verify_aud,
            "verify_iss": False,
        },
    )
    iss = str(claims.get("iss", "")).rstrip("/")
    if iss not in allowed_issuers:
        raise ValueError("Недопустимый issuer (iss) в OIDC-токене")
    if expected_nonce is not None and claims.get("nonce") != expected_nonce:
        raise ValueError("Несовпадение nonce в OIDC-токене")
    return claims


def build_oidc_login_url() -> tuple[str, str]:
    if not settings.oidc_enabled or not settings.oidc_issuer_url:
        raise HTTPException(status_code=503, detail="Вход через Keycloak OIDC не включён")
    state = secrets.token_urlsafe(24)
    nonce = secrets.token_urlsafe(24)
    now = time.monotonic()
    with _OIDC_STATE_LOCK:
        expired = [k for k, (_, ts) in _OIDC_STATES.items() if now - ts > 600]
        for k in expired:
            _OIDC_STATES.pop(k, None)
        _OIDC_STATES[state] = (nonce, now)

    auth_endpoint = f"{settings.oidc_issuer_url.rstrip('/')}/protocol/openid-connect/auth"
    params = {
        "client_id": settings.oidc_client_id,
        "redirect_uri": settings.oidc_redirect_uri,
        "response_type": "code",
        "scope": settings.oidc_scopes,
        "state": state,
        "nonce": nonce,
    }
    return f"{auth_endpoint}?{urlencode(params)}", state


def pop_oidc_state(state: str) -> str | None:
    now = time.monotonic()
    with _OIDC_STATE_LOCK:
        entry = _OIDC_STATES.pop(state, None)
    if not entry:
        return None
    nonce, ts = entry
    if now - ts > 600:
        return None
    return nonce


def exchange_oidc_code(code: str) -> dict[str, Any]:
    token_endpoint = f"{settings.effective_oidc_internal_issuer}/protocol/openid-connect/token"
    payload = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": settings.oidc_redirect_uri,
        "client_id": settings.oidc_client_id,
    }
    if settings.oidc_client_secret and not settings.oidc_client_secret.startswith("CHANGE_ME"):
        payload["client_secret"] = settings.oidc_client_secret
    with httpx.Client(timeout=10.0) as client:
        resp = client.post(token_endpoint, data=payload)
        resp.raise_for_status()
        return resp.json()


def upsert_oidc_user(db: Session, claims: dict[str, Any]) -> User:
    sub = str(claims.get("sub") or "").strip()
    username = str(claims.get("preferred_username") or claims.get("email") or sub).strip()
    email = str(claims.get("email") or "").strip()
    display_name = str(claims.get("name") or username).strip()
    role = map_oidc_claims_to_role(claims)

    user = None
    if sub:
        user = db.scalar(select(User).where(User.external_sub == sub))
    if user is None and username:
        user = db.scalar(select(User).where(User.username == username))

    if user is None:
        user = User(
            username=username,
            email=email,
            display_name=display_name,
            external_sub=sub or None,
            role=role,
            is_active=True,
        )
        db.add(user)
    else:
        if sub and not user.external_sub:
            user.external_sub = sub
        if email:
            user.email = email
        if display_name:
            user.display_name = display_name
        user.role = role
    db.commit()
    db.refresh(user)
    return user


# --- Разрешение текущего субъекта ---

def _try_session_auth(request: Request, db: Session) -> Principal | None:
    raw_cookie = request.cookies.get(settings.session_cookie_name, "").strip()
    if not raw_cookie:
        return None
    sess = db.scalar(select(UserSession).where(UserSession.token_hash == hash_token(raw_cookie)))
    if not sess:
        return None
    now = datetime.now(timezone.utc)
    if sess.revoked_at is not None or _ensure_utc(sess.expires_at) <= now:
        return None
    user = db.get(User, sess.user_id)
    if not user or not user.is_active or user.token_version != sess.token_version:
        return None
    return _principal_from_user(db, user, auth_method="session", session_id=sess.id)


def _try_service_account_auth(raw_token: str, db: Session) -> Principal | None:
    if not raw_token.startswith("isp_sa_"):
        return None
    sa = db.scalar(select(ServiceAccount).where(ServiceAccount.token_hash == hash_token(raw_token)))
    if not sa or not sa.is_active or sa.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Недействительный или отозванный токен сервисной учётной записи",
            headers={"WWW-Authenticate": "Bearer"},
        )
    now = datetime.now(timezone.utc)
    if sa.expires_at is not None and _ensure_utc(sa.expires_at) <= now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Срок действия токена сервисной учётной записи истёк",
            headers={"WWW-Authenticate": "Bearer"},
        )
    sa.last_used_at = now
    db.commit()
    scopes = frozenset(json.loads(sa.scopes_json or "[]"))
    allowed_ids = json.loads(sa.allowed_server_ids_json or "[]")
    scoped = frozenset(int(i) for i in allowed_ids) if allowed_ids else None
    return Principal(
        actor_id=f"sa:{sa.id}:{sa.name}",
        username=sa.name,
        display_name=f"Service Account: {sa.name}",
        role=ROLE_SERVICE_ACCOUNT,
        auth_method="service_account",
        user_id=None,
        session_id=None,
        service_account_id=sa.id,
        permissions=scopes,
        scoped_server_ids=scoped,
    )


def _configured_metrics_token() -> str:
    configured = (settings.isp_metrics_token or "").strip()
    if configured.startswith("CHANGE_ME"):
        return ""
    return configured


def _try_metrics_token_auth(raw_token: str) -> Principal | None:
    """Выделенный токен Prometheus: только право metrics:read, без остальных прав."""
    configured = _configured_metrics_token()
    if not configured or not hmac.compare_digest(raw_token.encode("utf-8"), configured.encode("utf-8")):
        return None
    bootstrap = _configured_bootstrap_token()
    if bootstrap and hmac.compare_digest(configured.encode("utf-8"), bootstrap.encode("utf-8")):
        # Совпадение с bootstrap-токеном сделало бы токен мониторинга полноправным: такой токен не принимается.
        return None
    return Principal(
        actor_id="metrics-token",
        username="metrics-token",
        display_name="Metrics Scrape Token",
        role=ROLE_SERVICE_ACCOUNT,
        auth_method="metrics_token",
        user_id=None,
        session_id=None,
        service_account_id=None,
        permissions=frozenset({"metrics:read"}),
        scoped_server_ids=None,
    )


def _try_bootstrap_token_auth(raw_token: str) -> Principal | None:
    configured = _configured_bootstrap_token()
    if configured and hmac.compare_digest(raw_token.encode("utf-8"), configured.encode("utf-8")):
        return Principal(
            actor_id="bootstrap-api-token",
            username="bootstrap-api-token",
            display_name="Bootstrap API Token",
            role=ROLE_ADMINISTRATOR,
            auth_method="bootstrap_token",
            user_id=None,
            session_id=None,
            service_account_id=None,
            permissions=ALL_PERMISSIONS,
            scoped_server_ids=None,
        )
    return None


def _try_oidc_bearer_auth(raw_token: str, db: Session) -> Principal | None:
    if not settings.oidc_enabled or raw_token.count(".") != 2:
        return None
    try:
        claims = verify_oidc_jwt(raw_token, verify_aud=True)
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Недействительный OIDC-токен: {type(exc).__name__}",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    user = upsert_oidc_user(db, claims)
    if not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Учётная запись отключена")
    return _principal_from_user(db, user, auth_method="oidc_jwt")


def resolve_principal(request: Request, db: Session) -> Principal | None:
    cached = getattr(request.state, "principal", None)
    if isinstance(cached, Principal):
        return cached

    raw_token, _src = _extract_token(request)
    if raw_token:
        metrics_principal = _try_metrics_token_auth(raw_token)
        if metrics_principal is not None:
            request.state.principal = metrics_principal
            return metrics_principal

        sa_principal = _try_service_account_auth(raw_token, db)
        if sa_principal is not None:
            request.state.principal = sa_principal
            return sa_principal

        boot_principal = _try_bootstrap_token_auth(raw_token)
        if boot_principal is not None:
            request.state.principal = boot_principal
            return boot_principal

        oidc_principal = _try_oidc_bearer_auth(raw_token, db)
        if oidc_principal is not None:
            request.state.principal = oidc_principal
            return oidc_principal

        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Требуется действительный API-токен (заголовок X-API-Token или Authorization: Bearer)",
            headers={"WWW-Authenticate": "Bearer"},
        )

    sess_principal = _try_session_auth(request, db)
    if sess_principal is not None:
        request.state.principal = sess_principal
        return sess_principal

    return None


def _local_demo_principal() -> Principal:
    return Principal(
        actor_id="local-demo",
        username="local-demo",
        display_name="Local Demo Mode",
        role=ROLE_ADMINISTRATOR,
        auth_method="local_demo",
        user_id=None,
        session_id=None,
        service_account_id=None,
        permissions=ALL_PERMISSIONS,
        scoped_server_ids=None,
    )


def _anonymous_read_principal() -> Principal:
    return Principal(
        actor_id="anonymous",
        username="anonymous",
        display_name="Anonymous Reader",
        role=ROLE_READ_ONLY,
        auth_method="anonymous_read",
        user_id=None,
        session_id=None,
        service_account_id=None,
        permissions=ROLE_PERMISSIONS[ROLE_READ_ONLY] | frozenset({"exports:read"}),
        scoped_server_ids=None,
    )


def get_optional_principal(request: Request, db: Session = Depends(get_db)) -> Principal | None:
    try:
        return resolve_principal(request, db)
    except HTTPException:
        return None


def require_permission(permission: str, *, is_write: bool = False):
    """Фабрика FastAPI-зависимости для проверки аутентификации и права RBAC."""

    def _dependency(request: Request, db: Session = Depends(get_db)) -> Principal:
        principal = resolve_principal(request, db)

        if principal is None:
            if is_auth_enforced_for_reads():
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Требуется вход в систему (OIDC / сессия / API-токен)",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            if is_write:
                configured = _configured_bootstrap_token()
                if configured:
                    raise HTTPException(
                        status_code=status.HTTP_401_UNAUTHORIZED,
                        detail="Требуется действительный API-токен (заголовок X-API-Token) или вход в систему",
                        headers={"WWW-Authenticate": "Bearer"},
                    )
                if is_production():
                    raise HTTPException(
                        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                        detail="Операции записи отключены: на сервере не задан ISP_API_TOKEN и не включён OIDC",
                    )
                principal = _local_demo_principal()
            else:
                principal = (
                    _local_demo_principal()
                    if (not _configured_bootstrap_token() and not is_production())
                    else _anonymous_read_principal()
                )

        if is_write:
            verify_csrf(request, db, principal)

        if not principal.has_permission(permission):
            record_audit_event(
                db,
                actor_id=principal.actor_id,
                actor_role=principal.role,
                action=f"rbac.deny:{permission}",
                object_type="api",
                object_id=request.url.path,
                result="denied",
                request=request,
                details={"required_permission": permission, "method": request.method},
            )
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Недостаточно прав для операции ({permission})",
            )
        request.state.principal = principal
        return principal

    return _dependency


def assert_server_access(
    principal: Principal,
    server_id: int,
    *,
    db: Session | None = None,
    request: Request | None = None,
) -> None:
    if principal.can_access_server(server_id):
        return
    if db is not None:
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role,
            action="rbac.server_access_denied",
            object_type="server",
            object_id=str(server_id),
            result="denied",
            request=request,
            details={"reason": "foreign_server"},
        )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Доступ к запрашиваемому серверу запрещён",
    )


def require_api_token(request: Request, db: Session = Depends(get_db)) -> None:
    dep = require_permission("scans:ingest", is_write=True)
    dep(request, db)
