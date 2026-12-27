"""Эндпоинты аутентификации: /auth/me, локальный вход, выход, CSRF и Keycloak OIDC."""

from __future__ import annotations

import secrets
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.auth import (
    ROLE_LABELS,
    build_oidc_login_url,
    cookie_is_secure,
    create_user_session,
    exchange_oidc_code,
    get_optional_principal,
    is_auth_enforced_for_reads,
    pop_oidc_state,
    revoke_session,
    upsert_oidc_user,
    verify_csrf,
    verify_oidc_jwt,
    verify_password,
)
from isp_platform.config import settings
from isp_platform.database import get_db
from isp_platform.models import User, UserSession
from isp_platform.schemas import AuthMeOut, LoginRequest
from isp_platform.services.audit_log_service import record_audit_event

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _set_session_cookies(request: Request, response: Response, raw_token: str) -> str:
    secure = cookie_is_secure(request)
    max_age = settings.session_ttl_minutes * 60
    csrf_token = secrets.token_urlsafe(32)
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=secure,
        samesite="lax",
        max_age=max_age,
        path="/",
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=False,
        secure=secure,
        samesite="lax",
        max_age=max_age,
        path="/",
    )
    return csrf_token


def _clear_session_cookies(request: Request, response: Response) -> None:
    secure = cookie_is_secure(request)
    response.delete_cookie(
        key=settings.session_cookie_name,
        path="/",
        httponly=True,
        secure=secure,
        samesite="lax",
    )
    response.delete_cookie(
        key=settings.csrf_cookie_name,
        path="/",
        httponly=False,
        secure=secure,
        samesite="lax",
    )


@router.get("/me", response_model=AuthMeOut)
def auth_me(request: Request, db: Session = Depends(get_db)) -> AuthMeOut:
    principal = get_optional_principal(request, db)
    if principal is None:
        return AuthMeOut(
            authenticated=False,
            auth_method="anonymous",
            actor_id="anonymous",
            user_id=None,
            username="anonymous",
            display_name="Гость",
            role="anonymous",
            role_label="Гость",
            permissions=[],
            assigned_server_ids=None,
            oidc_enabled=settings.oidc_enabled,
            local_auth_enabled=settings.local_auth_enabled,
            auth_required=is_auth_enforced_for_reads(),
            csrf_token=None,
        )
    csrf_val = request.cookies.get(settings.csrf_cookie_name) if principal.auth_method == "session" else None
    return AuthMeOut(
        authenticated=principal.authenticated,
        auth_method=principal.auth_method,
        actor_id=principal.actor_id,
        user_id=principal.user_id,
        username=principal.username,
        display_name=principal.display_name,
        role=principal.role,
        role_label=ROLE_LABELS.get(principal.role, principal.role),
        permissions=sorted(principal.permissions),
        assigned_server_ids=sorted(principal.scoped_server_ids) if principal.scoped_server_ids is not None else None,
        oidc_enabled=settings.oidc_enabled,
        local_auth_enabled=settings.local_auth_enabled,
        auth_required=is_auth_enforced_for_reads(),
        csrf_token=csrf_val,
    )


@router.post("/login", response_model=AuthMeOut)
def local_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthMeOut:
    if not settings.local_auth_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Локальный вход отключён; используйте вход через Keycloak OIDC",
        )
    user = db.scalar(select(User).where(User.username == payload.username.strip()))
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        record_audit_event(
            db,
            actor_id=f"user:unknown:{payload.username.strip()}",
            actor_role="anonymous",
            action="auth.login",
            object_type="auth",
            object_id=payload.username.strip(),
            result="failure",
            request=request,
            details={"method": "local", "reason": "invalid_credentials"},
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Неверное имя пользователя или пароль")

    sess, raw_token = create_user_session(db, user, auth_method="local")
    csrf_token = _set_session_cookies(request, response, raw_token)
    record_audit_event(
        db,
        actor_id=f"user:{user.id}:{user.username}",
        actor_role=user.role,
        action="auth.login",
        object_type="auth",
        object_id=sess.id,
        result="success",
        request=request,
        details={"method": "local", "username": user.username},
    )

    from isp_platform.auth import _principal_from_user

    principal = _principal_from_user(db, user, auth_method="session", session_id=sess.id)
    return AuthMeOut(
        authenticated=True,
        auth_method="session",
        actor_id=principal.actor_id,
        user_id=principal.user_id,
        username=principal.username,
        display_name=principal.display_name,
        role=principal.role,
        role_label=ROLE_LABELS.get(principal.role, principal.role),
        permissions=sorted(principal.permissions),
        assigned_server_ids=sorted(principal.scoped_server_ids) if principal.scoped_server_ids is not None else None,
        oidc_enabled=settings.oidc_enabled,
        local_auth_enabled=settings.local_auth_enabled,
        auth_required=is_auth_enforced_for_reads(),
        csrf_token=csrf_token,
    )


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> dict[str, str | None]:
    principal = get_optional_principal(request, db)
    if principal and principal.auth_method == "session":
        verify_csrf(request, db, principal)
    logout_url: str | None = None
    if principal and principal.session_id:
        sess = db.get(UserSession, principal.session_id)
        if sess and sess.auth_method == "oidc" and settings.oidc_enabled and settings.oidc_issuer_url:
            params: dict[str, str] = {"client_id": settings.oidc_client_id}
            if sess.id_token_hint:
                params["id_token_hint"] = sess.id_token_hint
            logout_url = f"{settings.oidc_issuer_url.rstrip('/')}/protocol/openid-connect/logout?{urlencode(params)}"
        revoke_session(db, principal.session_id)
        record_audit_event(
            db,
            actor_id=principal.actor_id,
            actor_role=principal.role,
            action="auth.logout",
            object_type="session",
            object_id=principal.session_id,
            result="success",
            request=request,
            details={"method": principal.auth_method},
        )
    _clear_session_cookies(request, response)
    return {"status": "logged_out", "oidc_logout_url": logout_url}


@router.get("/oidc/login")
def oidc_login():
    url, _state = build_oidc_login_url()
    return RedirectResponse(url=url, status_code=302)


@router.get("/oidc/callback")
def oidc_callback(
    request: Request,
    code: str = Query(..., min_length=1),
    state: str = Query(..., min_length=1),
    db: Session = Depends(get_db),
):
    nonce = pop_oidc_state(state)
    if nonce is None:
        raise HTTPException(status_code=400, detail="Недействительный или просроченный параметр state OIDC")
    try:
        token_data = exchange_oidc_code(code)
        id_token = token_data.get("id_token")
        access_token = token_data.get("access_token")
        if not id_token:
            raise ValueError("Ответ Keycloak не содержит id_token")
        claims = verify_oidc_jwt(id_token, expected_nonce=nonce, verify_aud=True)
        if access_token:
            try:
                access_claims = verify_oidc_jwt(access_token, verify_aud=True)
                for k in ("realm_access", "resource_access", "roles"):
                    if k in access_claims:
                        claims[k] = access_claims[k]
            except Exception:
                pass
    except Exception as exc:
        record_audit_event(
            db,
            actor_id="anonymous",
            actor_role="anonymous",
            action="auth.login",
            object_type="auth",
            object_id="oidc",
            result="failure",
            request=request,
            details={"method": "oidc", "error_type": type(exc).__name__},
        )
        raise HTTPException(status_code=401, detail="Не удалось проверить OIDC-токен Keycloak") from exc

    user = upsert_oidc_user(db, claims)
    if not user.is_active:
        record_audit_event(
            db,
            actor_id=f"user:{user.id}:{user.username}",
            actor_role=user.role,
            action="auth.login",
            object_type="auth",
            object_id=user.username,
            result="denied",
            request=request,
            details={"method": "oidc", "reason": "user_inactive"},
        )
        raise HTTPException(status_code=403, detail="Учётная запись отключена администратором")

    sess, raw_token = create_user_session(db, user, auth_method="oidc", id_token_hint=id_token)
    record_audit_event(
        db,
        actor_id=f"user:{user.id}:{user.username}",
        actor_role=user.role,
        action="auth.login",
        object_type="auth",
        object_id=sess.id,
        result="success",
        request=request,
        details={"method": "oidc", "username": user.username},
    )

    redirect = RedirectResponse(url="/", status_code=302)
    _set_session_cookies(request, redirect, raw_token)
    return redirect
