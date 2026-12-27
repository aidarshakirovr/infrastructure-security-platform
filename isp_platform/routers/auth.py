"""Эндпоинты аутентификации: /auth/me, локальный вход, выход, Keycloak OIDC."""

from __future__ import annotations

from urllib.parse import urlencode

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from isp_platform.auth import (
    ROLE_LABELS,
    build_oidc_login_url,
    create_user_session,
    exchange_oidc_code,
    get_optional_principal,
    is_auth_enforced_for_reads,
    pop_oidc_state,
    revoke_session,
    upsert_oidc_user,
    verify_oidc_jwt,
    verify_password,
)
from isp_platform.config import settings
from isp_platform.database import get_db
from isp_platform.models import User, UserSession
from isp_platform.schemas import AuthMeOut, LoginRequest
from isp_platform.services.audit_log_service import record_audit_event

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])


def _set_session_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        key=settings.session_cookie_name,
        value=raw_token,
        httponly=True,
        secure=settings.session_cookie_secure,
        samesite="lax",
        max_age=settings.session_ttl_minutes * 60,
        path="/",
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
        )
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
    )


@router.post("/login", response_model=AuthMeOut)
def local_login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthMeOut:
    if not settings.local_auth_enabled:
        raise HTTPException(status_code=403, detail="Локальный вход по паролю отключён; используйте Keycloak OIDC")

    username = payload.username.strip()
    user = db.scalar(select(User).where(User.username == username))
    if not user or not user.is_active or not verify_password(payload.password, user.password_hash):
        record_audit_event(
            db,
            actor_id=f"username:{username}",
            actor_role="anonymous",
            action="auth.login",
            object_type="auth",
            object_id=username,
            result="failure",
            request=request,
            details={"method": "local", "reason": "invalid_credentials_or_inactive"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверное имя пользователя или пароль",
        )

    sess, raw_token = create_user_session(db, user, auth_method="local")
    _set_session_cookie(response, raw_token)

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
    )


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db)) -> dict[str, str | None]:
    principal = get_optional_principal(request, db)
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
            object_type="auth",
            object_id=principal.session_id,
            result="success",
            request=request,
        )

    response.delete_cookie(key=settings.session_cookie_name, path="/")
    return {"status": "ok", "oidc_logout_url": logout_url}


@router.get("/oidc/login")
def oidc_login() -> RedirectResponse:
    url, _state = build_oidc_login_url()
    return RedirectResponse(url=url, status_code=302)


@router.get("/oidc/callback")
def oidc_callback(
    request: Request,
    code: str | None = Query(default=None),
    state: str | None = Query(default=None),
    error: str | None = Query(default=None),
    db: Session = Depends(get_db),
) -> RedirectResponse:
    if not settings.oidc_enabled:
        raise HTTPException(status_code=503, detail="Keycloak OIDC не включён")
    if error or not code or not state:
        record_audit_event(
            db,
            actor_id="anonymous",
            actor_role="anonymous",
            action="auth.login",
            object_type="auth",
            object_id="oidc",
            result="failure",
            request=request,
            details={"method": "oidc", "error": error or "missing_code_or_state"},
        )
        raise HTTPException(status_code=400, detail=f"Ошибка входа через OIDC: {error or 'отсутствует code/state'}")

    expected_nonce = pop_oidc_state(state)
    if expected_nonce is None:
        record_audit_event(
            db,
            actor_id="anonymous",
            actor_role="anonymous",
            action="auth.login",
            object_type="auth",
            object_id="oidc",
            result="failure",
            request=request,
            details={"method": "oidc", "reason": "invalid_or_expired_state"},
        )
        raise HTTPException(status_code=400, detail="Недействительный или устаревший параметр state")

    try:
        token_data = exchange_oidc_code(code)
        id_token = str(token_data.get("id_token") or "")
        access_token = str(token_data.get("access_token") or "")
        if not id_token:
            raise ValueError("Ответ Keycloak не содержит id_token")
        claims = verify_oidc_jwt(id_token, expected_nonce=expected_nonce, verify_aud=True)
        # Если роли переданы только в access_token, объединяем claims
        if access_token and "realm_access" not in claims and "resource_access" not in claims:
            try:
                access_claims = verify_oidc_jwt(access_token, verify_aud=False)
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
    _set_session_cookie(redirect, raw_token)
    return redirect
