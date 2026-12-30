from __future__ import annotations

import hmac
import secrets
from typing import Any
from urllib.parse import urlparse

from fastapi import APIRouter, Body, Depends, Request, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_auth_db_session, get_self_db_session
from app.core.errors import AuthorizationError, ErrorEnvelope, KavachError
from app.core.etag import apply_etag_or_304
from app.core.rate_limit import extract_client_ip, rate_limit_auth, rate_limit_tenant
from app.core.security import Principal, Role, require_role
from app.models.mobile import ClientType
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.repositories.iam_repository import IamRepository
from app.repositories.notification_repository import NotificationRepository
from app.repositories.session_repository import SessionRepository
from app.repositories.tenant_repository import TenantRepository
from app.schemas.auth import (
    AuthSessionResponse,
    ChangePasswordRequest,
    ChangePasswordResponse,
    LoginRequest,
    LoginResponse,
    LogoutRequest,
    LogoutResponse,
    MfaConfirmRequest,
    MfaConfirmResponse,
    MfaEnrollResponse,
    MfaVerifyLoginRequest,
    RefreshRequest,
    TokenResponse,
    UserSummary,
)
from app.schemas.mobile import (
    OidcPkceExchangeRequest,
    OidcPkceStartRequest,
    OidcPkceStartResponse,
)
from app.schemas.tenant import AcceptInviteRequest
from app.services.auth_service import AuthService
from app.services.oidc_pkce_service import OidcPkceService
from app.services.tenant_service import TenantService

auth_v1_router = APIRouter(prefix="/auth", tags=["authentication"])


async def _finalize_failed_auth_tx(session: AsyncSession, exc: Exception) -> None:
    """Commit audit/lockout writes on expected KavachError; rollback cleanly on unexpected DB errors."""
    if isinstance(exc, KavachError):
        try:
            await session.commit()
        except Exception:
            await session.rollback()
    else:
        await session.rollback()


def get_auth_service(
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
) -> AuthService:
    return AuthService(
        auth_repo=AuthRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
        session_repo=SessionRepository(session),
        notification_repo=NotificationRepository(session),
    )


def get_tenant_auth_service(
    session: AsyncSession = Depends(get_self_db_session),
    settings: Settings = Depends(get_settings),
) -> AuthService:
    return AuthService(
        auth_repo=AuthRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
        session_repo=SessionRepository(session),
        notification_repo=NotificationRepository(session),
    )


def get_oidc_pkce_service(
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    auth_service: AuthService = Depends(get_auth_service),
) -> OidcPkceService:
    return OidcPkceService(
        auth_repo=AuthRepository(session),
        audit_repo=AuditRepository(session),
        auth_service=auth_service,
        settings=settings,
    )


def get_invite_acceptance_service(
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
) -> TenantService:
    return TenantService(
        tenant_repo=TenantRepository(session),
        iam_repo=IamRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


def _trim_header(value: str | None, *, max_length: int) -> str | None:
    if not value:
        return None
    cleaned = value.strip()
    return cleaned[:max_length] if cleaned else None


def _resolve_client_context(
    request: Request,
    *,
    explicit_client_type: ClientType | None = None,
    device_name: str | None = None,
    device_os: str | None = None,
    app_version: str | None = None,
) -> tuple[ClientType, str | None, str | None, str | None, str | None]:
    header_client = (request.headers.get("x-client-type") or "").strip().lower()
    if explicit_client_type == ClientType.MOBILE or header_client == ClientType.MOBILE.value:
        client_type = ClientType.MOBILE
    else:
        client_type = explicit_client_type or ClientType.WEB

    resolved_device_name = device_name or _trim_header(
        request.headers.get("x-device-name"), max_length=120
    )
    resolved_device_os = device_os or _trim_header(
        request.headers.get("x-device-os"), max_length=80
    )
    resolved_app_version = app_version or _trim_header(
        request.headers.get("x-app-version"), max_length=40
    )
    user_agent = _trim_header(request.headers.get("user-agent"), max_length=255)
    return (
        client_type,
        resolved_device_name,
        resolved_device_os,
        resolved_app_version,
        user_agent,
    )


def _set_refresh_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    """Set a host-only HttpOnly refresh cookie and a companion double-submit CSRF cookie."""
    max_age = settings.refresh_token_expire_days * 24 * 60 * 60
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=raw_token,
        max_age=max_age,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
        path=settings.refresh_cookie_path,
        domain=None,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=secrets.token_urlsafe(32),
        max_age=max_age,
        httponly=False,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
        path="/",
        domain=None,
    )


def _cookie_delete_specs(settings: Settings) -> list[dict[str, Any]]:
    return [
        {
            "key": settings.refresh_cookie_name,
            "httponly": True,
            "secure": settings.refresh_cookie_secure,
            "samesite": settings.refresh_cookie_samesite,
            "path": settings.refresh_cookie_path,
            "domain": None,
        },
        {
            "key": settings.csrf_cookie_name,
            "httponly": False,
            "secure": settings.refresh_cookie_secure,
            "samesite": settings.refresh_cookie_samesite,
            "path": "/",
            "domain": None,
        },
    ]


def _clear_refresh_cookie(
    response: Response,
    settings: Settings,
    request: Request | None = None,
) -> None:
    """Clear both the HttpOnly refresh cookie and companion CSRF cookie (including on error responses)."""
    specs = _cookie_delete_specs(settings)
    for spec in specs:
        response.delete_cookie(**spec)
    if request is not None:
        request.state.clear_cookies = specs


def _verify_cookie_csrf(request: Request, settings: Settings) -> None:
    """Enforce defense-in-depth CSRF protection on cookie-authenticated POST routes.

    1. Validates Origin (or Referer origin if Origin is absent) strictly against CORS_ORIGINS.
    2. When a double-submit CSRF cookie is present, requires matching X-CSRF-Token header
       (constant-time comparison).
    3. When neither Origin nor Referer is present, requires either valid double-submit
       X-CSRF-Token or X-Requested-With: XMLHttpRequest (non-simple CORS preflight header).
    """
    allowed_origins = {o.strip().rstrip("/") for o in settings.cors_origins if o.strip()}
    origin = request.headers.get("origin")
    referer = request.headers.get("referer")

    origin_verified = False
    if origin is not None:
        normalized_origin = origin.strip().rstrip("/")
        if normalized_origin not in allowed_origins:
            raise AuthorizationError("Cross-site cookie request rejected.")
        origin_verified = True
    elif referer is not None:
        parsed_ref = urlparse(referer.strip())
        if parsed_ref.scheme and parsed_ref.netloc:
            ref_origin = f"{parsed_ref.scheme}://{parsed_ref.netloc}".rstrip("/")
            if ref_origin not in allowed_origins:
                raise AuthorizationError("Cross-site cookie request rejected.")
            origin_verified = True
        else:
            raise AuthorizationError("Cross-site cookie request rejected.")

    csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
    csrf_header = request.headers.get("x-csrf-token")
    if csrf_cookie:
        if csrf_header and hmac.compare_digest(csrf_cookie, csrf_header.strip()):
            return
        # Reject explicitly mismatched CSRF tokens even if Origin matched
        if csrf_header is not None:
            raise AuthorizationError("Invalid CSRF token.")
        if origin_verified and request.headers.get("x-requested-with") == "XMLHttpRequest":
            return
        raise AuthorizationError("Missing required X-CSRF-Token header for cookie request.")

    if origin_verified:
        return
    if request.headers.get("x-requested-with") == "XMLHttpRequest":
        return
    raise AuthorizationError("Cross-site cookie request rejected.")


@auth_v1_router.post(
    "/invites/accept",
    response_model=UserSummary,
    status_code=status.HTTP_201_CREATED,
    responses={
        400: {"model": ErrorEnvelope, "description": "Invalid invitation token"},
        409: {"model": ErrorEnvelope, "description": "Invitation already used or account exists"},
        410: {"model": ErrorEnvelope, "description": "Invitation expired"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(rate_limit_auth("accept_invite"))],
    summary="Redeem a tenant onboarding invitation link and activate the initial user account",
)
async def accept_invite(
    payload: AcceptInviteRequest,
    request: Request,
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: TenantService = Depends(get_invite_acceptance_service),
) -> UserSummary:
    client_ip = extract_client_ip(request, settings)
    result = await service.accept_invite(payload=payload, ip_address=client_ip)
    await session.commit()
    return result


@auth_v1_router.post(
    "/login",
    response_model=LoginResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Invalid credentials"},
        423: {"model": ErrorEnvelope, "description": "Account locked"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(rate_limit_auth("login"))],
    summary="Sign in with email and password (web httpOnly cookie or mobile response-body refresh token)",
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> LoginResponse:
    client_ip = extract_client_ip(request, settings)
    client_type, device_name, device_os, app_version, user_agent = _resolve_client_context(
        request,
        explicit_client_type=payload.client_type,
        device_name=payload.device_name,
        device_os=payload.device_os,
        app_version=payload.app_version,
    )
    try:
        issued = await service.login(
            email=str(payload.email),
            password=payload.password,
            tenant_slug=payload.tenant_slug,
            client_type=client_type,
            device_name=device_name,
            device_os=device_os,
            app_version=app_version,
            user_agent=user_agent,
            ip_address=client_ip,
        )
        await session.commit()
    except Exception as exc:
        await _finalize_failed_auth_tx(session, exc)
        raise

    if issued.refresh_token and issued.client_type == ClientType.WEB:
        _set_refresh_cookie(response, issued.refresh_token, settings)
    assert isinstance(issued.response, LoginResponse)
    return issued.response


@auth_v1_router.post(
    "/mfa/verify",
    response_model=LoginResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Invalid MFA code or challenge token"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(rate_limit_auth("mfa_verify"))],
    summary="Complete MFA login step using 6-digit TOTP or single-use recovery code",
)
async def verify_mfa_login(
    payload: MfaVerifyLoginRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> LoginResponse:
    client_ip = request.client.host if request.client else None
    client_type, device_name, device_os, app_version, user_agent = _resolve_client_context(
        request,
        explicit_client_type=payload.client_type,
        device_name=payload.device_name,
        device_os=payload.device_os,
        app_version=payload.app_version,
    )
    try:
        issued = await service.verify_mfa_login(
            mfa_challenge_token=payload.mfa_challenge_token,
            code=payload.code,
            client_type=client_type,
            device_name=device_name,
            device_os=device_os,
            app_version=app_version,
            user_agent=user_agent,
            ip_address=client_ip,
        )
        await session.commit()
    except Exception as exc:
        await _finalize_failed_auth_tx(session, exc)
        raise

    if issued.refresh_token and issued.client_type == ClientType.WEB:
        _set_refresh_cookie(response, issued.refresh_token, settings)
    assert isinstance(issued.response, LoginResponse)
    return issued.response


@auth_v1_router.post(
    "/oidc/pkce/start",
    response_model=OidcPkceStartResponse,
    responses={
        400: {"model": ErrorEnvelope, "description": "Invalid redirect_uri or PKCE challenge"},
        404: {"model": ErrorEnvelope, "description": "Tenant not found"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
        503: {"model": ErrorEnvelope, "description": "OIDC PKCE provider not configured"},
    },
    dependencies=[Depends(rate_limit_auth("oidc_pkce_start"))],
    summary="Begin an OIDC Authorization Code flow with PKCE (S256) for mobile or web clients",
)
async def start_oidc_pkce(
    payload: OidcPkceStartRequest,
    service: OidcPkceService = Depends(get_oidc_pkce_service),
) -> OidcPkceStartResponse:
    return await service.start_pkce_flow(payload=payload)


@auth_v1_router.post(
    "/oidc/pkce/exchange",
    response_model=LoginResponse,
    responses={
        400: {
            "model": ErrorEnvelope,
            "description": "PKCE verification failed or redirect_uri mismatch",
        },
        401: {
            "model": ErrorEnvelope,
            "description": "Invalid state, ID token, or unprovisioned user",
        },
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
        502: {"model": ErrorEnvelope, "description": "Upstream OIDC provider error"},
        503: {"model": ErrorEnvelope, "description": "OIDC PKCE provider not configured"},
    },
    dependencies=[Depends(rate_limit_auth("oidc_pkce_exchange"))],
    summary="Exchange an OIDC authorization code and PKCE S256 verifier for Kavach tokens",
)
async def exchange_oidc_pkce(
    payload: OidcPkceExchangeRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: OidcPkceService = Depends(get_oidc_pkce_service),
) -> LoginResponse:
    client_ip = request.client.host if request.client else None
    user_agent = _trim_header(request.headers.get("user-agent"), max_length=255)
    try:
        issued = await service.exchange_code(
            payload=payload,
            ip_address=client_ip,
            user_agent=user_agent,
        )
        await session.commit()
    except Exception as exc:
        await _finalize_failed_auth_tx(session, exc)
        raise

    if issued.refresh_token and issued.client_type == ClientType.WEB:
        _set_refresh_cookie(response, issued.refresh_token, settings)
    assert isinstance(issued.response, LoginResponse)
    return issued.response


@auth_v1_router.post(
    "/mfa/enroll",
    response_model=MfaEnrollResponse,
    dependencies=[Depends(rate_limit_tenant("mfa_enroll"))],
    responses={401: {"model": ErrorEnvelope}, 403: {"model": ErrorEnvelope}},
    summary="Initiate TOTP MFA enrollment and generate single-use recovery codes",
)
async def enroll_mfa(
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
            required_scopes=("auth:write",),
        )
    ),
    session: AsyncSession = Depends(get_self_db_session),
    service: AuthService = Depends(get_tenant_auth_service),
) -> MfaEnrollResponse:
    client_ip = request.client.host if request.client else None
    result = await service.enroll_mfa(principal=principal, ip_address=client_ip)
    await session.commit()
    return result


@auth_v1_router.post(
    "/mfa/confirm",
    response_model=MfaConfirmResponse,
    dependencies=[Depends(rate_limit_tenant("mfa_confirm"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
    },
    summary="Confirm TOTP enrollment with a valid 6-digit authenticator code",
)
async def confirm_mfa(
    payload: MfaConfirmRequest,
    request: Request,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
            required_scopes=("auth:write",),
        )
    ),
    session: AsyncSession = Depends(get_self_db_session),
    service: AuthService = Depends(get_tenant_auth_service),
) -> MfaConfirmResponse:
    client_ip = request.client.host if request.client else None
    result = await service.confirm_mfa_enrollment(
        principal=principal,
        code=payload.code,
        ip_address=client_ip,
    )
    await session.commit()
    return result


@auth_v1_router.post(
    "/refresh",
    response_model=TokenResponse,
    responses={
        401: {
            "model": ErrorEnvelope,
            "description": "Invalid, expired, revoked, or reused refresh token",
        },
        403: {"model": ErrorEnvelope, "description": "CSRF verification failed on cookie refresh"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(rate_limit_auth("refresh"))],
    summary="Rotate refresh token (web httpOnly cookie or mobile JSON body) with reuse detection",
)
async def refresh_token(
    request: Request,
    response: Response,
    payload: RefreshRequest | None = Body(default=None),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    is_mobile_body = payload is not None and bool(payload.refresh_token)
    if is_mobile_body:
        assert payload is not None
        raw_token = payload.refresh_token
        client_type = ClientType.MOBILE
        app_version = payload.app_version or _trim_header(
            request.headers.get("x-app-version"), max_length=40
        )
    else:
        _verify_cookie_csrf(request, settings)
        raw_token = request.cookies.get(settings.refresh_cookie_name)
        client_type = ClientType.WEB
        app_version = _trim_header(request.headers.get("x-app-version"), max_length=40)

    client_ip = extract_client_ip(request, settings)
    user_agent = _trim_header(request.headers.get("user-agent"), max_length=255)
    try:
        issued = await service.refresh_session(
            raw_refresh_token=raw_token,
            client_type=client_type,
            ip_address=client_ip,
            user_agent=user_agent,
            app_version=app_version,
        )
        await session.commit()
    except Exception as exc:
        await _finalize_failed_auth_tx(session, exc)
        if not is_mobile_body:
            _clear_refresh_cookie(response, settings, request=request)
        raise

    if issued.refresh_token and issued.client_type == ClientType.WEB:
        _set_refresh_cookie(response, issued.refresh_token, settings)
    assert isinstance(issued.response, TokenResponse)
    return issued.response


@auth_v1_router.post(
    "/logout",
    response_model=LogoutResponse,
    dependencies=[Depends(rate_limit_auth("logout"))],
    responses={
        403: {"model": ErrorEnvelope, "description": "CSRF verification failed on cookie logout"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
    },
    summary="Revoke refresh token family, mark device session revoked, and clear httpOnly cookie for web",
)
async def logout(
    request: Request,
    response: Response,
    payload: LogoutRequest | None = Body(default=None),
    session: AsyncSession = Depends(get_auth_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> LogoutResponse:
    is_mobile_body = payload is not None and bool(payload.refresh_token)
    if is_mobile_body:
        assert payload is not None
        raw_token = payload.refresh_token
    else:
        _verify_cookie_csrf(request, settings)
        raw_token = request.cookies.get(settings.refresh_cookie_name)

    client_ip = extract_client_ip(request, settings)
    await service.logout(raw_refresh_token=raw_token, ip_address=client_ip)
    await session.commit()
    if not is_mobile_body:
        _clear_refresh_cookie(response, settings, request=request)
    return LogoutResponse(revoked=True)


@auth_v1_router.post(
    "/change-password",
    response_model=ChangePasswordResponse,
    dependencies=[Depends(rate_limit_tenant("change_password"))],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
    },
    summary="Change authenticated user's password and revoke all active device sessions",
)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
            required_scopes=("auth:write",),
        )
    ),
    session: AsyncSession = Depends(get_self_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_tenant_auth_service),
) -> ChangePasswordResponse:
    client_ip = request.client.host if request.client else None
    try:
        result = await service.change_password(
            principal=principal,
            current_password=payload.current_password,
            new_password=payload.new_password,
            ip_address=client_ip,
        )
        await session.commit()
    except Exception as exc:
        await _finalize_failed_auth_tx(session, exc)
        raise
    _clear_refresh_cookie(response, settings)
    return result


@auth_v1_router.get(
    "/session",
    response_model=AuthSessionResponse,
    dependencies=[Depends(rate_limit_tenant("auth_session"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="Return the current authenticated user, tenant, and roles for frontend page loads",
)
async def get_auth_session(
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
            required_scopes=("auth:read",),
        )
    ),
    service: AuthService = Depends(get_tenant_auth_service),
) -> AuthSessionResponse | Response:
    result = await service.get_session_context(principal)
    return apply_etag_or_304(request, response, result)


@auth_v1_router.get(
    "/me",
    response_model=UserSummary,
    dependencies=[Depends(rate_limit_tenant("auth_me"))],
    responses={
        304: {"description": "Not Modified (ETag matched If-None-Match)"},
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
    },
    summary="Return the authenticated user's profile, tenant, role, and domain/group memberships",
)
async def get_me(
    request: Request,
    response: Response,
    principal: Principal = Depends(
        require_role(
            Role.TENANT_ADMIN,
            Role.ANALYST,
            Role.REMEDIATOR,
            Role.AUDITOR,
            Role.EXECUTIVE,
            required_scopes=("auth:read",),
        )
    ),
    service: AuthService = Depends(get_tenant_auth_service),
) -> UserSummary | Response:
    result = await service.get_current_user_summary(principal)
    return apply_etag_or_304(request, response, result)
