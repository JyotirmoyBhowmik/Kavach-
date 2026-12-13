from __future__ import annotations

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.core.database import get_db_session
from app.core.errors import AuthorizationError, ErrorEnvelope
from app.core.rate_limit import rate_limit_auth
from app.core.security import Principal, get_current_principal
from app.repositories.audit_repository import AuditRepository
from app.repositories.auth_repository import AuthRepository
from app.schemas.auth import (
    ChangePasswordRequest,
    ChangePasswordResponse,
    LoginRequest,
    LoginResponse,
    LogoutResponse,
    MfaConfirmRequest,
    MfaConfirmResponse,
    MfaEnrollResponse,
    MfaVerifyLoginRequest,
    TokenResponse,
    UserSummary,
)
from app.services.auth_service import AuthService

auth_v1_router = APIRouter(prefix="/auth", tags=["authentication"])


def get_auth_service(
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
) -> AuthService:
    return AuthService(
        auth_repo=AuthRepository(session),
        audit_repo=AuditRepository(session),
        settings=settings,
    )


def _set_refresh_cookie(response: Response, raw_token: str, settings: Settings) -> None:
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=raw_token,
        max_age=settings.refresh_token_expire_days * 24 * 60 * 60,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
        path=settings.refresh_cookie_path,
    )


def _clear_refresh_cookie(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.refresh_cookie_name,
        httponly=True,
        secure=settings.refresh_cookie_secure,
        samesite=settings.refresh_cookie_samesite,
        path=settings.refresh_cookie_path,
    )


def _verify_cookie_csrf(request: Request, settings: Settings) -> None:
    """Verify Origin allowlist or X-Requested-With header on cookie-authenticated POST routes."""
    origin = request.headers.get("origin")
    requested_with = request.headers.get("x-requested-with")
    if origin and origin in settings.cors_origins:
        return
    if requested_with == "XMLHttpRequest":
        return
    raise AuthorizationError("Cross-site cookie request rejected.")


@auth_v1_router.post(
    "/login",
    response_model=LoginResponse,
    responses={
        401: {"model": ErrorEnvelope, "description": "Invalid credentials"},
        423: {"model": ErrorEnvelope, "description": "Account locked"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(rate_limit_auth("login"))],
    summary="Sign in with email and password",
)
async def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> LoginResponse:
    client_ip = request.client.host if request.client else None
    try:
        issued = await service.login(
            email=str(payload.email),
            password=payload.password,
            ip_address=client_ip,
        )
        await session.commit()
    except Exception:
        await session.commit()
        raise

    if issued.refresh_token:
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
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> LoginResponse:
    client_ip = request.client.host if request.client else None
    try:
        issued = await service.verify_mfa_login(
            mfa_challenge_token=payload.mfa_challenge_token,
            code=payload.code,
            ip_address=client_ip,
        )
        await session.commit()
    except Exception:
        await session.commit()
        raise

    if issued.refresh_token:
        _set_refresh_cookie(response, issued.refresh_token, settings)
    assert isinstance(issued.response, LoginResponse)
    return issued.response


@auth_v1_router.post(
    "/mfa/enroll",
    response_model=MfaEnrollResponse,
    responses={401: {"model": ErrorEnvelope}},
    summary="Initiate TOTP MFA enrollment and generate single-use recovery codes",
)
async def enroll_mfa(
    request: Request,
    principal: Principal = Depends(get_current_principal),
    session: AsyncSession = Depends(get_db_session),
    service: AuthService = Depends(get_auth_service),
) -> MfaEnrollResponse:
    client_ip = request.client.host if request.client else None
    result = await service.enroll_mfa(principal=principal, ip_address=client_ip)
    await session.commit()
    return result


@auth_v1_router.post(
    "/mfa/confirm",
    response_model=MfaConfirmResponse,
    responses={401: {"model": ErrorEnvelope}, 409: {"model": ErrorEnvelope}},
    summary="Confirm TOTP enrollment with a valid 6-digit authenticator code",
)
async def confirm_mfa(
    payload: MfaConfirmRequest,
    request: Request,
    principal: Principal = Depends(get_current_principal),
    session: AsyncSession = Depends(get_db_session),
    service: AuthService = Depends(get_auth_service),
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
        401: {"model": ErrorEnvelope, "description": "Invalid, expired, or reused refresh token"},
        403: {"model": ErrorEnvelope, "description": "CSRF verification failed"},
        429: {"model": ErrorEnvelope, "description": "Rate limit exceeded"},
    },
    dependencies=[Depends(rate_limit_auth("refresh"))],
    summary="Rotate httpOnly refresh cookie and issue a fresh 15-minute JWT access token",
)
async def refresh_token(
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> TokenResponse:
    _verify_cookie_csrf(request, settings)
    raw_cookie = request.cookies.get(settings.refresh_cookie_name)
    client_ip = request.client.host if request.client else None
    try:
        issued = await service.refresh_session(
            raw_refresh_token=raw_cookie,
            ip_address=client_ip,
        )
        await session.commit()
    except Exception:
        await session.commit()
        _clear_refresh_cookie(response, settings)
        raise

    if issued.refresh_token:
        _set_refresh_cookie(response, issued.refresh_token, settings)
    assert isinstance(issued.response, TokenResponse)
    return issued.response


@auth_v1_router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Revoke refresh token family and clear httpOnly cookie",
)
async def logout(
    request: Request,
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
) -> LogoutResponse:
    _verify_cookie_csrf(request, settings)
    raw_cookie = request.cookies.get(settings.refresh_cookie_name)
    client_ip = request.client.host if request.client else None
    await service.logout(raw_refresh_token=raw_cookie, ip_address=client_ip)
    await session.commit()
    _clear_refresh_cookie(response, settings)
    return LogoutResponse(revoked=True)


@auth_v1_router.post(
    "/change-password",
    response_model=ChangePasswordResponse,
    responses={401: {"model": ErrorEnvelope}, 422: {"model": ErrorEnvelope}},
    summary="Change authenticated user's password and clear must_change_password",
)
async def change_password(
    payload: ChangePasswordRequest,
    request: Request,
    response: Response,
    principal: Principal = Depends(get_current_principal),
    session: AsyncSession = Depends(get_db_session),
    settings: Settings = Depends(get_settings),
    service: AuthService = Depends(get_auth_service),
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
    except Exception:
        await session.commit()
        raise
    _clear_refresh_cookie(response, settings)
    return result


@auth_v1_router.get(
    "/me",
    response_model=UserSummary,
    responses={401: {"model": ErrorEnvelope}},
    summary="Return the authenticated user's profile, role, and team memberships",
)
async def get_me(
    principal: Principal = Depends(get_current_principal),
    service: AuthService = Depends(get_auth_service),
) -> UserSummary:
    return await service.get_current_user_summary(principal)
