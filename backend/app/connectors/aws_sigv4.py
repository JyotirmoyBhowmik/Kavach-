from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from defusedxml import ElementTree as DefusedET

from app.connectors.http_client import SafeVendorHttpClient
from app.core.errors import ConnectorError, ErrorCode

AWS_ACCOUNT_ID_RE = re.compile(r"^\d{12}$")
AWS_REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d+$")
AWS_IAM_ROLE_ARN_RE = re.compile(
    r"^arn:aws(?:-[a-z]+)?:iam::(\d{12}):role/[\w+=,.@/-]{1,512}$"
)
AWS_EXTERNAL_ID_RE = re.compile(r"^[\w+=,.@:/-]{16,1224}$")

_STS_XML_NS = "https://sts.amazonaws.com/doc/2011-06-15/"


@dataclass(frozen=True, slots=True)
class AwsCredentials:
    """In-memory AWS credentials (platform caller or short-lived STS AssumeRole session)."""

    access_key_id: str
    secret_access_key: str
    session_token: str | None = None
    expiration: datetime | None = None


def validate_aws_region(region: str) -> str:
    cleaned = region.strip().lower()
    if not AWS_REGION_RE.match(cleaned):
        raise ConnectorError(
            f"Invalid AWS region '{region}'. Expected a valid region code such as 'ap-southeast-1' or 'us-east-1'.",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=400,
        )
    return cleaned


def validate_aws_account_id(account_id: str) -> str:
    cleaned = account_id.strip()
    if not AWS_ACCOUNT_ID_RE.match(cleaned):
        raise ConnectorError(
            f"Invalid AWS account_id '{account_id}'. Expected a 12-digit AWS account ID.",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=400,
        )
    return cleaned


def validate_aws_role_arn(role_arn: str, *, expected_account_id: str | None = None) -> tuple[str, str]:
    cleaned = role_arn.strip()
    match = AWS_IAM_ROLE_ARN_RE.match(cleaned)
    if not match:
        raise ConnectorError(
            f"Invalid AWS IAM role ARN '{role_arn}'. Expected 'arn:aws:iam::<12-digit-account>:role/<role-name>'.",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=400,
        )
    embedded_account = match.group(1)
    if expected_account_id and embedded_account != expected_account_id:
        raise ConnectorError(
            f"IAM role ARN account '{embedded_account}' does not match account_id '{expected_account_id}'.",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=400,
        )
    return cleaned, embedded_account


def validate_aws_external_id(external_id: str) -> str:
    cleaned = external_id.strip()
    if not AWS_EXTERNAL_ID_RE.match(cleaned):
        raise ConnectorError(
            "AWS ExternalId must be 16-1224 characters using only alphanumeric or +=,.@:/-_ characters.",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=400,
        )
    return cleaned


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _derive_signing_key(secret_access_key: str, date_stamp: str, region: str, service: str) -> bytes:
    k_date = _hmac_sha256(("AWS4" + secret_access_key).encode("utf-8"), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _canonical_uri(path: str) -> str:
    if not path:
        return "/"
    return quote(path, safe="/-_.~")


def _canonical_query_string(query: str) -> str:
    if not query:
        return ""
    pairs = parse_qsl(query, keep_blank_values=True)
    encoded = sorted(
        (quote(key, safe="-_.~"), quote(val, safe="-_.~"))
        for key, val in pairs
    )
    return "&".join(f"{k}={v}" for k, v in encoded)


def sign_aws_sigv4_headers(
    *,
    method: str,
    url: str,
    service: str,
    region: str,
    credentials: AwsCredentials,
    body_bytes: bytes = b"",
    content_type: str = "application/json",
    extra_headers: dict[str, str] | None = None,
    now: datetime | None = None,
) -> dict[str, str]:
    """Produce AWS Signature Version 4 (AWS4-HMAC-SHA256) request headers for exact ``body_bytes``."""
    timestamp = (now or datetime.now(UTC)).astimezone(UTC)
    amz_date = timestamp.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = timestamp.strftime("%Y%m%d")

    parsed = urlsplit(url)
    host = parsed.netloc
    payload_hash = hashlib.sha256(body_bytes).hexdigest()

    headers_to_sign: dict[str, str] = {
        "content-type": content_type,
        "host": host,
        "x-amz-content-sha256": payload_hash,
        "x-amz-date": amz_date,
    }
    if credentials.session_token:
        headers_to_sign["x-amz-security-token"] = credentials.session_token
    if extra_headers:
        for k, v in extra_headers.items():
            headers_to_sign[k.strip().lower()] = " ".join(v.strip().split())

    sorted_keys = sorted(headers_to_sign.keys())
    canonical_headers = "".join(f"{k}:{headers_to_sign[k]}\n" for k in sorted_keys)
    signed_headers = ";".join(sorted_keys)

    canonical_request = "\n".join(
        [
            method.upper(),
            _canonical_uri(parsed.path),
            _canonical_query_string(parsed.query),
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )

    credential_scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            credential_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        ]
    )

    signing_key = _derive_signing_key(credentials.secret_access_key, date_stamp, region, service)
    signature = hmac.new(
        signing_key,
        string_to_sign.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()

    authorization = (
        f"AWS4-HMAC-SHA256 Credential={credentials.access_key_id}/{credential_scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )

    final_headers: dict[str, str] = {
        "Accept": "application/json",
        "Content-Type": content_type,
        "Host": host,
        "X-Amz-Content-Sha256": payload_hash,
        "X-Amz-Date": amz_date,
        "Authorization": authorization,
    }
    if credentials.session_token:
        final_headers["X-Amz-Security-Token"] = credentials.session_token
    if extra_headers:
        for k, v in extra_headers.items():
            final_headers[k] = v
    return final_headers


def _xml_text(root: Any, local_name: str) -> str | None:
    """Find text of an XML descendant matching either namespaced STS element or unnamespaced element."""
    elem = root.find(f".//{{{_STS_XML_NS}}}{local_name}")
    if elem is None:
        elem = root.find(f".//{local_name}")
    if elem is None or elem.text is None:
        return None
    cleaned = elem.text.strip()
    return cleaned or None


def _parse_iso_datetime(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        return parsed.astimezone(UTC) if parsed.tzinfo else parsed.replace(tzinfo=UTC)
    except ValueError:
        return None


async def assume_cross_account_role(
    *,
    http_client: SafeVendorHttpClient,
    platform_credentials: AwsCredentials,
    role_arn: str,
    external_id: str,
    region: str,
    session_name: str = "kavach-inspector2-readonly",
    duration_seconds: int = 900,
    deadline_monotonic: float | None = None,
) -> AwsCredentials:
    """Assume a customer's read-only cross-account IAM role with ExternalId via regional AWS STS."""
    validated_region = validate_aws_region(region)
    validated_arn, _ = validate_aws_role_arn(role_arn)
    validated_ext_id = validate_aws_external_id(external_id)
    clamped_duration = max(900, min(int(duration_seconds), 3600))
    safe_session_name = re.sub(r"[^\w+=,.@-]", "-", session_name)[:64] or "kavach-readonly"

    sts_url = f"https://sts.{validated_region}.amazonaws.com/"
    form_body = urlencode(
        {
            "Action": "AssumeRole",
            "Version": "2011-06-15",
            "RoleArn": validated_arn,
            "RoleSessionName": safe_session_name,
            "ExternalId": validated_ext_id,
            "DurationSeconds": str(clamped_duration),
        }
    ).encode("utf-8")

    headers = sign_aws_sigv4_headers(
        method="POST",
        url=sts_url,
        service="sts",
        region=validated_region,
        credentials=platform_credentials,
        body_bytes=form_body,
        content_type="application/x-www-form-urlencoded; charset=utf-8",
        extra_headers={"Accept": "application/xml"},
    )

    response = await http_client.request(
        "POST",
        sts_url,
        headers=headers,
        content=form_body,
        deadline_monotonic=deadline_monotonic,
    )

    if response.status_code != 200:
        err_code = "AssumeRoleFailed"
        err_msg = f"HTTP {response.status_code}"
        try:
            err_root = DefusedET.fromstring(response.content)
            err_code = _xml_text(err_root, "Code") or err_code
            err_msg = _xml_text(err_root, "Message") or err_msg
        except Exception:
            pass
        raise ConnectorError(
            f"AWS STS AssumeRole failed for role '{validated_arn}' in {validated_region}: {err_code} ({err_msg[:220]}).",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=502,
        )

    try:
        root = DefusedET.fromstring(response.content)
    except Exception as exc:
        raise ConnectorError(
            f"AWS STS AssumeRole returned malformed XML in {validated_region}.",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=502,
        ) from exc

    access_key = _xml_text(root, "AccessKeyId")
    secret_key = _xml_text(root, "SecretAccessKey")
    session_token = _xml_text(root, "SessionToken")
    expiration = _parse_iso_datetime(_xml_text(root, "Expiration"))

    if not access_key or not secret_key or not session_token:
        raise ConnectorError(
            f"AWS STS AssumeRole response was missing temporary session credentials for '{validated_arn}'.",
            code=ErrorCode.CONNECTOR_AUTH_FAILED,
            status_code=502,
        )

    return AwsCredentials(
        access_key_id=access_key,
        secret_access_key=secret_key,
        session_token=session_token,
        expiration=expiration,
    )
