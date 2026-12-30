"""Unit tests for onboarding wizard helpers, KB readiness gate, and TTFV metrics."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from app.services.onboarding_service import (
    build_install_commands,
    compute_minutes_between,
    evaluate_kb_readiness,
)


def test_kb_readiness_blocks_empty_kb_with_clear_message() -> None:
    empty = evaluate_kb_readiness(advisory_count=0, feeds_loaded=[])
    assert empty.ready is False
    assert empty.seed_bundle_loaded is False
    assert empty.block_reason is not None
    assert "zero findings" in empty.block_reason

    loaded = evaluate_kb_readiness(advisory_count=125, feeds_loaded=["nvd", "debian"])
    assert loaded.ready is True
    assert loaded.block_reason is None
    assert loaded.feeds_loaded == ["debian", "nvd"]


def test_install_commands_cover_all_platforms_and_use_download_endpoints() -> None:
    cmds = build_install_commands(api_origin="https://api.kavach.test", enrollment_token="tok_123")
    assert "/api/v1/agents/downloads/linux-amd64" in cmds["linux"]
    assert "/api/v1/agents/downloads/darwin-arm64" in cmds["macos"]
    assert "/api/v1/agents/downloads/windows-amd64.exe" in cmds["windows"]
    assert "tok_123" in cmds["linux"]
    assert "tok_123" in cmds["windows"]


def test_compute_minutes_between_handles_missing_and_elapsed() -> None:
    start = datetime(2026, 12, 30, 10, 0, 0, tzinfo=UTC)
    assert compute_minutes_between(start, None) is None
    assert compute_minutes_between(None, start) is None
    assert compute_minutes_between(start, start + timedelta(minutes=12, seconds=30)) == 12.5
