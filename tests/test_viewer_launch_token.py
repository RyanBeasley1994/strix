"""Tests for the viewer's one-time launch tokens (mint/consume, pure functions)."""

from __future__ import annotations

from typing import TYPE_CHECKING

from strix.interface.viewer import server


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _state(tmp_path: Path) -> server._ViewerState:
    run_dir = tmp_path / "strix_runs" / "alpha"
    run_dir.mkdir(parents=True)
    return server._ViewerState(run_dir, tmp_path / "assets")


def test_a_minted_token_is_consumed_exactly_once(tmp_path: Path) -> None:
    state = _state(tmp_path)
    token = server._mint_launch_token(state)

    assert server._consume_launch_token(state, token) is True
    assert server._consume_launch_token(state, token) is False


def test_an_unknown_or_empty_token_is_never_consumed(tmp_path: Path) -> None:
    state = _state(tmp_path)
    server._mint_launch_token(state)

    assert server._consume_launch_token(state, "not-a-real-token") is False
    assert server._consume_launch_token(state, "") is False


def test_an_expired_token_is_rejected_and_removed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = _state(tmp_path)
    token = server._mint_launch_token(state)
    real_monotonic = server.time.monotonic()
    monkeypatch.setattr(  # type: ignore[attr-defined]
        server.time, "monotonic", lambda: real_monotonic + server.LAUNCH_TOKEN_TTL_SECONDS + 1
    )

    assert server._consume_launch_token(state, token) is False
    # Gone either way, so a second attempt (even before advancing the clock again) still fails.
    assert token not in state.pending_tokens


def test_minting_sweeps_other_expired_entries(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    state = _state(tmp_path)
    stale = server._mint_launch_token(state)
    real_monotonic = server.time.monotonic()
    monkeypatch.setattr(  # type: ignore[attr-defined]
        server.time, "monotonic", lambda: real_monotonic + server.LAUNCH_TOKEN_TTL_SECONDS + 1
    )

    fresh = server._mint_launch_token(state)

    assert stale not in state.pending_tokens
    assert fresh in state.pending_tokens


def test_token_presented_accepts_the_long_lived_token_without_consuming_it(tmp_path: Path) -> None:
    state = _state(tmp_path)
    assert server._consume_launch_token(state, state.session_token) is False
