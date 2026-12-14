"""Pydantic request/response models for the pentest-agent API.

These mirror the CLI's parameters and the interactive prompts that the CLI used
to collect via input(): authorization, DREAD ratings, and CVSS vectors all become
explicit request fields here.
"""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    """Start a scan. Mirrors `run_agent` / `run_full_scan` arguments.

    `mode="agent"` is the LLM-driven step loop (uses `max_steps`);
    `mode="full"` is the deterministic exhaustive sweep (uses `max_actions`).
    """

    target: str = Field(default="http://127.0.0.1:3000", examples=["http://127.0.0.1:3000"])
    mode: Literal["agent", "full"] = "agent"
    max_steps: int = Field(default=10, ge=1, le=30, description="agent mode only")
    max_actions: int = Field(default=500, ge=1, le=5000, description="full mode only")
    authorized: bool = Field(
        default=False,
        description="Required true for any non-loopback target: you attest written "
        "authorization to actively test that host. Loopback targets ignore this.",
    )
    auth_header: str | None = Field(
        default=None,
        description='Optional header sent on every tool call, e.g. "Authorization: Bearer <token>".',
        examples=["Authorization: Bearer eyJ..."],
    )
    juiceshop_auto_login: bool = Field(
        default=False,
        description="Default Juice Shop target only: register a throwaway account and log in.",
    )
    username: str | None = Field(
        default=None,
        description="Username/email to log in with (any real target). Combined with "
        "`password` to obtain an authenticated session before scanning.",
    )
    password: str | None = Field(
        default=None,
        description="Password for `username`. Sent only to the target origin, never "
        "logged, and never persisted to disk.",
    )
    login_url: str | None = Field(
        default=None,
        description="Login endpoint the credentials are POSTed to (e.g. "
        "https://host/rest/user/login). Must be on the target origin. If omitted, "
        "the first same-origin login form on the target is used.",
        examples=["http://127.0.0.1:3000/rest/user/login"],
    )
    username_field: str | None = Field(
        default=None,
        description="Form/JSON field name for the username (default guessed, e.g. "
        '"email" or "username").',
    )
    password_field: str | None = Field(
        default=None, description='Form/JSON field name for the password (default "password").'
    )
    credential_role: Literal["user", "admin"] | None = Field(
        default=None,
        description="Label only, recorded in the run log to note which role the "
        "supplied credentials belong to. Does not change tool behaviour.",
    )


class JobSummary(BaseModel):
    job_id: str
    target: str
    mode: str
    status: Literal["queued", "running", "completed", "failed", "cancelled"]
    created_at: str
    started_at: str | None = None
    finished_at: str | None = None
    error: str | None = None
    findings: int | None = None
    severity_counts: dict[str, int] | None = None


class JobDetail(JobSummary):
    max_steps: int | None = None
    max_actions: int | None = None
    model: str | None = None


class DreadRatings(BaseModel):
    """Five analyst DREAD ratings, each 0-10 (see scoring.DREAD_KEYS/DREAD_GUIDANCE)."""

    damage: float = Field(ge=0, le=10)
    reproducibility: float = Field(ge=0, le=10)
    exploitability: float = Field(ge=0, le=10)
    affected_users: float = Field(ge=0, le=10)
    discoverability: float = Field(ge=0, le=10)


class VerifyRequest(BaseModel):
    """Promote one finding to verified memory (replaces CLI --promote-finding)."""

    confirm: bool = Field(
        ...,
        description="Must be true: the operator attests they independently reproduced "
        "this finding against the target before promoting it.",
    )
    dread: DreadRatings | None = Field(
        default=None, description="Optional DREAD ratings to attach on promotion."
    )


class CvssAssessmentRequest(BaseModel):
    """Record a human-assessed, type-level CVSS v3.1 vector (replaces --assess-cvss)."""

    tool: str
    name: str
    vector: str = Field(
        ..., examples=["CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"]
    )
    note: str | None = None


class MessageResponse(BaseModel):
    detail: str
