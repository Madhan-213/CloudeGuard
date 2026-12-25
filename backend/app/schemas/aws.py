"""Pydantic schemas for AWS authentication and validation."""

from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, Field


AuthMethod = Literal[
    "default_chain",
    "profile",
    "env",
    "iam_role",
    "sts_assume_role",
    "sts_session",
]


class AWSConnectionConfig(BaseModel):
    """Transient AWS authentication config (never persisted to DB or logged)."""

    auth_method: AuthMethod = "default_chain"
    profile_name: Optional[str] = Field(default=None, max_length=128)
    region: str = Field(default="us-east-1", max_length=32)
    role_arn: Optional[str] = Field(default=None, max_length=256)
    external_id: Optional[str] = Field(default=None, max_length=256)
    role_session_name: str = Field(default="CloudGuardAuditSession", max_length=64)
    # Optional transient STS credentials (never stored or echoed!)
    aws_access_key_id: Optional[str] = Field(default=None, max_length=128, repr=False)
    aws_secret_access_key: Optional[str] = Field(default=None, max_length=256, repr=False)
    aws_session_token: Optional[str] = Field(default=None, max_length=4096, repr=False)


class AWSIdentityResponse(BaseModel):
    """Safe caller identity metadata from STS GetCallerIdentity."""

    connected: bool
    account_id: Optional[str] = None
    arn: Optional[str] = None
    user_id: Optional[str] = None
    partition: str = "aws"
    region: str = "us-east-1"
    auth_method: str = "default_chain"
    is_demo_available: bool = True
    error: Optional[str] = None
    available_profiles: list[str] = Field(default_factory=list)
