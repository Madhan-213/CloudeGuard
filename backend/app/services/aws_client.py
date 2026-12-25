"""Secure AWS Boto3 session factory with read-only validation and retry backoff.

Never logs, returns, or persists AWS secret keys or session tokens.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Optional

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError, ProfileNotFound

from app.config import get_settings
from app.schemas.aws import AWSConnectionConfig, AWSIdentityResponse
from app.utils.logging import redact_secrets


logger = logging.getLogger(__name__)


def build_botocore_config(max_attempts: Optional[int] = None) -> Config:
    """Create a Botocore Config with adaptive retry and bounded timeouts."""
    settings = get_settings()
    return Config(
        retries={
            "max_attempts": max_attempts or settings.aws_max_attempts,
            "mode": "adaptive",
        },
        connect_timeout=settings.aws_connect_timeout,
        read_timeout=settings.aws_read_timeout,
        user_agent_extra="CloudGuard-Auditor/1.0",
    )


def list_local_profiles() -> list[str]:
    """List AWS CLI configured profile names (names only, never credentials)."""
    try:
        session = boto3.Session()
        return sorted(session.available_profiles)
    except Exception:
        return []


def infer_partition(arn: str, region: str) -> str:
    if arn.startswith("arn:aws-us-gov:"):
        return "aws-us-gov"
    if arn.startswith("arn:aws-cn:"):
        return "aws-cn"
    if region.startswith("us-gov-"):
        return "aws-us-gov"
    if region.startswith("cn-"):
        return "aws-cn"
    return "aws"


class AWSClientManager:
    """Creates least-privilege Boto3 sessions and region-scoped service clients."""

    def __init__(self, conn: Optional[AWSConnectionConfig] = None) -> None:
        self.conn = conn or AWSConnectionConfig()
        self.config = build_botocore_config()
        self._session: Optional[boto3.Session] = None

    def get_session(self) -> boto3.Session:
        """Build or reuse an in-memory Boto3 Session without persisting secrets."""
        if self._session is not None:
            return self._session

        region = self.conn.region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
        method = self.conn.auth_method

        if method == "profile":
            if not self.conn.profile_name:
                raise ValueError("Profile name is required when auth_method='profile'.")
            self._session = boto3.Session(profile_name=self.conn.profile_name, region_name=region)
        elif method == "sts_session":
            if not (self.conn.aws_access_key_id and self.conn.aws_secret_access_key):
                raise ValueError("Temporary STS access key and secret key are required.")
            self._session = boto3.Session(
                aws_access_key_id=self.conn.aws_access_key_id,
                aws_secret_access_key=self.conn.aws_secret_access_key,
                aws_session_token=self.conn.aws_session_token,
                region_name=region,
            )
        elif method == "sts_assume_role":
            if not self.conn.role_arn:
                raise ValueError("role_arn is required when auth_method='sts_assume_role'.")
            base_kwargs: dict[str, Any] = {"region_name": region}
            if self.conn.profile_name:
                base_kwargs["profile_name"] = self.conn.profile_name
            base_session = boto3.Session(**base_kwargs)
            sts = base_session.client("sts", region_name=region, config=self.config)
            assume_kwargs: dict[str, Any] = {
                "RoleArn": self.conn.role_arn,
                "RoleSessionName": self.conn.role_session_name or "CloudGuardAuditSession",
                "DurationSeconds": 3600,
            }
            if self.conn.external_id:
                assume_kwargs["ExternalId"] = self.conn.external_id
            creds = sts.assume_role(**assume_kwargs)["Credentials"]
            self._session = boto3.Session(
                aws_access_key_id=creds["AccessKeyId"],
                aws_secret_access_key=creds["SecretAccessKey"],
                aws_session_token=creds["SessionToken"],
                region_name=region,
            )
        else:
            # default_chain | env | iam_role all resolve cleanly via Boto3's provider chain
            self._session = boto3.Session(region_name=region)

        return self._session

    def client(self, service_name: str, region_name: Optional[str] = None) -> Any:
        """Return a configured Boto3 client for the given AWS service and region."""
        session = self.get_session()
        target_region = region_name or self.conn.region or session.region_name or "us-east-1"
        return session.client(service_name, region_name=target_region, config=self.config)

    def validate_identity(self) -> AWSIdentityResponse:
        """Validate AWS credentials using sts:GetCallerIdentity."""
        profiles = list_local_profiles()
        region = self.conn.region or os.getenv("AWS_REGION") or os.getenv("AWS_DEFAULT_REGION") or "us-east-1"
        try:
            sts = self.client("sts", region_name=region)
            identity = sts.get_caller_identity()
            arn = identity.get("Arn", "")
            account_id = identity.get("Account", "")
            user_id = identity.get("UserId", "")
            logger.info(
                "AWS identity validated via %s (account=%s, region=%s)",
                self.conn.auth_method,
                account_id,
                region,
            )
            return AWSIdentityResponse(
                connected=True,
                account_id=account_id,
                arn=arn,
                user_id=user_id,
                partition=infer_partition(arn, region),
                region=region,
                auth_method=self.conn.auth_method,
                available_profiles=profiles,
            )
        except (NoCredentialsError,) as exc:
            return AWSIdentityResponse(
                connected=False,
                region=region,
                auth_method=self.conn.auth_method,
                error="No AWS credentials found in the configured provider chain. Configure an AWS CLI profile, IAM role, environment variables, or use Demo Mode.",
                available_profiles=profiles,
            )
        except ProfileNotFound as exc:
            return AWSIdentityResponse(
                connected=False,
                region=region,
                auth_method=self.conn.auth_method,
                error=redact_secrets(str(exc)),
                available_profiles=profiles,
            )
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "ClientError")
            msg = exc.response.get("Error", {}).get("Message", str(exc))
            return AWSIdentityResponse(
                connected=False,
                region=region,
                auth_method=self.conn.auth_method,
                error=redact_secrets(f"{code}: {msg}"),
                available_profiles=profiles,
            )
        except (BotoCoreError, ValueError) as exc:
            return AWSIdentityResponse(
                connected=False,
                region=region,
                auth_method=self.conn.auth_method,
                error=redact_secrets(str(exc)),
                available_profiles=profiles,
            )


def classify_client_error(exc: Exception) -> tuple[str, str]:
    """Return (error_code, sanitized_message) for AWS ClientError / BotoCoreError."""
    if isinstance(exc, ClientError):
        err = exc.response.get("Error", {})
        code = str(err.get("Code", "ClientError"))
        msg = redact_secrets(str(err.get("Message", str(exc))))
        return code, msg
    return type(exc).__name__, redact_secrets(str(exc))


def is_access_denied(error_code: str) -> bool:
    return error_code in {
        "AccessDenied",
        "AccessDeniedException",
        "UnauthorizedOperation",
        "AuthFailure",
        "Client.UnauthorizedOperation",
    }


def is_throttling(error_code: str) -> bool:
    return error_code in {
        "Throttling",
        "ThrottlingException",
        "RequestLimitExceeded",
        "TooManyRequestsException",
        "SlowDown",
    }
