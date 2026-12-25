"""Helpers for errors that come back from AWS."""

from collections.abc import Callable

from botocore.exceptions import ClientError


def short_reason(error: Exception) -> str:
    """AWS error messages can contain account details, so keep only the error code."""
    if isinstance(error, ClientError):
        return error.response["Error"]["Code"]
    return type(error).__name__


def none_if_missing(call: Callable, missing_code: str, **arguments) -> dict | None:
    """AWS reports "this was never set up" as an error. Return None for that one error only."""
    try:
        return call(**arguments)
    except ClientError as error:
        if short_reason(error) == missing_code:
            return None
        raise
