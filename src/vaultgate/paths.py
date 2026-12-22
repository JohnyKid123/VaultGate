"""Secret path parsing and namespace-prefix authorization."""

from __future__ import annotations

import re

PATH_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}(?:/[A-Za-z0-9][A-Za-z0-9._-]{0,62})*$")
MAX_PATH_LENGTH = 255


class PathError(ValueError):
    """Raised when a secret path or namespace prefix is invalid."""


def normalize_path(path: str) -> str:
    candidate = path.strip()
    if not candidate:
        raise PathError("secret path must not be empty")
    if len(candidate) > MAX_PATH_LENGTH:
        raise PathError("secret path exceeds 255 characters")
    if candidate.startswith("/") or candidate.endswith("/") or "//" in candidate:
        raise PathError("secret path must not contain empty segments")
    if not PATH_PATTERN.fullmatch(candidate):
        raise PathError(
            "secret path may contain letters, digits, '.', '_' and '-' "
            "separated by single slashes"
        )
    return candidate


def normalize_prefix(prefix: str) -> str:
    candidate = prefix.strip()
    if candidate in {"", "*"}:
        return "*"
    return normalize_path(candidate.rstrip("/"))


def path_in_scope(path: str, prefix: str) -> bool:
    """Return True if ``path`` is covered by a lease namespace prefix."""
    if prefix == "*":
        return True
    return path == prefix or path.startswith(f"{prefix}/")
