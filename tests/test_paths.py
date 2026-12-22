"""Secret path and namespace prefix tests."""

from __future__ import annotations

import pytest

from vaultgate.paths import PathError, normalize_path, normalize_prefix, path_in_scope


def test_normalize_nested_secret_path() -> None:
    assert normalize_path("prod/payments/stripe_key") == "prod/payments/stripe_key"


def test_normalize_rejects_empty_and_traversal_like_paths() -> None:
    with pytest.raises(PathError):
        normalize_path("")
    with pytest.raises(PathError):
        normalize_path("/prod/key")
    with pytest.raises(PathError):
        normalize_path("prod//key")
    with pytest.raises(PathError):
        normalize_path("prod/key/")


def test_prefix_scope_matching() -> None:
    assert path_in_scope("prod/payments/stripe_key", "prod")
    assert path_in_scope("prod/payments/stripe_key", "prod/payments")
    assert path_in_scope("prod/payments/stripe_key", "*")
    assert not path_in_scope("staging/payments/stripe_key", "prod")
    assert not path_in_scope("production/key", "prod")


def test_normalize_prefix_star() -> None:
    assert normalize_prefix("*") == "*"
    assert normalize_prefix("prod/") == "prod"
