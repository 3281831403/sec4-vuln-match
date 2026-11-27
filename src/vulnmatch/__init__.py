"""Public package interface for the offline vulnerability matcher."""

from .match import (
    check_prerelease,
    compare,
    in_range,
    match,
    match_batch,
    parse_range,
    parse_version,
    validate_range,
)

__all__ = [
    "parse_version",
    "compare",
    "parse_range",
    "in_range",
    "check_prerelease",
    "match",
    "validate_range",
    "match_batch",
]

__version__ = "0.1.0"