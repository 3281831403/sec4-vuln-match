"""Offline matching of component versions against advisory ranges."""

from __future__ import annotations

import re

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


def _normalize_name(name):
    """Return a comparison form for a package name."""
    return re.sub(r"[-_.]+", "-", str(name).strip().lower())


def _prerelease_key(pre):
    """Build an orderable key for a prerelease suffix."""
    if not pre:
        return (1,)
    parts = []
    for token in pre.split("."):
        if token.isdigit():
            parts.append((0, int(token)))
        else:
            parts.append((1, token))
    return (0, tuple(parts))


def _version_tuple(value):
    """Accept either a version string or an already parsed tuple."""
    if isinstance(value, tuple) and len(value) == 4:
        return value
    return parse_version(value)


def _empty_range(raw):
    """Build the representation used for a range with no versions."""
    return {
        "lower": None,
        "upper": None,
        "include_lower": False,
        "include_upper": False,
        "empty": True,
        "raw": raw,
    }


def parse_version(text):
    """Parse a version string into a major, minor, patch, prerelease tuple."""
    if not isinstance(text, str):
        raise TypeError("version must be text")

    raw = text.strip()
    if raw[:1] in ("v", "V"):
        raw = raw[1:]

    core, _, prerelease = raw.partition("-")
    if not core:
        raise ValueError("version is empty")

    fields = core.split(".")
    numbers = []
    for field in fields[:3]:
        if not field.isdigit():
            raise ValueError("version segment is not numeric: " + field)
        numbers.append(int(field))

    while len(numbers) < 3:
        numbers.append(0)

    return (numbers[0], numbers[1], numbers[2], prerelease)


def compare(a, b):
    """Compare two versions and return a negative, zero, or positive value."""
    left = _version_tuple(a)
    right = _version_tuple(b)

    for segment_left, segment_right in zip(left[:3], right[:3]):
        if segment_left < segment_right:
            return -1
        if segment_left > segment_right:
            return 1

    key_left = _prerelease_key(left[3])
    key_right = _prerelease_key(right[3])
    if key_left < key_right:
        return -1
    if key_left > key_right:
        return 1
    return 0


def parse_range(spec):
    """Parse a range expression into lower and upper bounds."""
    if not isinstance(spec, str):
        raise TypeError("range must be text")

    text = spec.strip()
    if not text:
        return _empty_range(text)

    if text in ("*", "x", "X"):
        return {
            "lower": None,
            "upper": None,
            "include_lower": False,
            "include_upper": False,
            "empty": False,
            "raw": text,
        }

    if text[0] in "[(":
        if text[-1] not in "])":
            raise ValueError("range is missing a closing bracket")

        inner = text[1:-1].strip()
        if "," not in inner:
            if not inner:
                return _empty_range(text)
            raise ValueError("range needs a comma between bounds")

        low_text, high_text = inner.split(",", 1)
        lower = parse_version(low_text) if low_text.strip() else None
        upper = parse_version(high_text) if high_text.strip() else None

        return {
            "lower": lower,
            "upper": upper,
            "include_lower": text[0] == "[",
            "include_upper": text[-1] == "]",
            "empty": False,
            "raw": text,
        }

    lower = None
    upper = None
    include_lower = False
    include_upper = False
    tokens = [token for token in re.split(r"[,\s]+", text) if token]
    if not tokens:
        raise ValueError("range is empty")

    for token in tokens:
        for operator in (">=", "<=", ">", "<", "="):
            if token.startswith(operator):
                value = parse_version(token[len(operator):])
                if operator in (">", ">="):
                    lower = value
                    include_lower = operator == ">="
                elif operator == "=":
                    lower = value
                    upper = value
                    include_lower = True
                    include_upper = True
                else:
                    upper = value
                    include_upper = operator == "<="
                break
        else:
            raise ValueError("range token is not a comparison: " + token)

    return {
        "lower": lower,
        "upper": upper,
        "include_lower": include_lower,
        "include_upper": include_upper,
        "empty": False,
        "raw": text,
    }


def in_range(version, rng):
    """Return whether a version falls inside a parsed range."""
    if rng.get("empty"):
        return False
    parsed = _version_tuple(version)
    lower = rng.get("lower")
    upper = rng.get("upper")

    if lower is not None:
        relation = compare(parsed, lower)
        if relation < 0:
            return False
        if relation == 0 and not rng.get("include_lower", False):
            return False

    if upper is not None:
        relation = compare(parsed, upper)
        if relation > 0:
            return False
        if relation == 0 and not rng.get("include_upper", False):
            return False

    return True


def check_prerelease(version, policy):
    """Return whether a version is allowed by a prerelease policy."""
    parsed = _version_tuple(version)
    policy_text = str(policy).strip().lower()

    if policy_text in ("allow", "include", "permit"):
        return True
    if policy_text in ("deny", "exclude", "stable"):
        return parsed[3] == ""
    raise ValueError("unknown prerelease policy: " + str(policy))


def match(cve, component):
    """Return whether a component is affected by a vulnerability record."""
    cve_name = _normalize_name(cve.get("package") or cve.get("name") or "")
    component_name = _normalize_name(
        component.get("name") or component.get("package") or ""
    )
    if cve_name != component_name:
        return False

    spec = cve.get("range") or cve.get("affected") or ""
    policy = cve.get("prerelease", "deny")
    version = component.get("version") or ""

    if not check_prerelease(version, policy):
        return False
    return in_range(version, parse_range(spec))


def validate_range(spec):
    """Return a list of problems found in a range expression."""
    issues = []
    if not isinstance(spec, str) or not spec.strip():
        issues.append("range is empty")
        return issues
    try:
        parse_range(spec)
    except (TypeError, ValueError) as exc:
        issues.append(str(exc))
    return issues


def _component_key(component):
    """Build a stable result key for a component."""
    name = str(component.get("name") or component.get("package") or "")
    version = str(component.get("version") or "")
    return name + "@" + version


def match_batch(cves, components):
    """Match every component against every vulnerability record."""
    results = {}

    for component in components:
        hits = []
        for cve in cves:
            if match(cve, component):
                hits.append(cve.get("id"))
        results[_component_key(component)] = hits

    return results