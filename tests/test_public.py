from vulnmatch import (
    compare,
    in_range,
    match,
    match_batch,
    parse_range,
    parse_version,
)


def test_parse_version_fills_missing_segments():
    assert parse_version("1.2") == (1, 2, 0, "")


def test_compare_orders_numeric_segments():
    assert compare("1.10.0", "1.2.0") > 0


def test_in_range_honors_open_upper_bound():
    rng = parse_range("[1.0.0,2.0.0)")
    assert in_range("1.5.0", rng) is True
    assert in_range("2.0.0", rng) is False


def test_match_normalizes_component_package_case():
    cve = {
        "id": "CVE-2026-0001",
        "package": "Django",
        "range": "[1.0.0,2.0.0]",
        "prerelease": "deny",
    }
    component = {"name": "django", "version": "1.5.0"}
    assert match(cve, component) is True


def test_match_batch_returns_independent_component_results():
    cves = [
        {
            "id": "CVE-2026-0002",
            "package": "alpha",
            "range": "[1.0.0,2.0.0]",
            "prerelease": "deny",
        }
    ]
    components = [
        {"name": "alpha", "version": "1.5.0"},
        {"name": "beta", "version": "1.5.0"},
    ]
    result = match_batch(cves, components)
    assert result["alpha@1.5.0"] == ["CVE-2026-0002"]
    assert result["beta@1.5.0"] == []