import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any

from packaging.version import InvalidVersion, Version

ALGORITHM_VERSION = "version-ranges-v1"
RANGE_FIELDS = (
    "version_scheme",
    "status",
    "introduced",
    "fixed",
    "last_affected",
    "start_including",
    "start_excluding",
    "end_including",
    "end_excluding",
    "excluded_versions",
    "exact_versions",
    "all_versions",
)
BOUNDARY_FIELDS = (
    "introduced",
    "fixed",
    "last_affected",
    "start_including",
    "start_excluding",
    "end_including",
    "end_excluding",
)
SEMVER_PATTERN = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)


def _version(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    return text[:255] if text else None


def _versions(value: Any) -> list[str]:
    if not isinstance(value, list):
        return []
    return list(dict.fromkeys(item for value in value if (item := _version(value))))


def ecosystem_scheme(ecosystem: Any) -> str:
    normalized = str(ecosystem or "").strip().lower()
    if normalized in {"pypi", "python"}:
        return "PEP440"
    if normalized in {"npm", "go"}:
        return "SEMVER"
    return "OPAQUE"


def cve_scheme(version_type: Any) -> str:
    normalized = str(version_type or "").strip().lower()
    if normalized in {"semver", "semantic"}:
        return "SEMVER"
    if normalized in {"pep440", "python"}:
        return "PEP440"
    return "OPAQUE"


def normalize_range(spec: dict) -> dict | None:
    normalized = {
        "version_scheme": str(spec.get("version_scheme") or "OPAQUE").upper()[:40],
        "status": str(spec.get("status") or "AFFECTED").upper(),
        **{key: _version(spec.get(key)) for key in BOUNDARY_FIELDS},
        "excluded_versions": _versions(spec.get("excluded_versions")),
        "exact_versions": _versions(spec.get("exact_versions")),
        "all_versions": bool(spec.get("all_versions", False)),
    }
    if normalized["status"] not in {"AFFECTED", "UNAFFECTED"}:
        return None
    if normalized["exact_versions"] and (
        normalized["all_versions"] or any(normalized[key] for key in BOUNDARY_FIELDS)
    ):
        return None
    if not (
        normalized["all_versions"]
        or normalized["exact_versions"]
        or any(normalized[key] for key in BOUNDARY_FIELDS)
    ):
        return None
    return normalized


def range_identity(spec: dict) -> str:
    normalized = normalize_range(spec)
    if normalized is None:
        raise ValueError("A version range requires an explicit boundary or version marker")
    serialized = json.dumps(normalized, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode()).hexdigest()


def osv_version_ranges(affected: dict) -> list[dict]:
    package = affected.get("package") or {}
    scheme = ecosystem_scheme(package.get("ecosystem"))
    output = []
    for source_range in affected.get("ranges") or []:
        source_type = str(source_range.get("type") or "").upper()
        range_scheme = "SEMVER" if source_type == "SEMVER" else scheme
        current: dict | None = None
        events = source_range.get("events") or []
        for event in events:
            if not isinstance(event, dict):
                continue
            if event.get("introduced") is not None:
                if current:
                    normalized = normalize_range(current)
                    if normalized:
                        output.append(normalized)
                introduced = _version(event.get("introduced"))
                current = {"version_scheme": range_scheme}
                if introduced != "0":
                    current["introduced"] = introduced
                if len(events) == 1 and introduced == "0":
                    current["all_versions"] = True
            elif event.get("fixed") is not None or event.get("last_affected") is not None:
                current = current or {"version_scheme": range_scheme}
                key = "fixed" if event.get("fixed") is not None else "last_affected"
                current[key] = event.get(key)
                normalized = normalize_range(current)
                if normalized:
                    output.append(normalized)
                current = None
        if current:
            normalized = normalize_range(current)
            if normalized:
                output.append(normalized)
    exact_versions = _versions(affected.get("versions"))
    if exact_versions:
        output.append({"version_scheme": scheme, "exact_versions": exact_versions})
    return output


def cve_version_ranges(affected: dict) -> list[dict]:
    output = []
    default_status = str(affected.get("defaultStatus") or "").upper()
    versions = affected.get("versions") or []
    if not versions and default_status in {"AFFECTED", "UNAFFECTED"}:
        return [{"status": default_status, "all_versions": True}]
    for entry in versions:
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("status") or default_status).upper()
        if status not in {"AFFECTED", "UNAFFECTED"}:
            continue
        scheme = cve_scheme(entry.get("versionType") or affected.get("versionType"))
        spec = {"version_scheme": scheme, "status": status}
        if entry.get("lessThan") is not None:
            spec["introduced"] = entry.get("version")
            spec["fixed"] = entry.get("lessThan")
        elif entry.get("lessThanOrEqual") is not None:
            spec["introduced"] = entry.get("version")
            spec["last_affected"] = entry.get("lessThanOrEqual")
        else:
            spec["exact_versions"] = [entry.get("version")]
        normalized = normalize_range(spec)
        if normalized:
            output.append(normalized)
    return output


def github_version_range(expression: Any, ecosystem: Any, first_patched: Any) -> list[dict]:
    text = str(expression or "").strip()
    if not text:
        return []
    spec: dict = {"version_scheme": ecosystem_scheme(ecosystem)}
    exact_versions = []
    for part in text.split(","):
        match = re.fullmatch(r"\s*(<=|>=|<|>|=)\s*([^\s,]+)\s*", part)
        if not match:
            return []
        operator, version = match.groups()
        key = {
            ">=": "start_including",
            ">": "start_excluding",
            "<": "end_excluding",
            "<=": "end_including",
        }.get(operator)
        if key is None:
            exact_versions.append(version)
        elif spec.get(key) is not None:
            return []
        else:
            spec[key] = version
    if exact_versions:
        if len(spec) > 1:
            return []
        spec["exact_versions"] = exact_versions
    elif first_patched:
        spec["fixed"] = first_patched
    normalized = normalize_range(spec)
    return [normalized] if normalized else []


def compare_versions(left: str, right: str, scheme: str) -> int | None:
    if left == right:
        return 0
    if scheme not in {"SEMVER", "PEP440"}:
        return None
    if scheme == "SEMVER":
        if not SEMVER_PATTERN.fullmatch(left) or not SEMVER_PATTERN.fullmatch(right):
            return None
        left = left.split("+", 1)[0]
        right = right.split("+", 1)[0]
    try:
        left_version = Version(left)
        right_version = Version(right)
    except InvalidVersion:
        return None
    return (left_version > right_version) - (left_version < right_version)


def _field(range_value: Any, key: str) -> Any:
    value = range_value.get(key) if isinstance(range_value, dict) else getattr(range_value, key)
    if key == "status":
        return value or "AFFECTED"
    return value


def range_contains(range_value: Any, version: str) -> bool | None:
    scheme = str(_field(range_value, "version_scheme") or "OPAQUE").upper()
    exact_versions = _field(range_value, "exact_versions") or []
    if exact_versions:
        comparisons = [compare_versions(version, item, scheme) for item in exact_versions]
        return True if 0 in comparisons else False
    excluded_versions = _field(range_value, "excluded_versions") or []
    if 0 in [compare_versions(version, item, scheme) for item in excluded_versions]:
        return False
    if _field(range_value, "all_versions"):
        return True
    comparisons = []
    for key, operator in (
        ("introduced", ">="),
        ("start_including", ">="),
        ("start_excluding", ">"),
        ("fixed", "<"),
        ("last_affected", "<="),
        ("end_including", "<="),
        ("end_excluding", "<"),
    ):
        boundary = _field(range_value, key)
        if boundary is None:
            continue
        comparison = compare_versions(version, str(boundary), scheme)
        if comparison is None:
            return None
        matches = {
            ">=": comparison >= 0,
            ">": comparison > 0,
            "<": comparison < 0,
            "<=": comparison <= 0,
        }[operator]
        comparisons.append(matches)
    return all(comparisons) if comparisons else None


@dataclass
class VersionMatchResult:
    status: str
    confidence: float
    reasons: list[str]
    manual_review_required: bool
    algorithm_version: str = ALGORITHM_VERSION
    matched_range_indexes: list[int] = field(default_factory=list)


def evaluate_version_ranges(
    version: str | None,
    ranges: list[Any],
    *,
    exact_product: bool,
    applicability_complete: bool = True,
    installed_patches: list[str] | None = None,
) -> VersionMatchResult:
    if not exact_product:
        return VersionMatchResult(
            "UNKNOWN",
            0.30,
            ["Product identity is not exact; fuzzy names cannot produce DIRECT_MATCH"],
            True,
        )
    if not version or not ranges:
        return VersionMatchResult(
            "POTENTIAL_MATCH",
            0.60,
            ["Exact product identity, but version or structured range evidence is incomplete"],
            True,
        )
    patches = installed_patches or []
    for index, range_value in enumerate(ranges):
        fixed = _field(range_value, "fixed")
        if (
            _field(range_value, "status") == "AFFECTED"
            and fixed
            and any(
                compare_versions(patch, str(fixed), str(_field(range_value, "version_scheme"))) == 0
                for patch in patches
            )
        ):
            return VersionMatchResult(
                "NOT_AFFECTED",
                0.99,
                ["A confirmed installed patch matches the fixed version"],
                False,
                matched_range_indexes=[index],
            )
    evaluations = [
        (index, item, range_contains(item, version)) for index, item in enumerate(ranges)
    ]
    for index, item, contained in evaluations:
        if contained is True and _field(item, "status") == "UNAFFECTED":
            return VersionMatchResult(
                "NOT_AFFECTED",
                0.99,
                ["An authoritative source explicitly marks this version unaffected"],
                False,
                matched_range_indexes=[index],
            )
    affected = [
        index
        for index, item, contained in evaluations
        if contained is True and _field(item, "status") == "AFFECTED"
    ]
    if affected:
        if applicability_complete:
            return VersionMatchResult(
                "DIRECT_MATCH",
                0.95,
                ["Exact product identity and installed version match an affected range"],
                False,
                matched_range_indexes=affected,
            )
        return VersionMatchResult(
            "POTENTIAL_MATCH",
            0.70,
            ["Product and version match, but applicability conditions are incomplete"],
            True,
            matched_range_indexes=affected,
        )
    if any(contained is None for _, _, contained in evaluations):
        return VersionMatchResult(
            "POTENTIAL_MATCH",
            0.70,
            ["The version scheme is unsupported or a boundary cannot be compared"],
            True,
        )
    if any(_field(item, "status") == "AFFECTED" for _, item, _ in evaluations):
        return VersionMatchResult(
            "NOT_AFFECTED",
            0.95,
            ["The installed version is outside all authoritative affected ranges"],
            False,
        )
    return VersionMatchResult(
        "UNKNOWN",
        0.60,
        ["Available ranges do not provide positive affected or unaffected evidence"],
        True,
    )
