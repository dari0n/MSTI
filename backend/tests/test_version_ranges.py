from copy import deepcopy

import pytest
from sqlalchemy import func, select

from app.connectors.builtin import OSVConnector
from app.models.intelligence import AffectedVersionRange, VulnerabilitySnapshot
from app.schemas.intelligence import SourceCreate
from app.services.chats import matches_vendor_product_filter
from app.services.intelligence import create_source, ingest_record
from app.services.version_ranges import (
    cve_version_ranges,
    evaluate_version_ranges,
    github_version_range,
    osv_version_ranges,
)

SEMVER_RANGE = {
    "version_scheme": "SEMVER",
    "start_including": "1.0.0",
    "end_excluding": "1.2.3",
    "fixed": "1.2.3",
    "excluded_versions": ["1.1.0"],
}


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        ("0.9.9", "NOT_AFFECTED"),
        ("1.0.0", "DIRECT_MATCH"),
        ("1.1.0", "NOT_AFFECTED"),
        ("1.2.2", "DIRECT_MATCH"),
        ("1.2.3", "NOT_AFFECTED"),
    ],
)
def test_semver_boundaries_and_exclusions(version, expected):
    result = evaluate_version_ranges(version, [SEMVER_RANGE], exact_product=True)

    assert result.status == expected


def test_installed_fixed_patch_is_positive_not_affected_evidence():
    result = evaluate_version_ranges(
        "1.2.2",
        [SEMVER_RANGE],
        exact_product=True,
        installed_patches=["1.2.3"],
    )

    assert result.status == "NOT_AFFECTED"
    assert "installed patch" in result.reasons[0]


def test_explicit_unaffected_version_overrides_affected_range():
    unaffected = {
        "version_scheme": "SEMVER",
        "status": "UNAFFECTED",
        "exact_versions": ["1.2.2"],
    }

    result = evaluate_version_ranges("1.2.2", [SEMVER_RANGE, unaffected], exact_product=True)

    assert result.status == "NOT_AFFECTED"


def test_opaque_versions_do_not_use_lexicographic_comparison():
    result = evaluate_version_ranges(
        "release-10",
        [{"version_scheme": "OPAQUE", "introduced": "release-2", "fixed": "release-11"}],
        exact_product=True,
    )

    assert result.status == "POTENTIAL_MATCH"
    assert result.manual_review_required is True


def test_fuzzy_product_and_missing_ranges_never_create_direct_match():
    fuzzy = evaluate_version_ranges("1.1.1", [SEMVER_RANGE], exact_product=False)
    incomplete = evaluate_version_ranges("1.1.1", [], exact_product=True)

    assert fuzzy.status == "UNKNOWN"
    assert incomplete.status == "POTENTIAL_MATCH"


def test_cve_and_github_structured_ranges_are_normalized_conservatively():
    cve_ranges = cve_version_ranges(
        {
            "versions": [
                {
                    "version": "1.0.0",
                    "status": "affected",
                    "lessThan": "1.2.3",
                    "versionType": "semver",
                },
                {"version": "9.0.0", "status": "unaffected", "versionType": "semver"},
            ]
        }
    )
    github_ranges = github_version_range(">= 1.0.0, < 1.2.3", "npm", "1.2.3")

    assert cve_ranges[0]["introduced"] == "1.0.0"
    assert cve_ranges[0]["fixed"] == "1.2.3"
    assert cve_ranges[1]["status"] == "UNAFFECTED"
    assert github_ranges[0]["start_including"] == "1.0.0"
    assert github_ranges[0]["end_excluding"] == "1.2.3"
    assert github_version_range(">= 1.0.0 || < 2.0.0", "npm", None) == []


def test_osv_multiple_intervals_and_zero_introduction():
    ranges = osv_version_ranges(
        {
            "package": {"ecosystem": "npm", "name": "example"},
            "ranges": [
                {
                    "type": "SEMVER",
                    "events": [
                        {"introduced": "0"},
                        {"fixed": "1.0.0"},
                        {"introduced": "2.0.0"},
                        {"last_affected": "2.1.0"},
                    ],
                },
                {"type": "SEMVER", "events": [{"introduced": "0"}]},
            ],
            "versions": ["1.0.0", "2.0.0"],
        }
    )

    assert ranges[0]["end_excluding"] is None
    assert ranges[0]["fixed"] == "1.0.0"
    assert ranges[1]["introduced"] == "2.0.0"
    assert ranges[1]["last_affected"] == "2.1.0"
    assert ranges[2]["all_versions"] is True
    assert ranges[3]["exact_versions"] == ["1.0.0", "2.0.0"]


async def test_ranges_are_deduplicated_updated_and_exposed_without_losing_snapshots(
    client, app, admin_auth
):
    value = {
        "id": "CVE-2026-54321",
        "summary": "Structured range integration fixture",
        "affected": [
            {
                "package": {"ecosystem": "npm", "name": "example-package"},
                "ranges": [
                    {
                        "type": "SEMVER",
                        "events": [{"introduced": "1.0.0"}, {"fixed": "1.2.3"}],
                    }
                ],
            }
        ],
    }
    async with app.state.sessionmaker() as db:
        source = await create_source(
            db,
            app.state.settings,
            SourceCreate(name="OSV", type="OSV"),
            app.state.test_admin["id"],
        )
        record = OSVConnector().normalize(value, "CVE-2026-54321")
        await ingest_record(db, source, record)
        await db.commit()
        original_ids = list(await db.scalars(select(AffectedVersionRange.id)))
        assert len(original_ids) == 1

        await ingest_record(db, source, record)
        await db.commit()
        assert list(await db.scalars(select(AffectedVersionRange.id))) == original_ids

        changed_value = deepcopy(value)
        changed_value["affected"][0]["ranges"][0]["events"][1]["fixed"] = "1.2.4"
        changed = OSVConnector().normalize(changed_value, "CVE-2026-54321")
        assert await ingest_record(db, source, changed) == (False, True)
        await db.commit()
        current = await db.scalar(select(AffectedVersionRange))
        assert current.fixed == "1.2.4"
        assert await db.scalar(select(func.count()).select_from(AffectedVersionRange)) == 1
        assert await db.scalar(select(func.count()).select_from(VulnerabilitySnapshot)) == 2

    response = await client.get("/api/v1/vulnerabilities?q=CVE-2026-54321")
    vulnerability_id = response.json()["items"][0]["id"]
    response = await client.get(f"/api/v1/vulnerabilities/{vulnerability_id}")
    assert response.status_code == 200
    ranges = response.json()["affected_products"][0]["version_ranges"]
    assert ranges[0]["fixed"] == "1.2.4"
    assert ranges[0]["version_scheme"] == "SEMVER"
    response = await client.get("/api/v1/affected-products")
    assert response.json() == [{"vendor": "npm", "product": "example-package"}]


def test_chat_product_filter_is_exact_and_empty_means_all_products():
    postfix = [{"vendor": "Postfix", "product": "Postfix"}]
    exchange = [{"vendor": "Microsoft", "product": "Exchange Server"}]

    assert matches_vendor_product_filter("Any", "Product", [])
    assert matches_vendor_product_filter("postfix", "POSTFIX", postfix)
    assert not matches_vendor_product_filter("Microsoft", "Exchange Server", postfix)
    assert matches_vendor_product_filter("microsoft", "exchange server", exchange)
    assert not matches_vendor_product_filter("Microsoft", "Exchange Online", exchange)

    vendor_only = [{"vendor": "Microsoft", "product": ""}]
    product_only = [{"vendor": "", "product": "Exchange Server"}]
    assert matches_vendor_product_filter("Microsoft", "Windows", vendor_only)
    assert matches_vendor_product_filter("microsoft", "Exchange Server", vendor_only)
    assert not matches_vendor_product_filter("Postfix", "Postfix", vendor_only)
    assert matches_vendor_product_filter("Any Vendor", "Exchange Server", product_only)
    assert not matches_vendor_product_filter("Microsoft", "Windows", product_only)
    assert not matches_vendor_product_filter(
        "Microsoft", "Windows", [{"vendor": "", "product": ""}]
    )


def test_invalid_and_conflicting_ranges():
    import pytest

    from app.services import version_ranges as v

    for spec in ({"status": "unknown"}, {"exact_versions": ["1"], "fixed": "2"}, {}):
        assert v.normalize_range(spec) is None
        with pytest.raises(ValueError):
            v.range_identity(spec)
    for expr in ("", "> 1, > 2", "= 1, < 3"):
        assert not v.github_version_range(expr, "PyPI", None)
    assert v.github_version_range("= 1", "PyPI", None)[0]["exact_versions"] == ["1"]
    assert v.range_contains({"all_versions": True}, "1")
    assert v.compare_versions("bad", "1.2.3", "SEMVER") is None
    assert v.compare_versions("bad", "1.2.3", "PEP440") is None


def test_vendor_version_events():
    from app.services import version_ranges as v

    result = v.cve_version_ranges(
        {
            "versionType": "python",
            "versions": [None, {}, {"version": "1", "status": "affected", "lessThanOrEqual": "2"}],
        }
    )
    assert len(result) == 1 and result[0]["version_scheme"] == "PEP440"
    assert v.range_contains(result[0], "2")
    assert not v.range_contains(result[0], "2.1")
    ranges = v.osv_version_ranges(
        {
            "package": {"ecosystem": "PyPI"},
            "ranges": [
                {
                    "events": [
                        None,
                        {"introduced": "1"},
                        {"introduced": "2"},
                        {"fixed": "3"},
                        {"introduced": "4"},
                    ]
                }
            ],
        }
    )
    assert [r["introduced"] for r in ranges] == ["1", "2", "4"]


def test_incomplete_conditions_and_non_matching_exclusions():
    from app.services.version_ranges import evaluate_version_ranges

    match = evaluate_version_ranges(
        "1",
        [{"status": "AFFECTED", "all_versions": True}],
        exact_product=True,
        applicability_complete=False,
    )
    assert match.status == "POTENTIAL_MATCH" and match.manual_review_required
    miss = evaluate_version_ranges(
        "1", [{"status": "UNAFFECTED", "exact_versions": ["2"]}], exact_product=True
    )
    assert miss.status == "UNKNOWN" and miss.manual_review_required


def test_empty_events_do_not_create_bounds():
    from app.services.version_ranges import (
        cve_version_ranges,
        github_version_range,
        osv_version_ranges,
    )

    assert (
        osv_version_ranges(
            {
                "ranges": [
                    {
                        "events": [
                            {},
                            {"introduced": "0"},
                            {"introduced": ""},
                            {"fixed": ""},
                            {"introduced": ""},
                        ]
                    }
                ]
            }
        )
        == []
    )
    assert cve_version_ranges({"versions": [{"status": "affected", "version": ""}]}) == []
    assert github_version_range("> 1", "PyPI", None)[0]["start_excluding"] == "1"
