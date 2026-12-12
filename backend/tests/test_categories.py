import pytest

from app.services.categories import (
    CATEGORY_ORDER,
    classify_categories,
    matches_category_filter,
)


@pytest.mark.parametrize(
    ("cwe_id", "expected"),
    [
        ("CWE-94", "CODE_INJECTION"),
        ("CWE-78", "COMMAND_INJECTION"),
        ("CWE-89", "SQL_INJECTION"),
        ("CWE-79", "XSS"),
        ("CWE-352", "CSRF"),
        ("CWE-918", "SSRF"),
        ("CWE-22", "PATH_TRAVERSAL"),
        ("CWE-287", "AUTHENTICATION_BYPASS"),
        ("CWE-862", "AUTHORIZATION_BYPASS"),
        ("CWE-269", "PRIVILEGE_ESCALATION"),
        ("CWE-502", "DESERIALIZATION"),
        ("CWE-611", "XXE"),
        ("CWE-787", "MEMORY_CORRUPTION"),
        ("CWE-400", "DENIAL_OF_SERVICE"),
        ("CWE-200", "INFORMATION_DISCLOSURE"),
        ("CWE-601", "OPEN_REDIRECT"),
        ("CWE-295", "CRYPTOGRAPHY"),
    ],
)
def test_cwe_category_mapping(cwe_id, expected):
    assert classify_categories("Generic vulnerability", "No additional details", [cwe_id]) == [
        expected
    ]


def test_text_classification_is_multi_label_and_ordered():
    categories = classify_categories(
        "Remote code execution and SQL injection in example component",
        "An unauthenticated attacker may exploit both flaws.",
        [],
    )
    assert categories == ["RCE", "SQL_INJECTION"]
    assert categories == [item for item in CATEGORY_ORDER if item in categories]


def test_classification_does_not_guess_from_partial_or_generic_text():
    assert classify_categories("Forced update", "A generic security fix", []) == []
    assert classify_categories("Security notice", "Update available", ["CWE-Other"]) == []


def test_category_filter_empty_means_all_and_nonempty_requires_intersection():
    assert matches_category_filter([], [])
    assert matches_category_filter(["RCE"], [])
    assert matches_category_filter(["RCE"], ["RCE", "XSS"])
    assert not matches_category_filter(["RCE"], ["SQL_INJECTION"])
    assert not matches_category_filter([], ["RCE"])
