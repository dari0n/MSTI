import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.models.intelligence import Vulnerability

CATEGORY_ORDER = (
    "RCE",
    "CODE_INJECTION",
    "COMMAND_INJECTION",
    "SQL_INJECTION",
    "XSS",
    "CSRF",
    "SSRF",
    "PATH_TRAVERSAL",
    "AUTHENTICATION_BYPASS",
    "AUTHORIZATION_BYPASS",
    "PRIVILEGE_ESCALATION",
    "DESERIALIZATION",
    "XXE",
    "MEMORY_CORRUPTION",
    "DENIAL_OF_SERVICE",
    "INFORMATION_DISCLOSURE",
    "OPEN_REDIRECT",
    "CRYPTOGRAPHY",
)
CATEGORIES = frozenset(CATEGORY_ORDER)

CATEGORY_CWE = {
    "RCE": set(),
    "CODE_INJECTION": {94, 95, 96},
    "COMMAND_INJECTION": {77, 78, 88},
    "SQL_INJECTION": {89, 564},
    "XSS": {79},
    "CSRF": {352},
    "SSRF": {918},
    "PATH_TRAVERSAL": set(range(22, 41)),
    "AUTHENTICATION_BYPASS": {287, 288, 290, 294, 305, 306, 307, 308, 384, 640},
    "AUTHORIZATION_BYPASS": {862, 863},
    "PRIVILEGE_ESCALATION": {250, 266, 267, 268, 269, 271, 272, 273, 274},
    "DESERIALIZATION": {502},
    "XXE": {611, 776, 827},
    "MEMORY_CORRUPTION": {
        119,
        120,
        121,
        122,
        123,
        124,
        125,
        126,
        127,
        128,
        129,
        130,
        131,
        170,
        188,
        415,
        416,
        787,
        788,
    },
    "DENIAL_OF_SERVICE": {400, 404, 459, 770, 771, 772, 773, 774, 775, 833, 834, 835},
    "INFORMATION_DISCLOSURE": {200, 201, 202, 203, 209, 212, 213, 214, 215, 359, 532, 538},
    "OPEN_REDIRECT": {601},
    "CRYPTOGRAPHY": {
        295,
        297,
        310,
        311,
        319,
        320,
        321,
        322,
        323,
        324,
        325,
        326,
        327,
        328,
        329,
        330,
        331,
        334,
        335,
        338,
        339,
        340,
    },
}

CATEGORY_PHRASES = {
    "RCE": (
        "remote code execution",
        "remote command execution",
        "arbitrary code execution",
        "arbitrary command execution",
        "удаленное выполнение кода",
        "выполнение произвольного кода",
    ),
    "CODE_INJECTION": ("code injection", "внедрение кода"),
    "COMMAND_INJECTION": (
        "command injection",
        "os command injection",
        "shell command injection",
        "внедрение команд",
    ),
    "SQL_INJECTION": ("sql injection", "sql-инъекция"),
    "XSS": ("cross-site scripting", "cross site scripting", "межсайтовый скриптинг"),
    "CSRF": ("cross-site request forgery", "cross site request forgery"),
    "SSRF": ("server-side request forgery", "server side request forgery"),
    "PATH_TRAVERSAL": ("path traversal", "directory traversal", "обход пути"),
    "AUTHENTICATION_BYPASS": (
        "authentication bypass",
        "improper authentication",
        "missing authentication",
        "обход аутентификации",
    ),
    "AUTHORIZATION_BYPASS": (
        "authorization bypass",
        "improper authorization",
        "incorrect authorization",
        "access control bypass",
        "improper access control",
        "missing authorization",
        "обход авторизации",
    ),
    "PRIVILEGE_ESCALATION": (
        "privilege escalation",
        "elevation of privilege",
        "gain elevated privileges",
        "повышение привилегий",
    ),
    "DESERIALIZATION": (
        "insecure deserialization",
        "unsafe deserialization",
        "deserialization of untrusted data",
        "небезопасная десериализация",
    ),
    "XXE": ("xml external entity", "external entity injection"),
    "MEMORY_CORRUPTION": (
        "memory corruption",
        "buffer overflow",
        "out-of-bounds read",
        "out-of-bounds write",
        "use-after-free",
        "heap overflow",
        "stack-based overflow",
        "повреждение памяти",
    ),
    "DENIAL_OF_SERVICE": (
        "denial of service",
        "resource exhaustion",
        "uncontrolled resource consumption",
        "infinite loop",
        "stack exhaustion",
        "отказ в обслуживании",
    ),
    "INFORMATION_DISCLOSURE": (
        "information disclosure",
        "sensitive data exposure",
        "exposure of sensitive information",
        "disclosure of sensitive information",
        "раскрытие информации",
    ),
    "OPEN_REDIRECT": ("open redirect", "открытое перенаправление"),
    "CRYPTOGRAPHY": (
        "weak cryptography",
        "cryptographic weakness",
        "insecure cryptographic",
        "improper certificate validation",
        "use of hard-coded cryptographic key",
        "ошибка криптографии",
    ),
}

CATEGORY_ACRONYMS = {
    "RCE": ("rce",),
    "XSS": ("xss",),
    "CSRF": ("csrf",),
    "SSRF": ("ssrf",),
    "XXE": ("xxe",),
    "DENIAL_OF_SERVICE": ("dos", "ddos"),
}


def classify_categories(title: str, summary: str, cwe_ids: list[str]) -> list[str]:
    """Classify only from explicit CWE evidence and well-established vulnerability phrases."""
    text = f"{title}\n{summary}".casefold().replace("ё", "е")
    numeric_cwe = set()
    for value in cwe_ids:
        match = re.search(r"\bCWE-(\d+)\b", str(value), re.IGNORECASE)
        if match:
            numeric_cwe.add(int(match.group(1)))

    matched = {
        category
        for category, identifiers in CATEGORY_CWE.items()
        if numeric_cwe.intersection(identifiers)
    }
    for category, phrases in CATEGORY_PHRASES.items():
        if any(phrase in text for phrase in phrases):
            matched.add(category)
    for category, acronyms in CATEGORY_ACRONYMS.items():
        if any(re.search(rf"(?<![a-z0-9]){acronym}(?![a-z0-9])", text) for acronym in acronyms):
            matched.add(category)
    return [category for category in CATEGORY_ORDER if category in matched]


def vulnerability_categories(vulnerability: "Vulnerability") -> list[str]:
    """Use persisted labels plus a deterministic fallback for pre-migration records."""
    cve = vulnerability.cve
    classified = classify_categories(
        vulnerability.title,
        vulnerability.canonical_summary,
        (cve.cwe_ids or []) if cve else [],
    )
    matched = set(classified).intersection(CATEGORIES)
    matched.update(
        category for category in (vulnerability.categories or []) if category in CATEGORIES
    )
    return [category for category in CATEGORY_ORDER if category in matched]


def merge_categories(*groups: list[str]) -> list[str]:
    matched = set().union(*groups).intersection(CATEGORIES)
    return [category for category in CATEGORY_ORDER if category in matched]


def matches_category_filter(categories: list[str], filters: list[str]) -> bool:
    return not filters or not set(categories).isdisjoint(filters)
