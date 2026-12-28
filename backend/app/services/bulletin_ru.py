"""Render common, strictly matched vendor bulletin leads without translating version numbers."""

import re

ISSUES = {
    "cookie disclosure": "Возможна утечка cookie",
    "authentication bypass": "Возможен обход аутентификации",
    "authorization bypass": "Возможен обход проверки прав доступа",
    "incorrect authorization": "Права доступа проверяются некорректно",
    "missing authorization": "Отсутствует проверка прав доступа",
    "insecure default configuration": "Настройки по умолчанию небезопасны",
    "cleartext transmission": "Данные могут передаваться в открытом виде",
    "stored cross-site scripting": "Возможен хранимый межсайтовый скриптинг (XSS)",
    "reflected cross-site scripting": "Возможен отражённый межсайтовый скриптинг (XSS)",
    "improper signature verification": "Подпись проверяется некорректно",
    "web cache poisoning": "Возможно отравление веб-кеша",
    "topic permission bypass": "Возможен обход проверки прав на темы сообщений",
    "remote code execution": "Возможно удалённое выполнение кода",
    "arbitrary code execution": "Возможно выполнение произвольного кода",
    "sql injection": "Возможна SQL-инъекция",
    "denial of service": "Возможен отказ в обслуживании",
    "path traversal": "Возможен выход за пределы разрешённого каталога",
    "cross-site scripting": "Возможен межсайтовый скриптинг (XSS)",
    "command injection": "Возможно внедрение команд",
    "race condition": "Обнаружено состояние гонки",
    "protection mechanism failure": "Защитный механизм может не сработать",
}
VERSION = r"(?:\d+(?:\.\d+)+|RELEASE\.\d{4}-\d\d-\d\dT\d\d-\d\d-\d\dZ)"
RANGE = rf"(?:{VERSION} )?(?:before|through) {VERSION}"
LEAD = re.compile(
    rf"(?P<name>[a-zA-Z][\w.+ /-]{{0,65}}?) (?P<ranges>{RANGE}(?:, (?:and )?{RANGE})*) (?P<rest>.+)"
)
LATIN_RUN = re.compile(r"\b[A-Za-z]{2,}(?:[ -]+[A-Za-z]{2,}){3,}\b")


def version_lead(text):
    match = LEAD.fullmatch(text)
    if not match:
        return None
    ranges = []
    for item in match["ranges"].split(", "):
        parts = item.removeprefix("and ").split()
        lower = f"с {parts[0]} " if len(parts) == 3 else ""
        upper = (
            "до " + parts[-1] + " (не включая)"
            if parts[-2] == "before"
            else "по " + parts[-1] + " включительно"
        )
        ranges.append(lower + upper)
    return match["name"] + " · " + ", ".join(ranges), match["rest"]


def concise_lead(text):
    template = re.match(
        r"^A (?:security flaw|weakness|vulnerability) (?:has been|was) "
        r"(?:discovered|identified|found) in (.+?)\. ",
        text,
    )
    if template:
        product = template[1].replace(" up to ", " до версии ").replace(" and ", " и ")
        for term, impact in [
            ("os command injection", "Возможно внедрение команд ОС"),
            ("incorrect authorization", "Права доступа проверяются некорректно"),
            ("business logic errors", "Возможны ошибки в бизнес-логике"),
        ]:
            if re.search(r"(?:results in|leads to|can lead to) " + term + r"\.", text, re.I):
                return f"{product}. {impact}."
    pair = version_lead(text)
    if not pair:
        return None
    label, rest = pair
    permission = re.match(
        r"does not consistently require the ([\w:]+) "
        r"permission for writes that carry the ([\w-]+) request header\.",
        rest,
    )
    if permission:
        return (
            f"{label}. При записи с заголовком {permission[2]} "
            f"право {permission[1]} проверяется не всегда."
        )
    overflow = re.match(r"does not protect ([\w:]+) from integer overflow\.", rest)
    if overflow:
        return f"{label}. В {overflow[1]} возможно целочисленное переполнение."
    desc = re.sub("^contains an? ", "", rest)
    for key, phrase in ISSUES.items():
        if not rest.startswith("contains ") or not re.match(
            re.escape(key) + r"(?: vulnerability)?(?: in | because | that |[.,])", desc, re.I
        ):
            continue
        if (
            key == "cookie disclosure"
            and "allows subdomain-controlling attackers to receive session cookies" in desc
        ):
            phrase = "Злоумышленник, контролирующий поддомен, может получить сеансовые cookie"
        return f"{label}. {phrase}."
    return None
