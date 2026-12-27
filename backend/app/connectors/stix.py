"""Bounded STIX 2.1 report profile. Never dereference or redistribute bundle data."""

import json
import re
from datetime import datetime
from uuid import UUID

from app.core.errors import AppError
from app.services.references import reference

CVE = re.compile(r"\bCVE-\d{4}-\d{4,18}\b", re.I | re.ASCII)
PRODUCTS = {
    "Exchange": r"\b(?:microsoft exchange|exchange server|outlook web access|owa)\b",
    "Outlook": r"\boutlook\b",
    "Zimbra": r"\bzimbra\b",
    "Roundcube": r"\broundcube\b",
    "Postfix": r"\bpostfix\b",
    "Exim": r"\bexim\b",
    "Dovecot": r"\bdovecot\b",
}


def check(ok, message="Некорректный объект STIX 2.1"):
    if not ok:
        raise AppError(422, "INVALID_STIX", "Invalid STIX", message)


def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        check(key not in result, "Повторяющийся ключ JSON")
        result[key] = value
    return result


def validate_id(value, kind):
    check(isinstance(value, str) and value.startswith(kind + "--"))
    check(value == f"{kind}--{UUID(value[len(kind) + 2 :])}")
    return value


def timestamp(value):
    check(
        isinstance(value, str)
        and re.fullmatch(
            r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value
        )
    )
    parsed = datetime.fromisoformat(value)
    check(parsed.tzinfo is not None)
    return parsed


def field(obj, key, limit):
    value = obj.get(key, "")
    check(isinstance(value, str) and len(value) <= limit and "\x00" not in value)
    value.encode("utf-8")
    return value.strip()


def extract(obj, objects):
    kind = obj["type"]
    title = field(obj, "name", 500)
    check(title)
    summary = field(obj, "description", 12000)
    modified = timestamp(obj["modified"])
    check(timestamp(obj["created"]) <= modified)
    published = timestamp(obj["published"] if kind == "report" else obj["created"])
    confidence = obj.get("confidence")
    check(confidence is None or (type(confidence) is int and 0 <= confidence <= 100))
    revoked = obj.get("revoked", False)
    check(type(revoked) is bool)
    author = obj.get("created_by_ref")
    if author is not None:
        validate_id(author, "identity")
    identity = objects.get(author, {})
    author_name = field(identity, "name", 256) or author
    refs = obj.get("object_refs", [])
    check(isinstance(refs, list) and len(refs) <= 100)
    check(kind != "report" or refs, "В report требуется object_refs")
    linked = {}
    for ref in refs:
        check(isinstance(ref, str) and "--" in ref)
        validate_id(ref, ref.split("--")[0])
        other = objects.get(ref)
        if other and other["type"] == "vulnerability" and not other.get("revoked"):
            linked[ref] = other
    text = title + " " + summary
    ids = {v.upper() for v in CVE.findall(text)}
    refs = {}
    for item in [obj, *linked.values()]:
        ids.update(v.upper() for v in CVE.findall(field(item, "name", 500)))
        external = item.get("external_references", [])
        check(isinstance(external, list) and len(external) <= 100)
        for ext in external:
            check(isinstance(ext, dict))
            name = ext.get("source_name")
            if len(refs) < 50 and (
                link := reference(
                    ext.get("url"), name[:100] if isinstance(name, str) and name.strip() else "STIX"
                )
            ):
                refs.setdefault(link["url"], link)
            value = field(ext, "external_id", 256)
            if CVE.fullmatch(value):
                ids.add(value.upper())
    check(len(ids) <= 50, "Слишком много CVE в одном отчёте")
    data = {
        "name": title,
        "description": summary,
        "author": author_name,
        "published": published.isoformat(),
        "confidence": confidence,
        "cves": sorted(ids),
        "products": [k for k, pattern in PRODUCTS.items() if re.search(pattern, text, re.I)],
    }
    if refs:
        data.update(
            references=list(refs.values()), has_onion=any(r["onion"] for r in refs.values())
        )
    return obj["id"], modified, revoked, data


def parse_bundle(raw: bytes):
    try:
        bundle = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_keys)
        check(isinstance(bundle, dict) and bundle.get("type") == "bundle")
        validate_id(bundle["id"], "bundle")
        items = bundle["objects"]
        check(isinstance(items, list) and 1 <= len(items) <= 500)
        objects = {}
        for item in items:
            check(isinstance(item, dict))
            check(
                not any(k in item for k in ("object_marking_refs", "granular_markings")),
                "Импорт данных с ограничениями распространения не поддерживается",
            )
            kind = item["type"]
            check(isinstance(kind, str) and re.fullmatch(r"[a-z][a-z0-9-]{0,48}", kind))
            key = validate_id(item["id"], kind)
            check(key not in objects, "Допускается одна версия каждого ID за импорт")
            if kind in ("report", "identity", "vulnerability"):
                check(item.get("spec_version") == "2.1")
            objects[key] = item
        rows = [o for o in items if o["type"] == "report"]
        if not rows:
            rows = [o for o in items if o["type"] == "vulnerability"]
        check(1 <= len(rows) <= 100, "Нужно от 1 до 100 отчётов или уязвимостей")
        return [extract(o, objects) for o in rows]
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        raise AppError(
            422, "INVALID_STIX", "Invalid STIX", "Проверьте JSON, ID и даты STIX"
        ) from exc
