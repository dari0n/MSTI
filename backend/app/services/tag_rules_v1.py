"""Stable normalization shared with migration 21922c33ade1."""

import re
import unicodedata


def clean(value):
    label = " ".join(unicodedata.normalize("NFKC", value).split()).lstrip("#").strip()
    if any(unicodedata.category(c).startswith("C") for c in label):
        return ""
    if len(label) > 120 or len(label.casefold()) > 160:
        return ""
    return label if any(c.isalnum() for c in label) else ""


def product_label(product, cpe, conditions, statuses):
    if conditions.get("vulnerable") is False or statuses == {"UNAFFECTED"}:
        return ""
    if str(conditions.get("fix_state", "")).strip().casefold() == "not affected":
        return ""
    name = str(product or "").strip()
    if name.casefold() in {"", "n/a", "unknown", "unspecified", "*", "-"}:
        parts = re.split(r"(?<!\\):", cpe or "")
        if len(parts) < 6 or parts[:2] != ["cpe", "2.3"]:
            return ""
        name = parts[4].replace("_", " ")
    return clean(name)
