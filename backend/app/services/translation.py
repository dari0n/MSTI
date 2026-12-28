"""Local translation. Never send bulletin or draft text to a remote API."""

import asyncio
import re
from functools import lru_cache
from pathlib import Path
from threading import Lock

from app.services.bulletin_ru import LATIN_RUN, concise_lead, version_lead

_LOCK = Lock()
PROTECTED = re.compile(r"https?://\S+|(?:CVE|CWE|GHSA)-[\w-]+|\d+(?:[.,]\d+)*", re.I)
LITERAL = re.compile(
    r"(https?://\S+|(?:CVE|GHSA|CWE)-[\w-]+|[A-Za-z_][\w-]*(?:\.[\w-]+){2,}(?:/[\w./-]+)*|\x60[^\x60]+\x60)"
)
ENGLISH = re.compile(r"[a-zA-Z]{3,}")


@lru_cache(maxsize=1)
def model(folder):
    import ctranslate2
    import sentencepiece

    path = Path(folder)
    return (
        sentencepiece.SentencePieceProcessor(model_file=str(path / "sentencepiece.model")),
        ctranslate2.Translator(str(path / "model"), device="cpu", intra_threads=2),
    )


def translate_line(line, folder):
    if not ENGLISH.search(line) or re.search("[А-Яа-яЁё]", line) or "://" in line:
        return line
    prefix = line[: len(line) - len(line.lstrip("🔵 \t"))]
    text = line[len(prefix) :]
    # Common CNA boilerplate. Match the entire sentence to preserve qualifiers.
    upgrade = re.fullmatch(
        r"Upgrading to version (\d+(?:\.\d+)+) is capable of addressing this issue\.", text
    )
    if upgrade:
        return prefix + f"Обновление до версии {upgrade[1]} может устранить проблему."
    if re.fullmatch(
        r"Such manipulation of the argument [\w./-]+ leads to os command injection\.", text, re.I
    ):
        return prefix + "Изменение параметров позволяет внедрять команды ОС."
    affected = re.fullmatch(
        r"A vulnerability was identified in ([\w .+-]{1,70}) up to (\d+(?:\.\d+)+)\.", text
    )
    if affected:
        return prefix + f"Уязвимость обнаружена в {affected[1]} в версиях до {affected[2]}."
    tokenizer, engine = model(folder)
    pieces = tokenizer.encode(text, out_type=str)
    if not pieces or len(pieces) > 480:
        return line
    result = engine.translate_batch([pieces], beam_size=2, max_decoding_length=640)[0]
    decoded = tokenizer.decode(result.hypotheses[0]).strip()
    # Restore punctuation only when every original number is still present, in order.
    expected = PROTECTED.findall(text)
    actual = PROTECTED.findall(decoded)
    if (
        expected != actual
        and len(expected) == len(actual)
        and all(
            a.replace(",", ".") == b.replace(",", ".")
            for a, b in zip(expected, actual, strict=True)
        )
    ):
        tokens = iter(expected)
        decoded = PROTECTED.sub(lambda _: next(tokens), decoded)
    if not decoded or expected != PROTECTED.findall(decoded):
        return line
    return prefix + decoded


def render_brief(line, folder):
    """Short automatic messages never mix an untranslated paragraph into Russian copy."""
    text = line.removeprefix("🔵 ").strip()
    lead = concise_lead(text)
    if lead:
        fix = re.search(
            r"Upgrading to version (\d+(?:\.\d+)+) is capable of addressing this issue\.", text
        )
        if fix:
            lead += f" Обновление до версии {fix[1]} может устранить проблему."
        return "🔵 " + lead
    pair = version_lead(text)
    sentences = re.split(r"(?<=[.!?]) +", text)
    result = []
    for i, sentence in enumerate(sentences):
        if i == 0 and pair:
            label, rest = pair
            sentence = "The product " + rest.split(". ")[0].rstrip(".") + "."
        translated = translate_line(sentence, folder)
        residue = LITERAL.sub("", translated)
        if LATIN_RUN.search(residue) or not re.search("[А-Яа-яЁё]", residue):
            if not i:
                return (
                    "🔵 " + (pair[0] + ". " if pair else "") + "Описание доступно в первоисточнике."
                )
            continue
        if i == 0 and pair:
            translated = label + ". " + translated
        result.append(translated)
    return "🔵 " + " ".join(result)


def translate_fragment(text, folder):
    if not text.strip() or LITERAL.fullmatch(text):
        return text
    # Preserve surrounding whitespace when translating prose next to a link or ID.
    core = text.strip()
    parts = re.split(r"(?<=[.!?]) +", core)
    translated = " ".join(translate_line(part, folder) for part in parts)
    return text.replace(core, translated, 1)


def translate(text, folder, brief=False):
    # One model per worker. Split long English paragraphs at sentence boundaries.
    with _LOCK:
        lines = text.split("\n")
        for i, line in enumerate(lines):
            if (
                i == 0
                or not line
                or line.startswith(
                    ("Продукты:", "Затронутые версии:", "Официальный CVSS:", "Дата публикации:")
                )
            ):
                continue
            if brief and line.startswith("🔵 ") and not re.search("[А-Яа-яЁё]", line):
                lines[i] = render_brief(line, folder)
                continue
            prefix, separator, body = line.partition(": ")
            if separator and re.search("[А-Яа-яЁё]", prefix):
                lead = prefix + separator
            else:
                lead, body = "", line
            lines[i] = lead + "".join(
                translate_fragment(part, folder) for part in LITERAL.split(body)
            )
        result = "\n".join(lines)
        if brief and "Описание доступно в первоисточнике." in result:
            return result
        if result != text and "Машинный перевод · EN → RU" not in result:
            result += "\n\nМашинный перевод · EN → RU"
        return result if len(result.encode("utf-16-le")) <= 8000 else text


async def translate_post(text: str, folder: str, *, brief=False) -> str:
    if not folder:
        return text
    try:
        return await asyncio.wait_for(asyncio.to_thread(translate, text, folder, brief), timeout=12)
    except Exception:
        # Model not installed, corrupted or unavailable. Keep the original bulletin.
        return text
