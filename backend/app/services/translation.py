"""Local translation. Never send bulletin or draft text to a remote API."""

import asyncio
import re
from functools import lru_cache
from pathlib import Path
from threading import Lock

_LOCK = Lock()
PROTECTED = re.compile(r"https?://\S+|(?:CVE|CWE|GHSA)-[\w-]+|\d+(?:[.,]\d+)*", re.I)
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
    tokenizer, engine = model(folder)
    pieces = tokenizer.encode(text, out_type=str)
    if not pieces or len(pieces) > 480:
        return line
    result = engine.translate_batch([pieces], beam_size=2, max_decoding_length=640)[0]
    decoded = tokenizer.decode(result.hypotheses[0]).strip()
    if not decoded or PROTECTED.findall(text) != PROTECTED.findall(decoded):
        return line
    return prefix + decoded


def translate(text, folder):
    # One model per worker. Split long English paragraphs at sentence boundaries.
    with _LOCK:
        lines = text.split("\n")
        for i, line in enumerate(lines):
            if i == 0 or not line or "://" in line:
                continue
            chunks = re.split(r"(?<=[.!?]) +", line)
            lines[i] = " ".join(translate_line(part, folder) for part in chunks)
        result = "\n".join(lines)
        if result != text and "Машинный перевод · EN → RU" not in result:
            result += "\n\nМашинный перевод · EN → RU"
        return result if len(result.encode("utf-16-le")) <= 8000 else text


async def translate_post(text: str, folder: str) -> str:
    if not folder:
        return text
    try:
        return await asyncio.wait_for(asyncio.to_thread(translate, text, folder), timeout=12)
    except Exception:
        # Model not installed, corrupted or unavailable. Keep the original bulletin.
        return text
