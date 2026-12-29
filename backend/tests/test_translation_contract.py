import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from app.services import translation as tr
from app.services.bulletin_ru import concise_lead


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        (
            "Widget before 1.2 does not protect total from integer overflow.",
            "целочисленное переполнение",
        ),
        (
            "Store through 3.1 does not consistently require the s3:Write permission "
            "for writes that carry the X-Status request header.",
            "право s3:Write",
        ),
        (
            "A weakness was found in App up to 3.2. This leads to incorrect authorization.",
            "некорректно",
        ),
        (
            "A security flaw has been discovered in App. This can lead to business logic errors.",
            "бизнес-логике",
        ),
    ],
)
def test_vendor_leads(source, expected):
    assert expected in concise_lead(source)


def test_vendor_fallback_and_upgrade():
    assert concise_lead("A weakness was found in App. No details.") is None
    text = (
        "A vulnerability was identified in Example. This leads to os command injection. "
        "Upgrading to version 4.2 is capable of addressing this issue."
    )
    result = tr.render_brief(text, "")
    assert "команд ОС" in result and "4.2" in result


def test_local_model_cache_and_version_guard(monkeypatch, tmp_path):
    tokenizer = Mock()
    engine = Mock()
    engine.translate_batch.return_value = [SimpleNamespace(hypotheses=[["word"]])]
    sp = Mock(return_value=tokenizer)
    ct = Mock(return_value=engine)
    monkeypatch.setitem(sys.modules, "sentencepiece", SimpleNamespace(SentencePieceProcessor=sp))
    monkeypatch.setitem(sys.modules, "ctranslate2", SimpleNamespace(Translator=ct))
    tr.model.cache_clear()
    try:
        tokenizer.encode.return_value = ["fix"]
        tokenizer.decode.return_value = "Исправлено в 1,2"
        assert tr.translate_line("Fixed in 1.2", tmp_path) == "Исправлено в 1.2"
        tokenizer.decode.return_value = "Исправлено в 1.3"
        assert tr.translate_line("Fixed in 1.2", tmp_path) == "Fixed in 1.2"
        tokenizer.encode.return_value = ["x"] * 481
        assert tr.translate_line("Long sentence", tmp_path) == "Long sentence"
        sp.assert_called_once_with(model_file=str(tmp_path / "sentencepiece.model"))
        ct.assert_called_once_with(str(tmp_path / "model"), device="cpu", intra_threads=2)
        assert engine.translate_batch.call_count == 2
    finally:
        tr.model.cache_clear()


async def test_incomplete_translation(monkeypatch):
    def translate(sentence, folder):
        return "Исправлена ошибка." if "changed" in sentence else sentence

    monkeypatch.setattr(tr, "translate_line", translate)
    assert (
        tr.render_brief("App before 1.2 changed settings. Untranslated text.", "")
        == "🔵 App · до 1.2 (не включая). Исправлена ошибка."
    )
    assert tr.render_brief("Settings changed.", "") == "🔵 Исправлена ошибка."
    assert (
        tr.translate("ID\n🔵 English sentence only.", "", brief=True)
        == "ID\n🔵 Описание доступно в первоисточнике."
    )
    assert "Описание: Исправлена ошибка." in tr.translate("ID\nОписание: Settings changed.", "")
    monkeypatch.setattr(tr, "translate", Mock(side_effect=OSError("no model")))
    assert await tr.translate_post("ID\nOriginal", "missing") == "ID\nOriginal"
