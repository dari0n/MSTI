import re

DEFAULT = (
    "{heading}\n\n{title}\n\n{products}\n\n{versions}\n\n{cvss}"
    "\n\n{summary}\n\n{date}\n\n{sources}\n\n{advice}"
)
TOKEN = re.compile(r"\{([^{}]+)\}")


def validate_template(value: str) -> str:
    value = value.strip()
    if not value:
        return ""
    if value.splitlines()[0] != "{heading}" or value.count("{heading}") != 1:
        raise ValueError("Начните шаблон с одного {heading}")
    if set(TOKEN.findall(value)) - set(TOKEN.findall(DEFAULT)) or set(TOKEN.sub("", value)) & {
        "{",
        "}",
    }:
        raise ValueError("Неизвестная переменная шаблона")
    return value


def render_template(template: str, fields: dict[str, str]) -> str:
    result = TOKEN.sub(lambda m: fields.get(m[1], ""), template or DEFAULT)
    result = re.sub(r"\n{3,}", "\n\n", result).strip()
    if len(result) > 4000:
        result = result[:3950].rstrip() + "\n…\nПолное описание доступно в MailSec Intelligence."
    return result
