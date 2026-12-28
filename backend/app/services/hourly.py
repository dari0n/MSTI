"""Priority channels keep a single editable, durable digest until the next hour."""

from datetime import timedelta

from sqlalchemy import select

from app.models.base import utcnow
from app.models.telegram import Publication, TelegramChat

PRIORITY = "PRIORITY_CVE"
DIRECT = ("LIVE_CVE", PRIORITY)
HOURLY = "CVE_HOURLY"


def digest_text(entries):
    lines = [f"Сводка за час · {len(entries)} CVE", ""]
    ordered = sorted(
        entries.items(),
        key=lambda row: row[1]["score"] if row[1]["score"] is not None else -1,
        reverse=True,
    )
    for i, (subject, entry) in enumerate(ordered):
        score = entry["score"]
        rating = f"CVSS {score:.1f}" if score is not None else "без оценки"
        prefix = "Обновление · " if entry["event"] == "score" else ""
        line = f"• {prefix}{subject} · {rating}"
        if sum(map(len, lines)) + len(lines) + len(line) > 3780:
            lines.append(f"Ещё {len(entries) - i} в ленте MSTI.")
            break
        lines.append(line)
    return "\n".join(lines)


async def route_priority(db, chat, payload, score, pending):
    """Return True if the ordinary individual send must be suppressed."""
    await db.scalar(select(TelegramChat.id).where(TelegramChat.id == chat.id).with_for_update())
    subject = payload["subject"]
    now = utcnow()
    due = now.replace(minute=0, second=0, microsecond=0) + timedelta(hours=1)
    key = f"hourly:{chat.id}:{due.isoformat()}"
    rows = (
        await db.scalars(
            select(Publication)
            .where(
                Publication.chat_id == chat.id,
                Publication.kind == HOURLY,
                Publication.status.in_(["PENDING", "RETRY_SCHEDULED"]),
            )
            .order_by(Publication.created_at)
            .with_for_update()
            .execution_options(populate_existing=True)
        )
    ).all()
    low = score is None or score < 7
    digest = None
    for row in rows:
        entries = dict(row.payload["entries"])
        old = entries.pop(subject, None)
        if old:
            if old["event"] == "new":
                payload["event"] = "new"
            row.payload = {**row.payload, "entries": entries, "text": digest_text(entries)}
        if row.delivery_key == key:
            digest = row
    if not low:
        return False
    if pending:
        pending.status = "BLOCKED"
        pending.last_error = "Moved to hourly CVE summary"
    if digest is None:
        digest = Publication(
            chat_id=chat.id,
            delivery_key=key,
            kind=HOURLY,
            status="PENDING",
            publication_reason="Hourly CVE summary",
            next_attempt_at=due,
            payload={"entries": {}, "parse_mode": "MarkdownV2"},
        )
        db.add(digest)
    entries = {**digest.payload["entries"], subject: {"score": score, "event": payload["event"]}}
    digest.payload = {**digest.payload, "entries": entries, "text": digest_text(entries)}
    await db.flush()
    return True
