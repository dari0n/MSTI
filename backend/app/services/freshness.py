from datetime import UTC, datetime


def freshness(enabled: bool, last: datetime | None, interval: int, now: datetime) -> str:
    if not enabled:
        return "DISABLED"
    if last is None:
        return "NO_SUCCESS"
    # SQLite returns naive UTC, PostgreSQL returns aware timestamps.
    if last.tzinfo is None:
        last = last.replace(tzinfo=UTC)
    age = (now - last).total_seconds()
    if age < 0:
        return "CLOCK_SKEW"
    return "STALE" if age > 2 * interval else "FRESH"
