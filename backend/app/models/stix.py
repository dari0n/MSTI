from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, String
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, utcnow


class StixBulletin(Base):
    __tablename__ = "stix_bulletins"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    modified: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    imported: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    reviewed: Mapped[bool] = mapped_column(Boolean, default=False)
    revoked: Mapped[bool] = mapped_column(Boolean, default=False)
    data: Mapped[dict] = mapped_column(JSON)
