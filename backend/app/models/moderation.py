import uuid
from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, utcnow


class ModerationItem(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "moderation_queue"
    __table_args__ = (
        UniqueConstraint(
            "chat_id",
            "vulnerability_id",
            "vulnerability_revision",
            "kind",
            name="moderation_item_revision",
        ),
    )

    chat_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("telegram_chats.id"), index=True)
    vulnerability_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("vulnerabilities.id"), index=True
    )
    vulnerability_revision: Mapped[int] = mapped_column(Integer)
    kind: Mapped[str] = mapped_column(String(40), default="VULNERABILITY_ALERT")
    subject: Mapped[str] = mapped_column(String(255), index=True)
    title: Mapped[str] = mapped_column(String(500))
    severity: Mapped[str | None] = mapped_column(String(20))
    reason_code: Mapped[str] = mapped_column(String(40))
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(20), default="PENDING", index=True)
    version: Mapped[int] = mapped_column(Integer, default=1)
    decided_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    decision_reason: Mapped[str | None] = mapped_column(Text)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    publication_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("telegram_publications.id"), index=True
    )
    chat: Mapped["TelegramChat"] = relationship(lazy="selectin")
    vulnerability: Mapped["Vulnerability"] = relationship(lazy="selectin")
    history: Mapped[list["ModerationHistory"]] = relationship(
        back_populates="item",
        cascade="all, delete-orphan",
        order_by="ModerationHistory.created_at",
        lazy="selectin",
    )


class ModerationHistory(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "moderation_history"

    item_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("moderation_queue.id", ondelete="CASCADE"), index=True
    )
    action: Mapped[str] = mapped_column(String(20))
    actor_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    reason: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    item: Mapped[ModerationItem] = relationship(back_populates="history")


from app.models.intelligence import Vulnerability  # noqa: E402
from app.models.telegram import TelegramChat  # noqa: E402
