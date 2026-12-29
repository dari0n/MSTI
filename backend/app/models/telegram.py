import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.models.base import Base, TimestampMixin, UUIDPrimaryKeyMixin, utcnow


class TelegramChat(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "telegram_chats"

    telegram_chat_id: Mapped[int] = mapped_column(BigInteger, unique=True, index=True)
    title: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    enabled: Mapped[bool] = mapped_column(Boolean, default=False, index=True)
    blocked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    removed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    version: Mapped[int] = mapped_column(Integer, default=1)
    settings: Mapped["TelegramChatSettings"] = relationship(
        back_populates="chat", cascade="all, delete-orphan", uselist=False, lazy="selectin"
    )
    publications: Mapped[list["Publication"]] = relationship(back_populates="chat")


class TelegramChatSettings(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "telegram_chat_settings"

    chat_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("telegram_chats.id", ondelete="CASCADE"), unique=True
    )
    language: Mapped[str] = mapped_column(String(10), default="ru")
    severity_filter: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["CRITICAL", "HIGH"])
    category_filter: Mapped[list[str]] = mapped_column(JSON, default=list)
    vendor_product_filter: Mapped[list[dict]] = mapped_column(JSON, default=list)
    asset_relevance_filter: Mapped[list[str]] = mapped_column(
        JSON, default=lambda: ["DIRECT_MATCH", "POTENTIAL_MATCH"]
    )
    exploit_filter: Mapped[dict] = mapped_column(
        JSON, default=lambda: {"confirmed": True, "kev": True, "public_poc": False}
    )
    daily_at: Mapped[str] = mapped_column(String(5), default="", server_default="")
    signal_alerts: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    edit_updates: Mapped[bool] = mapped_column(Boolean, default=False, server_default="false")
    post_template: Mapped[str] = mapped_column(Text, default="", server_default="")
    publication_mode: Mapped[str] = mapped_column(String(30), default="APPROVAL_REQUIRED")
    weekly_digest_settings: Mapped[dict] = mapped_column(
        JSON,
        default=lambda: {
            "enabled": True,
            "day": "MONDAY",
            "time": "09:00",
            "timezone": "Europe/Amsterdam",
        },
    )
    publication_frequency_seconds: Mapped[int] = mapped_column(Integer, default=60)
    chat: Mapped[TelegramChat] = relationship(back_populates="settings")


class Publication(Base, UUIDPrimaryKeyMixin, TimestampMixin):
    __tablename__ = "telegram_publications"
    __table_args__ = (CheckConstraint("attempt_count >= 0", name="attempt_count_nonnegative"),)

    chat_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("telegram_chats.id"), index=True)
    delivery_key: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    kind: Mapped[str] = mapped_column(String(40), default="TEST_MESSAGE")
    payload: Mapped[dict] = mapped_column(JSON, default=dict)
    status: Mapped[str] = mapped_column(String(30), default="PENDING", index=True)
    publication_reason: Mapped[str] = mapped_column(String(1000), default="")
    requested_by_user_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("users.id"))
    telegram_message_id: Mapped[int | None] = mapped_column(BigInteger)
    attempt_count: Mapped[int] = mapped_column(Integer, default=0)
    next_attempt_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), index=True)
    sent_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(Text)
    chat: Mapped[TelegramChat] = relationship(back_populates="publications", lazy="selectin")
    history: Mapped[list["PublicationHistory"]] = relationship(
        back_populates="publication",
        cascade="all, delete-orphan",
        order_by="PublicationHistory.created_at",
    )


class PublicationHistory(Base, UUIDPrimaryKeyMixin):
    __tablename__ = "publication_history"

    publication_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("telegram_publications.id", ondelete="CASCADE"), index=True
    )
    attempt_number: Mapped[int] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(30))
    telegram_error_code: Mapped[int | None] = mapped_column(Integer)
    redacted_error: Mapped[str | None] = mapped_column(Text)
    response_metadata: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    publication: Mapped[Publication] = relationship(back_populates="history")
