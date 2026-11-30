import ipaddress
from datetime import datetime, timezone

from pydantic import BaseModel, ConfigDict, Field, field_serializer, field_validator


class EventIn(BaseModel):
    event_type: str = Field(min_length=2, max_length=80)
    source_ip: str | None = Field(default=None, max_length=45)
    username: str | None = Field(default=None, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    severity: str = "low"
    source: str = Field(default="api", max_length=80)
    message: str = Field(default="", max_length=4000)
    event_timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    raw_data: dict = Field(default_factory=dict)

    @field_validator("source_ip")
    @classmethod
    def valid_source_ip(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("source_ip must be a valid IPv4 or IPv6 address") from exc

    @field_validator("severity")
    @classmethod
    def valid_severity(cls, value: str) -> str:
        value = value.lower()
        if value not in {"low", "medium", "high", "critical"}:
            raise ValueError("severity must be low, medium, high, or critical")
        return value

    @field_validator("event_timestamp")
    @classmethod
    def require_timezone(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("event_timestamp must include a timezone")
        return value.astimezone(timezone.utc)


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: int
    event_type: str
    source_ip: str | None
    username: str | None
    hostname: str | None
    severity: str
    source: str
    message: str
    event_timestamp: datetime

    @field_serializer("event_timestamp")
    def serialize_event_timestamp(self, value: datetime) -> str:
        if value.tzinfo is None or value.utcoffset() is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class LoginIn(BaseModel):
    email: str
    password: str


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"


class AlertStatusIn(BaseModel):
    status: str

    @field_validator("status")
    @classmethod
    def valid_status(cls, value: str) -> str:
        if value not in {"new", "acknowledged", "investigating", "resolved", "false_positive"}:
            raise ValueError("invalid alert status")
        return value
