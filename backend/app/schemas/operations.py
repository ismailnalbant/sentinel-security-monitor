import ipaddress

from pydantic import BaseModel, EmailStr, Field, field_validator


class AssetCreate(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=120)
    asset_type: str = Field(default="server", max_length=80)
    criticality: str = "medium"
    owner: str | None = Field(default=None, max_length=255)
    notes: str = Field(default="", max_length=4000)

    @field_validator("hostname")
    @classmethod
    def normalize_hostname(cls, value: str) -> str:
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("hostname cannot be blank")
        return normalized

    @field_validator("ip_address")
    @classmethod
    def valid_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("ip_address must be a valid IPv4 or IPv6 address") from exc

    @field_validator("criticality")
    @classmethod
    def valid_criticality(cls, value: str) -> str:
        if value not in {"low", "medium", "high", "critical"}:
            raise ValueError("criticality must be low, medium, high, or critical")
        return value


class AssetUpdate(BaseModel):
    hostname: str | None = Field(default=None, min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=120)
    asset_type: str | None = Field(default=None, max_length=80)
    criticality: str | None = None
    owner: str | None = Field(default=None, max_length=255)
    notes: str | None = Field(default=None, max_length=4000)

    @field_validator("hostname")
    @classmethod
    def normalize_hostname(cls, value: str | None) -> str | None:
        if value is None:
            return value
        normalized = value.strip().lower()
        if not normalized:
            raise ValueError("hostname cannot be blank")
        return normalized

    @field_validator("ip_address")
    @classmethod
    def valid_ip_address(cls, value: str | None) -> str | None:
        if value is None:
            return value
        try:
            return str(ipaddress.ip_address(value))
        except ValueError as exc:
            raise ValueError("ip_address must be a valid IPv4 or IPv6 address") from exc

    @field_validator("criticality")
    @classmethod
    def valid_criticality(cls, value: str | None) -> str | None:
        if value is not None and value not in {"low", "medium", "high", "critical"}:
            raise ValueError("criticality must be low, medium, high, or critical")
        return value


class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    description: str = Field(default="", max_length=8000)
    severity: str = "medium"
    assignee: str | None = Field(default=None, max_length=255)
    alert_ids: list[int] = Field(default_factory=list, max_length=100)

    @field_validator("severity")
    @classmethod
    def valid_severity(cls, value: str) -> str:
        if value not in {"low", "medium", "high", "critical"}:
            raise ValueError("invalid severity")
        return value


class IncidentUpdate(BaseModel):
    status: str | None = None
    assignee: str | None = Field(default=None, max_length=255)
    resolution: str | None = Field(default=None, max_length=8000)

    @field_validator("status")
    @classmethod
    def valid_status(cls, value: str | None) -> str | None:
        if value is not None and value not in {"open", "investigating", "contained", "resolved", "closed"}:
            raise ValueError("invalid incident status")
        return value


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    role: str = "analyst"

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        return value.strip().lower()

    @field_validator("role")
    @classmethod
    def valid_role(cls, value: str) -> str:
        if value not in {"admin", "analyst", "viewer", "auditor"}:
            raise ValueError("role must be admin, analyst, viewer, or auditor")
        return value
