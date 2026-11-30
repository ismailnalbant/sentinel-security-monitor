from pydantic import BaseModel, Field, field_validator


class AssetCreate(BaseModel):
    hostname: str = Field(min_length=1, max_length=255)
    ip_address: str | None = Field(default=None, max_length=45)
    operating_system: str | None = Field(default=None, max_length=120)
    asset_type: str = Field(default="server", max_length=80)
    criticality: str = "medium"
    owner: str | None = Field(default=None, max_length=255)
    notes: str = Field(default="", max_length=4000)

    @field_validator("criticality")
    @classmethod
    def valid_criticality(cls, value: str) -> str:
        if value not in {"low", "medium", "high", "critical"}:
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
    email: str = Field(min_length=5, max_length=255)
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
