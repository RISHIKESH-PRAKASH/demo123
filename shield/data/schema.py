from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field, IPvAnyAddress, field_validator

class TelemetryEvent(BaseModel):
    timestamp: datetime
    source_ip: str # Using str instead of IPvAnyAddress to ease Faker generation and parsing for simple prototype
    dest_ip: str
    dest_port: int
    protocol: str = Field(..., pattern="^(TCP|UDP|ICMP)$")
    bytes_transferred: int = Field(ge=0)
    packets: int = Field(ge=0)
    auth_status: Optional[str] = Field(None, pattern="^(Success|Failure|None)$")
    event_type: str = Field(..., pattern="^(Network|Authentication)$")

    @field_validator("auth_status", mode="before")
    def empty_string_to_none(cls, v):
        if v == "" or v is None:
            return "None"
        return v
