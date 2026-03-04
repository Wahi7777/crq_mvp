from enum import Enum

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    ok: bool


class VersionResponse(BaseModel):
    version: str


class ScanProfile(str, Enum):
    passive = "passive"
    light = "light"


class ScanRequest(BaseModel):
    target: str
    authorization_confirmed: bool
    scan_profile: ScanProfile = ScanProfile.light


class Scenario(str, Enum):
    ransomware = "ransomware"
    data_breach = "data_breach"
    ddos = "ddos"


class ControlScores(BaseModel):
    backups_and_recovery: float = Field(0, ge=0, le=5)
    patch_management: float = Field(0, ge=0, le=5)
    endpoint_protection: float = Field(0, ge=0, le=5)
    network_segmentation: float = Field(0, ge=0, le=5)
    multi_factor_auth: float = Field(0, ge=0, le=5)
    privileged_access_mgmt: float = Field(0, ge=0, le=5)
    email_filtering: float = Field(0, ge=0, le=5)
    security_monitoring: float = Field(0, ge=0, le=5)
    incident_response: float = Field(0, ge=0, le=5)
    employee_training: float = Field(0, ge=0, le=5)


class Firmographics(BaseModel):
    revenue: float
    employees: float
    customers: float
    pii_records: float
    endpoints: float
    servers: float
    working_days: float = 250.0


class RiskRequest(BaseModel):
    job_id: str
    scenario: Scenario
    controls: ControlScores
    firmographics: Firmographics
    iterations: int = Field(10_000, gt=0)
    openai_api_key: str | None = None

