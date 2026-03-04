from enum import Enum
from typing import Any, Dict, Optional

from pydantic import BaseModel, Field


class JobStatus(str, Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    failed = "failed"


class JobRecord(BaseModel):
    id: str = Field(..., description="Unique job identifier")
    status: JobStatus = Field(default=JobStatus.pending)
    result: Optional[Dict[str, Any]] = None
    error: Optional[str] = None
    hostname: Optional[str] = Field(
        default=None, description="Canonical hostname associated with this job"
    )
    registrable_domain: Optional[str] = Field(
        default=None, description="eTLD+1 for the target hostname"
    )
    scan_profile: Optional[str] = Field(
        default=None, description="Requested scan profile (passive|light)"
    )

