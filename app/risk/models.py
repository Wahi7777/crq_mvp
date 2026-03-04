"""
Pydantic models for risk engine inputs/outputs.
"""

from typing import Any, Dict, List, Optional

from pydantic import BaseModel


class RiskInput(BaseModel):
    target: str
    metadata: Dict[str, Any] = {}


class RiskBreakdown(BaseModel):
    likelihood: float
    impact: float
    exceedance: Dict[str, Any]
    recommendations: List[str]


class RiskNarrative(BaseModel):
    text: str
    raw: Optional[Dict[str, Any]] = None

