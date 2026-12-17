
from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class BatteryChemistry(str, Enum):
    LITHIUM_ION = "lithium_ion"
    LFP = "lfp"
    NMC = "nmc"
    NIMH = "nimh"
    NICD = "nicd"
    LEAD_ACID = "lead_acid"
    SODIUM_ION = "sodium_ion"
    SOLID_STATE = "solid_state"
    FLOW = "flow"
    OTHER = "other"


class Battery(BaseModel):
    battery_id: str = Field(
        description="Unique AXIS battery identifier"
    )
    manufacturer: str
    model: Optional[str] = None
    chemistry: BatteryChemistry
    nominal_voltage: Optional[float] = None
    capacity_ah: Optional[float] = None
    application: Optional[str] = None
    manufacture_date: Optional[datetime] = None
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(timezone.utc)
    )
    metadata: dict = Field(default_factory=dict)
