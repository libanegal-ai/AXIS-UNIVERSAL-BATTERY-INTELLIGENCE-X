from datetime import UTC, datetime
from enum import Enum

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
    model: str | None = None
    chemistry: BatteryChemistry
    nominal_voltage: float | None = None
    capacity_ah: float | None = None
    application: str | None = None
    manufacture_date: datetime | None = None
    created_at: datetime = Field(
        default_factory=lambda: datetime.now(UTC)
    )
    metadata: dict = Field(default_factory=dict)
