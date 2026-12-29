from dataclasses import dataclass
from pydantic import BaseModel, field_validator
import re
@dataclass
class Deps:
    scope:list[str]


class Port(BaseModel):
    port: int
    protocol: str
    state: str
    service: str
    version: str | None=None


class NmapReport(BaseModel):
    host_up: bool
    ports: list[Port]


class NmapArgs(BaseModel):
    target: str
    ports: str

    @field_validator("ports")
    @classmethod
    def check_ports(cls,v):
        if not re.fullmatch(r"\d+(-\d+)?(,\d+(-\d+)?)*", v):
            raise ValueError("ports must look like 80, 80,443 or 1-1000")
        for p in re.split(r"[,-]", v):
            if not 1<= int(p) <= 65535:
                raise ValueError("port out of range")
        return v
