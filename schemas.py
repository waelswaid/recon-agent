from dataclasses import dataclass
from pydantic import BaseModel, field_validator, Field
import re
from typing import Literal

@dataclass
class Deps:
    scope: list[str]


class Port(BaseModel):
    port: int
    protocol: str
    state: str
    service: str
    version: str | None=None
    findings:list[str] = Field(
        default_factory=list,
        description="Security-relevant details from script output: exposed files or"
                    "repos, anonymous login, interesting titles or headers"
    )


class NmapReport(BaseModel):
    host_up: bool
    ports: list[Port]
    ports_scanned:str
    open_ports:int
    filtered_ports:int
    closed_ports:int


class NmapArgs(BaseModel):
    ports: str = Field(description="scan all ports 1-65535")
    scan: Literal["-sT", "-sC", "-sV", "-sCV", "-Pn"] = Field(
        default="-sT",
        description="-sT finds open ports; -sCV adds versions and default scripts; -Pn if all hosts are down"
    )
    target: str

    @field_validator("ports")
    @classmethod
    def check_ports(cls,v):
        if not re.fullmatch(r"\d+(-\d+)?(,\d+(-\d+)?)*", v):
            raise ValueError("ports must look like 80, 80,443 or 1-1000")
        for p in re.split(r"[,-]", v):
            if not 1<= int(p) <= 65535:
                raise ValueError("port out of range")
        return v
