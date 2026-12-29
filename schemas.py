from dataclasses import dataclass
from pydantic import BaseModel, field_validator, Field
import re
from typing import Literal

@dataclass
class Deps:
    scope: list[str]


class WebFinding(BaseModel):
    path: str = Field(description="Path requested, e.g. /robots.txt")
    vhost: str | None = Field(default=None, description="Host header used, if any")
    status: int
    title: str | None = None
    redirect: str | None = Field(default=None, description="Location header, if any")
    technologies: list[str] = Field(
        default_factory=list,
        description="Server, framework or CMS, only if seen in the response"
    )
    notes: list[str] = Field(
        default_factory=list,
        description="Security-relevant details: comments, forms, cookies, leaked paths"
    )


class Port(BaseModel):
    port: int
    protocol: Literal["tcp", "udp"] = "tcp"
    service: str
    version: str | None = None
    findings: list[str] = Field(
        default_factory=list,
        description="Security-relevant details from nmap script output: exposed files or "
                    "repos, anonymous login, interesting titles or headers"
    )
    web: list[WebFinding] = Field(
        default_factory=list,
        description="One entry per http_client request; empty for non-web ports"
    )


class ReconReport(BaseModel):
    target: str
    hostnames: list[str] = Field(
        default_factory=list,
        description="Hostnames seen in redirects, certificates or pages, e.g. box.htb"
    )
    open_ports: list[Port] = Field(description="Open ports only")
    next_steps: list[str] = Field(
        description="Most promising things to check next, best first, each citing its evidence"
    )


class NmapArgs(BaseModel):
    ports: str = Field(
        description="1-65535 for the first -sT scan, then only the open ports, e.g. 22,80"
    )
    scan: Literal["-sT", "-sC", "-sV", "-sCV"] = Field(
        default="-sT",
        description="-sT finds open ports; -sCV adds versions and default scripts"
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



class HttpArgs(BaseModel):
    target: str = Field(description="IP or host from the scope list")
    port: int = Field(ge=1, le=65535)
    scheme: Literal["http", "https"] = "http"
    method: Literal["GET", "HEAD", "OPTIONS"] = "GET"
    path: str = Field(default="/", pattern=r"^/", description="Path and query, e.g. /robots.txt")
    vhost: str | None = Field(default=None, description="Host header to send, e.g. box.htb from a redirect")




    