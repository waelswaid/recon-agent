from dataclasses import dataclass
from pydantic import BaseModel, field_validator, model_validator, Field
import ipaddress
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


class DnsRecord(BaseModel):
    name: str
    type: str = Field(description="Record type, e.g. A, MX, SRV")
    value: str


class ReconReport(BaseModel):
    target: str
    hostnames: list[str] = Field(
        default_factory=list,
        description="Hostnames seen in redirects, certificates, DNS answers or pages, e.g. box.htb"
    )
    dns: list[DnsRecord] = Field(
        default_factory=list,
        description="Useful records returned by the target's DNS server"
    )
    zone_transfers: list[str] = Field(
        default_factory=list,
        description="Domains whose AXFR succeeded, only if records were returned"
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



# letters, digits, "-" and "_" only, so a name can't be read as a dig option
DNS_LABEL = r"[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?"


class DnsArgs(BaseModel):
    target: str = Field(description="IP or host from the scope list; used as the DNS server")
    name: str = Field(
        max_length=253,
        description="Name to look up, e.g. box.htb or _ldap._tcp.dc._msdcs.box.htb. "
                    "For PTR, an IP address"
    )
    type: Literal["A", "AAAA", "CNAME", "NS", "MX", "TXT", "SOA", "SRV", "PTR", "AXFR"] = "A"

    @model_validator(mode="after")
    def check_name(self):
        if self.type == "PTR":
            try:
                ipaddress.ip_address(self.name)
            except ValueError:
                raise ValueError("for PTR, name must be an IP address")
        elif not re.fullmatch(rf"{DNS_LABEL}(\.{DNS_LABEL})*\.?", self.name):
            raise ValueError("name must look like box.htb or _ldap._tcp.box.htb")
        return self


class HttpArgs(BaseModel):
    target: str = Field(description="IP or host from the scope list")
    port: int = Field(ge=1, le=65535)
    scheme: Literal["http", "https"] = "http"
    method: Literal["GET", "HEAD", "OPTIONS"] = "GET"
    path: str = Field(default="/", pattern=r"^/", description="Path and query, e.g. /robots.txt")
    vhost: str | None = Field(default=None, description="Host header to send, e.g. box.htb from a redirect")

#gobuster dir -u <url> -w <wordlist> -t <threads> -x <extensions>
class DirArgs(BaseModel):
    target: str = Field(description="IP or host from scope list")
    port: int=Field(ge=1,le=65535)
    scheme: Literal["http", "https"] = "http"
    exclude_length: int | None = Field(
        default=None, ge=0,
        description="Only set this after a wildcard error: the Length shown in that error"
                                        )
    