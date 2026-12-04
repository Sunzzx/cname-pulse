"""Data models and schemas for cname-pulse."""

from enum import Enum
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field


class ScanConfidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class ScanStatus(str, Enum):
    VULNERABLE = "VULNERABLE"
    POTENTIALLY_VULNERABLE = "POTENTIALLY_VULNERABLE"
    SECURE = "SECURE"
    UNRESOLVED = "UNRESOLVED"
    ERROR = "ERROR"


class ProviderSignature(BaseModel):
    name: str
    category: str = "Cloud Hosting"
    cname_patterns: List[str] = Field(default_factory=list)
    fingerprints: List[str] = Field(default_factory=list)
    nxdomain_vulnerable: bool = False
    http_status_codes: List[int] = Field(default_factory=lambda: [404])
    remediation: str = "Delete stale DNS CNAME record or reclaim cloud resource"
    severity: str = "HIGH"
    documentation_url: str = ""


class DNSResolution(BaseModel):
    domain: str
    cname_chain: List[str] = Field(default_factory=list)
    final_cname: Optional[str] = None
    ips: List[str] = Field(default_factory=list)
    is_nxdomain: bool = False
    error: Optional[str] = None


class ProbeResult(BaseModel):
    domain: str
    status: ScanStatus = ScanStatus.SECURE
    confidence: ScanConfidence = ScanConfidence.INFORMATIONAL
    provider: Optional[str] = None
    severity: str = "INFO"
    cname_chain: List[str] = Field(default_factory=list)
    canonical_target: Optional[str] = None
    ips: List[str] = Field(default_factory=list)
    http_status: Optional[int] = None
    matched_fingerprint: Optional[str] = None
    is_nxdomain: bool = False
    remediation: Optional[str] = None
    details: str = ""

    @property
    def is_actionable(self) -> bool:
        return self.status in (ScanStatus.VULNERABLE, ScanStatus.POTENTIALLY_VULNERABLE)

    def to_dict(self) -> Dict[str, Any]:
        return self.model_dump()
