from datetime import datetime, timezone
from enum import StrEnum
from pydantic import BaseModel, Field, ConfigDict
from typing import Literal


class Status(StrEnum):
    complete = "COMPLETE"
    not_run = "NOT_RUN"
    unavailable = "UNAVAILABLE"
    partial = "PARTIAL"


class Finding(BaseModel):
    id: str
    category: str
    severity: str
    confidence: str
    verification: str = "OBSERVED"
    file: str | None = None
    evidence: str
    explanation: str
    recommendation: str
    scanner: str

ScannerID=Literal["static_scanner","pickle_scanner","safetensors_scanner","remote_safetensors_header","configuration_scanner","code_scanner","privacy_scanner","behavioral_scanner","malware_scanner"]

class RemoteTensor(BaseModel):
    name: str
    shape: list[int]
    dtype: str
    data_offsets: list[int]

class RemoteHeaderInspection(BaseModel):
    analysis_type: Literal["REMOTE_HEADER_ONLY"] = "REMOTE_HEADER_ONLY"
    status: Literal["COMPLETE","MALFORMED","UNSUPPORTED","SKIPPED","TIMEOUT","ERROR"]
    repository_id: str
    pinned_commit: str
    file_path: str
    remote_file_size: int
    bytes_downloaded: int
    header_validation_status: Literal["VALID","INVALID","UNSUPPORTED","TIMEOUT","NOT_RUN"]
    tensor_count: int = 0
    data_types: list[str] = Field(default_factory=list)
    tensor_inventory: list[RemoteTensor] = Field(default_factory=list)
    tensor_inventory_truncated: bool = False
    structural_anomalies: list[str] = Field(default_factory=list)
    hash_verification_status: Literal["FULL_FILE_HASH_NOT_COMPUTED","TRUSTED_DIGEST_VERIFIED"] = "FULL_FILE_HASH_NOT_COMPUTED"
    coverage_limitations: list[str] = Field(default_factory=list)

class SecurityPlan(BaseModel):
    model_config=ConfigDict(extra="forbid")
    reason: str = Field(min_length=1,max_length=400)
    selected_scanners: list[ScannerID] = Field(max_length=8)
    priority: Literal["LOW","MEDIUM","HIGH","CRITICAL"]
    additional_checks: list[Literal["verify_suspicious_files","redacted_privacy_recheck"]] = Field(max_length=2,default_factory=list)

class FollowupPlan(BaseModel):
    model_config=ConfigDict(extra="forbid")
    reason: str = Field(min_length=1,max_length=400)
    additional_checks: list[Literal["verify_suspicious_files","redacted_privacy_recheck"]] = Field(max_length=2,default_factory=list)


class ScanReport(BaseModel):
    schema_version: str = "1.0"
    scan_id: str
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    model: dict
    summary: dict
    coverage: dict
    findings: list[Finding] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    agent_events: list[dict] = Field(default_factory=list)
    limitations: list[str] = Field(default_factory=list)
    behavioral_demo: dict | None = None
    remote_header_inspections: list[RemoteHeaderInspection] = Field(default_factory=list)

