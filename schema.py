from datetime import datetime
from enum import Enum
from typing import Optional

from pydantic import BaseModel, ConfigDict, Field


class EcosystemEnum(str, Enum):
    PyPI = "PyPI"
    npm = "npm"


class HealthOut(BaseModel):
    status: str
    db_connected: bool
    version: str


class ErrorOut(BaseModel):
    detail: str
    error_code: str


class ProjectCreate(BaseModel):
    project_name: str = Field(..., min_length=1, max_length=120, description="Name of the project")
    description: Optional[str] = Field(None, description="Description of the project")


class ProjectOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int = Field(..., description="ID of the project")
    project_name: str = Field(..., description="Name of the project")
    description: Optional[str] = Field(None, description="Description of the project")
    created_at: datetime = Field(..., description="Timestamp of when the project was created")


class PackageCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=200, description="Name of the package")
    version: Optional[str] = Field(
        None, min_length=1, max_length=64, description="Version of the package"
    )
    ecosystem: EcosystemEnum = Field(..., description="Ecosystem of the package")


class PackageUpdate(BaseModel):
    version: Optional[str] = Field(
        None, min_length=1, max_length=64, description="Version of the package"
    )


class PackageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int = Field(..., description="ID of the package")
    project_id: int = Field(..., description="Id of the project in which the package is.")
    name: str = Field(..., description="Name of the package")
    version: Optional[str] = Field(None, description="Version of the package")
    ecosystem: EcosystemEnum = Field(..., description="Ecosystem of the package")
    created_at: datetime = Field(..., description="Timestamp of when the package was created")


class VulnDetail(BaseModel):
    id: str
    aliases: list[str] = Field(default_factory=list)
    severity: str = "UNKNOWN"
    summary: str
    fixed_versions: list[str] = Field(default_factory=list)


class PackageFinding(BaseModel):
    package: str
    version: Optional[str] = None
    ecosystem: EcosystemEnum
    is_vulnerable: bool
    vuln_count: int
    vulnerabilities: list[VulnDetail] = Field(default_factory=list)


class ScanReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    project_id: int
    total_packages: int
    vulnerable_count: int
    status: str
    scanned_at: datetime
    findings: list[PackageFinding] = Field(default_factory=list)


class ImportResult(BaseModel):
    added_count: int
    skipped_count: int
    invalid_lines: list[str] = Field(default_factory=list)
    packages: list[PackageOut] = Field(default_factory=list)
