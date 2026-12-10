import logging
import time
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

import httpx
from fastapi import (
    Depends,
    FastAPI,
    File,
    HTTPException,
    Query,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

import database
import models
import osv_service
import schema
from config import settings
from exceptions import ExternalServiceError
from requirements_parser import parse_requirements_text

logging.basicConfig(
    level=getattr(logging, settings.log_level, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s",
)
logger = logging.getLogger("pkgguard")


@asynccontextmanager
async def lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Initialize database tables and shared HTTP client on startup."""
    logger.info("Starting %s v%s", settings.app_title, settings.app_version)
    database.init_db()
    application.state.http_client = httpx.AsyncClient(timeout=settings.osv_timeout_seconds)
    try:
        yield
    finally:
        await application.state.http_client.aclose()
        logger.info("Shutdown complete")


app = FastAPI(
    title=settings.app_title,
    version=settings.app_version,
    description=(
        "No-AI REST service for tracking project dependencies "
        "and scanning vulnerabilities via OSV.dev."
    ),
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=list(settings.cors_origins),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def log_requests_middleware(
    request: Request, call_next: Callable[[Request], Awaitable[Response]]
) -> Response:
    """Record request latency and structured access logs."""
    start = time.perf_counter()
    response: Response = await call_next(request)
    elapsed_ms = (time.perf_counter() - start) * 1000
    response.headers["X-Process-Time"] = f"{elapsed_ms:.2f}ms"
    logger.info(
        "%s %s -> %d (%.2fms)",
        request.method,
        request.url.path,
        response.status_code,
        elapsed_ms,
    )
    return response


@app.exception_handler(ExternalServiceError)
async def external_service_exception_handler(
    _request: Request, exc: ExternalServiceError
) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"detail": exc.message, "error_code": "external_service_error"},
    )


@app.exception_handler(Exception)
async def unhandled_exception_handler(_request: Request, exc: Exception) -> JSONResponse:
    logger.exception("Unhandled server error: %s", exc)
    return JSONResponse(
        status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
        content={"detail": "Internal server error", "error_code": "internal_server_error"},
    )


def get_http_client(request: Request) -> httpx.AsyncClient:
    """Provide the shared AsyncClient managed by app lifespan."""
    client: httpx.AsyncClient = request.app.state.http_client
    return client


def _get_project_or_404(db: Session, project_id: int) -> models.Project:
    project = db.get(models.Project, project_id)
    if not project:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Project {project_id} not found",
        )
    return project


def _get_package_or_404(db: Session, package_id: int) -> models.Package:
    package = db.get(models.Package, package_id)
    if not package:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Package {package_id} not found",
        )
    return package


def _commit_or_conflict(db: Session, conflict_detail: str) -> None:
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=conflict_detail,
        ) from exc


@app.get("/health", response_model=schema.HealthOut, tags=["Health"])
def health() -> Response | dict[str, object]:
    """Verify application health and database connectivity."""
    try:
        db_ok = database.check_db_connection()
        return {
            "status": "ok",
            "db_connected": db_ok,
            "version": settings.app_version,
        }
    except SQLAlchemyError as exc:
        logger.warning("Health check failed due to database error: %s", exc)
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "status": "degraded",
                "db_connected": False,
                "version": settings.app_version,
            },
        )


@app.post(
    "/projects",
    response_model=schema.ProjectOut,
    status_code=status.HTTP_201_CREATED,
    tags=["Projects"],
)
def create_project(
    payload: schema.ProjectCreate,
    db: Session = Depends(database.get_db),
) -> models.Project:
    """Create a new tracked project."""
    project = models.Project(
        project_name=payload.project_name.strip(),
        description=payload.description,
    )
    db.add(project)
    _commit_or_conflict(db, f"Project '{payload.project_name}' already exists")
    db.refresh(project)
    logger.info("Created project id=%s name=%s", project.id, project.project_name)
    return project


@app.get("/projects", response_model=list[schema.ProjectOut], tags=["Projects"])
def list_projects(db: Session = Depends(database.get_db)) -> list[models.Project]:
    """List all tracked projects."""
    return list(db.scalars(select(models.Project).order_by(models.Project.id)).all())


@app.get("/projects/{project_id}", response_model=schema.ProjectOut, tags=["Projects"])
def get_project(project_id: int, db: Session = Depends(database.get_db)) -> models.Project:
    """Fetch a single project by ID."""
    return _get_project_or_404(db, project_id)


@app.delete("/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Projects"])
def delete_project(project_id: int, db: Session = Depends(database.get_db)) -> None:
    """Delete a project and all its associated packages and scans."""
    project = _get_project_or_404(db, project_id)
    db.delete(project)
    db.commit()
    logger.info("Deleted project id=%s", project_id)


@app.post(
    "/projects/{project_id}/packages",
    response_model=schema.PackageOut,
    status_code=status.HTTP_201_CREATED,
    tags=["Packages"],
)
def add_package(
    project_id: int,
    payload: schema.PackageCreate,
    db: Session = Depends(database.get_db),
) -> models.Package:
    """Register a dependency package under a project."""
    _get_project_or_404(db, project_id)
    pkg = models.Package(
        project_id=project_id,
        ecosystem=payload.ecosystem.value,
        name=payload.name.strip(),
        version=payload.version.strip() if payload.version else None,
    )
    db.add(pkg)
    _commit_or_conflict(
        db,
        (
            f"Package '{payload.name}' ({payload.ecosystem.value}) "
            f"already exists in project {project_id}"
        ),
    )
    db.refresh(pkg)
    return pkg


@app.get(
    "/projects/{project_id}/packages",
    response_model=list[schema.PackageOut],
    tags=["Packages"],
)
def list_packages(
    project_id: int,
    db: Session = Depends(database.get_db),
) -> list[models.Package]:
    """List all packages registered under a project."""
    _get_project_or_404(db, project_id)
    stmt = (
        select(models.Package)
        .where(models.Package.project_id == project_id)
        .order_by(models.Package.id)
    )
    return list(db.scalars(stmt).all())


@app.patch("/packages/{package_id}", response_model=schema.PackageOut, tags=["Packages"])
def update_package(
    package_id: int,
    payload: schema.PackageUpdate,
    db: Session = Depends(database.get_db),
) -> models.Package:
    """Update a package version."""
    pkg = _get_package_or_404(db, package_id)
    if payload.version is not None:
        pkg.version = payload.version.strip()
        db.commit()
        db.refresh(pkg)
    return pkg


@app.delete("/packages/{package_id}", status_code=status.HTTP_204_NO_CONTENT, tags=["Packages"])
def delete_package(package_id: int, db: Session = Depends(database.get_db)) -> None:
    """Remove a package from its project."""
    pkg = _get_package_or_404(db, package_id)
    db.delete(pkg)
    db.commit()


@app.post(
    "/projects/{project_id}/import",
    response_model=schema.ImportResult,
    status_code=status.HTTP_201_CREATED,
    tags=["Packages"],
)
async def import_requirements(
    project_id: int,
    file: UploadFile = File(...),
    ecosystem: schema.EcosystemEnum = Query(schema.EcosystemEnum.PyPI),
    db: Session = Depends(database.get_db),
) -> schema.ImportResult:
    """Import dependencies from an uploaded requirements.txt file."""
    _get_project_or_404(db, project_id)

    if file.filename and not file.filename.lower().endswith(".txt"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Only .txt requirements files are supported",
        )

    raw_bytes = await file.read()
    if not raw_bytes:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file is empty",
        )
    if len(raw_bytes) > settings.max_import_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"File exceeds maximum allowed size of {settings.max_import_bytes} bytes",
        )

    try:
        content = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Uploaded file must be valid UTF-8 text",
        ) from exc

    parsed, invalid_lines = parse_requirements_text(content)
    if not parsed and not invalid_lines:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No dependency entries found in uploaded file",
        )

    existing_names = set(
        db.scalars(
            select(models.Package.name).where(
                models.Package.project_id == project_id,
                models.Package.ecosystem == ecosystem.value,
            )
        ).all()
    )

    added_models: list[models.Package] = []
    skipped_count = 0
    seen_in_file: set[str] = set()

    for req in parsed:
        normalized_key = req.name.lower()
        if req.name in existing_names or normalized_key in seen_in_file:
            skipped_count += 1
            continue
        seen_in_file.add(normalized_key)
        pkg = models.Package(
            project_id=project_id,
            ecosystem=ecosystem.value,
            name=req.name,
            version=req.version,
        )
        db.add(pkg)
        added_models.append(pkg)

    if added_models:
        _commit_or_conflict(db, "Duplicate package encountered during import")
        for pkg in added_models:
            db.refresh(pkg)

    return schema.ImportResult(
        added_count=len(added_models),
        skipped_count=skipped_count,
        invalid_lines=invalid_lines,
        packages=[schema.PackageOut.model_validate(p) for p in added_models],
    )


@app.post(
    "/projects/{project_id}/scan",
    response_model=schema.ScanReportOut,
    status_code=status.HTTP_201_CREATED,
    tags=["Scans"],
)
async def scan_project(
    project_id: int,
    db: Session = Depends(database.get_db),
    http_client: httpx.AsyncClient = Depends(get_http_client),
) -> models.Scan:
    """Scan all packages in a project via OSV.dev and persist the scan snapshot."""
    _get_project_or_404(db, project_id)
    packages = list(
        db.scalars(
            select(models.Package)
            .where(models.Package.project_id == project_id)
            .order_by(models.Package.id)
        ).all()
    )
    if not packages:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Project has no packages to scan; add packages first",
        )

    targets = [(pkg.ecosystem, pkg.name, pkg.version) for pkg in packages]
    findings = await osv_service.scan_packages_batch(targets, client=http_client)
    vulnerable_count = sum(1 for item in findings if item["is_vulnerable"])
    scan_status = "vulnerable" if vulnerable_count > 0 else "clean"

    scan = models.Scan(
        project_id=project_id,
        total_packages=len(packages),
        vulnerable_count=vulnerable_count,
        status=scan_status,
        findings=findings,
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    logger.info(
        "Scan id=%s completed for project_id=%s (total=%d vulnerable=%d)",
        scan.id,
        project_id,
        scan.total_packages,
        scan.vulnerable_count,
    )
    return scan


@app.get(
    "/projects/{project_id}/scans",
    response_model=list[schema.ScanReportOut],
    tags=["Scans"],
)
def list_project_scans(
    project_id: int,
    db: Session = Depends(database.get_db),
) -> list[models.Scan]:
    """List saved vulnerability scan reports for a project (newest first)."""
    _get_project_or_404(db, project_id)
    stmt = (
        select(models.Scan)
        .where(models.Scan.project_id == project_id)
        .order_by(models.Scan.scanned_at.desc(), models.Scan.id.desc())
    )
    return list(db.scalars(stmt).all())
