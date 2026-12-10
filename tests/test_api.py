import json

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError

import app as app_module
import database
from requirements_parser import parse_requirements_text


def _mock_client(handler) -> httpx.AsyncClient:
    transport = httpx.MockTransport(handler)
    return httpx.AsyncClient(transport=transport)


def test_health_ok(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["db_connected"] is True
    assert "X-Process-Time" in resp.headers


def test_health_db_unavailable(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    def _broken_db() -> bool:
        raise SQLAlchemyError("connection refused")

    monkeypatch.setattr(database, "check_db_connection", _broken_db)
    resp = client.get("/health")
    assert resp.status_code == 503
    assert resp.json()["db_connected"] is False


def test_project_crud_and_conflict(client: TestClient) -> None:
    create_resp = client.post(
        "/projects",
        json={"project_name": "college-portal", "description": "Backend API"},
    )
    assert create_resp.status_code == 201
    project = create_resp.json()
    project_id = project["id"]
    assert project["project_name"] == "college-portal"

    # Duplicate project name -> 409 Conflict
    dup_resp = client.post("/projects", json={"project_name": "college-portal"})
    assert dup_resp.status_code == 409

    # List & get
    list_resp = client.get("/projects")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    get_resp = client.get(f"/projects/{project_id}")
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == project_id

    # Missing project -> 404
    assert client.get("/projects/9999").status_code == 404

    # Delete -> 204, then 404
    assert client.delete(f"/projects/{project_id}").status_code == 204
    assert client.get(f"/projects/{project_id}").status_code == 404


def test_package_crud_and_validation(client: TestClient) -> None:
    project_id = client.post("/projects", json={"project_name": "shop-api"}).json()["id"]

    pkg_resp = client.post(
        f"/projects/{project_id}/packages",
        json={"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
    )
    assert pkg_resp.status_code == 201
    pkg_id = pkg_resp.json()["id"]

    # Duplicate package in same project -> 409
    dup = client.post(
        f"/projects/{project_id}/packages",
        json={"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"},
    )
    assert dup.status_code == 409

    # Invalid ecosystem -> 422
    bad_eco = client.post(
        f"/projects/{project_id}/packages",
        json={"name": "requests", "version": "2.31.0", "ecosystem": "RubyGems"},
    )
    assert bad_eco.status_code == 422

    # Missing project -> 404
    missing_proj = client.post(
        "/projects/9999/packages",
        json={"name": "requests", "version": "2.31.0", "ecosystem": "PyPI"},
    )
    assert missing_proj.status_code == 404

    # Update version -> 200
    patch_resp = client.patch(f"/packages/{pkg_id}", json={"version": "2.32.0"})
    assert patch_resp.status_code == 200
    assert patch_resp.json()["version"] == "2.32.0"

    # List packages
    list_resp = client.get(f"/projects/{project_id}/packages")
    assert list_resp.status_code == 200
    assert len(list_resp.json()) == 1

    # Delete package -> 204
    assert client.delete(f"/packages/{pkg_id}").status_code == 204
    assert client.patch(f"/packages/{pkg_id}", json={"version": "2.32.1"}).status_code == 404


def test_import_requirements_and_error_paths(client: TestClient) -> None:
    project_id = client.post("/projects", json={"project_name": "bulk-app"}).json()["id"]
    client.post(
        f"/projects/{project_id}/packages",
        json={"name": "fastapi", "version": "0.115.0", "ecosystem": "PyPI"},
    )

    req_content = (
        "# Core deps\n"
        "-r base.txt\n"
        "fastapi==0.115.0\n"
        "uvicorn[standard]==0.30.0 # server\n"
        "requests>=2.19.0\n"
        "uvicorn==0.30.0\n"
        "bad line with spaces !!!\n"
    )
    resp = client.post(
        f"/projects/{project_id}/import",
        files={"file": ("requirements.txt", req_content.encode("utf-8"), "text/plain")},
    )
    assert resp.status_code == 201
    data = resp.json()
    assert data["added_count"] == 2  # uvicorn and requests
    assert data["skipped_count"] == 2  # existing fastapi + duplicate uvicorn in file
    assert data["invalid_lines"] == ["bad line with spaces !!!"]

    # Non-txt rejected
    bad_ext = client.post(
        f"/projects/{project_id}/import",
        files={"file": ("packages.json", b"{}", "application/json")},
    )
    assert bad_ext.status_code == 400

    # Empty file rejected
    empty_resp = client.post(
        f"/projects/{project_id}/import",
        files={"file": ("requirements.txt", b"", "text/plain")},
    )
    assert empty_resp.status_code == 400


def test_scan_project_persists_report(client: TestClient) -> None:
    project_id = client.post("/projects", json={"project_name": "scanner-app"}).json()["id"]

    # Scanning empty project -> 400
    assert client.post(f"/projects/{project_id}/scan").status_code == 400

    client.post(
        f"/projects/{project_id}/packages",
        json={"name": "jinja2", "version": "3.1.4", "ecosystem": "PyPI"},
    )
    client.post(
        f"/projects/{project_id}/packages",
        json={"name": "fastapi", "version": "0.115.0", "ecosystem": "PyPI"},
    )

    def _osv_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        if body["package"]["name"] == "jinja2":
            return httpx.Response(
                200,
                json={
                    "vulns": [
                        {
                            "id": "GHSA-test-1234",
                            "aliases": ["CVE-2024-0001"],
                            "database_specific": {"severity": "HIGH"},
                            "summary": "Template sandbox escape",
                            "affected": [{"ranges": [{"events": [{"fixed": "3.1.5"}]}]}],
                        }
                    ]
                },
            )
        return httpx.Response(200, json={})

    mock = _mock_client(_osv_handler)
    app_module.app.dependency_overrides[app_module.get_http_client] = lambda: mock

    scan_resp = client.post(f"/projects/{project_id}/scan")
    assert scan_resp.status_code == 201
    report = scan_resp.json()
    assert report["total_packages"] == 2
    assert report["vulnerable_count"] == 1
    assert report["status"] == "vulnerable"
    assert report["findings"][0]["vulnerabilities"][0]["fixed_versions"] == ["3.1.5"]

    history = client.get(f"/projects/{project_id}/scans")
    assert history.status_code == 200
    assert len(history.json()) == 1
    assert history.json()[0]["id"] == report["id"]


def test_scan_handles_upstream_failures(client: TestClient) -> None:
    project_id = client.post("/projects", json={"project_name": "resilience-app"}).json()["id"]
    client.post(
        f"/projects/{project_id}/packages",
        json={"name": "requests", "version": "2.19.0", "ecosystem": "PyPI"},
    )

    def _timeout_handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ReadTimeout("timed out", request=request)

    app_module.app.dependency_overrides[app_module.get_http_client] = lambda: _mock_client(
        _timeout_handler
    )
    timeout_resp = client.post(f"/projects/{project_id}/scan")
    assert timeout_resp.status_code == 504
    assert timeout_resp.json()["error_code"] == "external_service_error"

    def _upstream_500_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "upstream down"})

    app_module.app.dependency_overrides[app_module.get_http_client] = lambda: _mock_client(
        _upstream_500_handler
    )
    bad_gateway = client.post(f"/projects/{project_id}/scan")
    assert bad_gateway.status_code == 502


def test_requirements_parser_and_db_url_normalization() -> None:
    parsed, invalid = parse_requirements_text(
        "# comment\nfastapi==0.115.0\nrequests[security]>=2.31.0; python_version>='3.10'\n??bad??\n"
    )
    assert [(p.name, p.version) for p in parsed] == [
        ("fastapi", "0.115.0"),
        ("requests", "2.31.0"),
    ]
    assert invalid == ["??bad??"]

    assert (
        database.normalize_database_url("postgres://u:p@host/db")
        == "postgresql+psycopg://u:p@host/db"
    )
