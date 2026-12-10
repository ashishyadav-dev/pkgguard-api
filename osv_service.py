import asyncio
import logging
from typing import Any

import httpx

from config import settings
from exceptions import ExternalServiceError

logger = logging.getLogger(__name__)


def _parse_osv_vulnerabilities(raw_vulns: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Extract normalized vulnerability details from raw OSV API items."""
    parsed_vulns: list[dict[str, Any]] = []
    for vuln in raw_vulns:
        fixed_versions: list[str] = []
        for affected in vuln.get("affected", []):
            for rng in affected.get("ranges", []):
                for event in rng.get("events", []):
                    fixed = event.get("fixed")
                    if isinstance(fixed, str) and fixed not in fixed_versions:
                        fixed_versions.append(fixed)

        details = vuln.get("details")
        fallback_summary = (
            details[:200] if isinstance(details, str) and details else "No summary available"
        )
        summary = vuln.get("summary") or fallback_summary

        db_specific = vuln.get("database_specific")
        severity = (
            db_specific.get("severity", "UNKNOWN")
            if isinstance(db_specific, dict)
            else "UNKNOWN"
        )

        vuln_id = vuln.get("id")
        if not isinstance(vuln_id, str):
            continue

        parsed_vulns.append(
            {
                "id": vuln_id,
                "aliases": [a for a in vuln.get("aliases", []) if isinstance(a, str)],
                "severity": str(severity),
                "summary": str(summary),
                "fixed_versions": fixed_versions,
            }
        )
    return parsed_vulns


async def _query_osv_with_client(
    client: httpx.AsyncClient,
    ecosystem: str,
    name: str,
    version: str | None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "package": {
            "ecosystem": ecosystem,
            "name": name,
        }
    }
    if version:
        payload["version"] = version

    try:
        response = await client.post(settings.osv_api_url, json=payload)
        response.raise_for_status()
        data = response.json()
    except httpx.TimeoutException as exc:
        logger.warning("OSV API timeout for %s/%s@%s", ecosystem, name, version)
        raise ExternalServiceError(
            "Vulnerability lookup timed out while contacting OSV.dev.",
            status_code=504,
        ) from exc
    except httpx.HTTPStatusError as exc:
        upstream_status = exc.response.status_code
        logger.warning(
            "OSV API HTTP %s for %s/%s@%s", upstream_status, ecosystem, name, version
        )
        raise ExternalServiceError(
            f"Upstream OSV.dev returned HTTP {upstream_status}.",
            status_code=502,
        ) from exc
    except httpx.RequestError as exc:
        logger.error("OSV API network error for %s/%s: %s", ecosystem, name, exc)
        raise ExternalServiceError(
            "Unable to reach upstream OSV.dev vulnerability service.",
            status_code=503,
        ) from exc
    except ValueError as exc:
        logger.error("Invalid JSON returned by OSV API for %s/%s", ecosystem, name)
        raise ExternalServiceError(
            "Upstream OSV.dev returned an invalid JSON payload.",
            status_code=502,
        ) from exc

    raw_vulns = data.get("vulns", [])
    if not isinstance(raw_vulns, list):
        raise ExternalServiceError(
            "Unexpected response shape from upstream OSV.dev.",
            status_code=502,
        )

    parsed_vulns = _parse_osv_vulnerabilities(raw_vulns)
    return {
        "package": name,
        "version": version,
        "ecosystem": ecosystem,
        "is_vulnerable": len(parsed_vulns) > 0,
        "vuln_count": len(parsed_vulns),
        "vulnerabilities": parsed_vulns,
    }


async def OSV(
    EcoSystem: str,
    name: str,
    version: str | None = None,
    client: httpx.AsyncClient | None = None,
) -> dict[str, Any]:
    """Query OSV.dev for vulnerabilities affecting a single package."""
    if client is not None:
        return await _query_osv_with_client(client, EcoSystem, name, version)

    async with httpx.AsyncClient(timeout=settings.osv_timeout_seconds) as owned_client:
        return await _query_osv_with_client(owned_client, EcoSystem, name, version)


async def scan_packages_batch(
    packages: list[tuple[str, str, str | None]],
    client: httpx.AsyncClient | None = None,
) -> list[dict[str, Any]]:
    """Scan multiple (ecosystem, name, version) tuples concurrently with bounded concurrency."""
    semaphore = asyncio.Semaphore(max(1, settings.osv_max_concurrency))

    async def _run_one(
        active_client: httpx.AsyncClient,
        ecosystem: str,
        name: str,
        version: str | None,
    ) -> dict[str, Any]:
        async with semaphore:
            return await _query_osv_with_client(active_client, ecosystem, name, version)

    if client is not None:
        tasks = [_run_one(client, eco, pkg_name, ver) for eco, pkg_name, ver in packages]
        return list(await asyncio.gather(*tasks))

    async with httpx.AsyncClient(timeout=settings.osv_timeout_seconds) as owned_client:
        tasks = [_run_one(owned_client, eco, pkg_name, ver) for eco, pkg_name, ver in packages]
        return list(await asyncio.gather(*tasks))
