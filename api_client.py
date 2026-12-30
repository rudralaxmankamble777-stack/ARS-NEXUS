"""HTTP client connecting the Streamlit frontend to the FastAPI backend."""
from __future__ import annotations

import os
from typing import Any

import requests

API_BASE_URL = os.environ.get("ARS_NEXUS_API_URL", "http://localhost:8000").rstrip("/")
REQUEST_TIMEOUT = 10


class BackendError(RuntimeError):
    """Raised when the backend API is unreachable or returns an error."""


def _handle_response(resp: requests.Response) -> Any:
    if resp.status_code >= 400:
        detail = resp.text
        try:
            payload = resp.json()
            detail = payload.get("detail", detail)
        except ValueError:
            pass
        raise BackendError(str(detail))
    return resp.json()


def _request(method: str, path: str, **kwargs: Any) -> Any:
    url = f"{API_BASE_URL}{path}"
    try:
        resp = requests.request(method, url, timeout=REQUEST_TIMEOUT, **kwargs)
    except requests.RequestException as exc:
        raise BackendError(f"Cannot reach backend at {API_BASE_URL}: {exc}") from exc
    return _handle_response(resp)


def check_health() -> dict[str, Any]:
    return _request("GET", "/api/health")


def list_scenarios() -> list[dict[str, str]]:
    return _request("GET", "/api/scenarios")


def get_scenario(scenario_id: str) -> dict[str, Any]:
    return _request("GET", f"/api/scenarios/{scenario_id}")


def upload_and_analyze(filename: str, raw_bytes: bytes) -> dict[str, Any]:
    files = {"file": (filename, raw_bytes, "application/json")}
    return _request("POST", "/api/analyze/upload", files=files)


def save_case(
    *,
    case_name: str,
    source_label: str,
    evidence_sha256: str,
    notes: str,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    return _request(
        "POST",
        "/api/cases",
        json={
            "case_name": case_name,
            "source_label": source_label,
            "evidence_sha256": evidence_sha256,
            "notes": notes,
            "evidence": evidence,
        },
    )


def list_cases() -> list[dict[str, Any]]:
    return _request("GET", "/api/cases")


def get_case(case_id: int) -> dict[str, Any]:
    return _request("GET", f"/api/cases/{case_id}")


def delete_case(case_id: int) -> dict[str, Any]:
    return _request("DELETE", f"/api/cases/{case_id}")


def get_case_report(case_id: int) -> dict[str, Any]:
    return _request("GET", f"/api/cases/{case_id}/report")
