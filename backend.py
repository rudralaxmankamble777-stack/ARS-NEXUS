"""FastAPI REST backend for Ars Nexus LotL Memory–Disk Correlator."""
from __future__ import annotations

import json
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from database import count_cases, delete_case, get_case, init_db, list_cases, save_case
from engine import analyze_evidence, sha256_file_bytes, validate_evidence

BASE_DIR = Path(__file__).parent
DATA_DIR = BASE_DIR / "data"

SCENARIOS: dict[str, dict[str, str]] = {
    "attack": {
        "label": "Simulated LotL attack",
        "filename": "attack.json",
    },
    "normal": {
        "label": "Normal administrator activity",
        "filename": "normal.json",
    },
}


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(
    title="Ars Nexus LotL Correlator API",
    description="REST API backend for explainable memory and disk evidence correlation.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:8501",
        "http://127.0.0.1:8501",
        "http://localhost:3000",
        "http://localhost:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class SaveCaseRequest(BaseModel):
    case_name: str | None = Field(default=None, max_length=120)
    source_label: str = Field(default="Uploaded JSON", max_length=120)
    evidence_sha256: str | None = Field(default=None, max_length=128)
    notes: str = Field(default="", max_length=2000)
    evidence: dict[str, Any]


def _load_scenario_raw(scenario_id: str) -> tuple[dict[str, Any], str]:
    meta = SCENARIOS.get(scenario_id)
    if meta is None:
        raise HTTPException(status_code=404, detail=f"Unknown scenario '{scenario_id}'.")
    raw = (DATA_DIR / meta["filename"]).read_bytes()
    obj = json.loads(raw.decode("utf-8"))
    validate_evidence(obj)
    return obj, sha256_file_bytes(raw)


def _canonical_hash(obj: dict[str, Any]) -> str:
    return sha256_file_bytes(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )


def _build_report(case: dict[str, Any]) -> dict[str, Any]:
    result = case["result"]
    return {
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "case_id": case["id"],
        "case_name": case["case_name"],
        "source_label": case["source_label"],
        "notes": case["notes"],
        "saved_at_utc": case["created_at_utc"],
        "evidence_sha256": case["evidence_sha256"],
        "summary": {
            "score": result["score"],
            "raw_score": result["raw_score"],
            "severity": result["severity"],
            "process_count": result["process_count"],
            "disk_artifact_count": result["disk_artifact_count"],
        },
        "alerts": result["alerts"],
    }


@app.get("/api/health")
def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "service": "ars-nexus-api",
        "database": "sqlite",
        "saved_cases": count_cases(),
    }


@app.get("/api/scenarios")
def get_scenarios() -> list[dict[str, str]]:
    return [
        {"id": sid, "label": meta["label"], "filename": meta["filename"]}
        for sid, meta in SCENARIOS.items()
    ]


@app.get("/api/scenarios/{scenario_id}")
def get_scenario(scenario_id: str) -> dict[str, Any]:
    evidence, evidence_hash = _load_scenario_raw(scenario_id)
    result = analyze_evidence(evidence)
    return {
        "scenario_id": scenario_id,
        "label": SCENARIOS[scenario_id]["label"],
        "evidence_sha256": evidence_hash,
        "evidence": evidence,
        "result": result,
    }


@app.post("/api/analyze")
def analyze_json(payload: dict[str, Any]) -> dict[str, Any]:
    evidence = payload.get("evidence") if isinstance(payload, dict) and "evidence" in payload else payload
    try:
        validate_evidence(evidence)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    result = analyze_evidence(evidence)
    return {
        "evidence_sha256": _canonical_hash(evidence),
        "evidence": evidence,
        "result": result,
    }


@app.post("/api/analyze/upload")
async def analyze_upload(file: UploadFile = File(...)) -> dict[str, Any]:
    raw = await file.read()
    try:
        evidence = json.loads(raw.decode("utf-8-sig"))
        validate_evidence(evidence)
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail=f"Invalid evidence file: {exc}") from exc
    result = analyze_evidence(evidence)
    return {
        "filename": file.filename or "upload.json",
        "evidence_sha256": sha256_file_bytes(raw),
        "evidence": evidence,
        "result": result,
    }


@app.post("/api/cases", status_code=201)
def create_case(payload: SaveCaseRequest) -> dict[str, Any]:
    try:
        validate_evidence(payload.evidence)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    # Always compute analysis on the server rather than trusting client scores.
    result = analyze_evidence(payload.evidence)
    case_name = (payload.case_name or str(payload.evidence.get("case_name") or "unnamed")).strip()
    evidence_hash = payload.evidence_sha256 or _canonical_hash(payload.evidence)
    saved = save_case(
        case_name=case_name,
        source_label=payload.source_label,
        evidence_sha256=evidence_hash,
        evidence=payload.evidence,
        result=result,
        notes=payload.notes,
    )
    return saved


@app.get("/api/cases")
def get_cases() -> list[dict[str, Any]]:
    return list_cases()


@app.get("/api/cases/{case_id}")
def get_case_by_id(case_id: int) -> dict[str, Any]:
    case = get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found.")
    return case


@app.delete("/api/cases/{case_id}")
def remove_case(case_id: int) -> dict[str, Any]:
    deleted = delete_case(case_id)
    if not deleted:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found.")
    return {"deleted": True, "case_id": case_id}


@app.get("/api/cases/{case_id}/report")
def download_case_report(case_id: int) -> JSONResponse:
    case = get_case(case_id)
    if case is None:
        raise HTTPException(status_code=404, detail=f"Case {case_id} not found.")
    report = _build_report(case)
    return JSONResponse(
        content=report,
        headers={
            "Content-Disposition": f'attachment; filename="ars_nexus_case_{case_id}_report.json"'
        },
    )
