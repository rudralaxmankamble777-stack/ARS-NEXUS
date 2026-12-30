"""Rule-based, explainable correlation engine. Never executes evidence content."""
from __future__ import annotations
import hashlib
from datetime import datetime, timezone
from typing import Any


def sha256_file_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def validate_evidence(obj: Any) -> None:
    if not isinstance(obj, dict):
        raise ValueError("Top-level JSON value must be an object.")
    for section in ("memory", "disk"):
        if section not in obj:
            raise ValueError(f"Missing required '{section}' object.")
        if not isinstance(obj[section], dict):
            raise ValueError(f"'{section}' must be an object.")
    required_memory = ("processes", "network", "injected_regions")
    required_disk = ("prefetch", "scheduled_tasks", "registry_run_keys", "amcache", "event_logs")
    for key in required_memory:
        if key not in obj["memory"] or not isinstance(obj["memory"][key], list):
            raise ValueError(f"memory.{key} must be a list.")
    for key in required_disk:
        if key not in obj["disk"] or not isinstance(obj["disk"][key], list):
            raise ValueError(f"disk.{key} must be a list.")
    for key in required_memory:
        if not all(isinstance(x, dict) for x in obj["memory"][key]):
            raise ValueError(f"Every item in memory.{key} must be an object.")
    for key in required_disk:
        if not all(isinstance(x, dict) for x in obj["disk"][key]):
            raise ValueError(f"Every item in disk.{key} must be an object.")


def norm(value: Any) -> str:
    return str(value or "").strip().replace("\\", "/").lower()


def parse_time(value: Any):
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except (ValueError, TypeError):
        return None


def within_time_window(first: Any, second: Any, minutes: int = 60) -> bool:
    a, b = parse_time(first), parse_time(second)
    return True if a is None or b is None else abs((a - b).total_seconds()) <= minutes * 60


def is_office(process: dict) -> bool:
    name = norm(process.get("name"))
    return any(x in name for x in ("winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe"))


def is_lolbin_or_interpreter(process: dict) -> bool:
    name = norm(process.get("name"))
    return any(x in name for x in (
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe",
        "cscript.exe", "mshta.exe", "rundll32.exe", "regsvr32.exe",
        "certutil.exe", "wmic.exe"
    ))


def has_encoded_indicator(process: dict) -> bool:
    command = norm(process.get("command_line"))
    return any(token in command for token in (
        "-enc ", "-encodedcommand", "frombase64string", " -e "
    ))


def analyze_evidence(evidence: dict) -> dict:
    validate_evidence(evidence)
    memory, disk = evidence["memory"], evidence["disk"]
    processes = memory["processes"]
    by_pid = {str(p.get("pid")): p for p in processes if p.get("pid") is not None}
    alerts = []

    def emit(rule_id, title, points, reason, evidence_lines):
        alerts.append({
            "rule_id": rule_id, "title": title, "points": points,
            "reason": reason, "evidence": evidence_lines,
        })

    # R1: Office process is the direct parent of a script interpreter / LOLBin.
    for child in processes:
        parent = by_pid.get(str(child.get("ppid")))
        if parent and is_office(parent) and is_lolbin_or_interpreter(child):
            emit("R1", "Office application spawned a LOLBin", 30,
                 "A Microsoft Office process is recorded as the parent of a scripting interpreter or trusted system utility.",
                 [f"Parent: {parent.get('name')} (PID {parent.get('pid')})",
                  f"Child: {child.get('name')} (PID {child.get('pid')})",
                  f"Command line: {child.get('command_line', 'not supplied')}"])

    # R2: encoded command indicator in process command line.
    for process in processes:
        if has_encoded_indicator(process):
            emit("R2", "Encoded command-line indicator", 25,
                 "The process command line contains a common encoded-command marker.",
                 [f"Process: {process.get('name')} (PID {process.get('pid')})",
                  f"Command line: {process.get('command_line', 'not supplied')}"])

    # R3: process PID in volatile network evidence.
    for connection in memory["network"]:
        process = by_pid.get(str(connection.get("pid")))
        if process:
            emit("R3", "Process-associated network activity", 20,
                 "A memory network record is associated with a process by PID. Network activity alone is not proof of malicious behavior.",
                 [f"Process: {process.get('name')} (PID {process.get('pid')})",
                  f"Remote endpoint: {connection.get('remote_ip', 'unknown')}:{connection.get('remote_port', 'unknown')}",
                  f"Timestamp: {connection.get('timestamp', 'not supplied')}"])

    # R4: persistence artifact references process name/path/command.
    persistence_keys = ("scheduled_tasks", "registry_run_keys", "event_logs")
    for key in persistence_keys:
        for artifact in disk[key]:
            artifact_text = norm(" ".join(str(v) for v in artifact.values()))
            for process in processes:
                candidates = [norm(process.get("name")), norm(process.get("path"))]
                candidates = [c for c in candidates if c]
                command = norm(process.get("command_line"))
                matched = any(candidate in artifact_text for candidate in candidates)
                if command and len(command) > 18 and command in artifact_text:
                    matched = True
                if matched and within_time_window(process.get("timestamp"), artifact.get("timestamp")):
                    emit("R4", "Disk persistence linked to memory process", 20,
                         f"A {key.replace('_', ' ')} artifact references a process observed in memory.",
                         [f"Memory process: {process.get('name')} (PID {process.get('pid')})",
                          f"Disk artifact: {artifact.get('name') or artifact.get('task_name') or artifact.get('key') or key}",
                          f"Artifact record: {artifact}"])
                    break

    # R5: explicit forensic finding supplied by upstream parser.
    for region in memory["injected_regions"]:
        emit("R5", "Unbacked / injected memory region", 25,
             "The supplied memory evidence explicitly labels a region as unbacked or injected. This prototype does not discover such regions itself.",
             [f"PID: {region.get('pid', 'unknown')}",
              f"Finding: {region.get('description', 'not supplied')}"])

    # Stable deduplication.
    unique, seen = [], set()
    for alert in alerts:
        key = (alert["rule_id"], tuple(alert["evidence"]))
        if key not in seen:
            seen.add(key)
            unique.append(alert)

    raw_score = sum(a["points"] for a in unique)
    score = min(raw_score, 100)
    severity = "HIGH" if score >= 70 else "MEDIUM" if score >= 40 else "LOW"
    disk_count = sum(len(disk[k]) for k in (
        "prefetch", "scheduled_tasks", "registry_run_keys", "amcache", "event_logs"
    ))
    return {
        "alerts": unique, "raw_score": raw_score, "score": score,
        "severity": severity, "process_count": len(processes),
        "disk_artifact_count": disk_count,
    }
