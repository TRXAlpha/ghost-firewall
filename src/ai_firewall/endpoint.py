import ipaddress
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass
class EndpointFinding:
    category: str
    severity: str
    description: str


def _is_user_path(path: str) -> bool:
    lowered = path.lower()
    return any(
        token in lowered
        for token in ["\\users\\", "\\appdata\\", "\\temp\\", "\\downloads\\", "\\desktop\\"]
    )


def _is_private_ip(ip: str) -> bool:
    """True for anything that is not a routable public address."""
    try:
        return not ipaddress.ip_address((ip or "").split("%")[0]).is_global
    except ValueError:
        return True  # empty or unparseable: nothing to report


def _is_unsigned(signature) -> bool:
    """Only an explicit bad verdict counts. A missing status means the
    collector could not read the file (no admin rights), not that it is unsigned."""
    return (signature or "").strip().lower() not in {"", "valid", "unknown"}


def load_endpoint_snapshot(path: str) -> dict:
    return json.loads(Path(path).read_text(encoding="utf-8-sig"))


HIGH_SIGNAL_EVENTS = {
    7045: "New service installed",
    4698: "Scheduled task created",
    4720: "New user account created",
    4625: "Failed logon",
    1102: "Security log cleared",
    4104: "Suspicious PowerShell script block",
}
WARNING_LEVEL = 3


def _one_line(text: str) -> str:
    return " ".join((text or "").split())


def _is_suspicious_4104(event: dict) -> bool:
    """Windows logs a script block at Warning level when it looks suspicious,
    even without full script block logging. Every other 4104 is routine, and
    a busy PC writes thousands of them."""
    level_id = event.get("level_id")
    if level_id is not None:
        return level_id == WARNING_LEVEL
    return str(event.get("level") or "").lower() == "warning"


def _extract_event_findings(events: list[dict]) -> list[EndpointFinding]:
    """One finding per event ID with a count, not one per event: a report
    with 175 copies of the same line gets ignored."""
    grouped: dict[int, list[dict]] = {}
    for event in events:
        event_id = event.get("id")
        if event_id not in HIGH_SIGNAL_EVENTS:
            continue
        if event_id == 4104 and not _is_suspicious_4104(event):
            continue
        grouped.setdefault(event_id, []).append(event)

    findings: list[EndpointFinding] = []
    for event_id, group in grouped.items():
        latest = max(group, key=lambda e: str(e.get("time") or ""))
        times = f"{len(group)} times" if len(group) > 1 else "once"
        findings.append(
            EndpointFinding(
                category="event_log",
                severity="medium" if event_id in {4625, 4104} else "high",
                description=f"{HIGH_SIGNAL_EVENTS[event_id]} (Event ID {event_id}), {times}. "
                f"Latest: {_one_line(latest.get('message'))[:160]}",
            )
        )
    return findings


def _diff_startup(current: list[dict], baseline: list[dict]) -> list[EndpointFinding]:
    findings: list[EndpointFinding] = []
    baseline_keys = {(item.get("name"), item.get("command")) for item in baseline}
    for item in current:
        key = (item.get("name"), item.get("command"))
        if key in baseline_keys:
            continue
        findings.append(
            EndpointFinding(
                category="startup_diff",
                severity="medium",
                description=f"New startup entry: {item.get('name')} ({item.get('command')})",
            )
        )
    return findings


def _diff_tasks(current: list[dict], baseline: list[dict]) -> list[EndpointFinding]:
    findings: list[EndpointFinding] = []
    baseline_keys = {(item.get("name"), item.get("action")) for item in baseline}
    for item in current:
        key = (item.get("name"), item.get("action"))
        if key in baseline_keys:
            continue
        findings.append(
            EndpointFinding(
                category="task_diff",
                severity="medium",
                description=f"New scheduled task: {item.get('name')} ({item.get('action')})",
            )
        )
    return findings


def _diff_services(current: list[dict], baseline: list[dict]) -> list[EndpointFinding]:
    findings: list[EndpointFinding] = []
    baseline_keys = {(item.get("name"), item.get("display_name")) for item in baseline}
    for item in current:
        key = (item.get("name"), item.get("display_name"))
        if key in baseline_keys:
            continue
        findings.append(
            EndpointFinding(
                category="service_diff",
                severity="medium",
                description=f"New service: {item.get('name')} ({item.get('display_name')})",
            )
        )
    return findings


def analyze_endpoint(snapshot: dict, baseline: dict | None = None) -> list[EndpointFinding]:
    findings: list[EndpointFinding] = []

    for proc in snapshot.get("processes", []):
        path = proc.get("path") or ""
        if path and _is_user_path(path) and _is_unsigned(proc.get("signature_status")):
            findings.append(
                EndpointFinding(
                    category="process",
                    severity="high",
                    description=f"Unsigned process in user path: {proc.get('name')} ({path})",
                )
            )

    for item in snapshot.get("startup_items", []):
        path = item.get("command") or ""
        if path and _is_user_path(path) and _is_unsigned(item.get("signature_status")):
            findings.append(
                EndpointFinding(
                    category="startup",
                    severity="medium",
                    description=f"Startup entry from user path: {item.get('name')} ({path})",
                )
            )

    for task in snapshot.get("scheduled_tasks", []):
        action = task.get("action") or ""
        if action and _is_user_path(action):
            findings.append(
                EndpointFinding(
                    category="scheduled_task",
                    severity="medium",
                    description=f"Scheduled task executing from user path: {task.get('name')} ({action})",
                )
            )

    # One finding per process, listing where it connects.
    unsigned_remotes: dict[str, list[str]] = {}
    for conn in snapshot.get("tcp_connections", []):
        remote = conn.get("remote_address") or ""
        if _is_private_ip(remote) or not _is_unsigned(conn.get("signature_status")):
            continue
        remotes = unsigned_remotes.setdefault(conn.get("process_name") or "unknown", [])
        if remote not in remotes:
            remotes.append(remote)
    for proc, remotes in unsigned_remotes.items():
        shown = ", ".join(remotes[:5]) + (f" and {len(remotes) - 5} more" if len(remotes) > 5 else "")
        findings.append(
            EndpointFinding(
                category="network",
                severity="high",
                description=f"Unsigned process with public connections: {proc} -> {shown}",
            )
        )

    findings.extend(_extract_event_findings(snapshot.get("event_logs", [])))

    if baseline:
        findings.extend(
            _diff_startup(
                snapshot.get("startup_items", []),
                baseline.get("startup_items", []),
            )
        )
        findings.extend(
            _diff_tasks(
                snapshot.get("scheduled_tasks", []),
                baseline.get("scheduled_tasks", []),
            )
        )
        findings.extend(
            _diff_services(
                snapshot.get("services", []),
                baseline.get("services", []),
            )
        )

    return findings
