"""Thread-based background job manager for scans.

Scans are long (minutes to 20+ min) and the engine is blocking/subprocess-based,
so each scan runs in a worker thread rather than the request handler. Work is
serialized (max_workers=1): there is a single external ZAP and a single Ollama
model instance, and ZAP refuses a concurrent AJAX spider, so running two scans at
once would corrupt both. Each job gets its own output directory, so results files
and reports never collide, and job metadata is persisted to disk so the job list
survives a server restart.
"""
from __future__ import annotations

import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Any

from agent import run_agent, run_full_scan, utc_now
from reporting import aggregate_findings, extract_records, severity_counts

from .schemas import ScanRequest


def _summarize(payload: dict[str, Any]) -> tuple[int, dict[str, int]]:
    """Total findings + per-severity distinct-type counts, for the job record."""
    records = extract_records(payload)
    findings = records["findings"]
    aggregated = aggregate_findings(findings)
    return len(findings), dict(severity_counts(aggregated))


class JobManager:
    def __init__(self, jobs_root: Path) -> None:
        self.jobs_root = Path(jobs_root)
        self.jobs_root.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}
        # One cooperative-stop flag per live job. The engine checks it between
        # actions (see agent.run_agent/run_full_scan `should_stop`), so a Stop
        # ends the run cleanly at the next action boundary — already-completed
        # work and its reports are kept — rather than killing a tool mid-write.
        self._cancels: dict[str, threading.Event] = {}
        # Single worker: scans must not overlap (shared ZAP/Ollama, see module docstring).
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="scan")
        self._rehydrate()

    # ---- persistence helpers ------------------------------------------------
    def job_dir(self, job_id: str) -> Path:
        return self.jobs_root / job_id

    def _write_job(self, data: dict[str, Any]) -> None:
        directory = self.job_dir(data["job_id"])
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "job.json").write_text(
            json.dumps(data, indent=2, default=str), encoding="utf-8"
        )

    def _rehydrate(self) -> None:
        """Reload known jobs on startup; any left 'running'/'queued' means the
        server died mid-scan, so mark them failed rather than lie about progress."""
        for job_file in sorted(self.jobs_root.glob("*/job.json")):
            try:
                data = json.loads(job_file.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                continue
            job_id = data.get("job_id")
            if not job_id:
                continue
            if data.get("status") in ("running", "queued"):
                data["status"] = "failed"
                data["error"] = "Interrupted: the server restarted while this job was active."
                data["finished_at"] = data.get("finished_at") or utc_now()
                self._write_job(data)
            self._jobs[job_id] = data

    # ---- public API ---------------------------------------------------------
    def create(self, req: ScanRequest) -> dict[str, Any]:
        job_id = uuid.uuid4().hex
        data: dict[str, Any] = {
            "job_id": job_id,
            "target": req.target,
            "mode": req.mode,
            "status": "queued",
            "created_at": utc_now(),
            "started_at": None,
            "finished_at": None,
            "error": None,
            "findings": None,
            "severity_counts": None,
            "max_steps": req.max_steps,
            "max_actions": req.max_actions,
            "model": None,
        }
        with self._lock:
            self._jobs[job_id] = data
            self._cancels[job_id] = threading.Event()
            self._write_job(data)
        self._executor.submit(self._run, job_id, req)
        return dict(data)

    def request_cancel(self, job_id: str) -> str:
        """Ask a queued/running job to stop. Returns a human-readable outcome.

        A queued job that has not started is cancelled immediately; a running
        job is signalled to stop at its next action boundary. Terminal jobs
        (completed/failed/cancelled) are left untouched.
        """
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                raise KeyError(job_id)
            status = job.get("status")
            if status not in ("queued", "running"):
                return f"Job is already {status}; nothing to stop."
            event = self._cancels.get(job_id)
            if event is not None:
                event.set()
        if status == "queued":
            # The worker will see the flag before it starts and mark it cancelled.
            return "Queued scan cancelled; it will not start."
        return "Stop requested; the scan will end after the current action completes."

    def list_jobs(self) -> list[dict[str, Any]]:
        with self._lock:
            return sorted(
                (dict(job) for job in self._jobs.values()),
                key=lambda job: job.get("created_at") or "",
                reverse=True,
            )

    def get(self, job_id: str) -> dict[str, Any] | None:
        with self._lock:
            job = self._jobs.get(job_id)
            return dict(job) if job else None

    def delete(self, job_id: str) -> bool:
        import shutil

        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return False
            if job.get("status") in ("queued", "running"):
                raise RuntimeError(
                    "Cannot delete a job that is still queued or running; stop it first."
                )
            self._jobs.pop(job_id, None)
            self._cancels.pop(job_id, None)
        directory = self.job_dir(job_id)
        if directory.is_dir():
            shutil.rmtree(directory, ignore_errors=True)
        return True

    # ---- worker -------------------------------------------------------------
    def _set(self, job_id: str, **fields: Any) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return
            job.update(fields)
            self._write_job(job)

    def _run(self, job_id: str, req: ScanRequest) -> None:
        directory = self.job_dir(job_id)
        directory.mkdir(parents=True, exist_ok=True)
        log_path = directory / "run.log"
        cancel = self._cancels.get(job_id) or threading.Event()
        # Cancelled while still queued: never start the scanners at all.
        if cancel.is_set():
            self._set(
                job_id, status="cancelled", finished_at=utc_now(),
                error="Cancelled before it started.",
            )
            self._cancels.pop(job_id, None)
            return
        self._set(job_id, status="running", started_at=utc_now())
        try:
            # The engine prints progress via print(); capture it to a per-job log.
            # Safe because scans are serialized (max_workers=1) and uvicorn logs
            # through the logging module (its handlers hold the original streams),
            # so only the engine's direct prints are redirected here.
            with open(log_path, "w", encoding="utf-8") as log, \
                    redirect_stdout(log), redirect_stderr(log):
                if req.mode == "full":
                    payload = run_full_scan(
                        req.target,
                        authorized=req.authorized,
                        auth_header=req.auth_header,
                        juiceshop_auto_login=req.juiceshop_auto_login,
                        username=req.username,
                        password=req.password,
                        login_url=req.login_url,
                        username_field=req.username_field,
                        password_field=req.password_field,
                        credential_role=req.credential_role,
                        max_actions=req.max_actions,
                        output_dir=directory,
                        should_stop=cancel.is_set,
                    )
                else:
                    payload = run_agent(
                        req.target,
                        req.max_steps,
                        authorized=req.authorized,
                        auth_header=req.auth_header,
                        juiceshop_auto_login=req.juiceshop_auto_login,
                        username=req.username,
                        password=req.password,
                        login_url=req.login_url,
                        username_field=req.username_field,
                        password_field=req.password_field,
                        credential_role=req.credential_role,
                        output_dir=directory,
                        interactive_verify=False,
                        should_stop=cancel.is_set,
                    )
            findings, sev = _summarize(payload)
            # A run that honoured a Stop still produced (and saved) real results
            # for every action it completed; label it cancelled, not completed,
            # so the operator can tell it was ended deliberately, mid-scan.
            self._set(
                job_id,
                status="cancelled" if cancel.is_set() else "completed",
                finished_at=utc_now(),
                findings=findings,
                severity_counts=sev,
                model=payload.get("model"),
                error="Stopped by the operator; results below are partial." if cancel.is_set() else None,
            )
        except Exception as exc:  # noqa: BLE001 - record any failure on the job
            self._set(
                job_id,
                status="cancelled" if cancel.is_set() else "failed",
                finished_at=utc_now(),
                error=(
                    "Stopped by the operator before completion."
                    if cancel.is_set() else f"{type(exc).__name__}: {exc}"
                ),
            )
        finally:
            self._cancels.pop(job_id, None)
