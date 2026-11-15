"""FastAPI application exposing the autonomous pentest agent over HTTP.

Endpoints map 1:1 onto the CLI's capabilities, with the former interactive
prompts (authorization, DREAD, CVSS, promotion) turned into explicit requests:

    GET  /health                                  liveness + tool/service status
    GET  /tools                                   categories, descriptions, availability
    POST /scans                                   start a scan -> job id (202)
    GET  /scans                                   list jobs
    GET  /scans/{id}                              job status + summary
    GET  /scans/{id}/results                      the run's agent-results.json
    GET  /scans/{id}/reports/{engineer|summary|remediation}
    GET  /scans/{id}/log                          progress log
    POST /scans/{id}/findings/{finding_id}/verify promote to verified memory
    POST /scans/{id}/reports:regenerate           rebuild reports (after a CVSS assess)
    POST /cvss-assessments                         record a type-level CVSS vector
    DELETE /scans/{id}                            remove a stored job
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException
from fastapi.responses import PlainTextResponse
from fastapi.staticfiles import StaticFiles

import agent
from reporting import save_cvss_override
from scoring import calculate_cvss31
from tools_registry import (
    TOOL_CATEGORIES,
    TOOL_DESCRIPTIONS,
    ZAP_API,
    ensure_local_url,
    tool_availability,
)

from .jobs import JobManager
from .schemas import (
    CvssAssessmentRequest,
    JobDetail,
    JobSummary,
    MessageResponse,
    ScanRequest,
    VerifyRequest,
)

_REPORT_FILES = {
    "engineer": "report-engineer.md",
    "summary": "report-summary.md",
    "remediation": "report-remediation-plan.md",
}


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.registry_issues = agent.validate_registry()
    app.state.jobs = JobManager(jobs_root=agent.OUTPUT_DIR / "jobs")
    yield


app = FastAPI(
    title="ADS-TEK Pentest Agent API",
    version="1.0.0",
    description="HTTP interface to the Qwen-driven authorized pentest agent. "
    "Single-user tool: no built-in authentication — do not expose it to untrusted networks.",
    lifespan=lifespan,
)


def _manager() -> JobManager:
    return app.state.jobs


def _require_job(job_id: str) -> dict:
    job = _manager().get(job_id)
    if job is None:
        raise HTTPException(status_code=404, detail=f"No such job: {job_id}")
    return job


def _ollama_status() -> dict:
    """Best-effort Ollama reachability check (the LLM is an external service)."""
    import os

    host = os.getenv("OLLAMA_HOST", "http://127.0.0.1:11434")
    if agent.ollama is None:
        return {"reachable": False, "host": host, "detail": "ollama python package not installed"}
    try:
        models = agent.ollama.list()
        names = [m.get("model") or m.get("name") for m in (models.get("models") or [])]
        return {
            "reachable": True,
            "host": host,
            "model": agent.MODEL,
            "model_present": any(agent.MODEL in str(n) for n in names),
        }
    except Exception as exc:  # noqa: BLE001
        return {"reachable": False, "host": host, "detail": str(exc)}


@app.get("/api")
def api_info() -> dict:
    return {
        "name": "ADS-TEK Pentest Agent API",
        "docs": "/docs",
        "health": "/health",
        "dashboard": "/",
    }


@app.get("/health")
def health() -> dict:
    availability = tool_availability()
    tools = {name: {"available": ok, "detail": detail} for name, (ok, detail) in availability.items()}
    return {
        "status": "ok",
        "registry_issues": app.state.registry_issues,
        "model": agent.MODEL,
        "zap_api": ZAP_API,
        "ollama": _ollama_status(),
        "tools": tools,
    }


@app.get("/tools")
def tools() -> dict:
    availability = tool_availability()
    categories = {
        name: {
            "description": config.get("description", ""),
            "tools": [
                {
                    "name": tool,
                    "description": TOOL_DESCRIPTIONS.get(tool, ""),
                    "available": availability.get(tool, (False, ""))[0],
                    "detail": availability.get(tool, (False, ""))[1],
                }
                for tool in config.get("tools", [])
            ],
        }
        for name, config in TOOL_CATEGORIES.items()
    }
    return {"categories": categories}


@app.post("/scans", response_model=JobSummary, status_code=202)
def start_scan(req: ScanRequest) -> JobSummary:
    try:
        target = ensure_local_url(req.target)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid target URL: {exc}") from exc
    host = urlsplit(target).hostname
    if host not in agent.LOOPBACK_HOSTS and not req.authorized:
        raise HTTPException(
            status_code=400,
            detail="Non-loopback target requires authorized=true. Only set it once you "
            "have written authorization to actively test this host.",
        )
    job = _manager().create(req)
    return JobSummary(**{k: job[k] for k in JobSummary.model_fields})


@app.get("/scans", response_model=list[JobSummary])
def list_scans() -> list[JobSummary]:
    return [JobSummary(**{k: job.get(k) for k in JobSummary.model_fields}) for job in _manager().list_jobs()]


@app.get("/scans/{job_id}", response_model=JobDetail)
def get_scan(job_id: str) -> JobDetail:
    job = _require_job(job_id)
    return JobDetail(**{k: job.get(k) for k in JobDetail.model_fields})


@app.get("/scans/{job_id}/results")
def get_results(job_id: str) -> dict:
    _require_job(job_id)
    try:
        payload = agent.load_results_payload(_manager().job_dir(job_id))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="No results yet; the scan may still be running.") from exc
    # Apply CVSS scores (scanner -> human-assessed override -> baseline for Low/Info)
    # at read time so the Findings page shows an assessment made after the scan,
    # and a baseline for low findings, instead of "not supplied". Non-destructive:
    # load_results_payload re-reads from disk each call, so nothing is written back.
    from reporting import enrich_findings_with_cvss
    return enrich_findings_with_cvss(payload)


@app.get("/findings/{finding_id}")
def find_finding(finding_id: str) -> dict:
    """Locate a finding by its 32-hex ID across every stored scan.

    Powers the left-rail search: returns the owning job plus the finding (with
    CVSS applied) so the dashboard can jump straight to it. Searches newest jobs
    first and returns the first match; 404 if no stored scan contains the ID.
    """
    import re
    from reporting import enrich_findings_with_cvss

    if not re.fullmatch(r"[a-fA-F0-9]{32}", finding_id or ""):
        raise HTTPException(status_code=400, detail="Finding ID must be 32 hexadecimal characters.")
    for job in _manager().list_jobs():
        job_id = job.get("job_id")
        if not job_id:
            continue
        try:
            payload = agent.load_results_payload(_manager().job_dir(job_id))
        except FileNotFoundError:
            continue
        try:
            target = ensure_local_url(str(payload.get("target") or ""))
        except ValueError:
            continue
        enrich_findings_with_cvss(payload)
        selected = agent.locate_finding(payload, finding_id, target)
        if selected is not None:
            return {"job_id": job_id, "target": payload.get("target"), "finding": selected}
    raise HTTPException(status_code=404, detail=f"Finding {finding_id} was not found in any stored scan.")


@app.get("/scans/{job_id}/reports/{report}", response_class=PlainTextResponse)
def get_report(job_id: str, report: str) -> PlainTextResponse:
    _require_job(job_id)
    filename = _REPORT_FILES.get(report)
    if filename is None:
        raise HTTPException(status_code=404, detail=f"Unknown report '{report}'. Choose one of: {', '.join(_REPORT_FILES)}.")
    path = _manager().job_dir(job_id) / filename
    if not path.is_file():
        raise HTTPException(status_code=404, detail="Report not available yet; the scan may still be running.")
    return PlainTextResponse(path.read_text(encoding="utf-8"), media_type="text/markdown")


@app.get("/scans/{job_id}/log", response_class=PlainTextResponse)
def get_log(job_id: str) -> PlainTextResponse:
    _require_job(job_id)
    path = _manager().job_dir(job_id) / "run.log"
    if not path.is_file():
        raise HTTPException(status_code=404, detail="No log available for this job.")
    return PlainTextResponse(path.read_text(encoding="utf-8"))


@app.post("/scans/{job_id}/findings/{finding_id}/verify", response_model=MessageResponse)
def verify_finding(job_id: str, finding_id: str, req: VerifyRequest) -> MessageResponse:
    _require_job(job_id)
    if not req.confirm:
        raise HTTPException(
            status_code=400,
            detail="confirm must be true: attest that you independently reproduced this finding.",
        )
    directory = _manager().job_dir(job_id)
    try:
        payload = agent.load_results_payload(directory)
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="No results for this job yet.") from exc
    target = ensure_local_url(str(payload.get("target") or ""))
    selected = agent.locate_finding(payload, finding_id, target)
    if selected is None:
        raise HTTPException(status_code=404, detail="Finding ID not found in this job's results.")
    if selected.get("verified") is True or selected.get("verification_status") == "human_reproduced":
        return MessageResponse(detail="Finding is already marked human-verified.")
    ratings = req.dread.model_dump() if req.dread is not None else None
    agent.promote_finding(payload, selected, finding_id, target, output_dir=directory, ratings=ratings)
    return MessageResponse(detail=f"Finding {finding_id} promoted to verified memory; reports regenerated.")


@app.post("/scans/{job_id}/reports:regenerate", response_model=MessageResponse)
def regenerate_reports(job_id: str) -> MessageResponse:
    _require_job(job_id)
    try:
        agent.regenerate_reports(_manager().job_dir(job_id))
    except FileNotFoundError as exc:
        raise HTTPException(status_code=404, detail="No results for this job yet.") from exc
    return MessageResponse(detail="Reports regenerated from stored results.")


@app.post("/cvss-assessments", response_model=dict)
def record_cvss_assessment(req: CvssAssessmentRequest) -> dict:
    try:
        calculate_cvss31(req.vector)  # validate before persisting
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid CVSS v3.1 vector: {exc}") from exc
    score = save_cvss_override(req.tool, req.name, req.vector, req.note or "")
    return {
        "detail": "Human-assessed CVSS vector saved. Regenerate a job's reports to apply it.",
        "tool": req.tool,
        "name": req.name,
        "vector": req.vector,
        "score": score,
    }


@app.post("/scans/{job_id}/cancel", response_model=MessageResponse)
def cancel_scan(job_id: str) -> MessageResponse:
    """Stop a queued or running scan. A running scan ends at its next action
    boundary; everything completed so far is kept and reported."""
    _require_job(job_id)
    try:
        detail = _manager().request_cancel(job_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=f"No such job: {job_id}") from exc
    return MessageResponse(detail=detail)


@app.delete("/scans/{job_id}", response_model=MessageResponse)
def delete_scan(job_id: str) -> MessageResponse:
    _require_job(job_id)
    try:
        _manager().delete(job_id)
    except RuntimeError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
    return MessageResponse(detail=f"Job {job_id} deleted.")


class _RevalidatingStatic(StaticFiles):
    """Serve the SPA assets with `Cache-Control: no-cache`.

    FastAPI's StaticFiles already sends an ETag + Last-Modified, but without a
    Cache-Control header the browser applies heuristic caching and serves a
    stale app.js/app.css from its own memory/disk cache WITHOUT revalidating —
    so an edit to the dashboard would silently not appear until a hard refresh.
    "no-cache" does NOT mean "don't cache"; it means "always revalidate first",
    so the browser still gets a cheap 304 when nothing changed but picks up a
    new file the moment it does. Single-user local tool: correctness over the
    tiny revalidation cost.
    """

    async def get_response(self, path: str, scope):
        response = await super().get_response(path, scope)
        response.headers["Cache-Control"] = "no-cache"
        return response


# The operator dashboard (static SPA). Mounted LAST so every API route above wins;
# unmatched paths fall through to the static files, and "/" serves index.html.
_STATIC_DIR = Path(__file__).resolve().parent / "static"
app.mount("/", _RevalidatingStatic(directory=str(_STATIC_DIR), html=True), name="dashboard")
