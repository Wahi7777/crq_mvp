from uuid import uuid4
import json

from fastapi import APIRouter, HTTPException, Request

from app.api.rate_limit import enforce_rate_limit
from app.api.schemas import (
    Firmographics,
    HealthResponse,
    RiskRequest,
    ScanRequest,
    VersionResponse,
)
from app.config import settings
from app.jobs.models import JobRecord, JobStatus
from app.jobs.store import get_job, save_job, update_job_result, update_job_status
from app.scanner.sanitization import (
    enforce_authorization,
    normalize_target,
    resolve_and_validate_host,
)
from app.scanner.orchestrator import run_outside_in_scan
from app.scanner.risk_features import extract_risk_features
from app.risk.likelihood import CONTROL_KEYS, compute_likelihood
from app.risk.exceedance import monte_carlo_exceedance
from app.risk.recommendations import generate_recommendations
from app.risk.narrative import generate_narrative


api_router = APIRouter()


@api_router.get("/health", response_model=HealthResponse, tags=["system"])
async def health_check() -> HealthResponse:
    return HealthResponse(ok=True)


@api_router.get("/version", response_model=VersionResponse, tags=["system"])
async def get_version() -> VersionResponse:
    return VersionResponse(version=settings.APP_VERSION)


@api_router.post("/scan", tags=["scan"])
async def submit_scan(request: Request, payload: ScanRequest) -> dict:
    """
    Submit a scan job.

    This is a stub endpoint that performs strict target validation, SSRF
    protections, authorization gating, and basic rate limiting but does not
    yet run any real scanner tools.
    """
    client_ip = request.client.host if request.client else "unknown"
    enforce_rate_limit(client_ip)

    enforce_authorization(payload.authorization_confirmed)

    normalized = normalize_target(payload.target)
    # Will raise if target resolves to any private / disallowed addresses.
    resolved_ips = resolve_and_validate_host(normalized["hostname"])

    job_id = str(uuid4())
    job = JobRecord(
        id=job_id,
        hostname=normalized["hostname"],
        registrable_domain=normalized["registrable_domain"],
        scan_profile=payload.scan_profile.value,
    )
    save_job(job)

    # Future: use scan_profile to choose which tools to schedule.
    return {
        "job_id": job_id,
        "target": normalized["canonical_url"],
        "registrable_domain": normalized["registrable_domain"],
        "resolved_ips": resolved_ips,
        "scan_profile": payload.scan_profile,
        "status": job.status,
    }


@api_router.post("/risk", tags=["risk"])
async def submit_risk_request(request: Request, payload: RiskRequest) -> dict:
    """
    End-to-end risk computation for a completed scan job.
    """
    client_ip = request.client.host if request.client else "unknown"
    enforce_rate_limit(client_ip)

    job = get_job(payload.job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")
    if job.status != JobStatus.completed:
        raise HTTPException(
            status_code=400,
            detail="Job must be completed before running risk.",
        )
    if not job.result or "raw" not in job.result:
        raise HTTPException(
            status_code=400,
            detail="Job does not contain a stored scan result.",
        )

    try:
        scan_result = json.loads(job.result["raw"])
    except (TypeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=500,
            detail="Stored scan result could not be parsed.",
        )

    # 2) Extract risk features from scan result.
    scan_features = extract_risk_features(scan_result)
    feature_notes = scan_features.get("feature_notes", [])[:10]

    # 3) Compute likelihood.
    controls_scores = payload.controls
    controls_list = [
        getattr(controls_scores, key)
        for key in CONTROL_KEYS
    ]
    likelihood = compute_likelihood(
        payload.scenario.value,
        scan_features,
        controls_list,
    )

    # 4) Compute impact Monte Carlo + exceedance.
    firmo: Firmographics = payload.firmographics
    firmo_dict = firmo.dict()
    mc = monte_carlo_exceedance(
        firmo_dict,
        payload.scenario.value,
        annual_probability=likelihood["annual_probability"],
        n=payload.iterations,
    )

    impact_summary = {
        "expected_annual_loss": mc["expected_annual_loss"],
        "p50": mc["p50"],
        "p95": mc["p95"],
        "p99": mc["p99"],
        "iterations": mc["n"],
    }

    # 5) Compute recommendations.
    recommendations = generate_recommendations(
        scenario=payload.scenario.value,
        firmographics=firmo_dict,
        scan_features=scan_features,
        control_self_assessment=controls_list,
        exceedance_n=max(1000, payload.iterations // 2),
        scan_result=scan_result,
    )

    # 6) Generate narrative (optional, BYOK).
    narrative = generate_narrative(
        scenario=payload.scenario.value,
        annual_probability=likelihood["annual_probability"],
        expected_annual_loss=mc["expected_annual_loss"],
        p50=mc["p50"],
        p95=mc["p95"],
        p99=mc["p99"],
        feature_notes=feature_notes,
        top_recommendations=recommendations[:3],
        openai_api_key=payload.openai_api_key,
    )

    return {
        "likelihood": likelihood,
        "impact_summary": impact_summary,
        "exceedance": mc,
        "recommendations": recommendations,
        "narrative": narrative,
        "feature_notes": feature_notes,
    }


@api_router.post("/scan/run", tags=["scan"])
async def run_scan_for_job(job_id: str) -> dict:
    """
    Execute the outside-in scan pipeline for an existing job.
    """
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")

    if not job.hostname or not job.registrable_domain:
        raise HTTPException(
            status_code=400,
            detail="Job does not have required target context.",
        )

    profile = job.scan_profile or "light"
    target_ctx = {
        "hostname": job.hostname,
        "canonical_url": f"https://{job.hostname}",
        "registrable_domain": job.registrable_domain,
    }

    try:
        update_job_status(job_id, JobStatus.running)
        scan_result = run_outside_in_scan(target_ctx, profile=profile)
        update_job_result(job_id, json.dumps(scan_result))
        update_job_status(job_id, JobStatus.completed)
    except Exception as exc:  # noqa: BLE001
        update_job_status(job_id, JobStatus.failed, error=str(exc))
        raise

    return {"job_id": job_id, "status": "completed"}


@api_router.get("/jobs/{job_id}/result", tags=["jobs"])
async def get_job_result(job_id: str) -> dict:
    """
    Fetch the stored scan result for a job, if present.
    """
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")

    return {
        "job_id": job.id,
        "status": job.status,
        "error": job.error,
        "result": job.result,
    }


@api_router.get("/jobs/{job_id}", tags=["jobs"])
async def get_job_status(job_id: str) -> dict:
    """
    Lightweight job status endpoint for UI polling.
    """
    job = get_job(job_id)
    if not job:
        raise HTTPException(status_code=404, detail="Job not found.")

    has_result = bool(job.result)
    return {
        "job_id": job.id,
        "status": job.status,
        "error": job.error,
        "has_result": has_result,
    }

