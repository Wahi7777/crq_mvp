"""
Narrative generation for cyber risk findings.

This module is BYOK-friendly:
- Accepts an OpenAI key from the request or environment.
- If no key is available, it returns a skipped status rather than failing.
"""

from __future__ import annotations

import json
import os
from typing import Any, Dict, List, Optional

try:
    import openai  # type: ignore[import-not-found]
except Exception:  # pragma: no cover - best-effort optional import
    openai = None  # type: ignore[assignment]


def _prepare_prompt_payload(
    scenario: str,
    annual_probability: float,
    expected_annual_loss: float,
    p50: float,
    p95: float,
    p99: float,
    feature_notes: List[str],
    top_recommendations: List[Dict[str, Any]],
) -> Dict[str, Any]:
    return {
        "scenario": scenario,
        "annual_probability": annual_probability,
        "expected_annual_loss": expected_annual_loss,
        "p50": p50,
        "p95": p95,
        "p99": p99,
        "feature_notes": feature_notes[:10],
        "top_recommendations": top_recommendations[:3],
    }


def generate_narrative(
    scenario: str,
    annual_probability: float,
    expected_annual_loss: float,
    p50: float,
    p95: float,
    p99: float,
    feature_notes: List[str],
    top_recommendations: List[Dict[str, Any]],
    openai_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Generate a narrative summary for the scenario and model outputs.

    If no OpenAI key is provided in arguments or environment, returns:
      {"status": "skipped_no_key"}
    """
    api_key = openai_api_key or os.getenv("OPENAI_API_KEY")
    if not api_key or openai is None:
        return {"status": "skipped_no_key"}

    openai.api_key = api_key  # type: ignore[union-attr]

    payload = _prepare_prompt_payload(
        scenario=scenario,
        annual_probability=annual_probability,
        expected_annual_loss=expected_annual_loss,
        p50=p50,
        p95=p95,
        p99=p99,
        feature_notes=feature_notes,
        top_recommendations=top_recommendations,
    )

    system_msg = (
        "You are a cyber risk reporting assistant. "
        "You MUST obey all of the following rules:\n"
        "- Only use facts explicitly provided in the input JSON.\n"
        "- If you are uncertain or the scan does not contain enough data, say "
        "  'insufficient evidence from scan' for that aspect.\n"
        "- Do NOT provide exploit instructions, payloads, or step-by-step attack guidance.\n"
        "- Output MUST be valid JSON with the following fields only:\n"
        "  executive_summary (string), breach_risk (string), "
        "  most_probable_attack_path (array of strings), "
        "  top_controls_to_improve (array of strings), "
        "  assumptions_and_limits (string).\n"
        "- Keep the tone concise and professional."
    )

    user_msg = (
        "Input JSON:\n"
        f"{json.dumps(payload, ensure_ascii=False)}\n\n"
        "Using ONLY these facts, produce a concise narrative as JSON with the required fields."
    )

    try:
        # Using ChatCompletion-style API; adjust model name as needed.
        response = openai.ChatCompletion.create(  # type: ignore[union-attr]
            model="gpt-4o-mini",
            messages=[
                {"role": "system", "content": system_msg},
                {"role": "user", "content": user_msg},
            ],
            temperature=0.4,
        )
        content = response["choices"][0]["message"]["content"]  # type: ignore[index]
    except Exception:
        # If the API call fails, fall back to a deterministic minimal narrative.
        return {
            "executive_summary": (
                f"A {scenario} scenario was analysed, but the narrative generator "
                "could not be contacted. The quantitative outputs remain valid."
            ),
            "breach_risk": "insufficient evidence from scan",
            "most_probable_attack_path": ["insufficient evidence from scan"],
            "top_controls_to_improve": [
                r.get("title", "Control improvement")
                for r in (top_recommendations[:3] or [])
            ],
            "assumptions_and_limits": (
                "Narrative generation fell back to a static template due to an API error. "
                "Only the provided quantitative metrics were considered."
            ),
        }

    try:
        parsed = json.loads(content)
    except json.JSONDecodeError:
        # Fallback if the model response is not valid JSON.
        return {
            "executive_summary": "Model response could not be parsed into structured JSON.",
            "breach_risk": "insufficient evidence from scan",
            "most_probable_attack_path": ["insufficient evidence from scan"],
            "top_controls_to_improve": [
                r.get("title", "Control improvement")
                for r in (top_recommendations[:3] or [])
            ],
            "assumptions_and_limits": (
                "The narrative model did not return valid JSON; this fallback is based strictly "
                "on the provided inputs without additional assumptions."
            ),
        }

    # Ensure required fields exist; if missing, populate with conservative defaults.
    return {
        "executive_summary": parsed.get(
            "executive_summary",
            "insufficient evidence from scan",
        ),
        "breach_risk": parsed.get(
            "breach_risk",
            "insufficient evidence from scan",
        ),
        "most_probable_attack_path": parsed.get(
            "most_probable_attack_path",
            ["insufficient evidence from scan"],
        ),
        "top_controls_to_improve": parsed.get(
            "top_controls_to_improve",
            [r.get("title", "Control improvement") for r in (top_recommendations[:3] or [])],
        ),
        "assumptions_and_limits": parsed.get(
            "assumptions_and_limits",
            "insufficient evidence from scan",
        ),
    }


