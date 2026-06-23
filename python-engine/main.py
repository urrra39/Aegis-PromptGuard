"""
Aegis-PromptGuard — AI detection backend (FastAPI).

Exposes a single high-throughput endpoint, ``POST /analyze``, that the Rust
proxy calls for every inbound prompt. The heavy lifting lives in
``engine.analyzer.ThreatAnalyzer``; this module is a thin, well-typed transport
layer around it.
"""

from __future__ import annotations

from fastapi import FastAPI
from pydantic import BaseModel, Field

from engine.analyzer import THREAT_THRESHOLD, ThreatAnalyzer

app = FastAPI(
    title="Aegis-PromptGuard Detection Engine",
    version="1.0.0",
    description="Heuristic prompt-injection / jailbreak detection service.",
)

# The analyzer is stateless and thread-safe, so a single instance is reused.
_analyzer = ThreatAnalyzer()


class AnalyzeRequest(BaseModel):
    prompt: str = Field(..., description="Raw user-supplied prompt text.")


class AnalyzeResponse(BaseModel):
    is_malicious: bool
    threat_score: float
    verdict: str
    detected_vectors: list[str]


@app.get("/health")
def health() -> dict[str, str]:
    """Liveness probe used by docker-compose health checks."""
    return {"status": "ok", "threshold": str(THREAT_THRESHOLD)}


@app.post("/analyze", response_model=AnalyzeResponse)
def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
    """Score a single prompt and return a structured verdict."""
    result = _analyzer.analyze(req.prompt)
    return AnalyzeResponse(
        is_malicious=result.is_malicious,
        threat_score=round(result.score, 4),
        verdict=result.verdict,
        detected_vectors=result.detected_vectors,
    )
