from __future__ import annotations

from typing import Optional

from fastapi import FastAPI
from pydantic import BaseModel, Field

from .config import SidecarSettings
from .engine import SidecarEngine


class AnalyzeRequest(BaseModel):
    text: str
    language: Optional[str] = None
    entities: Optional[list[str]] = None
    score_threshold: Optional[float] = None
    allow_list: Optional[list[str]] = None


class AnalyzeSpan(BaseModel):
    start: int
    end: int
    byte_start: int
    byte_end: int
    entity_type: str
    score: float


class AnalyzeResponse(BaseModel):
    spans: list[AnalyzeSpan] = Field(default_factory=list)
    elapsed_ms: float


class HealthResponse(BaseModel):
    status: str
    model: str
    recognizers: int


def create_app(settings: Optional[SidecarSettings] = None) -> FastAPI:
    cfg = settings or SidecarSettings()
    engine = SidecarEngine(cfg)

    app = FastAPI(title="presidio-sidecar", version="0.1.0")
    app.state.engine = engine

    @app.get("/health", response_model=HealthResponse)
    def health() -> HealthResponse:
        return HealthResponse(
            status="ok",
            model=engine.model_name,
            recognizers=engine.recognizer_count,
        )

    @app.post("/analyze", response_model=AnalyzeResponse)
    def analyze(req: AnalyzeRequest) -> AnalyzeResponse:
        spans, elapsed_ms = engine.analyze(
            text=req.text,
            language=req.language,
            entities=req.entities,
            score_threshold=req.score_threshold,
            allow_list=req.allow_list,
        )
        return AnalyzeResponse(
            spans=[AnalyzeSpan.model_validate(s) for s in spans],
            elapsed_ms=elapsed_ms,
        )

    return app
