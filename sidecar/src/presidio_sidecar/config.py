from __future__ import annotations

from pathlib import Path
from typing import Optional

import yaml
from pydantic import BaseModel, Field


class SidecarSettings(BaseModel):
    language: str = "en"
    spacy_model: str = "en_core_web_lg"
    threshold: float = 0.70
    entities: Optional[list[str]] = None
    allow: list[str] = Field(
        default_factory=lambda: [
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "localhost",
            "example.invalid",
        ]
    )
    custom_terms: list[str] = Field(default_factory=list)


def load_settings(path: Optional[Path] = None) -> SidecarSettings:
    if path is None:
        return SidecarSettings()
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    return SidecarSettings.model_validate(data)
