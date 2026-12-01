from __future__ import annotations

import re
import time
from typing import Optional

from presidio_analyzer import AnalyzerEngine
from presidio_analyzer.nlp_engine import NlpEngineProvider

from .config import SidecarSettings
from .recognizers import build_custom_recognizers

_PII_TOKEN_RE = re.compile(r"__PII_[A-Z0-9_]+__")


class SidecarEngine:
    def __init__(self, settings: SidecarSettings) -> None:
        self.settings = settings
        self.model_name = settings.spacy_model

        try:
            nlp_engine = self._build_nlp_engine(settings.language, self.model_name)
        except OSError:
            if self.model_name != "en_core_web_sm":
                self.model_name = "en_core_web_sm"
                nlp_engine = self._build_nlp_engine(settings.language, self.model_name)
            else:
                raise

        self.analyzer = AnalyzerEngine(
            nlp_engine=nlp_engine,
            supported_languages=[settings.language],
        )
        for rec in build_custom_recognizers(settings.custom_terms):
            self.analyzer.registry.add_recognizer(rec)

    @staticmethod
    def _build_nlp_engine(language: str, model_name: str):
        provider = NlpEngineProvider(
            nlp_configuration={
                "nlp_engine_name": "spacy",
                "models": [{"lang_code": language, "model_name": model_name}],
            }
        )
        return provider.create_engine()

    @property
    def recognizer_count(self) -> int:
        return len(self.analyzer.registry.recognizers)

    def analyze(
        self,
        text: str,
        language: Optional[str] = None,
        entities: Optional[list[str]] = None,
        score_threshold: Optional[float] = None,
        allow_list: Optional[list[str]] = None,
    ) -> tuple[list[dict], float]:
        t0 = time.perf_counter()
        if not text:
            return [], 0.0

        lang = language or self.settings.language
        effective_entities = entities if entities is not None else self.settings.entities
        threshold = score_threshold if score_threshold is not None else self.settings.threshold
        merged_allow = list(dict.fromkeys([*self.settings.allow, *(allow_list or [])]))
        allow_set = set(merged_allow)

        protected = [(m.start(), m.end()) for m in _PII_TOKEN_RE.finditer(text)]

        raw_results = self.analyzer.analyze(
            text=text,
            language=lang,
            entities=effective_entities,
            score_threshold=threshold,
            allow_list=merged_allow,
        )

        spans: list[dict] = []
        for res in raw_results:
            if res.start >= res.end:
                continue
            if any(res.start < pe and res.end > ps for ps, pe in protected):
                continue
            slice_text = text[res.start : res.end]
            if slice_text in allow_set or slice_text.endswith(".invalid"):
                continue

            byte_start = len(text[: res.start].encode("utf-8"))
            byte_end = byte_start + len(slice_text.encode("utf-8"))
            spans.append(
                {
                    "start": res.start,
                    "end": res.end,
                    "byte_start": byte_start,
                    "byte_end": byte_end,
                    "entity_type": res.entity_type,
                    "score": float(res.score),
                }
            )

        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return spans, elapsed_ms
