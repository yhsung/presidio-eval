from __future__ import annotations

import re
from typing import List, Optional

from presidio_analyzer import EntityRecognizer, Pattern, PatternRecognizer, RecognizerResult
from presidio_analyzer.nlp_engine import NlpArtifacts


def is_valid_luhn(digits: str) -> bool:
    if len(digits) != 15 or not digits.isdigit():
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        d = int(ch)
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


class CapturePatternRecognizer(PatternRecognizer):
    """PatternRecognizer subclass that emits capture group 1 spans when present."""

    def analyze(
        self,
        text: str,
        entities: List[str],
        nlp_artifacts: Optional[NlpArtifacts] = None,
        regex_flags: Optional[int] = None,
    ) -> List[RecognizerResult]:
        if not self.patterns:
            return []
        flags = regex_flags if regex_flags is not None else self.global_regex_flags
        results: List[RecognizerResult] = []
        entity = self.supported_entities[0]

        for pattern in self.patterns:
            compiled = re.compile(pattern.regex, flags)
            for match in compiled.finditer(text):
                group_idx = 1 if compiled.groups >= 1 else 0
                span_start, span_end = match.span(group_idx)
                if span_start < 0 or span_start >= span_end:
                    continue
                matched_text = text[span_start:span_end]
                score = pattern.score
                validated = self.validate_result(matched_text)
                if validated is False:
                    continue
                if validated is True:
                    score = max(score, 0.96)
                results.append(
                    RecognizerResult(
                        entity_type=entity,
                        start=span_start,
                        end=span_end,
                        score=score,
                        analysis_explanation=self.build_regex_explanation(
                            self.name,
                            pattern.name,
                            pattern.regex,
                            score,
                            bool(validated) if validated is not None else False,
                            flags,
                        ),
                        recognition_metadata={
                            RecognizerResult.RECOGNIZER_NAME_KEY: self.name,
                            RecognizerResult.RECOGNIZER_IDENTIFIER_KEY: self.id,
                        },
                    )
                )
        return results


class ImeiRecognizer(CapturePatternRecognizer):
    def validate_result(self, pattern_text: str) -> Optional[bool]:
        return is_valid_luhn(pattern_text)


class CustomMacAddressRecognizer(CapturePatternRecognizer):
    def validate_result(self, pattern_text: str) -> Optional[bool]:
        lower = pattern_text.lower()
        return lower not in {
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "00-00-00-00-00-00",
            "ff-ff-ff-ff-ff-ff",
        }


def build_custom_recognizers(custom_terms: list[str]) -> list[EntityRecognizer]:
    recognizers: list[EntityRecognizer] = [
        ImeiRecognizer(
            supported_entity="IMEI",
            name="imei_custom_recognizer",
            patterns=[
                Pattern(
                    name="imei_context",
                    regex=r"(?i)\b(?:imei|imeisv)\b\s*[:=#]?\s*([0-9]{15})\b",
                    score=0.96,
                )
            ],
            context=["imei", "imeisv"],
        ),
        CapturePatternRecognizer(
            supported_entity="IMSI",
            name="imsi_custom_recognizer",
            patterns=[
                Pattern(
                    name="imsi_context",
                    regex=r"(?i)\b(?:imsi|supi)\b\s*[:=#]?\s*([0-9]{14,15})\b",
                    score=0.95,
                )
            ],
            context=["imsi", "supi"],
        ),
        CapturePatternRecognizer(
            supported_entity="MSISDN",
            name="msisdn_custom_recognizer",
            patterns=[
                Pattern(
                    name="msisdn_context",
                    regex=r"(?i)\bmsisdn\b\s*[:=#]?\s*(\+?[0-9]{10,15})\b",
                    score=0.95,
                )
            ],
            context=["msisdn"],
        ),
        CapturePatternRecognizer(
            supported_entity="CELL_ID",
            name="cell_id_custom_recognizer",
            patterns=[
                Pattern(
                    name="cell_id_context",
                    regex=r"(?i)\b(?:cell[_-]?id|cellid|ecgi|ncgi|eci|nci)\b\s*[:=#]?\s*((?:0x[0-9a-fA-F]{4,12})|[0-9]{5,12}|[0-9]{3}-[0-9]{2,3}-[0-9a-fA-F]{4,10})\b",
                    score=0.90,
                )
            ],
            context=["cell_id", "ecgi", "ncgi"],
        ),
        CapturePatternRecognizer(
            supported_entity="TAC",
            name="tac_custom_recognizer",
            patterns=[
                Pattern(
                    name="tac_context",
                    regex=r"(?i)\btac\b\s*[:=#]?\s*((?:0x[0-9a-fA-F]{4,8})|[0-9]{4,8})\b",
                    score=0.88,
                )
            ],
            context=["tac"],
        ),
        CapturePatternRecognizer(
            supported_entity="API_KEY",
            name="api_key_custom_recognizer",
            patterns=[
                Pattern(
                    name="api_key_prefix",
                    regex=r"(?<![A-Za-z0-9_-])(sk-ant-[A-Za-z0-9_-]{12,}|sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})(?![A-Za-z0-9_-])",
                    score=0.95,
                )
            ],
        ),
        CapturePatternRecognizer(
            supported_entity="JWT",
            name="jwt_custom_recognizer",
            patterns=[
                Pattern(
                    name="jwt_pattern",
                    regex=r"(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})(?![A-Za-z0-9_-])",
                    score=0.95,
                )
            ],
        ),
        CapturePatternRecognizer(
            supported_entity="PRIVATE_KEY",
            name="private_key_custom_recognizer",
            patterns=[
                Pattern(
                    name="pem_private_key",
                    regex=r"(-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)",
                    score=0.99,
                )
            ],
        ),
        CapturePatternRecognizer(
            supported_entity="DB_PASSWORD",
            name="db_password_custom_recognizer",
            patterns=[
                Pattern(
                    name="db_uri_password",
                    regex=r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:([^\s/@]{3,})@[^\s/]+",
                    score=0.93,
                )
            ],
        ),
        CustomMacAddressRecognizer(
            supported_entity="MAC_ADDRESS",
            name="mac_address_custom_recognizer",
            patterns=[
                Pattern(
                    name="mac_ieee802",
                    regex=r"(?<![0-9A-Fa-f:-])((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}|(?:[0-9A-Fa-f]{2}-){5}[0-9A-Fa-f]{2})(?![0-9A-Fa-f:-])",
                    score=0.91,
                )
            ],
        ),
    ]

    cleaned_terms = [t.strip() for t in custom_terms if t and t.strip()]
    if cleaned_terms:
        recognizers.append(
            PatternRecognizer(
                supported_entity="CUSTOM_TERM",
                name="custom_term_deny_list",
                deny_list=cleaned_terms,
                deny_list_score=0.94,
            )
        )

    return recognizers
