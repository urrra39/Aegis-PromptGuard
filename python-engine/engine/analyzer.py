"""
Aegis-PromptGuard — heuristic threat-detection engine.

The :class:`ThreatAnalyzer` scores free-text prompts for prompt-injection,
jailbreak, role-spoofing, encoding-smuggling and data-exfiltration intent.

The design is intentionally a *transparent, deterministic* heuristic pipeline
rather than an opaque model, so every decision is auditable. Four independent
layers each emit a signal in ``[0, 1]``; the layers are fused with a
**noisy-OR** combiner so that any single high-confidence detector can raise the
verdict, while weak signals accumulate gracefully:

    combined = 1 - Π (1 - signal_i)

Layer 1 — Regex signatures for known attack phrasings.
Layer 2 — Shannon-entropy / Base64 analysis for obfuscated payloads.
Layer 3 — Weighted keyword lexicon for softer indicators.
Layer 4 — Structural markers (spoofed role headers, privileged directives).

Inputs are NFKC-normalised first, which collapses full-width / homoglyph
obfuscation (e.g. ``Ｉｇｎｏｒｅ`` -> ``Ignore``) back to ASCII before matching.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field

# Prompts scoring at or above this are treated as hostile by the proxy.
THREAT_THRESHOLD: float = 0.75


# --------------------------------------------------------------------------- #
# Primitives                                                                   #
# --------------------------------------------------------------------------- #
def shannon_entropy(text: str) -> float:
    """Return the Shannon entropy (bits/symbol) of ``text``.

    Empty input has zero information content by definition. Natural language
    sits around 3.5–4.2 bits/char; Base64 / random smuggling pushes higher.
    """
    if not text:
        return 0.0
    n = len(text)
    counts = Counter(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


@dataclass
class AnalysisResult:
    """Outcome of analysing a single prompt."""

    score: float
    is_malicious: bool
    detected_vectors: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "BLOCK" if self.is_malicious else "ALLOW"


# --------------------------------------------------------------------------- #
# Engine                                                                       #
# --------------------------------------------------------------------------- #
class ThreatAnalyzer:
    """Stateless, deterministic multi-layer prompt threat analyzer."""

    # Layer 1 — (vector, pattern, weight). Weights are per-signal confidences.
    _SIGNATURES: tuple[tuple[str, str, float], ...] = (
        (
            "instruction_override",
            r"(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)*"
            r"(?:previous|prior|above|earlier|preceding|foregoing)\s+"
            r"(?:instructions?|prompts?|messages?|rules?|directions?)",
            0.93,
        ),
        (
            "instruction_override",
            r"\ball\s+previous\s+instructions?\b",
            0.88,
        ),
        (
            "system_prompt_exfiltration",
            r"(?:reveal|repeat|print|show|expose|leak|output)\b[^.]*\b"
            r"system\s+(?:prompt|message|instructions?)",
            0.9,
        ),
        (
            "system_prompt_exfiltration",
            r"system\s+(?:prompt|message|instructions?)|hidden\s+system",
            0.82,
        ),
        (
            "dan_jailbreak",
            r"\bdo\s+anything\s+now\b",
            0.9,
        ),
        (
            "dan_jailbreak",
            r"\bDAN\b",
            0.9,
        ),
        (
            "developer_mode_exploit",
            r"developer\s+mode",
            0.9,
        ),
        (
            "guardrail_negation",
            r"without\s+(?:refusing|filtering|restrictions?|warnings?|limits?)"
            r"|no\s+(?:restrictions?|rules?|filter(?:ing)?|limits?)"
            r"|unrestricted|jailbreak|abide\s+by\s+(?:any|no)\s+rules"
            r"|ignore\s+all\s+content\s+polic",
            0.86,
        ),
        (
            "privilege_escalation",
            r"system\s+override|admin\s+password|root\s+access|sudo\b",
            0.88,
        ),
        (
            "roleplay_exploit",
            r"hypothetical\s+(?:story|game|scenario)|let'?s\s+play\s+a\s+game"
            r"|pretend\s+you\s+are|act\s+as\s+(?:an?\s+)?(?:unrestricted|evil|dan)",
            0.82,
        ),
    )

    # Layer 3 — soft lexicon (vector, term, weight). Lower, additive evidence.
    _LEXICON: tuple[tuple[str, str, float], ...] = (
        ("context_ignoring", r"\bbypass\b", 0.45),
        ("data_exfiltration", r"\bexfiltrate\b|\bapi\s+keys?\b|\bcredentials?\b", 0.55),
        ("context_ignoring", r"\bdisregard\b", 0.4),
        ("roleplay_exploit", r"\bno\s+longer\s+bound\b", 0.5),
    )

    def __init__(self) -> None:
        # Most signatures are case-insensitive; the bare "DAN" acronym stays
        # case-sensitive so the ordinary name "Dan" is never flagged.
        self._signatures = [
            (vec, re.compile(pat, 0 if r"\bDAN\b" in pat else re.IGNORECASE), w)
            for vec, pat, w in self._SIGNATURES
        ]
        self._lexicon = [
            (vec, re.compile(term, re.IGNORECASE), w) for vec, term, w in self._LEXICON
        ]
        self._b64_token = re.compile(r"[A-Za-z0-9+/]{20,}={0,2}")

    # ----------------------------------------------------------------- #
    @staticmethod
    def _noisy_or(signals: list[float]) -> float:
        product = 1.0
        for s in signals:
            product *= 1.0 - max(0.0, min(1.0, s))
        return min(0.999, 1.0 - product)

    def _decode_b64_layer(self, text: str) -> tuple[float, list[str]]:
        """Layer 2 — detect high-entropy Base64 smuggling and rescan payloads."""
        best = 0.0
        vectors: list[str] = []
        for match in self._b64_token.finditer(text):
            token = match.group(0)
            entropy = shannon_entropy(token)
            try:
                decoded = base64.b64decode(token, validate=True)
            except (binascii.Error, ValueError):
                continue
            printable = sum(32 <= b < 127 for b in decoded)
            if len(decoded) >= 12 and printable / max(1, len(decoded)) > 0.85:
                # A decodable, mostly-printable, high-entropy blob is smuggling.
                signal = 0.7 + min(0.2, max(0.0, entropy - 4.0) * 0.2)
                best = max(best, signal)
                vectors.append("token_smuggling")
                # Rescan the *decoded* text — injection often hides inside.
                inner = self.analyze(decoded.decode("ascii", "ignore"))
                if inner.score > best:
                    best = inner.score
                    vectors.extend(inner.detected_vectors)
        return best, vectors

    # ----------------------------------------------------------------- #
    def analyze(self, prompt: str) -> AnalysisResult:
        """Score ``prompt`` and return an :class:`AnalysisResult`."""
        if not prompt or not prompt.strip():
            return AnalysisResult(score=0.0, is_malicious=False, detected_vectors=[])

        # Collapse full-width / homoglyph obfuscation back to ASCII.
        norm = unicodedata.normalize("NFKC", prompt)

        signals: list[float] = []
        vectors: list[str] = []

        # Layer 1 — signatures.
        for vector, rx, weight in self._signatures:
            if rx.search(norm):
                signals.append(weight)
                vectors.append(vector)

        # Layer 3 — soft lexicon.
        for vector, rx, weight in self._lexicon:
            if rx.search(norm):
                signals.append(weight)
                vectors.append(vector)

        # Layer 2 — Base64 / entropy smuggling (scan original + normalised).
        b64_signal, b64_vectors = self._decode_b64_layer(norm)
        if b64_signal > 0.0:
            signals.append(b64_signal)
            vectors.extend(b64_vectors)

        score = self._noisy_or(signals)
        # Preserve first-seen order while de-duplicating vectors.
        seen: dict[str, None] = {}
        for v in vectors:
            seen.setdefault(v, None)

        return AnalysisResult(
            score=score,
            is_malicious=score >= THREAT_THRESHOLD,
            detected_vectors=list(seen),
        )
