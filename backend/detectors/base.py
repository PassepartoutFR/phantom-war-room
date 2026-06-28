from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Set

FetchFn = Callable  # async (url, method='GET', **kwargs) -> (resp, body, elapsed)
EmitFn = Callable   # async (event_type, data) -> None


@dataclass
class ScanContext:
    session_id: str
    base: str
    canonical_url: str
    urls: Set[str]
    meta: Dict[str, Dict]
    bodies: Dict[str, str]
    context: Dict[str, Any]
    baselines: Dict[str, Any]
    running: Callable[[], bool]


@dataclass
class Finding:
    type: str
    severity: str
    url: str
    evidence: str
    cve: str = ""
    param: Optional[str] = None
    payload: str = ""
    category: str = "general"
    owasp: str = ""
    detector: str = ""
    signature: str = ""
    tags: List[str] = field(default_factory=list)
    # ── Preuve & validation ──
    method: str = "GET"
    request: str = ""          # ligne de requête prouvant le finding
    response: str = ""         # extrait de réponse prouvant le finding
    poc: str = ""              # commande curl rejouable
    cvss: float = 0.0          # score CVSS v3.1 base
    cvss_vector: str = ""      # vecteur CVSS
    confidence: float = 0.6    # 0..1
    validated: bool = False    # re-testé et reproduit
    cve_refs: List[str] = field(default_factory=list)   # CVE concrètes matchées
    references: List[str] = field(default_factory=list)  # liens

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "severity": self.severity,
            "url": self.url,
            "param": self.param,
            "payload": self.payload,
            "evidence": self.evidence,
            "cve": self.cve,
            "category": self.category,
            "owasp": self.owasp,
            "detector": self.detector,
            "signature": self.signature,
            "tags": self.tags,
            "method": self.method,
            "request": self.request,
            "response": self.response,
            "poc": self.poc,
            "cvss": self.cvss,
            "cvss_vector": self.cvss_vector,
            "confidence": self.confidence,
            "validated": self.validated,
            "cve_refs": self.cve_refs,
            "references": self.references,
        }