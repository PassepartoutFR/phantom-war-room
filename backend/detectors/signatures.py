from __future__ import annotations

import hashlib
import re
from typing import Dict, Optional


def body_fingerprint(body: str) -> str:
    return hashlib.sha256(body.encode(errors="replace")).hexdigest()[:16]


def matches_baseline(body: str, baselines: Dict) -> Optional[str]:
    if not body:
        return None
    fp = body_fingerprint(body)
    if baselines.get("home_hash") and fp == baselines["home_hash"]:
        return "homepage"
    if baselines.get("bogus_hash") and fp == baselines["bogus_hash"]:
        return "soft404-baseline"
    home_len = baselines.get("home_len", 0)
    if home_len and abs(len(body) - home_len) <= max(80, int(home_len * 0.02)):
        lower = body.lower()
        if "<!doctype html" in lower or "<html" in lower:
            return "spa-shell"
    return None


def classify_sensitive_content(body: str, content_type: str) -> Optional[Dict]:
    ct = content_type.lower()
    lower = body.lower()

    if "text/html" in ct and "<html" in lower:
        if not any(s in lower for s in ("phpinfo", "mysql dump", "index of /")):
            return None

    if re.search(
        r"(DATABASE_URL|JWT_SECRET|AWS_SECRET|API_KEY|SMTP_PASS|PRIVATE_KEY|SECRET_KEY)\s*=",
        body, re.I,
    ):
        return {"severity": "critical", "evidence": "Secrets d'environnement (DB/JWT/AWS/SMTP)", "signature": "env_secrets"}

    if "[core]" in body and "repositoryformatversion" in lower:
        return {"severity": "critical", "evidence": "Dépôt Git exposé", "signature": "git_config"}

    if ("phpinfo()" in lower or "php version" in lower) and "configuration" in lower:
        return {"severity": "high", "evidence": "Page phpinfo() exposée", "signature": "phpinfo"}

    if re.search(r"--\s*mysql dump|create table|insert into", lower):
        return {"severity": "high", "evidence": "Dump SQL exposé", "signature": "sql_dump"}

    if "index of /" in lower and ("parent directory" in lower or "<pre>" in lower):
        return {"severity": "high", "evidence": "Directory listing activé", "signature": "dir_listing"}

    if '"swagger"' in lower or '"openapi"' in lower:
        if '"paths"' in body or '"info"' in body:
            return {"severity": "medium", "evidence": "Documentation OpenAPI/Swagger exposée", "signature": "openapi"}

    if '"__schema"' in body and '"types"' in body:
        return {"severity": "medium", "evidence": "Introspection GraphQL possible", "signature": "graphql_introspection"}

    if "spring boot" in lower and ("actuator" in lower or '"status"' in body):
        return {"severity": "high", "evidence": "Spring Actuator exposé", "signature": "spring_actuator"}

    return None


def header_severity(header: str, context: Dict) -> str:
    is_static = context.get("is_static", False)
    is_https = context.get("is_https", False)
    mapping = {
        "content-security-policy": "low" if is_static else "medium",
        "permissions-policy": "low" if is_static else "medium",
        "cross-origin-embedder-policy": "info" if is_static else "low",
        "cross-origin-opener-policy": "info" if is_static else "low",
        "strict-transport-security": "info" if is_https else "medium",
    }
    return mapping.get(header, "medium")