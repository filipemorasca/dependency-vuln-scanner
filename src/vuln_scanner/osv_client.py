"""Cliente HTTP para a API pública da OSV.dev.

Docs: https://google.github.io/osv.dev/post-v1-query/
Sem autenticação necessária.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

import httpx

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
DEFAULT_TIMEOUT = 15.0

_VERSION_LIKE = re.compile(r"^\d+(\.\d+)+")


@dataclass(frozen=True)
class Vulnerability:
    id: str
    summary: str
    severity: str  # LOW / MEDIUM / HIGH / CRITICAL / UNKNOWN
    fixed_in: str | None
    references: tuple[str, ...]

    @property
    def is_high_or_critical(self) -> bool:
        return self.severity in {"HIGH", "CRITICAL"}


class OSVClient:
    def __init__(self, *, timeout: float = DEFAULT_TIMEOUT) -> None:
        self._client = httpx.Client(timeout=timeout)

    def __enter__(self) -> "OSVClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self._client.close()

    def query(
        self,
        package: str,
        version: str,
        ecosystem: str = "PyPI",
    ) -> list[Vulnerability]:
        payload = {
            "version": version,
            "package": {"name": package, "ecosystem": ecosystem},
        }
        response = self._client.post(OSV_QUERY_URL, json=payload)
        response.raise_for_status()
        data: dict[str, Any] = response.json()
        return [self._to_vuln(item) for item in data.get("vulns", [])]

    @staticmethod
    def _to_vuln(item: dict[str, Any]) -> Vulnerability:
        return Vulnerability(
            id=item.get("id", "UNKNOWN"),
            summary=(item.get("summary") or "")[:200],
            severity=_extract_severity(item),
            fixed_in=_extract_fix(item),
            references=tuple(
                ref.get("url", "")
                for ref in item.get("references", [])
                if ref.get("url")
            ),
        )


def _extract_severity(item: dict[str, Any]) -> str:
    """Tenta extrair severidade de várias fontes do payload OSV."""
    # 1) Algumas bases (ex.: GHSA) trazem severidade textual diretamente
    db = item.get("database_specific", {})
    label = db.get("severity")
    if isinstance(label, str):
        normalized = label.upper()
        if normalized == "MODERATE":
            normalized = "MEDIUM"
        if normalized in {"LOW", "MEDIUM", "HIGH", "CRITICAL"}:
            return normalized

    # 2) Inferir do vetor CVSS (heurística — sem dependência externa)
    for sev_entry in item.get("severity", []):
        score = sev_entry.get("score", "")
        if isinstance(score, str) and score.startswith("CVSS"):
            inferred = _cvss_vector_to_label(score)
            if inferred != "UNKNOWN":
                return inferred

    return "UNKNOWN"


def _cvss_vector_to_label(vector: str) -> str:
    """Heurística simplificada para mapear vetor CVSS v3/v4 a label de severidade.

    Não substitui um cálculo CVSS oficial — basta para priorização visual.
    """
    flags: dict[str, str] = {}
    for part in vector.split("/"):
        if ":" not in part or part.startswith("CVSS"):
            continue
        key, _, value = part.partition(":")
        flags[key] = value

    impact_high = sum(1 for k in ("C", "I", "A") if flags.get(k) == "H")
    impact_low = sum(1 for k in ("C", "I", "A") if flags.get(k) == "L")
    network = flags.get("AV") == "N"
    low_complexity = flags.get("AC") == "L"
    no_priv = flags.get("PR") == "N"
    no_user_interaction = flags.get("UI") == "N"

    score = impact_high * 2.5 + impact_low * 0.5
    if network:
        score += 2
    if low_complexity:
        score += 1
    if no_priv:
        score += 1
    if no_user_interaction:
        score += 0.5

    if score >= 8:
        return "CRITICAL"
    if score >= 5:
        return "HIGH"
    if score >= 2.5:
        return "MEDIUM"
    if score > 0:
        return "LOW"
    return "UNKNOWN"


def _extract_fix(item: dict[str, Any]) -> str | None:
    """Devolve a primeira versão de fix legível.

    Algumas entradas (especialmente PYSEC) reportam o fix como commit hash.
    Preferimos algo que pareça versão semver.
    """
    candidates: list[str] = []
    for affected in item.get("affected", []):
        for ranges in affected.get("ranges", []):
            for event in ranges.get("events", []):
                if "fixed" in event:
                    candidates.append(str(event["fixed"]))

    version_like = [c for c in candidates if _VERSION_LIKE.match(c)]
    if version_like:
        return version_like[0]
    return candidates[0][:16] + "…" if candidates and len(candidates[0]) > 16 else (candidates[0] if candidates else None)
