"""Parser tolerante a falhas para requirements.txt.

Foco em PEP 508 simplificado: extrai `{nome, versão}` quando há `==`,
ignora linhas que não dão para resolver de forma estática (URLs, VCS,
includes `-r`/`-c`, extras com marcadores complexos).
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Requirement:
    name: str
    version: str
    line_number: int


_REQUIREMENT_RE = re.compile(
    r"""
    ^\s*
    (?P<name>[A-Za-z0-9_.\-]+)        # nome do pacote
    (?:\[[^\]]+\])?                    # extras (ignorados): pkg[full]
    \s*==\s*                           # apenas pinned
    (?P<version>[0-9][A-Za-z0-9_.\-+]*)
    \s*
    (?:;.*)?                           # marcadores (python_version, etc) ignorados
    \s*$
    """,
    re.VERBOSE,
)


def parse_requirements(content: str) -> list[Requirement]:
    """Extrai requisitos pinned (`pkg==X.Y.Z`) de um texto.

    Linhas inválidas ou não pinned são silenciosamente ignoradas — o objetivo
    do scanner é cobrir o que é determinístico, não falhar em PEP 508 complexo.
    """
    out: list[Requirement] = []
    for i, raw in enumerate(content.splitlines(), start=1):
        line = raw.split("#", 1)[0].rstrip()
        if not line.strip():
            continue
        if line.lstrip().startswith(("-r", "-c", "-e", "--", "git+", "http", "file:")):
            continue
        match = _REQUIREMENT_RE.match(line)
        if not match:
            continue
        out.append(
            Requirement(
                name=match.group("name").lower(),
                version=match.group("version"),
                line_number=i,
            )
        )
    return out


def parse_requirements_file(path: Path | str) -> list[Requirement]:
    path = Path(path)
    return parse_requirements(path.read_text(encoding="utf-8"))
