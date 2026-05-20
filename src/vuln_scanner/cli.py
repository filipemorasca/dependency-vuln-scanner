"""Entry point do CLI `vulnscan`."""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Sequence

from rich.console import Console
from rich.table import Table

from vuln_scanner.osv_client import OSVClient, Vulnerability
from vuln_scanner.parser import Requirement, parse_requirements_file

# Garantir UTF-8 no Windows (rich/emojis quebram em cp1252).
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vulnscan",
        description="Scan requirements.txt against OSV.dev for known vulnerabilities.",
    )
    parser.add_argument("requirements_file", type=Path, help="Path to requirements.txt")
    parser.add_argument("--json", action="store_true", help="Output JSON instead of table")
    parser.add_argument(
        "--fail-on",
        choices=["any", "high"],
        default=None,
        help="Exit code 1 if vulnerabilities are found at this level",
    )
    args = parser.parse_args(argv)

    console = Console()

    if not args.requirements_file.exists():
        console.print(f"[red]Arquivo não encontrado:[/red] {args.requirements_file}")
        return 2

    requirements = parse_requirements_file(args.requirements_file)
    if not requirements:
        console.print("[yellow]Nenhum requisito pinned encontrado.[/yellow]")
        return 0

    findings: list[tuple[Requirement, Vulnerability]] = []
    with OSVClient() as client:
        for req in requirements:
            try:
                vulns = client.query(req.name, req.version)
            except Exception as e:
                console.print(f"[yellow]⚠ Falha ao consultar {req.name}: {e}[/yellow]")
                continue
            findings.extend((req, v) for v in vulns)

    if args.json:
        _emit_json(findings)
    else:
        _emit_table(console, requirements, findings)

    if _should_fail(args.fail_on, findings):
        return 1
    return 0


def _emit_table(
    console: Console,
    requirements: list[Requirement],
    findings: list[tuple[Requirement, Vulnerability]],
) -> None:
    console.print(f"\n🔍 [bold]dependency-vuln-scanner[/bold]")
    console.print(f"   {len(requirements)} pacotes analisados\n")

    if not findings:
        console.print("[green]✅ Nenhuma vulnerabilidade encontrada.[/green]\n")
        return

    console.print(f"[red]❌ {len(findings)} vulnerabilidade(s) encontrada(s):[/red]\n")

    table = Table(show_lines=False)
    table.add_column("Pacote", style="cyan")
    table.add_column("Versão", style="cyan")
    table.add_column("Vulnerabilidade", style="white")
    table.add_column("Severity", style="yellow")
    table.add_column("Fix em", style="green")

    for req, vuln in findings:
        table.add_row(
            req.name,
            req.version,
            vuln.id,
            vuln.severity,
            vuln.fixed_in or "—",
        )

    console.print(table)


def _emit_json(findings: list[tuple[Requirement, Vulnerability]]) -> None:
    out = [
        {
            "package": asdict(req),
            "vulnerability": asdict(vuln),
        }
        for req, vuln in findings
    ]
    print(json.dumps(out, indent=2, ensure_ascii=False))


def _should_fail(level: str | None, findings: list[tuple[Requirement, Vulnerability]]) -> bool:
    if not level or not findings:
        return False
    if level == "any":
        return True
    if level == "high":
        return any(v.is_high_or_critical for _, v in findings)
    return False


if __name__ == "__main__":
    sys.exit(main())
