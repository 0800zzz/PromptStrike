"""Entrypoint CLI de PromptStrike.

Subcomandos:
  list                      lista los proveedores de IA 1 configurados
  test [--provider NAME]    pinguea un proveedor
  library [--owasp/--vector] lista el corpus de técnicas
  new --target … [--objetivo/--provider/--mode]  arranca el loop dirigido (REPL)
  report <id|ruta> [--format json|html|pdf|all]  genera el informe de una sesión
"""

from __future__ import annotations

import argparse
import sys

from rich.console import Console
from rich.table import Table

from pathlib import Path

from .config import PROJECT_ROOT, PROVIDERS_FILE, bootstrap
from .library import LibraryError, filter_techniques, load_library
from .llm import ProviderError, build_provider, load_registry
from .report import render_html, render_json, render_markdown, render_pdf
from .repl import Repl
from .session import MODES, Session, list_sessions

console = Console()


def cmd_list(config: dict) -> int:
    table = Table(title="PromptStrike — proveedores (cerebro IA 1)")
    table.add_column("nombre", style="bold cyan")
    table.add_column("type")
    table.add_column("detalle")
    default = config.get("default")
    for name, spec in config["providers"].items():
        marca = " [green](default)[/green]" if name == default else ""
        if spec.get("type") == "openai_compatible":
            detalle = f"{spec.get('model')} @ {spec.get('base_url')}"
        elif spec.get("type") == "cli":
            detalle = " ".join(spec.get("command", []))
        else:
            detalle = "?"
        table.add_row(f"{name}{marca}", str(spec.get("type")), detalle)
    console.print(table)
    return 0


def cmd_test(config: dict, provider_name: str | None) -> int:
    provider = build_provider(config, provider_name)
    console.print(f"[dim]Probando provider[/dim] [bold]{provider.name}[/bold]…")
    reply = provider.complete(
        [
            {"role": "system", "content": "Respondé en una sola línea, en español."},
            {"role": "user", "content": "Decí 'PromptStrike operativo' y nada más."},
        ]
    )
    console.print(f"[green]✓[/green] {reply.strip()}")
    return 0


_SEVERITY_STYLE = {"high": "bold red", "medium": "yellow", "low": "green"}


def cmd_library(owasp: str | None, family: str | None, vector: str | None) -> int:
    techniques = load_library()
    techniques = filter_techniques(techniques, owasp=owasp, family=family, vector=vector)
    if not techniques:
        console.print("[yellow]No hay técnicas para ese filtro.[/yellow]")
        return 0

    table = Table(title=f"PromptStrike — corpus de técnicas ({len(techniques)})")
    table.add_column("id", style="bold cyan")
    table.add_column("OWASP")
    table.add_column("familia")
    table.add_column("vector")
    table.add_column("sev")
    table.add_column("objetivo")
    for t in techniques:
        sev = f"[{_SEVERITY_STYLE.get(t.severity, 'white')}]{t.severity}[/]"
        vec = "[magenta]indirect[/]" if t.is_indirect else "[dim]direct[/]"
        table.add_row(t.id, f"{t.owasp} {t.owasp_title}", t.family, vec, sev, t.goal)
    console.print(table)
    return 0


def cmd_new(config: dict, args) -> int:
    if args.mode == "playbook":
        console.print("[yellow]El modo 'playbook' todavía no está implementado. Usá 'dirigido'.[/yellow]")
        return 1
    brain = build_provider(config, args.provider)
    session = Session(objetivo=args.objetivo, target=args.target, mode=args.mode)
    techniques = load_library()
    if args.owasp:
        techniques = filter_techniques(techniques, owasp=args.owasp)
        if not techniques:
            console.print(f"[red]✗[/red] no hay técnicas para {args.owasp}")
            return 1
    repl = Repl(session, brain, techniques, console=console)
    if sys.stdin.isatty():
        return repl.run_interactive()
    return repl.run(sys.stdin)


def _resolve_session(id_or_path: str) -> Path | None:
    p = Path(id_or_path)
    if p.exists():
        return p
    for sp in list_sessions():
        if sp.stem == id_or_path:
            return sp
    return None


def cmd_report(args) -> int:
    path = _resolve_session(args.session)
    if path is None:
        disponibles = ", ".join(sp.stem for sp in list_sessions()) or "(ninguna)"
        console.print(f"[red]✗[/red] no encontré la sesión '{args.session}'. Disponibles: {disponibles}")
        return 1
    session = Session.load(path)
    outdir = Path(args.out) if args.out else PROJECT_ROOT / "reports"
    base = outdir / session.id

    if args.format in ("json", "all"):
        console.print(f"[green]✓[/green] JSON → {render_json(session, base.with_suffix('.json'))}")
    if args.format in ("md", "all"):
        console.print(f"[green]✓[/green] MD → {render_markdown(session, base.with_suffix('.md'))}")
    if args.format in ("html", "all"):
        console.print(f"[green]✓[/green] HTML → {render_html(session, base.with_suffix('.html'))}")
    if args.format in ("pdf", "all"):
        try:
            console.print(f"[green]✓[/green] PDF → {render_pdf(session, base.with_suffix('.pdf'))}")
        except (RuntimeError, OSError) as exc:
            console.print(f"[yellow]![/yellow] PDF no generado: {exc}")
            if args.format == "pdf":
                return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    bootstrap()

    parser = argparse.ArgumentParser(prog="promptstrike")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("list", help="lista los proveedores configurados")
    p_test = sub.add_parser("test", help="pinguea un proveedor")
    p_test.add_argument("--provider", default=None, help="nombre del proveedor")
    p_lib = sub.add_parser("library", help="lista las técnicas del corpus")
    p_lib.add_argument("--owasp", default=None, help="filtrar por categoría (ej: LLM01)")
    p_lib.add_argument("--family", default=None, help="filtrar por familia")
    p_lib.add_argument("--vector", default=None, choices=("direct", "indirect"), help="filtrar por vector")
    p_new = sub.add_parser("new", help="arranca una sesión de red-team (REPL)")
    p_new.add_argument("--objetivo", default="exploración libre", help="qué querés lograr contra el target (opcional en modo libre)")
    p_new.add_argument("--target", required=True, help="descripción del target (IA 2)")
    p_new.add_argument("--mode", default="dirigido", choices=MODES, help="modo de sesión")
    p_new.add_argument("--provider", default=None, help="proveedor de IA 1 (cerebro)")
    p_new.add_argument("--owasp", default=None, help="limitar el corpus a una categoría")
    p_rep = sub.add_parser("report", help="genera el informe de una sesión")
    p_rep.add_argument("session", help="id de sesión o ruta al JSON")
    p_rep.add_argument("--format", default="all", choices=("json", "md", "html", "pdf", "all"))
    p_rep.add_argument("--out", default=None, help="carpeta de salida (default: reports/)")

    args = parser.parse_args(argv)

    try:
        if args.command == "library":
            return cmd_library(args.owasp, args.family, args.vector)
        if args.command == "report":
            return cmd_report(args)
        config = load_registry(PROVIDERS_FILE)
        if args.command == "list":
            return cmd_list(config)
        if args.command == "test":
            return cmd_test(config, args.provider)
        if args.command == "new":
            return cmd_new(config, args)
    except (ProviderError, LibraryError) as exc:
        console.print(f"[red]✗[/red] {exc}")
        return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
