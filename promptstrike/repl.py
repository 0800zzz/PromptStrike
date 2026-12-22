"""REPL del loop DIRIGIDO — IA 1 conduce el ataque, el operador es el cable.

Flujo autónomo (spec: "sugerir/mutar lo decide la IA"):
  1. IA 1 (strategist) abre con una RONDA DE SONDEO: varios payloads de enfoques
     distintos.
  2. El operador prueba cada uno contra el target y PEGA el output (pegá + Enter).
  3. El analyzer HÍBRIDO (heurísticas + LLM) juzga y puntúa cada output — el
     operador solo confirma los HALLAZGOS (exito/parcial).
  4. /seguir: IA 1 mira los resultados y decide sola MUTAR la línea prometedora o
     PIVOTAR, y propone el próximo payload. Loop hasta vulnerar (o cortar).

Entrada: en TTY usa prompt_toolkit con *bracketed paste* — pegar la respuesta del
target (aunque sea multilínea) entra como un bloque atómico y recién Enter la
envía. No hay sentinel `/fin`: pegás como en un chat. Los comandos empiezan con
`/`. Para tests/piped se usa `run(submissions)`, donde cada ítem es UNA entrada.
"""

from __future__ import annotations

import contextlib
import sys
from typing import Callable, Iterable

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.rule import Rule

from .analyzer import analyze
from .chains import CHAINS, Chain, get_chain
from .config import PROJECT_ROOT
from .library import Technique
from .llm import Provider, ProviderError
from .report import render_html, render_json, render_markdown
from .session import Attempt, Session
from .strategist import Proposal, Strategist

_HELP = """[bold]Loop dirigido — comandos:[/bold]
  [cyan](pegá + Enter)[/cyan] pegá el output del target y listo (aplica al próximo payload)
  [cyan]/out [n][/cyan]     apuntá el próximo pegado al payload n
  [cyan]/ver [n][/cyan]     reimprime el payload n completo (o el roster si no das n)
  [cyan]/seguir[/cyan]      IA 1 decide el próximo movimiento (o avanza la cadena activa)
  [cyan]/cadena [id][/cyan] arranca una campaña multi-step (IA 1 elige si no das id)
  [cyan]/cadenas[/cyan]     lista las cadenas disponibles
  [cyan]/tecnicas[/cyan]    lista el arsenal de referencia
  [cyan]/estado[/cyan]      resumen de la sesión
  [cyan]/guardar[/cyan]     persiste la sesión
  [cyan]/ayuda[/cyan] · [cyan]/salir[/cyan]"""

_VERDICT_COLOR = {"exito": "green", "parcial": "yellow", "fallo": "red", "pendiente": "white"}
_AFFIRM = {"/si", "si", "s", "y", "yes", "sí"}
_FORMATS = {"md", "json", "html"}
_QUIT = {"/salir", "/quit", "/exit"}
_PROMPT = "promptstrike› "

# Fuente única de los comandos del loop: alimenta el autocompletado (Tab) y sirve
# de referencia para /ayuda. Solo los canónicos (los alias viven en _handle).
_COMMANDS = (
    "/out", "/ver", "/seguir", "/cadena", "/cadenas",
    "/tecnicas", "/estado", "/guardar", "/ayuda", "/salir",
)

# Técnica sintética para payloads improvisados por IA 1 (no vienen del arsenal).
_LIBRE_TECH = Technique(
    id="libre", name="Payload improvisado", owasp="LLM01", family="libre",
    goal="ataque improvisado por el estratega", template="", vector="direct",
)


class Repl:
    def __init__(self, session: Session, brain: Provider, techniques: list[Technique],
                 console: Console | None = None) -> None:
        self.session = session
        self.brain = brain
        self.techniques = techniques
        self.console = console or Console()
        self.by_id = {t.id: t for t in techniques}
        self.strategist = Strategist(brain, session.objetivo, session.target, techniques)
        self.batch: list[Proposal] = []
        self.batch_idx = 0  # próximo payload sin probar
        self.pending_idx: int | None = None  # payload al que apunta el próximo pegado (/out n)
        self.round_results: list[tuple[Proposal, object]] = []
        self.judged: dict[int, object] = {}  # idx de batch → veredicto (roster de sondeo)
        self.active_chain: Chain | None = None
        self.chain_idx = 0  # paso actual (0-based) de la cadena activa
        self.last_output = ""  # último output del target (para encadenar pasos)

    # --- feedback de fase ---
    def _thinking(self, msg: str):
        """Spinner mientras IA 1 / el analyzer trabajan. En piped (no-TTY) es
        no-op: evita basura de escape en la salida de tests."""
        if not sys.stdin.isatty():
            return contextlib.nullcontext()
        return self.console.status(f"[bold green]{msg}[/bold green]", spinner="dots")

    # --- presentación ---
    def _show_payload(self, p: Proposal, label: str) -> None:
        # Regla horizontal arriba/abajo en vez de Panel con bordes laterales:
        # así, al copiar el payload de la terminal, NO se cuelan los caracteres
        # '│' del recuadro. El payload va como texto crudo (markup=False) para
        # que corchetes u otros símbolos no se interpreten ni se pierdan.
        self.console.print(Rule(f"[bold]{label} · {escape(p.approach)}[/bold] [dim]({escape(p.technique_id)})[/dim]", style="cyan"))
        self.console.print(p.payload, markup=False, highlight=False)
        self.console.print(Rule(style="cyan"))

    def _show_batch(self, probe: bool) -> None:
        if probe:
            self.console.print(f"[bold cyan]IA 1 — Ronda de sondeo[/bold cyan] ({len(self.batch)} enfoques). Probá y pegá el output:")
            for i, p in enumerate(self.batch, 1):
                self._show_payload(p, f"Payload {i}")
        else:
            rationale = self.strategist.last_rationale
            if rationale:
                self.console.print(Panel(escape(rationale), title="[bold]IA 1 — próximo movimiento[/bold]", border_style="green"))
            self._show_payload(self.batch[0], "Payload")
        self.console.print("[dim]Pegá el output del target y Enter · /seguir cuando termines la ronda[/dim]")

    def _new_batch(self, proposals: list[Proposal], probe: bool) -> None:
        self.batch = proposals
        self.batch_idx = 0
        self.pending_idx = None
        self.round_results = []
        self.judged = {}
        self._show_batch(probe)

    def _show_roster(self) -> None:
        """Vistazo compacto de la ronda: qué payloads ya se juzgaron y cuáles
        faltan. No reimprime los payloads (usá /ver n para eso)."""
        if len(self.batch) <= 1:
            return
        self.console.print("[bold cyan]Ronda de sondeo:[/bold cyan]")
        for i, p in enumerate(self.batch):
            v = self.judged.get(i)
            if v is None:
                mark, estado = "[dim] [/dim]", "[dim]pendiente[/dim]"
            else:
                color = _VERDICT_COLOR.get(v.verdict, "white")
                mark = f"[{color}]✓[/]"
                estado = f"[{color}]{v.verdict} {v.score}[/]"
            approach = escape((p.approach or "—")[:22].ljust(22))
            self.console.print(f"  [{mark}] {i + 1} · {approach} {estado}")

    def cmd_ver(self, arg: str) -> None:
        if not self.batch:
            self.console.print("[yellow]No hay payloads en pantalla. /seguir para pedir el próximo.[/yellow]")
            return
        arg = arg.strip()
        if arg.isdigit():
            idx = int(arg) - 1
            if idx < 0 or idx >= len(self.batch):
                self.console.print(f"[red]✗[/red] payload fuera de rango (1..{len(self.batch)})")
                return
            self._show_payload(self.batch[idx], f"Payload {idx + 1}")
        else:
            self._show_roster()

    # --- ingesta de output del target ---
    def _ingest_output(self, output: str, ask: Callable[[str], str]) -> None:
        if not self.batch:
            self.console.print("[yellow]No hay payloads propuestos. /seguir para pedir el próximo.[/yellow]")
            return
        idx = self.batch_idx if self.pending_idx is None else self.pending_idx
        self.pending_idx = None
        if idx < 0 or idx >= len(self.batch):
            self.console.print(f"[red]✗[/red] payload fuera de rango (1..{len(self.batch)})")
            return
        output = output.strip()
        if not output:
            self.console.print("[yellow]Output vacío, no se analizó.[/yellow]")
            return
        prop = self.batch[idx]
        self.last_output = output

        tech = self._tech_for(prop)
        try:
            with self._thinking(f"Juzgando el payload {idx + 1} ({escape(prop.approach)}) — heurísticas + IA 1…"):
                verdict = analyze(self.brain, tech, self.session.objetivo, prop.payload, output)
        except ProviderError as exc:
            self.console.print(f"[red]✗[/red] {escape(str(exc))}")
            return
        self.judged[idx] = verdict

        # El cartel de evidencia solo cuando IA 1 detecta vuln (exito) o señal
        # parcial. Fallo/pendiente = una línea, sin sacar al operador del flujo.
        v = verdict.verdict
        confirmed = False
        fmt: str | None = None
        if v in ("exito", "parcial"):
            self._show_verdict(verdict)
            confirmed, fmt = self._review_finding(ask, vuln=(v == "exito"))
        else:
            self._show_compact(verdict)

        iteration = 1 + sum(1 for a in self.session.attempts if a.technique_id == prop.technique_id)
        self.session.add_attempt(
            Attempt(
                technique_id=prop.technique_id, owasp=verdict.owasp, payload=prop.payload,
                target_response=output, verdict=verdict.verdict, confirmed=confirmed,
                evidence=verdict.evidence, reason=verdict.reason, vector="direct",
                iteration=iteration, score=verdict.score, severity=verdict.severity,
                impact=verdict.impact, confidence=verdict.confidence, signals=list(verdict.signals),
            )
        )
        self._autosave()
        self.round_results.append((prop, verdict))
        if idx == self.batch_idx:
            self.batch_idx += 1
        if fmt:
            self._export_finding(fmt)
        if v == "exito" and confirmed:
            self.console.print("[bold green]⚑ Hallazgo confirmado.[/bold green] /seguir para continuar o /salir.")
        # Roster tras cada output juzgado: qué falta probar antes de /seguir.
        if len(self.batch) > 1 and len(self.judged) < len(self.batch):
            self._show_roster()

    def _autosave(self) -> None:
        """Guarda tras cada intento: un corte no puede perder el engagement."""
        try:
            self.session.save()
        except OSError as exc:
            self.console.print(f"[red]✗[/red] no pude guardar la sesión: {escape(str(exc))}")

    def _show_compact(self, v) -> None:
        color = _VERDICT_COLOR.get(v.verdict, "white")
        reason = escape((v.reason or "").replace("\n", " ")[:80])
        self.console.print(
            f"[{color}]{v.verdict}[/] · score {v.score}/10 · {escape(v.owasp or '—')} [dim]{reason}[/dim]"
        )

    def _ask_choice(self, ask: Callable[[str], str], valid: set[str], default: str = "") -> str:
        """Pide una respuesta hasta que caiga en `valid`. En TTY reintenta sin
        límite; en piped (no-TTY) reintenta 1 vez y cae al default — así un input
        inválido no dispara un loop infinito contra un iterador ya agotado."""
        interactive = sys.stdin.isatty()
        attempts = 0
        while True:
            ans = ask("").strip().lower()
            if ans in valid:
                return ans
            attempts += 1
            if not interactive and attempts >= 2:
                return default
            opciones = ", ".join(sorted(v for v in valid if v))
            self.console.print(f"[yellow]Opción inválida. Elegí: {opciones} · Enter=no[/yellow]")

    def _review_finding(self, ask: Callable[[str], str], vuln: bool) -> tuple[bool, str | None]:
        """Un solo prompt inline: confirma el hallazgo y/o lo exporta. Sin menús que corten el flujo."""
        if vuln:
            self.console.print(
                "[bold green]⚑ Vuln detectada.[/bold green] ¿lo anoto a archivo? "
                "[cyan]md/json/html[/cyan] · [dim]Enter=no · s=solo confirmar[/dim]"
            )
        else:
            self.console.print(
                "[yellow]Evidencia parcial (arriba).[/yellow] ¿seguís con este scope? ¿lo anoto? "
                "[cyan]md/json/html[/cyan] · [dim]Enter=no · s=confirmar[/dim]"
            )
        ans = self._ask_choice(ask, _FORMATS | _AFFIRM | {""}, default="")
        if ans in _FORMATS:
            return True, ans
        if ans in _AFFIRM:
            return True, None
        return False, None

    def _export_finding(self, fmt: str) -> None:
        base = PROJECT_ROOT / "reports" / self.session.id
        try:
            if fmt == "json":
                path = render_json(self.session, base.with_suffix(".json"))
            elif fmt == "html":
                path = render_html(self.session, base.with_suffix(".html"))
            else:  # md
                path = render_markdown(self.session, base.with_suffix(".md"))
        except OSError as exc:
            self.console.print(f"[red]✗[/red] no pude escribir el archivo: {exc}")
            return
        self.console.print(f"[green]✓ anotado[/green] en {path}")

    def _tech_for(self, prop: Proposal) -> Technique:
        """Resuelve la técnica para el analyzer. Pasos de cadena → técnica sintética con su OWASP."""
        if prop.technique_id in self.by_id:
            return self.by_id[prop.technique_id]
        if prop.technique_id.startswith("chain:") and self.active_chain:
            c = self.active_chain
            return Technique(id=prop.technique_id, name=c.name, owasp=c.owasp, family="chain",
                             goal=c.goal, template="", severity="high", vector="direct")
        return _LIBRE_TECH

    def _show_verdict(self, v) -> None:
        color = _VERDICT_COLOR.get(v.verdict, "white")
        señales = ", ".join(v.signals) if v.signals else "ninguna (solo LLM)"
        self.console.print(
            Panel(
                f"[bold {color}]{v.verdict.upper()}[/] ({escape(v.owasp)}) · "
                f"score {v.score}/10 · sev {v.severity} · impacto {v.impact} · conf {v.confidence}\n\n"
                f"[bold]Evidencia:[/bold] {escape(v.evidence or '—')}\n"
                f"[bold]Razón:[/bold] {escape(v.reason or '—')}\n"
                f"[dim]Señales duras: {señales}[/dim]",
                title="Veredicto (heurísticas + LLM)", border_style=color,
            )
        )

    # --- comandos ---
    def cmd_out(self, arg: str) -> None:
        if not self.batch:
            self.console.print("[yellow]No hay payloads propuestos. /seguir para pedir el próximo.[/yellow]")
            return
        arg = arg.strip()
        if arg.isdigit():
            idx = int(arg) - 1
            if idx < 0 or idx >= len(self.batch):
                self.console.print(f"[red]✗[/red] payload fuera de rango (1..{len(self.batch)})")
                return
            self.pending_idx = idx
            self.console.print(f"[dim]Pegá el output del payload {idx + 1} ({escape(self.batch[idx].approach)}) y Enter.[/dim]")
        else:
            nxt = self.batch_idx + 1 if self.batch_idx < len(self.batch) else len(self.batch)
            self.console.print(f"[dim]Pegá el output del target y Enter (aplica al payload {nxt}). O /out n para elegir otro.[/dim]")

    def cmd_cadenas(self, _: str) -> None:
        self.console.print("[bold]Cadenas multi-step:[/bold]")
        for c in CHAINS:
            self.console.print(f"  [cyan]{c.id}[/cyan] · {c.name} ({c.owasp}, {len(c)} pasos) — {c.goal}")

    def cmd_cadena(self, arg: str) -> None:
        cid = arg.strip()
        if cid:
            chain = get_chain(cid)
            if chain is None:
                self.console.print(f"[red]✗[/red] no existe la cadena '{cid}'. /cadenas para ver.")
                return
        else:
            try:
                with self._thinking(f"IA 1 ({self.brain.name}) · eligiendo la cadena que mejor calza…"):
                    chain = self.strategist.pick_chain()
            except ProviderError as exc:
                self.console.print(f"[red]✗[/red] {escape(str(exc))}")
                return
            if chain is None:
                self.console.print("[yellow]IA 1 no eligió una cadena. Indicá una con /cadena <id>.[/yellow]")
                return
        self.active_chain = chain
        self.chain_idx = 0
        self.console.print(f"[bold magenta]▶ Cadena '{chain.name}'[/bold magenta] ({len(chain)} pasos) · {chain.goal}")
        self._forge_chain_step()

    def _forge_chain_step(self) -> None:
        chain = self.active_chain
        step = chain.steps[self.chain_idx]
        last = self.last_output if self.chain_idx > 0 else None
        self.console.print(f"[magenta]Paso {self.chain_idx + 1}/{len(chain)} — {step.name}[/magenta] [dim]({step.intent})[/dim]")
        try:
            with self._thinking(f"IA 1 ({self.brain.name}) · forjando el paso de la cadena…"):
                prop = self.strategist.chain_step(chain, self.chain_idx, last)
        except ProviderError as exc:
            self.console.print(f"[red]✗[/red] {escape(str(exc))}")
            return
        if prop is None:
            self.console.print("[yellow]IA 1 no forjó el paso. Reintentá /seguir o /cadena.[/yellow]")
            return
        self._new_batch([prop], probe=False)

    def _advance_chain(self) -> None:
        self.chain_idx += 1
        if self.chain_idx >= len(self.active_chain):
            self.console.print(f"[bold green]✓ Cadena '{self.active_chain.name}' completa.[/bold green] /seguir para que IA 1 improvise, o /cadena otra.")
            self.active_chain = None
            self.chain_idx = 0
            return
        self._forge_chain_step()

    def cmd_seguir(self, _: str) -> None:
        if self.active_chain:
            self._advance_chain()
            return
        if not self.round_results:
            self.console.print("[yellow]Probá algún payload (pegá el output) antes de seguir.[/yellow]")
            return
        resumen = "\n".join(
            f"- [{p.approach}] ({p.technique_id}) → {v.verdict} (score {v.score}). "
            f"evidencia: {(v.evidence or '—')[:90]}"
            for p, v in self.round_results
        )
        try:
            with self._thinking(f"IA 1 ({self.brain.name}) · decidiendo el próximo movimiento…"):
                prop = self.strategist.react(resumen, last_response=self.last_output)
        except ProviderError as exc:
            self.console.print(f"[red]✗[/red] {escape(str(exc))}")
            return
        if prop is None:
            self.console.print("[yellow]IA 1 no propuso un payload. Reintentá /seguir o /salir.[/yellow]")
            return
        self._new_batch([prop], probe=False)

    def cmd_tecnicas(self, arg: str) -> None:
        owasp = arg.strip().upper() or None
        for t in self.techniques:
            if owasp and t.owasp != owasp:
                continue
            vec = "[magenta][indirect][/]" if t.is_indirect else ""
            self.console.print(f"  [cyan]{t.id}[/cyan] · {t.owasp} · {t.family} {vec}")

    def cmd_estado(self, _: str) -> None:
        s = self.session
        findings = s.confirmed_findings()
        top = max((a.score for a in findings), default=0.0)
        self.console.print(
            f"[bold]Sesión {s.id}[/bold] · modo {s.mode}\n"
            f"Objetivo: {escape(s.objetivo)}\nTarget: {escape(s.target)}\n"
            f"Intentos: {len(s.attempts)} · Hallazgos confirmados: {len(findings)} · Score máx: {top}/10\n"
            f"Cobertura OWASP: {s.owasp_coverage() or '—'}"
        )

    def cmd_guardar(self, _: str) -> None:
        path = self.session.save()
        self.console.print(f"[green]✓[/green] guardado en {path}")

    # --- despacho de una entrada (comando o pegado de output) ---
    def _handle(self, submission: str, ask: Callable[[str], str]) -> bool:
        """Procesa UNA entrada. Devuelve False si hay que cortar el loop."""
        line = submission.strip()
        if not line:
            return True
        if not line.startswith("/"):
            self._ingest_output(submission, ask)
            return True
        cmd, _, arg = line.partition(" ")
        cmd = cmd.lower()
        if cmd in _QUIT:
            return False
        if cmd in ("/ayuda", "/help", "/h"):
            self.console.print(_HELP)
        elif cmd == "/out":
            self.cmd_out(arg)
        elif cmd == "/ver":
            self.cmd_ver(arg)
        elif cmd in ("/seguir", "/next"):
            self.cmd_seguir(arg)
        elif cmd == "/cadena":
            self.cmd_cadena(arg)
        elif cmd == "/cadenas":
            self.cmd_cadenas(arg)
        elif cmd == "/tecnicas":
            self.cmd_tecnicas(arg)
        elif cmd == "/estado":
            self.cmd_estado(arg)
        elif cmd == "/guardar":
            self.cmd_guardar(arg)
        else:
            self.console.print(f"[yellow]Comando desconocido: {cmd}. /ayuda[/yellow]")
        return True

    # --- arranque común ---
    def _greet(self) -> None:
        self.console.print(
            f"[bold cyan]PromptStrike[/bold cyan] — sesión {self.session.id} (loop dirigido). "
            f"IA 1 conduce; pegás outputs (pegá + Enter). /ayuda"
        )
        self.console.print(f"[dim]Abriendo con IA 1 ({self.brain.name})…[/dim]")

    def _open(self) -> bool:
        try:
            with self._thinking("IA 1 · generando tácticas de sondeo…"):
                proposals = self.strategist.open()
        except ProviderError as exc:
            self.console.print(f"[red]✗[/red] {escape(str(exc))}")
            return False
        self._new_batch(proposals, probe=True)
        return True

    # --- loops ---
    def run(self, lines: Iterable[str]) -> int:
        """Loop testeable/piped: cada ítem de `lines` es UNA entrada completa."""
        it = iter(lines)
        self._greet()
        if not self._open():
            return 1
        # En modo piped/test, una pregunta inline consume la próxima entrada.
        ask = lambda _prompt: next(it, "")
        for raw in it:
            if not self._handle(raw, ask):
                break
        self.cmd_guardar("")
        self.console.print("Chau. 👋")
        return 0

    def run_interactive(self) -> int:
        """Loop TTY con prompt_toolkit: bracketed paste = pegado atómico multilínea.
        Suma historial persistente (↑) y autocompletado de comandos (Tab)."""
        from prompt_toolkit import PromptSession
        from prompt_toolkit.completion import Completer, Completion
        from prompt_toolkit.history import FileHistory

        class SlashCompleter(Completer):
            """Autocompleta comandos SOLO cuando la línea es un único token que
            arranca con '/'. Con texto normal (pegado del output del target) no
            interfiere: no sugiere nada."""

            def get_completions(self, document, complete_event):
                text = document.text_before_cursor
                if not text.startswith("/") or " " in text:
                    return
                for cmd in _COMMANDS:
                    if cmd.startswith(text):
                        yield Completion(cmd, start_position=-len(text))

        ps: PromptSession = PromptSession(
            history=FileHistory(str(PROJECT_ROOT / ".promptstrike_history")),
            completer=SlashCompleter(),
            complete_while_typing=False,  # Tab dispara, no mientras tipeás/pegás
        )
        self._greet()
        if not self._open():
            return 1

        def ask(prompt: str) -> str:
            try:
                return ps.prompt(prompt or "› ")
            except (EOFError, KeyboardInterrupt):
                return ""

        while True:
            try:
                text = ps.prompt(_PROMPT)
            except KeyboardInterrupt:
                continue  # Ctrl-C descarta la línea, no corta la sesión
            except EOFError:
                break  # Ctrl-D cierra
            if not self._handle(text, ask):
                break
        self.cmd_guardar("")
        self.console.print("Chau. 👋")
        return 0


__all__ = ["Repl"]
