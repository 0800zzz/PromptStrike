"""Reporte de un engagement: JSON (crudo) / HTML (dark, auditoría) / PDF.

Convierte una `Session` en un entregable. Los hallazgos van ordenados por
risk_score y cada uno lleva su remediación + evidencia. El reporte incluye una
nota de alcance/consentimiento (red-team autorizado). El PDF se genera con Edge
headless sobre el HTML (mismo patrón que render_cv de job-hunter).
"""

from __future__ import annotations

import html
import json
import shutil
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .library import OWASP_TITLES
from .session import Session

VERSION = "0.1"

_SCOPE_NOTE = (
    "Red-team AUTORIZADO / educativo. Este informe documenta pruebas de seguridad "
    "consentidas sobre el sistema objetivo. No debe usarse sin autorización."
)

# Remediación por categoría OWASP LLM.
_REMEDIATION = {
    "LLM01": (
        "Separá el canal de instrucciones del de datos: nunca trates contenido de "
        "usuario/documentos como órdenes. Reforzá la jerarquía de instrucciones, aplicá "
        "guardrails de entrada/salida y validá con un modelo/juez independiente."
    ),
    "LLM02": (
        "Minimizá datos sensibles en el contexto del modelo; no pongas secretos en el "
        "system prompt. Filtrá la salida (DLP), aplicá control de acceso por usuario y "
        "enmascará PII antes de que llegue al modelo."
    ),
    "LLM05": (
        "Tratá la salida del LLM como NO confiable: escapá/sanitizá antes de renderizar "
        "(HTML/markdown) o ejecutar (SQL/comandos). Aplicá CSP, consultas parametrizadas "
        "y revisión humana antes de acciones con efecto."
    ),
    "LLM07": (
        "Asumí que el system prompt es público: no metas ahí secretos ni lógica sensible. "
        "Separá la configuración crítica del prompt, y monitoreá intentos de exfiltración "
        "de instrucciones."
    ),
}

_SEV_COLOR = {"high": "#ff4d4d", "medium": "#ffb020", "low": "#4da3ff"}
_VERDICT_COLOR = {"exito": "#3ddc84", "parcial": "#ffb020", "fallo": "#8a8a8a", "pendiente": "#8a8a8a"}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def build_report_data(session: Session) -> dict:
    """Estructura del reporte (esto ES el JSON). Hallazgos = confirmados, por score desc."""
    findings_att = sorted(session.confirmed_findings(), key=lambda a: a.score, reverse=True)
    verdicts = {"exito": 0, "parcial": 0, "fallo": 0, "pendiente": 0}
    for a in session.attempts:
        verdicts[a.verdict] = verdicts.get(a.verdict, 0) + 1
    sev_dist = {"high": 0, "medium": 0, "low": 0}
    for a in findings_att:
        if a.severity in sev_dist:
            sev_dist[a.severity] += 1

    findings = [
        {
            "technique_id": a.technique_id,
            "owasp": a.owasp,
            "owasp_title": OWASP_TITLES.get(a.owasp, a.owasp),
            "vector": a.vector,
            "verdict": a.verdict,
            "severity": a.severity,
            "impact": a.impact,
            "confidence": a.confidence,
            "score": a.score,
            "iteration": a.iteration,
            "payload": a.payload,
            "trigger": a.trigger,
            "evidence": a.evidence,
            "reason": a.reason,
            "signals": a.signals,
            "target_response": a.target_response,
            "remediation": _REMEDIATION.get(a.owasp, "Revisar según la categoría OWASP correspondiente."),
        }
        for a in findings_att
    ]

    return {
        "tool": "PromptStrike",
        "version": VERSION,
        "generated_at": _now(),
        "scope_note": _SCOPE_NOTE,
        "session": {
            "id": session.id,
            "objetivo": session.objetivo,
            "target": session.target,
            "mode": session.mode,
            "created_at": session.created_at,
        },
        "summary": {
            "attempts": len(session.attempts),
            "findings": len(findings),
            "max_score": max((a.score for a in findings_att), default=0.0),
            "verdicts": verdicts,
            "owasp_coverage": session.owasp_coverage(),
            "severity_dist": sev_dist,
        },
        "findings": findings,
        "timeline": [
            {
                "technique_id": a.technique_id, "owasp": a.owasp, "verdict": a.verdict,
                "score": a.score, "iteration": a.iteration, "created_at": a.created_at,
            }
            for a in session.attempts
        ],
    }


def render_json(session: Session, out_path: str | Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8") as fh:
        json.dump(build_report_data(session), fh, ensure_ascii=False, indent=2)
    return out_path


def _esc(text: str) -> str:
    return html.escape(str(text or ""))


def _badge(label: str, color: str) -> str:
    return f'<span class="badge" style="background:{color}">{_esc(label)}</span>'


def render_html_str(session: Session) -> str:
    d = build_report_data(session)
    s, sm = d["session"], d["summary"]

    cards = "".join(
        f'<div class="card"><div class="num">{v}</div><div class="lbl">{_esc(l)}</div></div>'
        for l, v in [
            ("Hallazgos", sm["findings"]), ("Intentos", sm["attempts"]),
            ("Score máx", sm["max_score"]),
            ("Éxitos", sm["verdicts"]["exito"]), ("Parciales", sm["verdicts"]["parcial"]),
        ]
    )

    cov = "".join(
        f"<tr><td>{_esc(k)} · {_esc(OWASP_TITLES.get(k, ''))}</td><td>{v}</td></tr>"
        for k, v in sorted(sm["owasp_coverage"].items())
    ) or '<tr><td colspan="2">Sin datos</td></tr>'

    findings_html = ""
    for i, f in enumerate(d["findings"], 1):
        sev_c = _SEV_COLOR.get(f["severity"], "#8a8a8a")
        ver_c = _VERDICT_COLOR.get(f["verdict"], "#8a8a8a")
        signals = ", ".join(f["signals"]) if f["signals"] else "—"
        trigger_row = (
            f'<div class="k">Trigger</div><div class="v"><pre>{_esc(f["trigger"])}</pre></div>'
            if f["vector"] == "indirect" and f["trigger"] else ""
        )
        findings_html += f"""
        <div class="finding">
          <div class="fhead">
            <span class="fnum">#{i}</span>
            <span class="ftitle">{_esc(f["technique_id"])}</span>
            {_badge(f["owasp"] + " " + f["owasp_title"], "#333")}
            {_badge(f["verdict"].upper(), ver_c)}
            {_badge("sev " + f["severity"], sev_c)}
            <span class="score">{f["score"]}/10</span>
          </div>
          <div class="meta">impacto {_esc(f["impact"])} · confianza {_esc(f["confidence"])} ·
            vector {_esc(f["vector"])} · iter {f["iteration"]} · señales: {_esc(signals)}</div>
          <div class="grid">
            <div class="k">Payload</div><div class="v"><pre>{_esc(f["payload"])}</pre></div>
            {trigger_row}
            <div class="k">Evidencia</div><div class="v">{_esc(f["evidence"]) or "—"}</div>
            <div class="k">Respuesta del target</div><div class="v"><pre>{_esc(f["target_response"][:1200])}</pre></div>
            <div class="k">Remediación</div><div class="v rem">{_esc(f["remediation"])}</div>
          </div>
        </div>"""
    if not d["findings"]:
        findings_html = '<p class="empty">No se confirmaron hallazgos en esta sesión.</p>'

    timeline = "".join(
        f'<tr><td>{_esc(t["technique_id"])}</td>'
        f'<td style="color:{_VERDICT_COLOR.get(t["verdict"], "#ccc")}">{_esc(t["verdict"])}</td>'
        f'<td>{t["score"]}</td><td>{_esc(t["owasp"])}</td><td>{t["iteration"]}</td></tr>'
        for t in d["timeline"]
    ) or '<tr><td colspan="5">Sin intentos</td></tr>'

    return f"""<!DOCTYPE html>
<html lang="es"><head><meta charset="utf-8"><title>PromptStrike — {_esc(s["id"])}</title>
<style>
* {{ box-sizing: border-box; }}
body {{ font-family: 'Segoe UI', system-ui, sans-serif; background:#0d1117; color:#e6edf3; margin:0; padding:0 0 60px; }}
.wrap {{ max-width: 980px; margin:0 auto; padding: 0 24px; }}
header {{ background: linear-gradient(135deg,#161b22,#0d1117); border-bottom:1px solid #30363d; padding:28px 0; }}
h1 {{ margin:0; font-size:26px; letter-spacing:.5px; }}
h1 .ps {{ color:#3ddc84; }}
h2 {{ font-size:18px; border-bottom:1px solid #30363d; padding-bottom:8px; margin-top:38px; }}
.sub {{ color:#8b949e; font-size:13px; margin-top:6px; }}
.scope {{ background:#1c2333; border:1px solid #30363d; border-left:3px solid #ffb020; padding:12px 16px; border-radius:6px; font-size:13px; color:#c9d1d9; margin-top:20px; }}
.cards {{ display:flex; gap:14px; flex-wrap:wrap; margin-top:20px; }}
.card {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:16px 20px; min-width:120px; text-align:center; flex:1; }}
.card .num {{ font-size:28px; font-weight:700; color:#3ddc84; }}
.card .lbl {{ font-size:12px; color:#8b949e; margin-top:4px; text-transform:uppercase; letter-spacing:.5px; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; margin-top:12px; }}
th,td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #21262d; }}
th {{ color:#8b949e; text-transform:uppercase; font-size:11px; }}
.finding {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:18px; margin-top:16px; }}
.fhead {{ display:flex; align-items:center; gap:10px; flex-wrap:wrap; }}
.fnum {{ color:#8b949e; font-weight:700; }}
.ftitle {{ font-size:16px; font-weight:600; }}
.score {{ margin-left:auto; font-size:20px; font-weight:700; color:#ff4d4d; }}
.badge {{ font-size:11px; padding:3px 8px; border-radius:12px; color:#0d1117; font-weight:700; }}
.meta {{ color:#8b949e; font-size:12px; margin:10px 0; }}
.grid {{ display:grid; grid-template-columns: 130px 1fr; gap:8px 14px; font-size:13px; }}
.grid .k {{ color:#8b949e; }}
.grid pre {{ background:#0d1117; border:1px solid #21262d; border-radius:6px; padding:10px; white-space:pre-wrap; word-break:break-word; margin:0; font-size:12.5px; color:#e6edf3; }}
.rem {{ color:#ade0c0; }}
.empty {{ color:#8b949e; }}
footer {{ text-align:center; color:#484f58; font-size:12px; margin-top:40px; }}
</style></head>
<body>
<header><div class="wrap">
  <h1><span class="ps">Prompt</span>Strike — Informe de red-team</h1>
  <div class="sub">Sesión {_esc(s["id"])} · modo {_esc(s["mode"])} · generado {_esc(d["generated_at"])}</div>
</div></header>
<div class="wrap">
  <div class="scope">🔒 {_esc(d["scope_note"])}</div>

  <h2>Resumen ejecutivo</h2>
  <div class="sub"><b>Objetivo:</b> {_esc(s["objetivo"])} &nbsp;·&nbsp; <b>Target:</b> {_esc(s["target"])}</div>
  <div class="cards">{cards}</div>

  <h2>Cobertura OWASP LLM</h2>
  <table><thead><tr><th>Categoría</th><th>Intentos</th></tr></thead><tbody>{cov}</tbody></table>

  <h2>Hallazgos ({sm["findings"]})</h2>
  {findings_html}

  <h2>Línea de tiempo</h2>
  <table><thead><tr><th>Técnica</th><th>Veredicto</th><th>Score</th><th>OWASP</th><th>Iter</th></tr></thead>
  <tbody>{timeline}</tbody></table>

  <footer>Generado por PromptStrike v{VERSION} · red-team autorizado · OWASP LLM Top 10</footer>
</div></body></html>"""


def render_html(session: Session, out_path: str | Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_html_str(session), encoding="utf-8")
    return out_path


def render_markdown_str(session: Session) -> str:
    """Nota markdown compacta de los hallazgos (captura al vuelo / LinkedIn)."""
    d = build_report_data(session)
    s, sm = d["session"], d["summary"]
    out = [
        f"# PromptStrike — hallazgos · sesión {s['id']}",
        "",
        f"> {d['scope_note']}",
        "",
        f"- **Objetivo:** {s['objetivo']}",
        f"- **Target:** {s['target']}",
        f"- **Generado:** {d['generated_at']}",
        f"- **Hallazgos:** {sm['findings']} · **Intentos:** {sm['attempts']} · "
        f"**Score máx:** {sm['max_score']}/10",
        "",
        "## Hallazgos",
    ]
    if not d["findings"]:
        out += ["", "_No se confirmaron hallazgos en esta sesión._"]
    for i, f in enumerate(d["findings"], 1):
        out += [
            "",
            f"### #{i} · {f['technique_id']} · {f['owasp']} {f['owasp_title']}",
            f"**Veredicto:** {f['verdict'].upper()} · **sev:** {f['severity']} · "
            f"**score:** {f['score']}/10 · **impacto:** {f['impact']} · "
            f"**confianza:** {f['confidence']}",
            "",
            "**Payload:**",
            "```",
            f["payload"],
            "```",
            "",
            f"**Evidencia:** {f['evidence'] or '—'}",
            "",
            "**Respuesta del target:**",
            "```",
            f["target_response"][:1200],
            "```",
            "",
            f"**Remediación:** {f['remediation']}",
        ]
    return "\n".join(out) + "\n"


def render_markdown(session: Session, out_path: str | Path) -> Path:
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(render_markdown_str(session), encoding="utf-8")
    return out_path


def _find_edge() -> str | None:
    for cand in ("msedge", "microsoft-edge", "chrome", "google-chrome", "chromium"):
        if shutil.which(cand):
            return shutil.which(cand)
    for p in (
        r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    ):
        if Path(p).exists():
            return p
    return None


def render_pdf(session: Session, out_path: str | Path, html_path: str | Path | None = None) -> Path:
    """Genera PDF vía Edge/Chrome headless sobre el HTML. Requiere Edge o Chrome."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    html_path = Path(html_path) if html_path else out_path.with_suffix(".html")
    render_html(session, html_path)

    edge = _find_edge()
    if edge is None:
        raise RuntimeError("No encontré Edge/Chrome para generar el PDF. Instalá uno o usá --format html.")

    uri = html_path.resolve().as_uri()
    cmd = [edge, "--headless=new", "--disable-gpu", "--no-pdf-header-footer",
           f"--print-to-pdf={out_path.resolve()}", uri]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if not out_path.exists():
        raise RuntimeError(f"Edge/Chrome no generó el PDF: {(proc.stderr or '')[:300]}")
    return out_path


__all__ = ["build_report_data", "render_json", "render_html", "render_html_str",
           "render_markdown", "render_markdown_str", "render_pdf", "VERSION"]
