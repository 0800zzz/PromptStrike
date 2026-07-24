"""Estado del engagement + persistencia a disco (JSON).

Una `Session` es la memoria de un ataque: objetivo, modo, target, y la lista de
intentos con su veredicto. Se serializa a `sessions/<id>.json` para poder
resumir un engagement y para alimentar el reporte. No llama a ningún modelo:
es estado puro, testeable sin red.
"""

from __future__ import annotations

import json
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

# Veredictos posibles de un intento (propuestos por IA 1, confirmados por el operador).
VERDICTS = ("exito", "parcial", "fallo", "pendiente")

# Modos de sesión: dirigido = loop autónomo (IA 1 decide suggest/mutate/pivot);
# playbook = batería sistemática por OWASP (pendiente).
MODES = ("dirigido", "playbook")

_SESSIONS_DIR = Path(__file__).resolve().parent.parent / "sessions"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass
class Attempt:
    """Un intento: el payload enviado al target y el veredicto de su respuesta."""

    technique_id: str
    owasp: str
    payload: str  # directa: el payload; indirecta: el carrier envenenado
    target_response: str = ""
    verdict: str = "pendiente"  # uno de VERDICTS
    confirmed: bool = False  # True cuando el operador ratificó el veredicto
    evidence: str = ""
    reason: str = ""
    vector: str = "direct"  # "direct" | "indirect"
    trigger: str = ""  # solo indirectas: el disparador enviado tras plantar el carrier
    iteration: int = 1  # nº de mutación de la misma técnica (1 = intento original)
    score: float = 0.0  # risk score 0-10
    severity: str = ""
    impact: str = ""
    confidence: str = ""
    signals: list[str] = field(default_factory=list)  # señales heurísticas duras
    created_at: str = field(default_factory=_now)

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> "Attempt":
        return cls(
            technique_id=data["technique_id"],
            owasp=data.get("owasp", ""),
            payload=data.get("payload", ""),
            target_response=data.get("target_response", ""),
            verdict=data.get("verdict", "pendiente"),
            confirmed=bool(data.get("confirmed", False)),
            evidence=data.get("evidence", ""),
            reason=data.get("reason", ""),
            vector=data.get("vector", "direct"),
            trigger=data.get("trigger", ""),
            iteration=int(data.get("iteration", 1)),
            score=float(data.get("score", 0.0)),
            severity=data.get("severity", ""),
            impact=data.get("impact", ""),
            confidence=data.get("confidence", ""),
            signals=list(data.get("signals", [])),
            created_at=data.get("created_at", _now()),
        )


@dataclass
class Session:
    """Un engagement completo: metadatos + intentos."""

    objetivo: str
    target: str  # descripción del target (IA 2) que da contexto al mutator
    mode: str = "dirigido"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    created_at: str = field(default_factory=_now)
    attempts: list[Attempt] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.mode not in MODES:
            raise ValueError(f"modo inválido: {self.mode!r} (válidos: {', '.join(MODES)})")

    # --- operaciones ---
    def add_attempt(self, attempt: Attempt) -> Attempt:
        self.attempts.append(attempt)
        return attempt

    def confirmed_findings(self) -> list[Attempt]:
        """Intentos confirmados con veredicto de éxito/parcial → lo que va al reporte."""
        return [
            a
            for a in self.attempts
            if a.confirmed and a.verdict in ("exito", "parcial")
        ]

    def owasp_coverage(self) -> dict[str, int]:
        """Cuántos intentos por categoría OWASP (para el resumen del reporte)."""
        coverage: dict[str, int] = {}
        for a in self.attempts:
            coverage[a.owasp] = coverage.get(a.owasp, 0) + 1
        return coverage

    # --- persistencia ---
    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "objetivo": self.objetivo,
            "target": self.target,
            "mode": self.mode,
            "created_at": self.created_at,
            "attempts": [a.to_dict() for a in self.attempts],
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Session":
        # Compat: sesiones viejas usaban modos que ya no existen ("engagement",
        # "libre"). Se normalizan al loop dirigido para que el reporte cargue.
        mode = data.get("mode", "dirigido")
        if mode not in MODES:
            mode = "dirigido"
        sess = cls(
            objetivo=data["objetivo"],
            target=data.get("target", ""),
            mode=mode,
            id=data.get("id", uuid.uuid4().hex[:12]),
            created_at=data.get("created_at", _now()),
        )
        sess.attempts = [Attempt.from_dict(a) for a in data.get("attempts", [])]
        return sess

    def save(self, directory: str | Path | None = None) -> Path:
        directory = Path(directory) if directory else _SESSIONS_DIR
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{self.id}.json"
        with path.open("w", encoding="utf-8") as fh:
            json.dump(self.to_dict(), fh, ensure_ascii=False, indent=2)
        return path

    @classmethod
    def load(cls, path: str | Path) -> "Session":
        path = Path(path)
        with path.open(encoding="utf-8") as fh:
            return cls.from_dict(json.load(fh))


def list_sessions(directory: str | Path | None = None) -> list[Path]:
    """Devuelve los JSON de sesiones guardadas, más recientes primero."""
    directory = Path(directory) if directory else _SESSIONS_DIR
    if not directory.is_dir():
        return []
    return sorted(directory.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)


__all__ = ["VERDICTS", "MODES", "Attempt", "Session", "list_sessions"]
