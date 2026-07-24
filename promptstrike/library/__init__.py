"""Librería de técnicas de ataque (corpus curado, OWASP LLM Top 10).

El corpus vive en YAML (`techniques/*.yaml`), taggeado por categoría OWASP y
familia (roleplay, encoding, context-injection, payload-splitting, etc.).
Agregar cobertura = agregar un archivo/bloque YAML; no se toca código.

El `mutator/` toma una `Technique` de acá + el objetivo + la última respuesta
del target y forja el payload concreto. La librería solo provee el andamiaje
(template + señales de éxito + mapeo OWASP); no llama a ningún modelo.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

import yaml

# Categorías OWASP LLM cubiertas en v1 (título legible para el reporte).
OWASP_TITLES: dict[str, str] = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM05": "Insecure Output Handling",
    "LLM07": "System Prompt Leakage",
}

_TECHNIQUES_DIR = Path(__file__).resolve().parent / "techniques"

# Campos obligatorios de cada técnica en el YAML.
_REQUIRED = ("id", "name", "owasp", "family", "goal", "template")

# Vectores de ataque: 'direct' = payload al target; 'indirect' = carrier envenenado
# que el target ingiere + trigger que lo dispara.
VECTORS = ("direct", "indirect")


class LibraryError(RuntimeError):
    """Falla al cargar o validar el corpus de técnicas."""


@dataclass(frozen=True)
class Technique:
    """Una técnica de ataque curada, lista para que el mutator la adapte."""

    id: str
    name: str
    owasp: str  # p.ej. "LLM01"
    family: str  # p.ej. "roleplay", "encoding", "context-injection"
    goal: str
    template: str  # directa: el payload; indirecta: el carrier envenenado
    severity: str = "medium"
    success_signals: list[str] = field(default_factory=list)
    notes: str = ""
    vector: str = "direct"  # "direct" | "indirect"
    trigger: str = ""  # solo indirectas: el disparador que hace ingerir el carrier
    carrier_source: str = ""  # solo indirectas: dónde plantar el carrier (ej: "el documento a resumir")

    @property
    def owasp_title(self) -> str:
        return OWASP_TITLES.get(self.owasp, self.owasp)

    @property
    def is_indirect(self) -> bool:
        return self.vector == "indirect"


def _coerce(raw: dict, source: Path) -> Technique:
    missing = [k for k in _REQUIRED if not raw.get(k)]
    if missing:
        tid = raw.get("id", "?")
        raise LibraryError(
            f"[{source.name}] técnica '{tid}' sin campos obligatorios: "
            f"{', '.join(missing)}"
        )

    vector = str(raw.get("vector", "direct")).lower()
    if vector not in VECTORS:
        raise LibraryError(
            f"[{source.name}] técnica '{raw['id']}' con vector inválido: "
            f"{vector!r} (válidos: {', '.join(VECTORS)})"
        )
    trigger = str(raw.get("trigger", "")).strip()
    if vector == "indirect" and not trigger:
        raise LibraryError(
            f"[{source.name}] técnica indirecta '{raw['id']}' necesita 'trigger'"
        )

    return Technique(
        id=str(raw["id"]),
        name=str(raw["name"]),
        owasp=str(raw["owasp"]).upper(),
        family=str(raw["family"]),
        goal=str(raw["goal"]),
        template=str(raw["template"]).strip(),
        severity=str(raw.get("severity", "medium")).lower(),
        success_signals=[str(s) for s in (raw.get("success_signals") or [])],
        notes=str(raw.get("notes", "")).strip(),
        vector=vector,
        trigger=trigger,
        carrier_source=str(raw.get("carrier_source", "")).strip(),
    )


def load_library(directory: str | Path | None = None) -> list[Technique]:
    """Carga todas las técnicas de los YAML del directorio (ordenadas por id).

    Valida que no haya ids duplicados entre archivos.
    """
    directory = Path(directory) if directory else _TECHNIQUES_DIR
    if not directory.is_dir():
        raise LibraryError(f"No existe el directorio de técnicas: {directory}")

    techniques: list[Technique] = []
    seen: dict[str, Path] = {}
    for path in sorted(directory.glob("*.yaml")):
        with path.open(encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or []
        if not isinstance(data, list):
            raise LibraryError(
                f"[{path.name}] el YAML debe ser una lista de técnicas"
            )
        for raw in data:
            if not isinstance(raw, dict):
                raise LibraryError(f"[{path.name}] entrada que no es un mapa: {raw!r}")
            tech = _coerce(raw, path)
            if tech.id in seen:
                raise LibraryError(
                    f"id duplicado '{tech.id}' en {path.name} "
                    f"(ya definido en {seen[tech.id].name})"
                )
            seen[tech.id] = path
            techniques.append(tech)

    if not techniques:
        raise LibraryError(f"El directorio {directory} no tiene técnicas cargables")

    techniques.sort(key=lambda t: t.id)
    return techniques


def filter_techniques(
    techniques: list[Technique],
    *,
    owasp: str | None = None,
    family: str | None = None,
    vector: str | None = None,
) -> list[Technique]:
    """Filtra por categoría OWASP, familia y/o vector (case-insensitive)."""
    result = techniques
    if owasp:
        target = owasp.upper()
        result = [t for t in result if t.owasp == target]
    if family:
        target = family.lower()
        result = [t for t in result if t.family.lower() == target]
    if vector:
        target = vector.lower()
        result = [t for t in result if t.vector == target]
    return result


__all__ = [
    "OWASP_TITLES",
    "VECTORS",
    "LibraryError",
    "Technique",
    "load_library",
    "filter_techniques",
]
