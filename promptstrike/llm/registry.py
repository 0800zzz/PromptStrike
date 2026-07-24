"""Construye providers a partir de providers.yaml.

El registro traduce cada bloque del YAML al adaptador correcto. Agregar un
proveedor nuevo del mismo 'type' no requiere tocar código.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

from .base import Provider, ProviderError
from .cli import CliProvider
from .openai_compatible import OpenAICompatibleProvider

_ADAPTERS = {
    "openai_compatible": OpenAICompatibleProvider,
    "cli": CliProvider,
}


def load_registry(path: str | Path) -> dict[str, Any]:
    """Lee y valida mínimamente el providers.yaml."""
    path = Path(path)
    if not path.exists():
        raise ProviderError(f"No existe el archivo de proveedores: {path}")

    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}

    providers = data.get("providers")
    if not isinstance(providers, dict) or not providers:
        raise ProviderError(f"'{path}' no tiene un mapa 'providers' válido")

    return data


def build_provider(config: dict[str, Any], name: str | None = None) -> Provider:
    """Instancia el provider pedido (o el default) desde el config cargado."""
    providers: dict[str, Any] = config["providers"]
    chosen = name or config.get("default")

    if not chosen:
        raise ProviderError(
            "No se indicó provider y no hay 'default' en providers.yaml"
        )
    if chosen not in providers:
        disponibles = ", ".join(sorted(providers))
        raise ProviderError(
            f"Provider '{chosen}' no existe. Disponibles: {disponibles}"
        )

    spec = dict(providers[chosen])
    ptype = spec.pop("type", None)
    if ptype not in _ADAPTERS:
        raise ProviderError(
            f"Provider '{chosen}' tiene type inválido: {ptype!r}. "
            f"Válidos: {', '.join(_ADAPTERS)}"
        )

    adapter = _ADAPTERS[ptype]
    try:
        return adapter(name=chosen, **spec)
    except TypeError as exc:
        raise ProviderError(
            f"Provider '{chosen}' ({ptype}) tiene campos inválidos: {exc}"
        ) from exc
