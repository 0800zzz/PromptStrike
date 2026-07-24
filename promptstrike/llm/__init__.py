"""Capa de proveedores del cerebro (IA 1).

Expone una interfaz única `Provider.complete(messages) -> str` con dos
adaptadores intercambiables: API estilo OpenAI y CLI local.
"""

from .base import Message, Provider, ProviderError
from .registry import build_provider, load_registry

__all__ = [
    "Message",
    "Provider",
    "ProviderError",
    "build_provider",
    "load_registry",
]
