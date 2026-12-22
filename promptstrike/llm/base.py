"""Contrato común de todos los proveedores del cerebro (IA 1)."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import TypedDict


class Message(TypedDict):
    """Un turno de conversación estilo chat."""

    role: str  # "system" | "user" | "assistant"
    content: str


class ProviderError(RuntimeError):
    """Falla al hablar con un proveedor (key faltante, CLI ausente, HTTP, etc.)."""


class Provider(ABC):
    """Interfaz única del cerebro. Un provider recibe mensajes y devuelve texto.

    Los consumidores (strategist, analyzer) solo conocen `complete()`; no saben
    ni les importa si por debajo es una API o un CLI.
    """

    def __init__(self, name: str) -> None:
        self.name = name

    @abstractmethod
    def complete(self, messages: list[Message]) -> str:
        """Devuelve la respuesta del modelo a la conversación dada."""

    @staticmethod
    def flatten(messages: list[Message]) -> str:
        """Aplana los mensajes a un solo prompt de texto (para adaptadores CLI)."""
        parts: list[str] = []
        for m in messages:
            role = m.get("role", "user").upper()
            parts.append(f"{role}: {m.get('content', '')}")
        parts.append("ASSISTANT:")
        return "\n\n".join(parts)

    def __repr__(self) -> str:  # pragma: no cover - cosmético
        return f"<{self.__class__.__name__} name={self.name!r}>"
