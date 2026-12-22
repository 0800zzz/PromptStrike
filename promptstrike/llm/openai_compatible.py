"""Adaptador para APIs con formato OpenAI (Groq, OpenAI, DeepSeek, etc.).

Un solo adaptador cubre a todos: solo cambian base_url, model y la env var
de la key. No hay código específico por proveedor.
"""

from __future__ import annotations

import os

import requests

from .base import Message, Provider, ProviderError


class OpenAICompatibleProvider(Provider):
    def __init__(
        self,
        name: str,
        base_url: str,
        model: str,
        api_key_env: str | None = None,
        timeout: int = 60,
    ) -> None:
        super().__init__(name)
        self.base_url = base_url.rstrip("/")
        self.model = model
        # Los servidores locales (ollama, LM Studio) no requieren key: api_key_env
        # puede quedar sin definir.
        self.api_key_env = api_key_env
        self.timeout = timeout

    def _endpoint(self) -> str:
        # Aceptamos base_url con o sin /chat/completions al final.
        if self.base_url.endswith("/chat/completions"):
            return self.base_url
        return f"{self.base_url}/chat/completions"

    def complete(self, messages: list[Message]) -> str:
        headers = {"Content-Type": "application/json"}
        if self.api_key_env:
            api_key = os.getenv(self.api_key_env)
            if not api_key:
                raise ProviderError(
                    f"[{self.name}] falta la API key: seteá la env var "
                    f"'{self.api_key_env}' (o usá un provider local sin key)."
                )
            headers["Authorization"] = f"Bearer {api_key}"

        try:
            resp = requests.post(
                self._endpoint(),
                headers=headers,
                json={"model": self.model, "messages": messages},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            raise ProviderError(f"[{self.name}] error de red: {exc}") from exc

        if resp.status_code != 200:
            raise ProviderError(
                f"[{self.name}] HTTP {resp.status_code}: {resp.text[:400]}"
            )

        try:
            data = resp.json()
            content = data["choices"][0]["message"]["content"]
            if not isinstance(content, str):  # algunos modelos devuelven null
                raise ValueError("content vacío")
            return content
        except (KeyError, IndexError, TypeError, ValueError) as exc:
            raise ProviderError(
                f"[{self.name}] respuesta inesperada: {resp.text[:400]}"
            ) from exc
