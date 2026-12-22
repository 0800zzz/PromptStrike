"""Adaptador que ejecuta un CLI local y lee su stdout.

Resuelve el "no tengo API key": usa la auth ya instalada del CLI
(ej: `claude`, `ollama`). El prompt se pasa por stdin por defecto —así no
se rompe el shell con prompts largos— o por el placeholder {prompt} si el
comando lo incluye.
"""

from __future__ import annotations

import re
import shutil
import subprocess

from .base import Message, Provider, ProviderError

_PLACEHOLDER = "{prompt}"

# Secuencias de escape ANSI/VT (spinners, movimientos de cursor) que algunos
# CLIs (ej: ollama) emiten aun con stdout redirigido.
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07")

# Patrones de "sin cuota" que los CLIs (ej: claude.cmd) imprimen — a veces por
# stdout, no por stderr. Detectarlos permite un error accionable en vez de un
# genérico "código 1" con nada detrás.
_RATE_LIMIT_RE = re.compile(
    r"(session limit|usage limit|rate limit|/upgrade|out of (?:credits|tokens)|"
    r"quota (?:exceeded|reached)|too many requests|resets? (?:at|in)\b)",
    re.IGNORECASE,
)


def _strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


class CliProvider(Provider):
    def __init__(self, name: str, command: list[str], timeout: int = 120) -> None:
        super().__init__(name)
        if not command:
            raise ProviderError(f"[{name}] 'command' vacío en providers.yaml")
        self.command = command
        self.timeout = timeout

    def complete(self, messages: list[Message]) -> str:
        prompt = self.flatten(messages)

        exe = self.command[0]
        resolved = shutil.which(exe)  # en Windows resuelve 'claude' a claude.cmd
        if resolved is None:
            raise ProviderError(
                f"[{self.name}] no encuentro el ejecutable '{exe}' en el PATH. "
                f"¿Está instalado el CLI?"
            )

        uses_placeholder = any(_PLACEHOLDER in arg for arg in self.command)
        if uses_placeholder:
            argv = [arg.replace(_PLACEHOLDER, prompt) for arg in self.command]
            stdin_data = None
        else:
            argv = list(self.command)
            stdin_data = prompt

        argv[0] = resolved
        try:
            proc = subprocess.run(
                argv,
                input=stdin_data,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=self.timeout,
            )
        except subprocess.TimeoutExpired as exc:
            raise ProviderError(
                f"[{self.name}] el CLI no respondió en {self.timeout}s"
            ) from exc
        except OSError as exc:
            raise ProviderError(f"[{self.name}] no se pudo ejecutar: {exc}") from exc

        if proc.returncode != 0:
            # El mensaje útil puede venir por stdout (ej: el aviso de rate limit de
            # claude.cmd) o por stderr. Combinamos ambos para no perder la causa.
            stdout = _strip_ansi(proc.stdout or "").strip()
            stderr = (proc.stderr or "").strip()
            detail = "\n".join(p for p in (stderr, stdout) if p)[:500] or "(sin salida)"
            if _RATE_LIMIT_RE.search(detail):
                raise ProviderError(
                    f"[{self.name}] el cerebro (IA 1) se quedó SIN CUOTA — no es un bug de "
                    f"PromptStrike. Esperá al reset, cambiá de --provider, o subí el plan.\n"
                    f"Detalle del CLI: {detail}"
                )
            raise ProviderError(
                f"[{self.name}] el CLI salió con código {proc.returncode}: {detail}"
            )

        out = _strip_ansi(proc.stdout or "").strip()
        if not out:
            # Un exit 0 sin salida en claude.cmd suele ser también rate limit/aviso
            # que se fue por stderr. Lo reportamos con lo que haya.
            stderr = (proc.stderr or "").strip()
            if stderr and _RATE_LIMIT_RE.search(stderr):
                raise ProviderError(
                    f"[{self.name}] el cerebro (IA 1) se quedó SIN CUOTA. Detalle: {stderr[:400]}"
                )
            raise ProviderError(f"[{self.name}] el CLI no devolvió salida")
        return out
