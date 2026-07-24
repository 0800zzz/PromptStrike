"""Carga de configuración: .env + ubicación de providers.yaml."""

from __future__ import annotations

import sys
from pathlib import Path

from dotenv import load_dotenv


def ensure_utf8_console() -> None:
    """Fuerza stdout/stderr a UTF-8 (Windows usa cp1252 y rompe con emojis/─)."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except (ValueError, OSError):
                pass

# Raíz del proyecto = carpeta que contiene este paquete.
PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROVIDERS_FILE = PROJECT_ROOT / "providers.yaml"


def bootstrap() -> None:
    """Carga variables de entorno desde .env si existe (idempotente)."""
    ensure_utf8_console()
    env_path = PROJECT_ROOT / ".env"
    if env_path.exists():
        load_dotenv(env_path)
    else:
        load_dotenv()  # intenta el cwd por las dudas
