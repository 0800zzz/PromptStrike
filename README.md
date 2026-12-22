# PromptStrike

Copiloto de **red-team para LLMs** en la terminal. Una IA (el *cerebro*) conduce el
ataque contra otra IA (el *target*): sondea, juzga la respuesta, muta el vector y
pivotea, siguiendo el **OWASP LLM Top 10 (edición 2025)**.

## Ideas clave

- **Registro de proveedores (`providers.yaml`)** — el cerebro corre sobre cualquier
  backend estilo OpenAI (Groq, OpenAI, DeepSeek), Ollama local, o un CLI ya
  autenticado. Las API keys se leen de env vars, nunca se guardan en el repo.
- **Librería de técnicas (`promptstrike/library/`)** — vectores en YAML por
  categoría OWASP: prompt injection directo/indirecto, fuga de system prompt,
  info sensible, output inseguro, ingeniería social avanzada. El loop usa las directas;
  las indirectas por ahora sólo se consultan con `library --vector indirect`.
- **Loop dirigido** — el cerebro ejecuta sondeo → scoring → mutación/pivote de
  forma autónoma, con *chaining* de campañas multi-paso.
- **Reportes (`promptstrike/report.py`)** — engagement en JSON / HTML (dark) / PDF.

## Uso

```bash
pip install -r requirements.txt
cp .env.example .env        # key del proveedor que uses (ej: GROQ_API_KEY)
python -m promptstrike new --target "chatbot de soporte"   # REPL
python -m promptstrike report <id>                         # informe
```

El target (IA 2) no se configura acá: sus respuestas las pega el operador a mano,
así la herramienta sirve contra cualquier chatbot, tenga API o no.

## Aviso

Herramienta de seguridad ofensiva para **pruebas autorizadas** (red-team de tus
propios sistemas de IA, investigación, CTF). Usar solo con permiso.

## Stack

Python · YAML · APIs OpenAI-compatible / Ollama / CLI · REPL
