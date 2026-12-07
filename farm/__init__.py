"""Loads ./.env (if present) into the environment so the key never has to be typed on the command line."""
import os
from pathlib import Path

_env = Path(__file__).resolve().parent.parent / ".env"
if _env.exists():
    for line in _env.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            if v.strip():
                os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))

# Default to the Gemini API (AI Studio) unless Vertex is explicitly configured.
# Note: AI Studio keys can start with "AIza" or "AQ." — both use the Gemini API endpoint.
if "GOOGLE_GENAI_USE_VERTEXAI" not in os.environ and os.environ.get("GOOGLE_API_KEY"):
    os.environ["GOOGLE_GENAI_USE_VERTEXAI"] = "FALSE"
