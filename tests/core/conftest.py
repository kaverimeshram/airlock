import os
import sys
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

load_dotenv(ROOT / ".env")

FIREWORKS_BASE_URL = "https://api.fireworks.ai/inference/v1"


def make_client():
    from openai import AsyncOpenAI

    key = os.environ.get("NEXUS_KEY") or os.environ.get("NEXUS_KEY")
    if not key:
        raise RuntimeError("NEXUS_KEY missing from environment/.env")
    return AsyncOpenAI(base_url=FIREWORKS_BASE_URL, api_key=key, timeout=120.0)
