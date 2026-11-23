"""Runtime configuration for the token abuse playground.

Every switch is read from the environment so one codebase can run in its
intentionally vulnerable teaching mode or in its hardened secure mode.
"""

from __future__ import annotations

import os
from pathlib import Path

ENV_SECURE_MODE = "PIAP_SECURE_MODE"
ENV_BASE_DIR = "PIAP_BASE_DIR"

# The audience this API identifies itself with. Tokens minted for other
# services must be rejected by the audience challenge in secure mode.
AUDIENCE = "token-abuse-playground"

# The issuer this API trusts. Real deployments pin this to one exact value.
ISSUER = "https://lab-issuer.internal"

# Deliberately weak HMAC secret used by the weak-secret challenge in
# vulnerable mode. It appears in the bundled wordlist so the brute force PoC
# finishes instantly.
WEAK_HMAC_SECRET = "supersecret"

SESSION_TTL_SECONDS = 3600

_TRUTHY = {"1", "true", "yes", "on"}


def secure_mode_from_env() -> bool:
    """Return True when PIAP_SECURE_MODE requests hardened mode."""
    return os.environ.get(ENV_SECURE_MODE, "").strip().lower() in _TRUTHY


def base_dir_from_env() -> Path | None:
    """Return the optional base directory override from PIAP_BASE_DIR."""
    value = os.environ.get(ENV_BASE_DIR, "").strip()
    return Path(value) if value else None
