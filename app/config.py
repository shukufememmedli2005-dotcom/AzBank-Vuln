"""Application configuration (fixed branch)."""
import os
import secrets


class Config:
    # FIX (V1): load a strong secret from the environment; fall back to a
    # random per-process secret instead of a hardcoded guessable one.
    JWT_SECRET = os.environ.get("JWT_SECRET") or secrets.token_urlsafe(48)
    JWT_ALG = "HS256"
    JWT_TTL_SECONDS = 900  # shorter-lived tokens

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:////tmp/azbank.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # FIX (V6): login throttling parameters.
    LOGIN_MAX_ATTEMPTS = 5
    LOGIN_WINDOW_SECONDS = 300
