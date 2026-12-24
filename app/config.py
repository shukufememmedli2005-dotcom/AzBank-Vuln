"""Application configuration.

NOTE (lab): several values here are intentionally insecure and are part of the
exercise. See docs/VULNERABILITIES.md.
"""
import os


class Config:
    # VULN (V1 - weak JWT secret): short, guessable secret used to sign tokens.
    # A real app would load a long random secret from the environment/secret store.
    JWT_SECRET = os.environ.get("JWT_SECRET", "secret123")
    JWT_ALG = "HS256"
    JWT_TTL_SECONDS = 3600

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:////tmp/azbank.db"
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Deliberately no rate-limit / lockout configuration (V6).
