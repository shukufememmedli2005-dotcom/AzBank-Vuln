"""Authentication: registration, login, JWT helpers.

Contains several intentional weaknesses (see docs/VULNERABILITIES.md):
  V1 weak JWT secret, V3 SQL injection in login, V5 mass assignment in
  registration, V6 no rate limiting, plus weak unsalted password hashing.
"""
import hashlib
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Blueprint, request, jsonify, current_app, g
from sqlalchemy import text

from .models import db, User, Account

bp = Blueprint("auth", __name__)


def hash_password(password: str) -> str:
    # VULN (weak hashing): unsalted SHA-256. Real apps use bcrypt/argon2.
    return hashlib.sha256(password.encode()).hexdigest()


def make_token(user: User) -> str:
    payload = {
        "sub": user.id,
        "username": user.username,
        "role": user.role,
        "exp": datetime.now(timezone.utc)
        + timedelta(seconds=current_app.config["JWT_TTL_SECONDS"]),
    }
    return jwt.encode(
        payload,
        current_app.config["JWT_SECRET"],
        algorithm=current_app.config["JWT_ALG"],
    )


def _next_account_number() -> str:
    return "AZ" + hashlib.sha1(str(datetime.utcnow()).encode()).hexdigest()[:18].upper()


def current_user():
    """Resolve the user from the Bearer token, or None."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth.split(" ", 1)[1]
    try:
        data = jwt.decode(
            token,
            current_app.config["JWT_SECRET"],
            algorithms=[current_app.config["JWT_ALG"]],
        )
    except jwt.PyJWTError:
        return None
    return db.session.get(User, data.get("sub"))


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        user = current_user()
        if user is None:
            return jsonify({"error": "authentication required"}), 401
        g.user = user
        return fn(*args, **kwargs)

    return wrapper


@bp.post("/api/register")
def register():
    body = request.get_json(force=True, silent=True) or {}
    username = body.get("username")
    password = body.get("password")
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"error": "username taken"}), 409

    # VULN (V5 - mass assignment): the whole JSON body is trusted, so a client
    # can set privileged fields such as "role": "admin" during registration.
    user = User(username=username, password_hash=hash_password(password))
    for key, value in body.items():
        if key in {"username", "password"}:
            continue
        if hasattr(user, key):
            setattr(user, key, value)

    db.session.add(user)
    db.session.flush()
    account = Account(
        user_id=user.id, number=_next_account_number(), type="checking",
        balance=50000,  # 500.00 AZN starting balance
    )
    db.session.add(account)
    db.session.commit()
    return jsonify({"token": make_token(user), "user": user.to_dict()}), 201


@bp.post("/api/login")
def login():
    body = request.get_json(force=True, silent=True) or {}
    username = body.get("username", "")
    password = body.get("password", "")
    pw_hash = hash_password(password)

    # VULN (V3 - SQL injection): credentials are concatenated straight into the
    # query. e.g. username = admin'--  logs in as admin without a password.
    # VULN (V6 - no rate limiting): login can be brute-forced freely.
    query = (
        "SELECT id FROM users WHERE username = '%s' AND password_hash = '%s'"
        % (username, pw_hash)
    )
    row = db.session.execute(text(query)).fetchone()
    if not row:
        return jsonify({"error": "invalid credentials"}), 401
    user = db.session.get(User, row[0])
    return jsonify({"token": make_token(user), "user": user.to_dict()})
