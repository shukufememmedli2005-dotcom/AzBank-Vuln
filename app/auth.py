"""Authentication: registration, login, JWT helpers (fixed branch).

Remediations: V1 strong JWT secret (config), V3 parameterised login, V5
field allow-list on registration, V6 login rate limiting, salted password
hashing via werkzeug.
"""
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from functools import wraps

import jwt
from flask import Blueprint, request, jsonify, current_app, g
from werkzeug.security import generate_password_hash, check_password_hash

from .models import db, User, Account

bp = Blueprint("auth", __name__)

# FIX (V6): simple in-memory attempt tracker (use Redis in production).
_attempts = defaultdict(list)


def hash_password(password: str) -> str:
    # FIX: salted, computationally expensive hash.
    return generate_password_hash(password)


def verify_password(stored: str, password: str) -> bool:
    return check_password_hash(stored, password)


def make_token(user: User) -> str:
    payload = {
        "sub": user.id,
        "username": user.username,
        "role": user.role,
        "exp": datetime.now(timezone.utc)
        + timedelta(seconds=current_app.config["JWT_TTL_SECONDS"]),
    }
    return jwt.encode(payload, current_app.config["JWT_SECRET"],
                      algorithm=current_app.config["JWT_ALG"])


def _next_account_number() -> str:
    import hashlib
    return "AZ" + hashlib.sha1(str(datetime.utcnow()).encode()).hexdigest()[:18].upper()


def current_user():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        return None
    token = auth.split(" ", 1)[1]
    try:
        data = jwt.decode(token, current_app.config["JWT_SECRET"],
                          algorithms=[current_app.config["JWT_ALG"]])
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


def _rate_limited(key) -> bool:
    now = time.time()
    window = current_app.config["LOGIN_WINDOW_SECONDS"]
    _attempts[key] = [t for t in _attempts[key] if now - t < window]
    return len(_attempts[key]) >= current_app.config["LOGIN_MAX_ATTEMPTS"]


# FIX (V5): only these fields may be set by the client at registration.
_REGISTER_ALLOWED = {"full_name", "email", "phone"}


@bp.post("/api/register")
def register():
    body = request.get_json(force=True, silent=True) or {}
    username = body.get("username")
    password = body.get("password")
    if not username or not password:
        return jsonify({"error": "username and password required"}), 400
    if User.query.filter_by(username=username).first():
        return jsonify({"error": "username taken"}), 409

    user = User(username=username, password_hash=hash_password(password),
                role="user")  # role is never taken from input
    for key in _REGISTER_ALLOWED:
        if key in body:
            setattr(user, key, body[key])

    db.session.add(user)
    db.session.flush()
    db.session.add(Account(user_id=user.id, number=_next_account_number(),
                           type="checking", balance=50000))
    db.session.commit()
    return jsonify({"token": make_token(user), "user": user.to_dict()}), 201


@bp.post("/api/login")
def login():
    body = request.get_json(force=True, silent=True) or {}
    username = body.get("username", "")
    password = body.get("password", "")

    key = (request.remote_addr, username)
    if _rate_limited(key):
        return jsonify({"error": "too many attempts, try again later"}), 429

    # FIX (V3): parameterised ORM lookup, then constant-time hash check.
    user = User.query.filter_by(username=username).first()
    if not user or not verify_password(user.password_hash, password):
        _attempts[key].append(time.time())
        return jsonify({"error": "invalid credentials"}), 401
    _attempts[key] = []
    return jsonify({"token": make_token(user), "user": user.to_dict()})
