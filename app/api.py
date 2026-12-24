"""Core banking API (fixed branch).

Remediations: V2 object-level authorization checks, V4 atomic conditional
debit, V7 SSRF allow-list, plus the admin role check retained.
"""
import ipaddress
import socket
from urllib.parse import urlparse

import requests
from flask import Blueprint, request, jsonify, g
from sqlalchemy import text

from .models import db, User, Account, Transaction, Loan
from .auth import login_required

bp = Blueprint("api", __name__)


def _owns(account):
    return account is not None and account.user_id == g.user.id


@bp.get("/api/me")
@login_required
def me():
    return jsonify(g.user.to_dict())


@bp.get("/api/users/<int:user_id>")
@login_required
def get_user(user_id):
    # FIX (V2): only the user themselves (or an admin) may read a record.
    if user_id != g.user.id and g.user.role != "admin":
        return jsonify({"error": "forbidden"}), 403
    user = db.session.get(User, user_id)
    if not user:
        return jsonify({"error": "not found"}), 404
    return jsonify(user.to_dict(include_pii=True))


@bp.get("/api/accounts")
@login_required
def list_accounts():
    accounts = Account.query.filter_by(user_id=g.user.id).all()
    return jsonify([a.to_dict() for a in accounts])


@bp.get("/api/accounts/<int:account_id>")
@login_required
def get_account(account_id):
    account = db.session.get(Account, account_id)
    # FIX (V2): enforce ownership.
    if not _owns(account) and g.user.role != "admin":
        return jsonify({"error": "forbidden"}), 403
    return jsonify(account.to_dict())


@bp.get("/api/accounts/<int:account_id>/transactions")
@login_required
def account_transactions(account_id):
    account = db.session.get(Account, account_id)
    if not _owns(account) and g.user.role != "admin":
        return jsonify({"error": "forbidden"}), 403
    txns = Transaction.query.filter(
        (Transaction.from_account_id == account_id)
        | (Transaction.to_account_id == account_id)
    ).order_by(Transaction.created_at.desc()).all()
    return jsonify([t.to_dict() for t in txns])


@bp.post("/api/transfer")
@login_required
def transfer():
    body = request.get_json(force=True, silent=True) or {}
    try:
        from_id = int(body["from_account"])
        to_id = int(body["to_account"])
        amount = int(round(float(body["amount"]) * 100))
    except (KeyError, ValueError, TypeError):
        return jsonify({"error": "from_account, to_account, amount required"}), 400
    memo = body.get("memo", "")

    src = db.session.get(Account, from_id)
    dst = db.session.get(Account, to_id)
    if not src or not dst:
        return jsonify({"error": "account not found"}), 404
    if src.user_id != g.user.id:
        return jsonify({"error": "not your account"}), 403
    if amount <= 0:
        return jsonify({"error": "amount must be positive"}), 400

    # FIX (V4): atomic conditional debit. The WHERE clause checks and debits in
    # one statement, so a stale balance can never pass. If no row is affected,
    # there were insufficient funds and we roll back.
    res = db.session.execute(
        text("UPDATE accounts SET balance = balance - :a "
             "WHERE id = :i AND balance >= :a"),
        {"a": amount, "i": from_id})
    if res.rowcount == 0:
        db.session.rollback()
        return jsonify({"error": "insufficient funds"}), 400
    db.session.execute(
        text("UPDATE accounts SET balance = balance + :a WHERE id = :i"),
        {"a": amount, "i": to_id})

    txn = Transaction(from_account_id=from_id, to_account_id=to_id,
                      amount=amount, memo=memo)
    db.session.add(txn)
    db.session.commit()
    new_balance = db.session.get(Account, from_id).balance
    return jsonify({"ok": True, "transaction": txn.to_dict(),
                    "new_balance": new_balance / 100.0})


@bp.get("/api/loans")
@login_required
def list_loans():
    loans = Loan.query.filter_by(user_id=g.user.id).all()
    return jsonify([l.to_dict() for l in loans])


@bp.post("/api/loans")
@login_required
def apply_loan():
    body = request.get_json(force=True, silent=True) or {}
    try:
        amount = int(round(float(body["amount"]) * 100))
    except (KeyError, ValueError, TypeError):
        return jsonify({"error": "amount required"}), 400
    loan = Loan(user_id=g.user.id, amount=amount, purpose=body.get("purpose", ""))
    db.session.add(loan)
    db.session.commit()
    return jsonify(loan.to_dict()), 201


def _is_safe_url(url: str) -> bool:
    # FIX (V7): only http(s), and the resolved host must be a public address.
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return False
    try:
        infos = socket.getaddrinfo(parsed.hostname, None)
    except socket.gaierror:
        return False
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if (ip.is_private or ip.is_loopback or ip.is_link_local
                or ip.is_reserved or ip.is_multicast):
            return False
    return True


@bp.post("/api/loans/import-statement")
@login_required
def import_statement():
    body = request.get_json(force=True, silent=True) or {}
    url = body.get("url")
    if not url:
        return jsonify({"error": "url required"}), 400
    if not _is_safe_url(url):
        return jsonify({"error": "url not allowed"}), 400
    try:
        resp = requests.get(url, timeout=5, allow_redirects=False)
        return jsonify({"status": resp.status_code, "content": resp.text[:2000]})
    except requests.RequestException as exc:
        return jsonify({"error": str(exc)}), 502


@bp.get("/api/admin/users")
@login_required
def admin_users():
    if g.user.role != "admin":
        return jsonify({"error": "admin only"}), 403
    return jsonify([u.to_dict(include_pii=True) for u in User.query.all()])
