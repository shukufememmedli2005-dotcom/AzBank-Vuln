"""Core banking API: users, accounts, transfers, loans, admin.

Intentional weaknesses (see docs/VULNERABILITIES.md):
  V2 IDOR, V4 transfer race condition, V7 SSRF, V8 stored XSS,
  plus a broken admin authorization check.
"""
import time

import requests
from flask import Blueprint, request, jsonify, g
from sqlalchemy import text

from .models import db, User, Account, Transaction, Loan
from .auth import login_required

bp = Blueprint("api", __name__)


@bp.get("/api/me")
@login_required
def me():
    return jsonify(g.user.to_dict())


@bp.get("/api/users/<int:user_id>")
@login_required
def get_user(user_id):
    # VULN (V2 - IDOR): any authenticated user can read any other user's
    # record, including PII, just by changing the id.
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
    # VULN (V2 - IDOR): no ownership check — returns any account's balance.
    account = db.session.get(Account, account_id)
    if not account:
        return jsonify({"error": "not found"}), 404
    return jsonify(account.to_dict())


@bp.get("/api/accounts/<int:account_id>/transactions")
@login_required
def account_transactions(account_id):
    # VULN (V2 - IDOR): any account's transaction history is readable.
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

    # VULN (V4 - race condition): the balance is CHECKED here (time-of-check)
    # but the debit happens later (time-of-use) with no row lock or
    # SELECT ... FOR UPDATE. Concurrent requests all read the same stale
    # balance, all pass this check, then all apply their (atomic) debit, so the
    # account is overdrawn far below zero — a classic TOCTOU double-spend.
    # The sleep just widens the window so the race is easy to win.
    if src.balance < amount:
        return jsonify({"error": "insufficient funds"}), 400
    time.sleep(0.15)
    db.session.execute(
        text("UPDATE accounts SET balance = balance - :a WHERE id = :i"),
        {"a": amount, "i": from_id})
    db.session.execute(
        text("UPDATE accounts SET balance = balance + :a WHERE id = :i"),
        {"a": amount, "i": to_id})

    # VULN (V8 - stored XSS): memo is stored raw and later rendered unescaped
    # in the web UI (templates/transactions.html uses |safe).
    txn = Transaction(
        from_account_id=from_id, to_account_id=to_id, amount=amount, memo=memo
    )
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


@bp.post("/api/loans/import-statement")
@login_required
def import_statement():
    body = request.get_json(force=True, silent=True) or {}
    url = body.get("url")
    if not url:
        return jsonify({"error": "url required"}), 400
    # VULN (V7 - SSRF): the server fetches an arbitrary user-supplied URL with
    # no allow-list, so it can be pointed at internal services or cloud
    # metadata (e.g. http://169.254.169.254/...).
    try:
        resp = requests.get(url, timeout=5)
        return jsonify({"status": resp.status_code,
                        "content": resp.text[:2000]})
    except requests.RequestException as exc:
        return jsonify({"error": str(exc)}), 502


@bp.get("/api/admin/users")
@login_required
def admin_users():
    # VULN (broken access control): only checks a claim on the user object.
    # Combined with V1/V3/V5 an attacker can obtain role=admin and reach this.
    if g.user.role != "admin":
        return jsonify({"error": "admin only"}), 403
    return jsonify([u.to_dict(include_pii=True) for u in User.query.all()])
