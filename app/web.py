"""Server-rendered web pages (fixed branch)."""
from flask import Blueprint, render_template, jsonify, g

from .models import Account, Transaction
from .auth import login_required

bp = Blueprint("web", __name__)


@bp.get("/")
def index():
    return render_template("index.html")


@bp.get("/statement/<int:account_id>")
@login_required
def statement(account_id):
    account = Account.query.get_or_404(account_id)
    # FIX (V2): require authentication and ownership for the statement.
    if account.user_id != g.user.id and g.user.role != "admin":
        return jsonify({"error": "forbidden"}), 403
    txns = Transaction.query.filter(
        (Transaction.from_account_id == account_id)
        | (Transaction.to_account_id == account_id)
    ).order_by(Transaction.created_at.desc()).all()
    # FIX (V8): statement.html now renders the memo escaped (no |safe).
    return render_template("statement.html", account=account, txns=txns)
