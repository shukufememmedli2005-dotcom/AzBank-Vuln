"""Server-rendered web pages (login/dashboard shell + printable statement)."""
from flask import Blueprint, render_template

from .models import Account, Transaction

bp = Blueprint("web", __name__)


@bp.get("/")
def index():
    return render_template("index.html")


@bp.get("/statement/<int:account_id>")
def statement(account_id):
    # VULN (V2 - IDOR): no authentication/authorization on this printable
    # statement, so any account's statement is viewable by id.
    account = Account.query.get_or_404(account_id)
    txns = Transaction.query.filter(
        (Transaction.from_account_id == account_id)
        | (Transaction.to_account_id == account_id)
    ).order_by(Transaction.created_at.desc()).all()
    # VULN (V8 - stored XSS): the template renders each memo with |safe.
    return render_template("statement.html", account=account, txns=txns)
