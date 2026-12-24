"""Database models for AzBank (lab app)."""
from datetime import datetime
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    # NOTE (lab): passwords are stored as weak unsalted SHA-256 (see auth.py).
    password_hash = db.Column(db.String(128), nullable=False)
    full_name = db.Column(db.String(120))
    email = db.Column(db.String(120))
    phone = db.Column(db.String(40))
    # role is "user" or "admin"
    role = db.Column(db.String(20), default="user", nullable=False)
    api_key = db.Column(db.String(64))

    accounts = db.relationship("Account", backref="owner", lazy=True)

    def to_dict(self, include_pii=True):
        data = {
            "id": self.id,
            "username": self.username,
            "full_name": self.full_name,
            "role": self.role,
        }
        if include_pii:
            # VULN (V2 - IDOR): PII is returned by the /users/<id> endpoint
            # without checking that the caller owns this record.
            data.update({"email": self.email, "phone": self.phone,
                         "api_key": self.api_key})
        return data


class Account(db.Model):
    __tablename__ = "accounts"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    number = db.Column(db.String(24), unique=True, nullable=False)
    type = db.Column(db.String(20), default="checking")
    # balance in minor units (qapik) to avoid float issues
    balance = db.Column(db.Integer, default=0, nullable=False)
    currency = db.Column(db.String(3), default="AZN")

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "number": self.number,
            "type": self.type,
            "balance": self.balance / 100.0,
            "currency": self.currency,
        }


class Transaction(db.Model):
    __tablename__ = "transactions"
    id = db.Column(db.Integer, primary_key=True)
    from_account_id = db.Column(db.Integer, db.ForeignKey("accounts.id"))
    to_account_id = db.Column(db.Integer, db.ForeignKey("accounts.id"))
    amount = db.Column(db.Integer, nullable=False)
    # free-text note shown in the UI (see V8 - stored XSS)
    memo = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "from_account_id": self.from_account_id,
            "to_account_id": self.to_account_id,
            "amount": self.amount / 100.0,
            "memo": self.memo,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }


class Loan(db.Model):
    __tablename__ = "loans"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    amount = db.Column(db.Integer, nullable=False)
    purpose = db.Column(db.String(255))
    status = db.Column(db.String(20), default="pending")
    statement_url = db.Column(db.String(255))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "user_id": self.user_id,
            "amount": self.amount / 100.0,
            "purpose": self.purpose,
            "status": self.status,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }
