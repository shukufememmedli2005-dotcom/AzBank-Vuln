"""Seed the database with demo users, accounts and history.

All data here is fake and for the lab only.
"""
from .models import db, User, Account, Transaction, Loan
from .auth import hash_password


def seed_if_empty():
    if User.query.first():
        return

    users = [
        # username, password, full_name, email, phone, role
        ("admin", "Sup3rS3cret!", "Bank Administrator", "admin@azbank.local", "+994500000001", "admin"),
        ("aysel", "aysel123", "Aysel Mammadova", "aysel@example.az", "+994500000002", "user"),
        ("rashad", "rashad123", "Rashad Aliyev", "rashad@example.az", "+994500000003", "user"),
        ("victim", "Password1", "Nigar Hasanova", "nigar@example.az", "+994500000004", "user"),
    ]
    created = {}
    for i, (username, pw, name, email, phone, role) in enumerate(users, start=1):
        u = User(
            username=username, password_hash=hash_password(pw), full_name=name,
            email=email, phone=phone, role=role, api_key=f"ak_live_{username}_{i:04d}",
        )
        db.session.add(u)
        db.session.flush()
        created[username] = u
        acc = Account(
            user_id=u.id, number=f"AZ21AZBK{i:016d}", type="checking",
            balance=100000 if role == "user" else 999999900,  # users: 1000 AZN
        )
        db.session.add(acc)

    db.session.flush()

    # a little history so statements/transactions are not empty
    aysel_acc = Account.query.filter_by(user_id=created["aysel"].id).first()
    rashad_acc = Account.query.filter_by(user_id=created["rashad"].id).first()
    db.session.add(Transaction(
        from_account_id=aysel_acc.id, to_account_id=rashad_acc.id,
        amount=2500, memo="Lunch split",
    ))
    db.session.add(Loan(
        user_id=created["aysel"].id, amount=500000, purpose="Car repair",
        status="pending",
    ))
    db.session.commit()
