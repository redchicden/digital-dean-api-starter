"""Trusted LOCAL provisioning utility for synthetic lab accounts, never an HTTP API."""
import argparse
from getpass import getpass
from pathlib import Path
import sqlite3
from app.db.connection import DB_PATH, open_database, write_transaction
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record
from .models import Role


def create_local_account(path: Path, data: UserCreate, role: Role) -> UserPublic:
    """Hash using completed P5 implementation; one transaction inserts user AND role.
    Require active status for this explicit local provisioning operation.
    No default password or admin, no output of password/hash/salt.
    """
    if type(role) is not Role or data.status_id != 1:
        raise ValueError("local accounts require one known role and active status")
    record, salt = make_password_record(data.password.get_secret_value())
    try:
        with open_database(Path(path)) as connection, write_transaction(connection):
            cursor = connection.execute(
                'INSERT INTO "user" (name,email,login,password,salt,status_id) '
                "VALUES (?,?,?,?,?,?)",
                (data.name, str(data.email), data.login, record, salt, 1),
            )
            user_id = cursor.lastrowid
            role_row = connection.execute("SELECT id FROM role WHERE name=?", (role.value,)).fetchone()
            if role_row is None:
                raise ValueError("required role is missing from the database")
            connection.execute(
                "INSERT INTO user_role(user_id,role_id) VALUES (?,?)",
                (user_id, role_row["id"]),
            )
            row = connection.execute(
                'SELECT id,name,email,login,status_id FROM "user" WHERE id=?', (user_id,)
            ).fetchone()
            return UserPublic.model_validate(dict(row))
    except sqlite3.IntegrityError:
        raise ValueError("account already exists or violates database constraints") from None


def assign_local_role(path: Path, user_id: int, role: Role) -> None:
    """One trusted local transaction replaces only this user's role association.
    Do not delete users, enrollments or grades. No HTTP role-grant route.
    """
    if type(user_id) is not int or user_id <= 0 or type(role) is not Role:
        raise ValueError("invalid local role assignment")
    with open_database(Path(path)) as connection, write_transaction(connection):
        if connection.execute('SELECT 1 FROM "user" WHERE id=?', (user_id,)).fetchone() is None:
            raise ValueError("account does not exist")
        role_row = connection.execute("SELECT id FROM role WHERE name=?", (role.value,)).fetchone()
        if role_row is None:
            raise ValueError("required role is missing from the database")
        connection.execute("DELETE FROM user_role WHERE user_id=?", (user_id,))
        connection.execute(
            "INSERT INTO user_role(user_id,role_id) VALUES (?,?)", (user_id, role_row["id"])
        )


def main():
    parser = argparse.ArgumentParser(description="LOCAL synthetic-account provisioning")
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create")
    create.add_argument("--login", required=True)
    create.add_argument("--name", required=True)
    create.add_argument("--email", required=True)
    create.add_argument("--role", required=True, choices=[r.value for r in Role])
    assign = commands.add_parser("assign-role")
    assign.add_argument("--user-id", type=int, required=True)
    assign.add_argument("--role", required=True, choices=[r.value for r in Role])
    args = parser.parse_args()
    if args.command == "create":
        password = getpass("Synthetic account password: ")
        if password != getpass("Repeat password: "):
            parser.error("password confirmation mismatch")
        data = UserCreate(name=args.name, email=args.email, login=args.login,
                          password=password, status_id=1)
        result = create_local_account(DB_PATH, data, Role(args.role))
        print(f"Created synthetic account id={result.id}")
    else:
        if args.user_id <= 0:
            parser.error("user id must be positive")
        assign_local_role(DB_PATH, args.user_id, Role(args.role))
        print("Local role assignment completed")


if __name__ == "__main__":
    main()
