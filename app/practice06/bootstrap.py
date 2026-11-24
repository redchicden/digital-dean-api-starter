"""Локальна довірена утиліта для створення синтетичних облікових записів."""
import argparse
from getpass import getpass
from pathlib import Path
import sqlite3
from app.db.connection import DB_PATH, open_database, write_transaction
from app.schemas.user_account import UserCreate, UserPublic
from app.security.passwords import make_password_record
from .models import Role


def create_local_account(path: Path, data: UserCreate, role: Role) -> UserPublic:
    """Створити активний обліковий запис і його роль в одній транзакції.

    Пароль обробляється профілем ПР5. Типових паролів немає, чутливі дані
    не виводяться.
    """
    if type(role) is not Role or data.status_id != 1:
        raise ValueError("локальний обліковий запис потребує відомої ролі та активного статусу")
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
                raise ValueError("у базі даних немає потрібної ролі")
            connection.execute(
                "INSERT INTO user_role(user_id,role_id) VALUES (?,?)",
                (user_id, role_row["id"]),
            )
            row = connection.execute(
                'SELECT id,name,email,login,status_id FROM "user" WHERE id=?', (user_id,)
            ).fetchone()
            return UserPublic.model_validate(dict(row))
    except sqlite3.IntegrityError:
        raise ValueError("обліковий запис уже існує або порушує обмеження бази даних") from None


def assign_local_role(path: Path, user_id: int, role: Role) -> None:
    """Атомарно замінити роль лише в цього користувача.

    Облікові записи, зарахування й оцінки залишаються без змін. HTTP-маршруту
    для призначення ролей немає.
    """
    if type(user_id) is not int or user_id <= 0 or type(role) is not Role:
        raise ValueError("некоректне локальне призначення ролі")
    with open_database(Path(path)) as connection, write_transaction(connection):
        if connection.execute('SELECT 1 FROM "user" WHERE id=?', (user_id,)).fetchone() is None:
            raise ValueError("обліковий запис не існує")
        role_row = connection.execute("SELECT id FROM role WHERE name=?", (role.value,)).fetchone()
        if role_row is None:
            raise ValueError("у базі даних немає потрібної ролі")
        connection.execute("DELETE FROM user_role WHERE user_id=?", (user_id,))
        connection.execute(
            "INSERT INTO user_role(user_id,role_id) VALUES (?,?)", (user_id, role_row["id"])
        )


def main():
    parser = argparse.ArgumentParser(description="Локальне створення синтетичних облікових записів")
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
        password = getpass("Пароль синтетичного облікового запису: ")
        if password != getpass("Повторіть пароль: "):
            parser.error("паролі не збігаються")
        data = UserCreate(name=args.name, email=args.email, login=args.login,
                          password=password, status_id=1)
        result = create_local_account(DB_PATH, data, Role(args.role))
        print(f"Створено синтетичний обліковий запис id={result.id}")
    else:
        if args.user_id <= 0:
            parser.error("ідентифікатор користувача має бути додатним")
        assign_local_role(DB_PATH, args.user_id, Role(args.role))
        print("Локальне призначення ролі завершено")


if __name__ == "__main__":
    main()
