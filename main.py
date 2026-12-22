"""CLI менеджера паролей."""
import argparse
import getpass
import os
import sqlite3
import sys
import warnings
from contextlib import closing
from pathlib import Path

from cryptography.fernet import InvalidToken

import database
import generator
from security import VaultError, generate, unlock

COMMANDS = ("add", "get", "list", "delete", "new")
HELP = """
add      добавить запись
get      показать логин и пароль
list     список названий и логинов
delete   удалить запись
new      настроить генератор паролей\nnew 24   быстрый пароль из 24 символов
exit     выйти
"""


def required(value):
    if not value.strip():
        raise VaultError("Поле не может быть пустым.")
    return value


def secret(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return required(getpass.getpass(prompt))
        except getpass.GetPassWarning:
            raise VaultError("Откройте приложение в терминале со скрытым вводом.") from None


def execute(db, cipher, command, argument=None):
    if command == "list":
        rows = database.entries(db)
        if not rows:
            print("Нет записей.")
        for name, login in rows:
            print(f"{name}  |  {login}")
        return
    if command == "new":
        if argument is None:
            generator.menu(db, cipher)
            return
        length = argument
        if not length.isascii() or not length.isdecimal() or len(length) > 3:
            raise VaultError("Введите число от 12 до 128.")
        print("Новый пароль:", generate(int(length)))
        return

    name = required(argument or input("Название: ")).strip()
    if command == "add":
        login = required(input("Логин: ")).strip()
        password = secret("Пароль записи: ")
        database.add(db, name, login, cipher.encrypt(password.encode()))
        print("Запись добавлена.")
        return

    login, token = database.find(db, name)
    if command == "get":
        password = cipher.decrypt(token).decode()
        print("Логин:", login)
        print("Пароль:", password)
    elif command == "delete":
        answer = input(f"Удалить «{name}» ({login})? [да/нет]: ").strip().casefold()
        if answer in ("да", "yes", "y"):
            database.delete(db, name)
            print("Запись удалена.")
        else:
            print("Удаление отменено.")


def run(folder, command=None, argument=None):
    with closing(database.connect(folder)) as db:
        if database.first_run(db):
            master = secret("Создайте мастер-пароль: ")
            if master != secret("Повторите мастер-пароль: "):
                raise VaultError("Пароли не совпадают.")
        else:
            master = secret("Мастер-пароль: ")
        cipher = unlock(folder, db, master)
        del master
        if command:
            execute(db, cipher, command, argument)
            return
        print(HELP)
        while True:
            parts = input("Команда > ").strip().split(maxsplit=1)
            if not parts:
                continue
            cmd = parts[0].lower()
            if cmd == "exit":
                return
            if cmd not in COMMANDS:
                print(HELP)
                continue
            try:
                execute(db, cipher, cmd, parts[1] if len(parts) > 1 else None)
            except VaultError as exc:
                print(exc)


def main():
    parser = argparse.ArgumentParser(description="Менеджер паролей 2.0", epilog=HELP,
                                     formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("command", nargs="?", choices=COMMANDS)
    parser.add_argument("argument", nargs="?", help="название записи или длина для new")
    args = parser.parse_args()
    if args.command == "list" and args.argument:
        parser.error("list не принимает аргументы")
    folder = Path(os.getenv("LOCALAPPDATA") or Path.home()) / "Lesson05Vault"
    try:
        run(folder, args.command, args.argument)
    except VaultError as exc:
        print(exc, file=sys.stderr)
        return 1
    except InvalidToken:
        print("Не удалось расшифровать ключ или запись. Проверьте резервную копию.", file=sys.stderr)
        return 1
    except (OSError, sqlite3.Error) as exc:
        print("Ошибка хранилища:", exc, file=sys.stderr)
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nВыход.")
        return 130
    return 0


if __name__ == "__main__":
    sys.exit(main())
