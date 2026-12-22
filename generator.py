"""Настройки и интерактивное меню генератора."""
import os
import subprocess
from pathlib import Path

import database
from security import DEFAULT_SYMBOLS, VaultError, generate


def yes(prompt, default):
    while True:
        reply = input(f"{prompt} [{'да' if default else 'нет'}]: ").strip().casefold()
        if not reply:
            return default
        if reply in ("да", "д", "yes", "y", "1"):
            return True
        if reply in ("нет", "н", "no", "n", "0"):
            return False
        print("Ответьте да или нет.")


def configure(previous):
    while True:
        value = input(f"Длина 12–128 [{previous['length']}]: ").strip()
        if not value:
            length = previous["length"]
            break
        if value.isascii() and value.isdecimal() and len(value) <= 3 and 12 <= int(value) <= 128:
            length = int(value)
            break
        print("Введите число от 12 до 128.")
    settings = {"length": length}
    for key, label in (("upper", "Заглавные A–Z"), ("lower", "Строчные a–z"),
                       ("digits", "Цифры 0–9"), ("special", "Спецсимволы")):
        settings[key] = yes(label + "?", previous[key])
    symbols = previous["symbols"]
    if settings["special"]:
        symbols = input(f"Разрешённые знаки [{symbols}]: ").strip() or symbols
    settings["symbols"] = "".join(dict.fromkeys(symbols))
    settings["exclude"] = yes("Исключить похожие 0 O 1 l I?", previous["exclude"])
    return settings


def copy_password(password):
    clip = Path(os.environ["SystemRoot"]) / "System32" / "clip.exe"
    try:
        subprocess.run([str(clip)], input=password.encode("ascii"), check=True, timeout=5)
    except (OSError, subprocess.SubprocessError) as exc:
        raise VaultError("Не удалось скопировать пароль.") from exc


def menu(db, cipher):
    defaults = dict(length=20, upper=True, lower=True, digits=True, special=True,
                    symbols=DEFAULT_SYMBOLS, exclude=True)
    previous = database.preferences(db) or defaults
    print("\nГенератор паролей 2.0 · Enter оставляет значение в скобках")
    while True:
        options = configure(previous)
        try:
            password = generate(**options)
        except VaultError as exc:
            print(exc)
            if not yes("Повторить настройку?", True):
                return
            continue
        if yes("Запомнить настройки генератора?", True):
            database.save_preferences(db, options)
        previous = options
        print("Новый пароль:", password)
        while True:
            print("\n1  Другой пароль    2  Скопировать    3  Сохранить в базу")
            print("4  Выйти из генератора    5  Изменить настройки")
            action = input("Выбор [4]: ").strip()
            if action in ("", "4"):
                return
            if action == "5":
                break
            try:
                if action == "1":
                    password = generate(**options)
                    print("Новый пароль:", password)
                elif action == "2":
                    copy_password(password)
                    print("Скопировано. Пароль может остаться в истории буфера обмена.")
                elif action == "3":
                    name = input("Название: ").strip()
                    login = input("Логин: ").strip()
                    if not name or not login:
                        raise VaultError("Введите название и логин.")
                    database.add(db, name, login, cipher.encrypt(password.encode()))
                    print("Запись добавлена.")
                    return
                else:
                    print("Выберите пункт от 1 до 5.")
            except VaultError as exc:
                print(exc)
