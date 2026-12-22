"""SQLite-хранилище. Названия уникальны без учёта регистра."""
import sqlite3
import json

from security import VaultError


def connect(folder):
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / "vault.sqlite3"
    if not path.exists() and (folder / ".key").exists():
        raise VaultError("Найден .key без базы. Восстановите исходный vault.sqlite3.")
    db = sqlite3.connect(path)
    try:
        db.executescript("""
            CREATE TABLE IF NOT EXISTS generator_settings (
                id INTEGER PRIMARY KEY CHECK(id=1),
                options TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS auth (
                id INTEGER PRIMARY KEY CHECK(id=1),
                salt BLOB NOT NULL,
                rounds INTEGER NOT NULL,
                verifier BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS entries (
                ref TEXT PRIMARY KEY NOT NULL,
                name TEXT NOT NULL,
                login TEXT NOT NULL,
                token BLOB NOT NULL
            );
        """)
        return db
    except Exception:
        db.close()
        raise


def first_run(db):
    return db.execute("SELECT 1 FROM auth").fetchone() is None


def add(db, name, login, token):
    try:
        with db:
            db.execute("INSERT INTO entries VALUES (?,?,?,?)",
                       (name.casefold(), name, login, token))
    except sqlite3.IntegrityError:
        raise VaultError("Название уже занято. Выберите другое.") from None


def entries(db):
    return db.execute("SELECT name, login FROM entries ORDER BY ref").fetchall()


def find(db, name):
    row = db.execute("SELECT login, token FROM entries WHERE ref=?", (name.casefold(),)).fetchone()
    if row is None:
        raise VaultError("Запись не найдена.")
    return row


def delete(db, name):
    with db:
        db.execute("DELETE FROM entries WHERE ref=?", (name.casefold(),))


def preferences(db):
    row = db.execute("SELECT options FROM generator_settings WHERE id=1").fetchone()
    return json.loads(row[0]) if row else None


def save_preferences(db, settings):
    with db:
        db.execute("INSERT OR REPLACE INTO generator_settings VALUES (1, ?)",
                   (json.dumps(settings),))
