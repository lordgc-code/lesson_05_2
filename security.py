"""Защита ключа и генерация паролей."""
import base64
import hashlib
import hmac
import secrets
import string

from cryptography.fernet import Fernet


class VaultError(Exception):
    pass


def derive(master, salt, rounds):
    raw = hashlib.pbkdf2_hmac("sha256", master.encode(), salt, rounds, dklen=32)
    verifier = hashlib.sha256(b"lesson05-login:" + raw).digest()
    return verifier, Fernet(base64.urlsafe_b64encode(raw))


def unlock(folder, db, master):
    path = folder / ".key"
    config = db.execute("SELECT salt, rounds, verifier FROM auth WHERE id=1").fetchone()
    if config is None:
        if path.exists() or db.execute("SELECT 1 FROM entries LIMIT 1").fetchone():
            raise VaultError("Неполное хранилище. Восстановите базу и .key из одной копии.")
        salt, rounds = secrets.token_bytes(16), 600_000
        verifier, wrapper = derive(master, salt, rounds)
        key = Fernet.generate_key()
        with db:
            db.execute("INSERT INTO auth VALUES (1, ?, ?, ?)", (salt, rounds, verifier))
            with path.open("xb") as file:
                file.write(wrapper.encrypt(key))
        return Fernet(key)

    salt, rounds, expected = config
    verifier, wrapper = derive(master, salt, rounds)
    if not hmac.compare_digest(verifier, expected):
        raise VaultError("Неверный мастер-пароль.")
    if not path.is_file():
        raise VaultError("Файл .key отсутствует. Восстановите исходный ключ из резервной копии.")
    return Fernet(wrapper.decrypt(path.read_bytes()))


DEFAULT_SYMBOLS = "!@#$%&*+-_?"


def generate(length=20, *, upper=True, lower=True, digits=True, special=True,
             symbols=DEFAULT_SYMBOLS, exclude=False):
    if not 12 <= length <= 128:
        raise VaultError("Длина пароля должна быть от 12 до 128 символов.")
    if special and (not symbols or any(c not in string.punctuation for c in symbols)):
        raise VaultError("Укажите только знаки ASCII, например !@#$%.")
    groups = []
    for enabled, chars in ((upper, string.ascii_uppercase), (lower, string.ascii_lowercase),
                           (digits, string.digits), (special, symbols)):
        if enabled:
            groups.append("".join(c for c in dict.fromkeys(chars) if not exclude or c not in "0O1lI"))
    alphabet = "".join(groups)
    if len(alphabet) < 2:
        raise VaultError("Выберите хотя бы два разных допустимых символа.")
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if all(any(c in group for c in password) for group in groups):
            return password
