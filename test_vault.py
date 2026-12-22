import io
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import InvalidToken

import database
from main import run
from security import VaultError, generate


class VaultTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.key = self.folder / ".key"
        self.master = "тестовый мастер"
        self.password = "учебный пароль 42"

    def cli(self, secrets, inputs, *args):
        output = io.StringIO()
        with patch("getpass.getpass", side_effect=secrets), patch(
                "builtins.input", side_effect=inputs), redirect_stdout(output):
            run(self.folder, *args)
        return output.getvalue()

    def create(self):
        self.cli([self.master, self.master, self.password], ["user"], "add", "Моя Почта")

    def test_roundtrip(self):
        self.create()
        raw = (self.folder / "vault.sqlite3").read_bytes()
        self.assertNotIn(self.master.encode(), raw)
        self.assertNotIn(self.password.encode(), raw)
        listing = self.cli([self.master], [], "list")
        self.assertIn("Моя Почта  |  user", listing)
        self.assertNotIn(self.password, listing)
        self.assertIn(self.password, self.cli([self.master], [], "get", "моя почта"))

    def test_wrong_password(self):
        self.create()
        with self.assertRaises(VaultError):
            self.cli(["wrong"], [], "get", "Моя Почта")

    def test_confirmation(self):
        with self.assertRaises(VaultError):
            self.cli(["one", "two"], [], "list")
        self.assertFalse(self.key.exists())

    def test_key_loss(self):
        self.create()
        self.key.unlink()
        with self.assertRaises(VaultError):
            self.cli([self.master], [], "list")
        self.assertFalse(self.key.exists())

    def test_bad_key(self):
        self.create()
        self.key.write_bytes(b"invalid")
        with self.assertRaises(InvalidToken):
            self.cli([self.master], [], "list")

    def test_session(self):
        self.create()
        text = self.cli([self.master], ["delete Моя Почта", "нет", "get Моя Почта",
                                       "delete Моя Почта", "да", "list", "new 30", "exit"])
        self.assertIn(self.password, text)
        self.assertIn("Нет записей.", text)
        self.assertEqual(len(text.strip().split()[-1]), 30)

    def test_duplicate(self):
        self.create()
        with self.assertRaises(VaultError):
            self.cli([self.master, "other"], ["test"], "add", "моя почта")
        with closing(database.connect(self.folder)) as db:
            self.assertEqual(database.entries(db), [("Моя Почта", "user")])

    def test_generator(self):
        self.assertEqual(len(generate()), 20)
        for n in (11, 129):
            with self.assertRaises(VaultError):
                generate(n)
