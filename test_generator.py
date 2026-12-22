import io
import string
import tempfile
import unittest
from contextlib import closing, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from cryptography.fernet import Fernet

import database
from main import execute
from security import generate, VaultError


class GeneratorTests(unittest.TestCase):
    def test_digits(self):
        value = generate(128, upper=False, lower=False, special=False, exclude=True)
        self.assertEqual(len(value), 128)
        self.assertLessEqual(set(value), set("23456789"))

    def test_custom(self):
        value = generate(12, symbols="@!", exclude=True)
        groups = [string.ascii_uppercase, string.ascii_lowercase, string.digits, "@!"]
        for group in groups:
            self.assertTrue(set(value) & set(group))
        self.assertFalse(set(value) & set("0O1lI"))
        self.assertLessEqual(set(value), set("".join(groups)))

    def test_invalid(self):
        for options in (dict(upper=False, lower=False, digits=False, special=False),
                        dict(upper=False, lower=False, digits=False, symbols="!"),
                        dict(symbols="a!")):
            with self.assertRaises(VaultError):
                generate(**options)

    def test_menu(self):
        cipher = Fernet(Fernet.generate_key())
        answers = ["16", "нет", "нет", "да", "нет", "да", "да",
                   "1", "2", "3", "Работа", "tester"]
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            with closing(database.connect(folder)) as db, patch("builtins.input", side_effect=answers), \
                    patch("generator.subprocess.run") as clip, redirect_stdout(io.StringIO()):
                execute(db, cipher, "new")
                clip.assert_called_once()
                copied = clip.call_args.kwargs["input"]
                login, token = database.find(db, "работа")
                self.assertEqual(login, "tester")
                self.assertNotEqual(token, copied)
                self.assertEqual(cipher.decrypt(token), copied)
                self.assertEqual(len(copied), 16)
                self.assertTrue(copied.isdigit())
            with closing(database.connect(folder)) as db:
                prefs = database.preferences(db)
                self.assertEqual(prefs["length"], 16)
                self.assertFalse(prefs["upper"])
                self.assertNotIn(copied.decode(), str(prefs))

    def test_exit_without_saving(self):
        with tempfile.TemporaryDirectory() as tmp, closing(database.connect(Path(tmp))) as db, \
                patch("builtins.input", side_effect=[""] * 7 + ["нет", "4"]), \
                redirect_stdout(io.StringIO()):
            execute(db, Fernet(Fernet.generate_key()), "new")
            self.assertIsNone(database.preferences(db))
            self.assertEqual(database.entries(db), [])
