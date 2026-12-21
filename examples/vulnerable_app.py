"""A small, deliberately insecure example app for trying SecureCode. Every flaw here is fake and on purpose;
nothing in it works against a real service. Run: python -m securecode scan examples"""
import hashlib
import os
import pickle
import random
import sqlite3
import subprocess

import yaml

DB_PASSWORD = "Sup3rS3cretPassw0rd"
DEBUG = True


def find_user(name):
    db = sqlite3.connect("app.db")
    return db.execute(f"SELECT * FROM users WHERE name = '{name}'").fetchall()


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def load_session(blob):
    return pickle.loads(blob)


def load_config(text):
    return yaml.load(text)


def ping(host):
    return subprocess.run(f"ping -c 1 {host}", shell=True)


def calculate(expression):
    return eval(expression)


def make_reset_token():
    return str(random.randint(100000, 999999))


def safe_examples(name, host):
    db = sqlite3.connect("app.db")
    db.execute("SELECT * FROM users WHERE name = ?", (name,))
    subprocess.run(["ping", "-c", "1", host], check=True)
    return hashlib.sha256(name.encode()).hexdigest(), os.environ.get("DB_PASSWORD")
