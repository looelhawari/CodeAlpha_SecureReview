"""Patched config: secrets come from the environment."""
import os

API_KEY = os.getenv("API_KEY", "")
DB_PATH = os.getenv("DB_PATH", "instance/users.db")
