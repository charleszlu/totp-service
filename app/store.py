"""Seed storage: a single JSON file on the data volume.

File layout:
{
  "accounts": {
    "<name>": {"seed": "<base32>", "digits": 6, "period": 30, "algorithm": "SHA1"}
  }
}

Writes are atomic (temp file + rename) and the file is kept at mode 0600.
Seeds are never logged anywhere.
"""

import json
import os
import threading

from .totp import ALGORITHMS, normalize_seed

DEFAULTS = {"digits": 6, "period": 30, "algorithm": "SHA1"}


class Store:
    def __init__(self, path: str):
        self.path = path
        self.lock = threading.Lock()
        self.data = {"accounts": {}}
        self._load()

    def _load(self) -> None:
        if os.path.exists(self.path):
            with open(self.path, "r", encoding="utf-8") as fh:
                loaded = json.load(fh)
            if isinstance(loaded, dict) and isinstance(loaded.get("accounts"), dict):
                self.data = loaded

    def _save(self) -> None:
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(self.data, fh, indent=2)
        os.chmod(tmp, 0o600)
        os.replace(tmp, self.path)

    def names(self) -> list[str]:
        with self.lock:
            return sorted(self.data["accounts"].keys())

    def get(self, name: str) -> dict | None:
        with self.lock:
            account = self.data["accounts"].get(name)
            return dict(account) if account else None

    def put(self, name: str, seed: str | None = None, digits: int = 6,
            period: int = 30, algorithm: str = "SHA1") -> dict:
        algorithm = algorithm.upper()
        if algorithm not in ALGORITHMS:
            raise ValueError(f"algorithm must be one of {sorted(ALGORITHMS)}")
        if not (4 <= int(digits) <= 10):
            raise ValueError("digits must be between 4 and 10")
        if not (5 <= int(period) <= 300):
            raise ValueError("period must be between 5 and 300 seconds")
        # A seed may be omitted (or blank) to create a placeholder entry;
        # the seed is then set later with another put for the same name.
        if seed is None or not str(seed).strip():
            seed_value = None
        else:
            seed_value = normalize_seed(seed)
        account = {
            "seed": seed_value,
            "digits": int(digits),
            "period": int(period),
            "algorithm": algorithm,
        }
        with self.lock:
            self.data["accounts"][name] = account
            self._save()
        public = {k: v for k, v in account.items() if k != "seed"}
        public["seed_set"] = seed_value is not None
        return public

    def delete(self, name: str) -> bool:
        with self.lock:
            if name not in self.data["accounts"]:
                return False
            del self.data["accounts"][name]
            self._save()
            return True
