"""In-memory vault for tests: same interface as the real backends."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "skills", "secret-guard", "scripts"))

import secret_guard as sg  # noqa: E402


class FakeVault(sg.Vault):
    name = "keychain"        # pretend to be the Keychain so pointers read the same
    label = "Keychain"

    def __init__(self):
        self.store = {}
        self.writes = 0

    def available(self):
        return True, ""

    def set(self, service, account, value, kind):
        self.writes += 1
        self.store[(service, account)] = value

    def get(self, service, account):
        return self.store.get((service, account))

    def delete(self, service, account):
        return self.store.pop((service, account), None) is not None


class LyingVault(FakeVault):
    """Accepts writes but stores nothing (like `security -i` failing with exit 0)."""

    def set(self, service, account, value, kind):
        self.writes += 1


class TruncatingVault(FakeVault):
    """Stores only the first 10 characters (like `security -i` cutting a long line)."""

    def set(self, service, account, value, kind):
        self.writes += 1
        self.store[(service, account)] = value[:10]
