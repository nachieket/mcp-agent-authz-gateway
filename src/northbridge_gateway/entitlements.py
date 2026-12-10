"""Per-user book of business: which customers and accounts each user may act on.

Roles say *what kind* of action a user may take; entitlements say *on which records*.
Without this, any relationship manager could read or pay from any account (broken
object-level authorization). No grant means no access.
"""

from __future__ import annotations

import threading
from collections.abc import Iterable
from typing import Any

# tool -> (argument name, entitlement kind)
ENTITLED_ARGS: dict[str, tuple[str, str]] = {
    "customer_lookup": ("customer_id", "customers"),
    "account_statement": ("account_id", "accounts"),
    "payment_initiate": ("from_account", "accounts"),
}


class Entitlements:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._customers: dict[str, set[str]] = {}
        self._accounts: dict[str, set[str]] = {}

    def grant(self, oid: str, customers: Iterable[str] = (), accounts: Iterable[str] = ()) -> None:
        with self._lock:
            self._customers.setdefault(oid, set()).update(customers)
            self._accounts.setdefault(oid, set()).update(accounts)

    def allows(self, oid: str, tool: str, args: dict[str, Any]) -> bool:
        spec = ENTITLED_ARGS.get(tool)
        if spec is None:
            return True  # tool is not scoped to a customer or account (e.g. doc_search)
        arg, kind = spec
        held = self._customers if kind == "customers" else self._accounts
        with self._lock:
            return str(args.get(arg)) in held.get(oid, set())
