"""Bounded deterministic SAML assertion replay cache."""
from __future__ import annotations

import collections
import math
import threading
import time
from typing import Any, Optional

from .errors import ERROR_CODES, SamlCageError


def _now_seconds(value: Optional[float]) -> float:
    if value is None:
        return time.time()
    if type(value) not in (int, float) or not math.isfinite(float(value)):
        raise SamlCageError(
            ERROR_CODES["REPLAY_GUARD_INVALID"],
            {"field": "now"},
            "",
            "replay guard time must be a finite number",
        )
    return float(value)


class ReplayGuard:
    """Bounded TTL replay cache for SAML assertion identifiers.

    Entries expire deterministically by their insertion time. When capacity is
    reached the oldest live entry is evicted before a new identifier is stored.
    All operations are protected by a reentrant lock, and identifiers longer
    than 1024 characters are rejected rather than stored.
    """

    def __init__(self, ttl_seconds: int = 300, max_entries: int = 10000) -> None:
        if type(ttl_seconds) is not int or ttl_seconds < 1 or ttl_seconds > 86400:
            raise SamlCageError(
                ERROR_CODES["REPLAY_GUARD_INVALID"],
                {"field": "ttl_seconds", "limit": 86400},
                "",
                "replay cache TTL must be an integer from 1 through 86400 seconds",
            )
        if type(max_entries) is not int or max_entries < 1 or max_entries > 1000000:
            raise SamlCageError(
                ERROR_CODES["REPLAY_GUARD_INVALID"],
                {"field": "max_entries", "limit": 1000000},
                "",
                "replay cache capacity must be an integer from 1 through 1000000",
            )
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._entries = collections.OrderedDict()
        self._lock = threading.RLock()

    @staticmethod
    def _validate_identifier(assertion_id: Any) -> str:
        if not isinstance(assertion_id, str) or not assertion_id or len(assertion_id) > 1024:
            raise SamlCageError(
                ERROR_CODES["REPLAY_GUARD_INVALID"],
                {"field": "assertion_id"},
                "",
                "assertion identifier must be a bounded non-empty string",
            )
        return assertion_id

    def _purge_expired(self, now: float) -> None:
        expired = []
        for key, expiry in self._entries.items():
            if expiry <= now:
                expired.append(key)
            else:
                break
        for key in expired:
            self._entries.pop(key, None)

    def check_and_register(self, assertion_id: Any, now: Optional[float] = None) -> bool:
        """Atomically register an identifier and return True when it replays."""
        identifier = self._validate_identifier(assertion_id)
        moment = _now_seconds(now)
        with self._lock:
            self._purge_expired(moment)
            if identifier in self._entries:
                return True
            while len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
            self._entries[identifier] = moment + self.ttl_seconds
            return False

    def is_replay(self, assertion_id: Any, now: Optional[float] = None) -> bool:
        """Return True when an identifier is live in the cache without adding it."""
        identifier = self._validate_identifier(assertion_id)
        moment = _now_seconds(now)
        with self._lock:
            self._purge_expired(moment)
            return identifier in self._entries

    def register(self, assertion_id: Any, now: Optional[float] = None) -> None:
        """Register an identifier, replacing its expiry when already present."""
        identifier = self._validate_identifier(assertion_id)
        moment = _now_seconds(now)
        with self._lock:
            self._purge_expired(moment)
            if identifier in self._entries:
                self._entries.pop(identifier, None)
            while len(self._entries) >= self.max_entries:
                self._entries.popitem(last=False)
            self._entries[identifier] = moment + self.ttl_seconds

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            self._purge_expired(time.time())
            return len(self._entries)

    def snapshot_size(self, now: Optional[float] = None) -> int:
        moment = _now_seconds(now)
        with self._lock:
            self._purge_expired(moment)
            return len(self._entries)


__all__ = ("ReplayGuard",)
