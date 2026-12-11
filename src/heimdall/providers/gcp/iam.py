"""Helpers for IAM policies, members and service account classification."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass

from heimdall.providers.gcp.api import Json

PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})
CONSUMER_DOMAINS = frozenset({"gmail.com", "googlemail.com"})

_GOOGLE_MANAGED_LOCAL = re.compile(r"^service-\d+$")


@dataclass(frozen=True, slots=True)
class Member:
    """A parsed IAM principal such as ``user:alice@example.com``."""

    raw: str
    kind: str
    value: str

    @property
    def domain(self) -> str | None:
        if self.kind == "domain":
            return self.value.lower()
        if "@" in self.value:
            return self.value.rsplit("@", 1)[1].lower()
        return None


def parse_member(raw: str) -> Member:
    kind, sep, value = raw.partition(":")
    if not sep:
        return Member(raw=raw, kind=raw, value="")
    # Strip IAM condition/uid suffixes, e.g. "deleted:user:x@y?uid=123".
    return Member(raw=raw, kind=kind, value=value.split("?", 1)[0])


def bindings(policy: Json) -> Iterator[tuple[str, list[str]]]:
    """Yield ``(role, members)`` for each binding in an IAM policy."""
    for binding in policy.get("bindings", []) or []:
        yield str(binding.get("role", "")), [str(m) for m in binding.get("members", []) or []]


def roles_by_member(policy: Json) -> dict[str, set[str]]:
    result: dict[str, set[str]] = defaultdict(set)
    for role, members in bindings(policy):
        for member in members:
            result[member].add(role)
    return dict(result)


def is_google_managed_sa(email: str) -> bool:
    local, _, domain = email.lower().partition("@")
    if domain != "gserviceaccount.com" and not domain.endswith(".gserviceaccount.com"):
        return False
    return bool(
        _GOOGLE_MANAGED_LOCAL.match(local)
        or domain == "cloudservices.gserviceaccount.com"
        or domain.startswith("gcp-sa-")
    )


def is_user_managed_sa(email: str) -> bool:
    return email.lower().endswith(".gserviceaccount.com") and not is_google_managed_sa(email)
