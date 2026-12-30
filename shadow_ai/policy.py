"""Parse a trusted organization policy and resolve exact service hosts."""

import re
import tomllib
from dataclasses import dataclass
from typing import BinaryIO, Self

MAX_POLICY_BYTES = 256 * 1024
_HOST_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:@-]{0,127}")


class InputError(ValueError):
    """An input problem that can be described without quoting the input."""


def identifier(value: object, field: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise InputError(f"invalid or missing {field}")
    return value


def hostname(value: object) -> str:
    if not isinstance(value, str) or not value.isascii():
        raise InputError("expected an ASCII hostname")
    name = value.removesuffix(".").lower()
    parts = name.split(".")
    if (
        len(name) > 253
        or len(parts) < 2
        or parts[-1].isdigit()
        or not all(_HOST_LABEL.fullmatch(part) for part in parts)
    ):
        raise InputError("expected a DNS hostname without port, path or wildcard")
    return name


def _items(table: dict, key: str) -> list:
    values = table.get(key)
    if not isinstance(values, list) or not values:
        raise InputError(f"expected a nonempty array for {key}")
    return values


def _scope(table: dict, key: str) -> frozenset[str]:
    if key not in table:
        return frozenset()
    return frozenset(identifier(x, key) for x in _items(table, key))


@dataclass(frozen=True)
class Tool:
    name: str
    approved: bool
    teams: frozenset[str]
    workspaces: frozenset[str]

    def authorize(self, team: str | None, workspace: str | None) -> tuple[str, str]:
        if not self.approved:
            return "unapproved", "tool_denied"
        # A known mismatch settles the decision even when another fact is absent.
        if self.teams and team is not None and team not in self.teams:
            return "unapproved", "team_denied"
        if self.workspaces and workspace is not None and workspace not in self.workspaces:
            return "unapproved", "workspace_denied"
        if self.teams and team is None:
            return "unverified", "missing_team"
        if self.workspaces and workspace is None:
            return "unverified", "missing_workspace"
        return "approved", "policy_match"


class Policy:
    """One organization's catalog and approvals, loaded from a TOML string."""

    @classmethod
    def load(cls, source: BinaryIO) -> Self:
        """Read a bounded UTF-8 policy from a binary file."""
        raw = source.read(MAX_POLICY_BYTES + 1)
        if len(raw) > MAX_POLICY_BYTES:
            raise InputError("policy exceeds 256 KiB")
        try:
            return cls(raw.decode("utf-8"))
        except UnicodeDecodeError:
            raise InputError("policy must use UTF-8") from None

    def __init__(self, toml: str):
        if not isinstance(toml, str):
            raise InputError("policy must be a TOML string")
        try:
            size = len(toml.encode("utf-8"))
        except UnicodeEncodeError:
            raise InputError("policy must use UTF-8") from None
        if size > MAX_POLICY_BYTES:
            raise InputError("policy exceeds 256 KiB")
        try:
            config = tomllib.loads(toml)
        except (ValueError, RecursionError):
            raise InputError("invalid policy TOML") from None
        version = config.get("version")
        if set(config) != {"version", "tools"} or type(version) is not int or version != 1:
            raise InputError("policy requires version = 1 and a tools table")
        if not isinstance(config["tools"], dict) or not config["tools"]:
            raise InputError("policy needs at least one tool")
        self._hosts: dict[str, Tool] = {}
        for name, table in config["tools"].items():
            if not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", name):
                raise InputError("invalid tool name")
            if not isinstance(table, dict) or table.keys() - {
                "hosts",
                "approved",
                "teams",
                "workspaces",
            }:
                raise InputError(f"invalid settings for {name}")
            approved = table.get("approved")
            if not isinstance(approved, bool):
                raise InputError(f"{name} requires a boolean approved setting")
            if not approved and ("teams" in table or "workspaces" in table):
                raise InputError(f"{name} cannot scope a denied tool")
            tool = Tool(name, approved, _scope(table, "teams"), _scope(table, "workspaces"))
            for host in _items(table, "hosts"):
                key = hostname(host)
                if key in self._hosts:
                    raise InputError("a host occurs more than once in the policy")
                self._hosts[key] = tool

    def resolve(self, host: str) -> tuple[str, Tool | None]:
        name = hostname(host)
        return name, self._hosts.get(name)
