from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from fnmatch import fnmatchcase


CLASSIFICATION_ORDER = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "restricted": 3,
}


@dataclass(frozen=True)
class Principal:
    tenant_id: str
    user_id: str
    roles: tuple[str, ...]
    attributes: dict[str, str] | None = None


@dataclass(frozen=True)
class Resource:
    tenant_id: str
    kind: str
    resource_id: str
    classification: str = "internal"
    tags: dict[str, str] | None = None


@dataclass(frozen=True)
class RoleGrant:
    role: str
    actions: tuple[str, ...]
    resource_kinds: tuple[str, ...]
    max_classification: str


@dataclass(frozen=True)
class BreakGlassGrant:
    ticket_id: str
    reason: str
    expires_at: datetime
    actions: tuple[str, ...]


@dataclass(frozen=True)
class Decision:
    allowed: bool
    effect: str
    reasons: tuple[str, ...]
    audit: tuple[dict[str, str], ...]


class PolicyEngine:
    def __init__(self, grants: list[RoleGrant]):
        self.grants = tuple(grants)

    @classmethod
    def default(cls) -> "PolicyEngine":
        return cls(
            [
                RoleGrant("tenant_reader", ("*:read",), ("invoice", "ticket"), "internal"),
                RoleGrant(
                    "tenant_admin",
                    ("invoice:*", "ticket:*"),
                    ("invoice", "ticket"),
                    "confidential",
                ),
                RoleGrant(
                    "support_engineer",
                    ("ticket:read", "invoice:read"),
                    ("invoice", "ticket"),
                    "confidential",
                ),
                RoleGrant("platform_admin", ("*:*",), ("*",), "restricted"),
            ]
        )

    def decide(
        self,
        principal: Principal,
        resource: Resource,
        action: str,
        now: datetime,
        break_glass: BreakGlassGrant | None = None,
    ) -> Decision:
        self._validate(resource)
        audit: list[dict[str, str]] = []

        if principal.tenant_id != resource.tenant_id:
            if self._valid_break_glass(break_glass, action, now):
                audit.append(
                    {
                        "type": "break_glass",
                        "ticket": break_glass.ticket_id,
                        "principal": principal.user_id,
                        "resource": resource.resource_id,
                    }
                )
                return Decision(
                    allowed=True,
                    effect="allow",
                    reasons=("break-glass-grant-valid",),
                    audit=tuple(audit),
                )
            return Decision(
                allowed=False,
                effect="deny",
                reasons=("cross-tenant-boundary",),
                audit=tuple(audit),
            )

        matching_grants = [
            grant
            for grant in self.grants
            if grant.role in principal.roles
            and self._matches_any(action, grant.actions)
            and self._matches_any(resource.kind, grant.resource_kinds)
        ]
        if not matching_grants:
            return Decision(False, "deny", ("no-matching-role-grant",), tuple(audit))

        allowed_by_classification = [
            grant
            for grant in matching_grants
            if CLASSIFICATION_ORDER[resource.classification]
            <= CLASSIFICATION_ORDER[grant.max_classification]
        ]
        if not allowed_by_classification:
            return Decision(False, "deny", ("classification-limit-exceeded",), tuple(audit))

        strongest = max(
            allowed_by_classification,
            key=lambda grant: CLASSIFICATION_ORDER[grant.max_classification],
        )
        audit.append(
            {
                "type": "role_grant",
                "role": strongest.role,
                "principal": principal.user_id,
                "resource": resource.resource_id,
            }
        )
        return Decision(True, "allow", (f"matched-role:{strongest.role}",), tuple(audit))

    @staticmethod
    def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
        return any(fnmatchcase(value, pattern) for pattern in patterns)

    @staticmethod
    def _valid_break_glass(
        grant: BreakGlassGrant | None,
        action: str,
        now: datetime,
    ) -> bool:
        if grant is None:
            return False
        if not grant.ticket_id or not grant.reason:
            return False
        if grant.expires_at <= now:
            return False
        return PolicyEngine._matches_any(action, grant.actions)

    @staticmethod
    def _validate(resource: Resource) -> None:
        if resource.classification not in CLASSIFICATION_ORDER:
            raise ValueError(f"unknown classification {resource.classification}")
