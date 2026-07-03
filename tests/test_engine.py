import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from tenant_abac_policy import BreakGlassGrant, PolicyEngine, Principal, Resource


NOW = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


class PolicyEngineTests(unittest.TestCase):
    def test_cross_tenant_access_is_denied_before_role_grants(self):
        engine = PolicyEngine.default()

        decision = engine.decide(
            Principal("tenant-a", "support-1", ("support_engineer",)),
            Resource("tenant-b", "invoice", "inv-1", "internal"),
            "invoice:read",
            NOW,
        )

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, ("cross-tenant-boundary",))

    def test_tenant_admin_can_write_confidential_tenant_resource(self):
        engine = PolicyEngine.default()

        decision = engine.decide(
            Principal("tenant-a", "admin-1", ("tenant_admin",)),
            Resource("tenant-a", "invoice", "inv-1", "confidential"),
            "invoice:write",
            NOW,
        )

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.audit[0]["role"], "tenant_admin")

    def test_classification_limit_denies_restricted_resource(self):
        engine = PolicyEngine.default()

        decision = engine.decide(
            Principal("tenant-a", "admin-1", ("tenant_admin",)),
            Resource("tenant-a", "invoice", "inv-1", "restricted"),
            "invoice:read",
            NOW,
        )

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, ("classification-limit-exceeded",))

    def test_break_glass_allows_cross_tenant_with_audit_until_expiry(self):
        engine = PolicyEngine.default()
        grant = BreakGlassGrant(
            ticket_id="INC-100",
            reason="production incident",
            expires_at=NOW + timedelta(minutes=15),
            actions=("invoice:read",),
        )

        decision = engine.decide(
            Principal("tenant-a", "sre-1", ("support_engineer",)),
            Resource("tenant-b", "invoice", "inv-1", "restricted"),
            "invoice:read",
            NOW,
            break_glass=grant,
        )

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.audit[0]["type"], "break_glass")
        self.assertEqual(decision.audit[0]["ticket"], "INC-100")

    def test_expired_break_glass_is_denied(self):
        engine = PolicyEngine.default()
        grant = BreakGlassGrant(
            ticket_id="INC-100",
            reason="production incident",
            expires_at=NOW - timedelta(seconds=1),
            actions=("invoice:read",),
        )

        decision = engine.decide(
            Principal("tenant-a", "sre-1", ("support_engineer",)),
            Resource("tenant-b", "invoice", "inv-1", "internal"),
            "invoice:read",
            NOW,
            break_glass=grant,
        )

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.reasons, ("cross-tenant-boundary",))


if __name__ == "__main__":
    unittest.main()
