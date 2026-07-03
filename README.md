# AWS Tenant ABAC Policy Engine

Attribute-based authorization engine for multi-tenant AWS backends.

This project is shaped like the core of a Lambda Authorizer, API Gateway middleware, or service-side policy decision point. It focuses on tenant isolation, data classification, role grants, wildcard actions, explicit audit reasons, and expiring break-glass access.

## Staff-level focus

- Deny-by-default policy decisions.
- Cross-tenant isolation before role grants are evaluated.
- Classification-aware role grants for sensitive backend data.
- Break-glass access with ticket, reason, expiry, and audit trail.
- Deterministic tests for the security boundary.

## Run

```bash
PYTHONPATH=src python -m unittest discover -s tests
```

## Example

```python
from datetime import datetime, timezone
from tenant_abac_policy import PolicyEngine, Principal, Resource

engine = PolicyEngine.default()
decision = engine.decide(
    Principal("tenant-a", "user-1", roles=("tenant_admin",)),
    Resource("tenant-a", "invoice", "inv-1", classification="confidential"),
    "invoice:write",
    datetime.now(timezone.utc),
)

print(decision.allowed)
```

## Author

Dambert Munoz

Email: [dmsantillana2705@gmail.com](mailto:dmsantillana2705@gmail.com)

## License

MIT
