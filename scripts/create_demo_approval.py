"""Create a short-lived local demo approval token.

This is deliberately a developer utility, NOT a production approval workflow.
Run from the repository root after installing the project:
python scripts/create_demo_approval.py --tenant tenant-a --incident inc-001 \
  --action isolate_host --target host-123 --approver analyst-1
"""
import argparse

from secops.config import get_settings
from secops.policy.approvals import issue_approval_token
from secops.policy.schemas import PolicyRequest


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--incident", required=True)
    parser.add_argument("--action", choices=["isolate_host", "revoke_token", "block_cidr"], required=True)
    parser.add_argument("--target", required=True)
    parser.add_argument("--criticality", choices=["normal", "high", "crown_jewel", "low"], default="normal")
    parser.add_argument("--approver", action="append", required=True)
    parser.add_argument("--ttl", type=int, default=900)
    args = parser.parse_args()

    request = PolicyRequest(
        tenant_id=args.tenant,
        incident_id=args.incident,
        action_type=args.action,
        target_entity=args.target,
        asset_criticality=args.criticality,
    )
    token = issue_approval_token(
        request,
        secret=get_settings().approval_hmac_secret,
        approvers=args.approver,
        ttl_seconds=args.ttl,
    )
    print(token)


if __name__ == "__main__":
    main()
