"""
SECUREGATE - Zero Trust Policy Engine ("Never Trust, Always Verify").

Evaluates every access request across:
  1. User identity & account status
  2. Authentication & MFA status
  3. Device trust status & trust level (Simulated Posture Check)
  4. User role & explicit resource permissions

Returns one of three explicit Zero Trust decisions:
  - ACCESS GRANTED
  - ACCESS DENIED
  - ADDITIONAL VERIFICATION REQUIRED
"""

from flask import session
from database.db import query_one

ROLE_HIERARCHY = {
    "employee": 1,
    "analyst": 2,
    "admin": 3,
}

DECISION_GRANTED = "ACCESS GRANTED"
DECISION_DENIED = "ACCESS DENIED"
DECISION_STEP_UP = "ADDITIONAL VERIFICATION REQUIRED"


def evaluate_zero_trust_access(user, device, resource):
    """
    Evaluate access for (user, device, resource) and return:
      {
        "decision": "ACCESS GRANTED" | "ACCESS DENIED" | "ADDITIONAL VERIFICATION REQUIRED",
        "granted": bool,
        "checks": [ { "pillar": str, "status": "PASS"|"WARN"|"FAIL", "passed": bool, "detail": str }, ... ],
        "reason": str
      }
    """
    checks = []
    hard_denies = []
    step_up_reasons = []

    # 1. User Identity & Active Account Verification
    if user and user["is_active"] == 1:
        checks.append(
            {
                "pillar": "1. User Identity & Account Status",
                "status": "PASS",
                "passed": True,
                "detail": f"Active verified identity '{user['username']}' (Role: {user['role'].upper()}).",
            }
        )
    else:
        msg = "User identity missing or account is deactivated."
        checks.append(
            {
                "pillar": "1. User Identity & Account Status",
                "status": "FAIL",
                "passed": False,
                "detail": msg,
            }
        )
        hard_denies.append(msg)

    # 2. Authentication & MFA Status
    if session.get("mfa_verified") is True:
        checks.append(
            {
                "pillar": "2. Session & MFA Verification",
                "status": "PASS",
                "passed": True,
                "detail": "Session authenticated with verified 6-digit OTP challenge.",
            }
        )
    else:
        msg = "Multi-Factor Authentication (OTP) has not been completed for this session."
        checks.append(
            {
                "pillar": "2. Session & MFA Verification",
                "status": "WARN",
                "passed": False,
                "detail": msg,
            }
        )
        step_up_reasons.append(msg)

    # 3. Role & Explicit Resource Permission Policy
    perm_passed = False
    perm_detail = ""
    if user:
        explicit = query_one(
            """
            SELECT can_access FROM user_permissions
            WHERE user_id = ? AND resource_id = ?
            """,
            (user["id"], resource["id"]),
        )
        user_rank = ROLE_HIERARCHY.get(user["role"], 0)
        required_rank = ROLE_HIERARCHY.get(resource["min_role"], 99)

        if explicit is not None:
            if explicit["can_access"] == 1:
                perm_passed = True
                perm_detail = f"Explicit policy ALLOW rule active for '{user['username']}'."
            else:
                perm_passed = False
                perm_detail = f"Explicit policy DENY rule restricts '{user['username']}' from '{resource['name']}'."
        else:
            if user_rank >= required_rank:
                perm_passed = True
                perm_detail = f"Role '{user['role'].upper()}' satisfies minimum policy requirement '{resource['min_role'].upper()}'."
            else:
                perm_passed = False
                perm_detail = f"Insufficient role '{user['role'].upper()}'; resource requires '{resource['min_role'].upper()}'."
    else:
        perm_detail = "No authenticated identity available for permission evaluation."

    checks.append(
        {
            "pillar": "3. Role & Resource Access Policy",
            "status": "PASS" if perm_passed else "FAIL",
            "passed": perm_passed,
            "detail": perm_detail,
        }
    )
    if not perm_passed:
        hard_denies.append(perm_detail)

    # 4. Device Trust Status & Level (Simulated Posture Check)
    if resource["require_trusted_device"] == 1:
        if device and device["trust_status"] == "trusted":
            checks.append(
                {
                    "pillar": "4. Device Trust Posture (Simulated)",
                    "status": "PASS",
                    "passed": True,
                    "detail": (
                        f"Endpoint '{device['device_name']}' is TRUSTED "
                        f"(Trust Level: {device['trust_level'].upper()})."
                    ),
                }
            )
        elif device and device["trust_status"] == "revoked":
            msg = f"Endpoint '{device['device_name']}' has been REVOKED by administrator policy."
            checks.append(
                {
                    "pillar": "4. Device Trust Posture (Simulated)",
                    "status": "FAIL",
                    "passed": False,
                    "detail": msg,
                }
            )
            hard_denies.append(msg)
        else:
            status_str = device["trust_status"].upper() if device else "UNKNOWN"
            msg = (
                f"Device is flagged as '{status_str}'. Administrator device approval or "
                "additional verification is required before accessing protected resources."
            )
            checks.append(
                {
                    "pillar": "4. Device Trust Posture (Simulated)",
                    "status": "WARN",
                    "passed": False,
                    "detail": msg,
                }
            )
            step_up_reasons.append(msg)
    else:
        checks.append(
            {
                "pillar": "4. Device Trust Posture (Simulated)",
                "status": "PASS",
                "passed": True,
                "detail": "Resource policy allows access without pre-verified device trust.",
            }
        )

    # Final Three-Way Policy Decision
    if hard_denies:
        return {
            "decision": DECISION_DENIED,
            "granted": False,
            "checks": checks,
            "reason": " | ".join(hard_denies),
        }
    if step_up_reasons:
        return {
            "decision": DECISION_STEP_UP,
            "granted": False,
            "checks": checks,
            "reason": " | ".join(step_up_reasons),
        }

    return {
        "decision": DECISION_GRANTED,
        "granted": True,
        "checks": checks,
        "reason": "All Zero Trust identity, MFA, device trust, and authorization checks passed.",
    }
