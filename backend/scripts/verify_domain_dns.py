"""Domain DNS Authentication (SPF, DKIM, DMARC) Diagnostic & Record Generator.

Validates domain authentication readiness for bulk mail dispatch:
- SPF (Sender Policy Framework - RFC 7208)
- DKIM (DomainKeys Identified Mail - RFC 6376)
- DMARC (Domain-based Message Authentication, Reporting, and Conformance - RFC 7489)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import dns.resolver

# Add backend directory to sys.path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.settings import settings


def analyze_spf(record: str) -> dict[str, Any]:
    """Analyze SPF record syntax and security posture."""
    issues = []
    warnings = []
    clean = record.strip().strip('"')

    if not clean.startswith("v=spf1"):
        return {"valid": False, "error": "Does not begin with 'v=spf1'"}

    tokens = clean.split()
    all_mechanisms = [
        t for t in tokens if t in {"-all", "~all", "+all", "?all"} or t.endswith("all")
    ]

    if not all_mechanisms:
        warnings.append("Missing terminal 'all' mechanism (recommended: '~all' or '-all').")
    elif "+all" in all_mechanisms:
        issues.append("CRITICAL: '+all' allows ANY IP to send on behalf of this domain!")
    elif "?all" in all_mechanisms:
        warnings.append(
            "'?all' (neutral) provides weak spoofing protection (prefer '~all' or '-all')."
        )

    include_count = sum(1 for t in tokens if t.startswith("include:"))
    if include_count > 10:
        issues.append(
            f"SPF record contains {include_count} 'include:' lookups (RFC 7208 limit is 10)."
        )

    return {
        "valid": len(issues) == 0,
        "record": clean,
        "all_mechanism": all_mechanisms[-1] if all_mechanisms else None,
        "warnings": warnings,
        "issues": issues,
    }


def analyze_dmarc(record: str) -> dict[str, Any]:
    """Analyze DMARC record syntax and policy enforcement."""
    issues = []
    warnings = []
    clean = record.strip().strip('"')

    if not clean.startswith("v=DMARC1"):
        return {"valid": False, "error": "Does not begin with 'v=DMARC1'"}

    tags: dict[str, str] = {}
    for part in clean.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    policy = tags.get("p")
    if not policy:
        issues.append("Missing required 'p=' policy tag.")
    elif policy not in {"none", "quarantine", "reject"}:
        issues.append(f"Invalid policy 'p={policy}' (must be none, quarantine, or reject).")
    elif policy == "none":
        warnings.append("'p=none' is in monitoring-only mode; spoofed mail will not be rejected.")

    if "rua" not in tags:
        warnings.append("Missing 'rua=' tag: aggregate reports will not be received.")

    return {
        "valid": len(issues) == 0,
        "record": clean,
        "policy": policy,
        "tags": tags,
        "warnings": warnings,
        "issues": issues,
    }


def query_dns_txt(hostname: str) -> list[str]:
    try:
        return [
            b"".join(record.strings).decode("ascii")
            for record in dns.resolver.resolve(hostname, "TXT", lifetime=5)
        ]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN):
        return []


def run_domain_check(domain: str | None = None, *, selectors=(), mail_from=None) -> int:
    sender = domain or settings.mail_from_address.rsplit("@", 1)[-1]
    bounce = mail_from or settings.custom_mail_from_domain or settings.mail_from_domain
    try:
        spf = [v for v in query_dns_txt(bounce) if v.lower().startswith("v=spf1")]
        dmarc = [v for v in query_dns_txt("_dmarc." + sender) if v.startswith("v=DMARC1")]
        mx = dns.resolver.resolve(bounce, "MX", lifetime=5)
        checks = {
            "custom MAIL FROM MX": len(mx) == 1
            and any(
                str(r.exchange).rstrip(".").lower()
                == f"feedback-smtp.{settings.aws_region}.amazonses.com"
                for r in mx
            ),
            "custom MAIL FROM SPF": len(spf) == 1
            and analyze_spf(spf[0])["valid"]
            and "include:amazonses.com" in spf[0].lower().split(),
            "DMARC": len(dmarc) == 1 and analyze_dmarc(dmarc[0])["valid"],
            "DKIM selectors": bool(selectors)
            and all(
                any(
                    any(
                        part.strip().startswith("p=") and len(part.strip()) > 2
                        for part in record.split(";")
                    )
                    for record in query_dns_txt(f"{s}._domainkey.{sender}")
                )
                for s in selectors
            ),
        }
    except (dns.exception.DNSException, UnicodeError) as exc:
        print(f"DNS verification unavailable ({type(exc).__name__})")
        return 1
    for check, valid in checks.items():
        print(f"{check}: {'verified' if valid else 'missing or invalid'}")
    return int(not all(checks.values()))


def main() -> None:
    parser = argparse.ArgumentParser(description="Audit and generate SPF/DKIM/DMARC DNS records")
    parser.add_argument(
        "--domain",
        type=str,
        default=None,
        help="Domain to audit (defaults to MAIL_FROM_ADDRESS domain)",
    )
    parser.add_argument(
        "--dkim-selector",
        action="append",
        required=True,
        help="SES DKIM selector, repeat for each selector",
    )
    parser.add_argument("--mail-from-domain", help="Custom MAIL FROM subdomain")
    args = parser.parse_args()
    sys.exit(
        run_domain_check(args.domain, selectors=args.dkim_selector, mail_from=args.mail_from_domain)
    )


if __name__ == "__main__":
    main()
