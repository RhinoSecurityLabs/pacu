#!/usr/bin/env python3
import argparse

from botocore.exceptions import ClientError

from pacu.core.lib import strip_lines
from pacu import Main

module_info = {
    "name": "cloudfront__enum",
    "author": "Prince Aikins Baidoo (@PrinceAikinsBaidoo)",
    "category": "ENUM",
    "one_liner": "Enumerates CloudFront distributions and flags weak security posture",
    "description": strip_lines(
        """
        This module enumerates all CloudFront distributions in the account and records each
        distribution's origins, aliases (CNAMEs), viewer protocol policy, WAF association, and
        access-logging configuration. It analyzes the configuration and flags common weaknesses:
        distributions with no WAF web ACL attached, distributions that allow plaintext HTTP from
        viewers, distributions with access logging disabled, and S3 origins that are exposed
        without an Origin Access Identity or Origin Access Control (which can let viewers bypass
        CloudFront and reach the bucket directly). CloudFront is a global service, so no region
        argument is required.
        """
    ),
    "services": ["CloudFront"],
    "prerequisite_modules": [],
    "external_dependencies": [],
    "arguments_to_autocomplete": [],
}

parser = argparse.ArgumentParser(add_help=False, description=module_info["description"])


def origin_is_s3(domain_name):
    """Heuristic: does this origin domain point at an S3 bucket?"""
    if not domain_name:
        return False
    domain_name = domain_name.lower()
    return ".s3." in domain_name or ".s3-website" in domain_name


def origin_exposed(origin):
    """An S3 origin is 'exposed' if it has neither an Origin Access Identity
    nor an Origin Access Control, meaning the bucket may be reachable directly.
    """
    if not origin_is_s3(origin.get("DomainName")):
        return False
    s3_config = origin.get("S3OriginConfig") or {}
    oai = s3_config.get("OriginAccessIdentity") or ""
    oac = origin.get("OriginAccessControlId") or ""
    return oai.strip() == "" and oac.strip() == ""


def analyze_distribution(dist, logging_enabled):
    """Analyze a distribution summary dict and return a list of findings."""
    findings = []

    if not (dist.get("WebACLId") or "").strip():
        findings.append(
            {"type": "no-waf", "severity": "medium", "detail": "No WAF web ACL attached"}
        )

    default_behavior = dist.get("DefaultCacheBehavior") or {}
    if default_behavior.get("ViewerProtocolPolicy") == "allow-all":
        findings.append(
            {
                "type": "viewer-http-allowed",
                "severity": "medium",
                "detail": "DefaultCacheBehavior allows plaintext HTTP (allow-all)",
            }
        )

    if not logging_enabled:
        findings.append(
            {
                "type": "logging-disabled",
                "severity": "low",
                "detail": "Access logging is disabled",
            }
        )

    origins = (dist.get("Origins") or {}).get("Items") or []
    for origin in origins:
        if origin_exposed(origin):
            findings.append(
                {
                    "type": "s3-origin-no-oac",
                    "severity": "medium",
                    "detail": "S3 origin {} has no OAI/OAC".format(origin.get("DomainName")),
                }
            )

    return findings


def get_logging_enabled(client, distribution_id):
    """Return whether access logging is enabled for a distribution.

    Defaults to True on error so that a permission failure is not reported as a
    (false) logging-disabled finding.
    """
    try:
        config = client.get_distribution_config(Id=distribution_id)
        logging = (config.get("DistributionConfig") or {}).get("Logging") or {}
        return bool(logging.get("Enabled", False))
    except ClientError:
        return True


def main(args, pacu_main: "Main"):
    session = pacu_main.get_active_session()

    args = parser.parse_args(args)
    print = pacu_main.print

    # CloudFront is a global service; any region works for the client.
    client = pacu_main.get_boto3_client("cloudfront", "us-east-1")

    distributions = {}
    try:
        paginator = client.get_paginator("list_distributions")
        for page in paginator.paginate():
            dist_list = page.get("DistributionList") or {}
            for dist in dist_list.get("Items") or []:
                distributions[dist["Id"]] = dist
    except ClientError as error:
        print("  Failed to list CloudFront distributions: {}".format(error))
        return None

    if not distributions:
        print("No CloudFront distributions found.")
        session.update(pacu_main.database, CloudFront={"cloudfront": {}})
        return {"cloudfront": {}}

    records = {}
    for dist_id, dist in distributions.items():
        logging_enabled = get_logging_enabled(client, dist_id)
        findings = analyze_distribution(dist, logging_enabled)

        aliases = (dist.get("Aliases") or {}).get("Items") or []
        origins = (dist.get("Origins") or {}).get("Items") or []
        default_behavior = dist.get("DefaultCacheBehavior") or {}

        records[dist_id] = {
            "Id": dist_id,
            "ARN": dist.get("ARN"),
            "DomainName": dist.get("DomainName"),
            "Enabled": dist.get("Enabled"),
            "Status": dist.get("Status"),
            "Aliases": aliases,
            "Origins": [o.get("DomainName") for o in origins],
            "ViewerProtocolPolicy": default_behavior.get("ViewerProtocolPolicy"),
            "WebACLId": dist.get("WebACLId"),
            "PriceClass": dist.get("PriceClass"),
            "LoggingEnabled": logging_enabled,
            "ExposureFindings": findings,
        }

        flag = " [{}]".format(
            ", ".join(sorted({f["type"] for f in findings}))
        ) if findings else ""
        print("  {} ({}){}".format(dist_id, dist.get("DomainName"), flag))

    data = {"cloudfront": records}
    session.update(pacu_main.database, CloudFront=data)
    return data


def summary(data, pacu_main):
    records = (data or {}).get("cloudfront", {})
    if not records:
        return "No CloudFront distributions found."

    totals = {
        "no-waf": 0,
        "viewer-http-allowed": 0,
        "logging-disabled": 0,
        "s3-origin-no-oac": 0,
    }
    for rec in records.values():
        for finding in rec.get("ExposureFindings", []):
            if finding["type"] in totals:
                totals[finding["type"]] += 1

    return (
        "Enumerated {} distribution(s).\n"
        "  No WAF: {}  |  HTTP allowed: {}  |  Logging disabled: {}  |  Exposed S3 origins: {}".format(
            len(records),
            totals["no-waf"],
            totals["viewer-http-allowed"],
            totals["logging-disabled"],
            totals["s3-origin-no-oac"],
        )
    )
