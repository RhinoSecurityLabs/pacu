#!/usr/bin/env python3
import argparse

from botocore.exceptions import ClientError

from pacu.core.lib import strip_lines
from pacu import Main

module_info = {
    "name": "route53__takeover",
    "author": "Prince Aikins Baidoo (@PrinceAikinsBaidoo)",
    "category": "EXPLOIT",
    "one_liner": "Finds Route53 records pointing at dangling AWS resources (subdomain takeover)",
    "description": strip_lines(
        """
        This module looks for subdomain-takeover opportunities in Route53. It reads the hosted
        zone records enumerated by route53__enum and inspects every CNAME and alias record whose
        target points at an AWS service that is prone to takeover when the backing resource no
        longer exists (S3 website/REST endpoints, CloudFront, Elastic Beanstalk, Elastic Load
        Balancing, and API Gateway). For S3 targets the module actively confirms the finding by
        checking whether the referenced bucket still exists; a missing bucket means the name can
        be claimed by an attacker to take over the subdomain. Targets pointing at other
        takeover-prone services are reported as candidates for manual verification.
        """
    ),
    "services": ["Route53", "S3"],
    "prerequisite_modules": ["route53__enum"],
    "external_dependencies": [],
    "arguments_to_autocomplete": ["--only-confirmed"],
}

parser = argparse.ArgumentParser(add_help=False, description=module_info["description"])

parser.add_argument(
    "--only-confirmed",
    required=False,
    default=False,
    action="store_true",
    help="Only report findings confirmed as dangling (skip unverified candidates).",
)

# Record types that can carry a takeover-prone target.
TAKEOVER_RECORD_TYPES = {"CNAME", "A", "AAAA"}


def classify_target(target):
    """Classify a DNS target against takeover-prone AWS service fingerprints.

    Returns a short service name, or None if the target is not a recognized
    takeover-prone AWS endpoint.
    """
    if not target:
        return None
    t = target.lower().rstrip(".")
    if ".cloudfront.net" in t:
        return "cloudfront"
    if ".elasticbeanstalk.com" in t:
        return "elasticbeanstalk"
    if ".execute-api." in t and ".amazonaws.com" in t:
        return "apigateway"
    if ".elb." in t and ".amazonaws.com" in t:
        return "elb"
    if ".s3-website" in t or ".s3." in t:
        return "s3"
    return None


def extract_targets(record):
    """Return the list of DNS targets referenced by a record set."""
    targets = []
    for rr in record.get("ResourceRecords") or []:
        value = rr.get("Value")
        if value:
            targets.append(value)
    alias = record.get("AliasTarget") or {}
    if alias.get("DNSName"):
        targets.append(alias["DNSName"])
    return targets


def s3_bucket_from_target(target):
    """Parse the S3 bucket name from an S3 website or REST endpoint target."""
    if not target:
        return None
    t = target.lower().rstrip(".")
    idx = t.find(".s3")
    if idx <= 0:
        return None
    return t[:idx]


def bucket_exists(client, bucket):
    """Return True if the bucket exists, False if it is missing (dangling).

    Returns None when existence cannot be determined (e.g. access denied).
    """
    try:
        client.head_bucket(Bucket=bucket)
        return True
    except ClientError as error:
        code = error.response.get("Error", {}).get("Code", "")
        if code in ("404", "NoSuchBucket"):
            return False
        return None


def main(args, pacu_main: "Main"):
    session = pacu_main.get_active_session()

    args = parser.parse_args(args)
    print = pacu_main.print
    fetch_data = pacu_main.fetch_data

    if fetch_data(["Route53"], "route53__enum", "") is False:
        print("Pre-req module route53__enum not run successfully. Exiting...")
        return None

    route53 = session.Route53 or {}
    if not route53:
        print("No Route53 data available.")
        return {"Findings": [], "Candidates": 0, "Dangling": 0}

    s3_client = pacu_main.get_boto3_client("s3", "us-east-1")

    findings = []
    for zone_id, zone in route53.items():
        for record in zone.get("ResourceRecordSets", []):
            if record.get("Type") not in TAKEOVER_RECORD_TYPES:
                continue
            for target in extract_targets(record):
                service = classify_target(target)
                if not service:
                    continue

                finding = {
                    "ZoneId": zone_id,
                    "Name": record.get("Name"),
                    "RecordType": record.get("Type"),
                    "Target": target,
                    "Service": service,
                    "Status": "candidate",
                }

                if service == "s3":
                    bucket = s3_bucket_from_target(target)
                    exists = bucket_exists(s3_client, bucket) if bucket else None
                    if exists is False:
                        finding["Status"] = "dangling"
                        finding["Bucket"] = bucket
                    elif exists is True:
                        # Bucket is present and owned; not a takeover opportunity.
                        continue
                    else:
                        finding["Bucket"] = bucket

                findings.append(finding)

    confirmed = [f for f in findings if f["Status"] == "dangling"]
    if args.only_confirmed:
        findings = confirmed

    for f in findings:
        print(
            "  [{}] {} -> {} ({})".format(
                f["Status"], f["Name"], f["Target"], f["Service"]
            )
        )
    if not findings:
        print("No takeover candidates found.")

    return {
        "Findings": findings,
        "Candidates": len([f for f in findings if f["Status"] == "candidate"]),
        "Dangling": len([f for f in findings if f["Status"] == "dangling"]),
    }


def summary(data, pacu_main):
    if not data or not data.get("Findings"):
        return "No subdomain-takeover candidates were found."
    return "Found {} takeover finding(s): {} confirmed dangling, {} candidate(s) to verify.".format(
        len(data["Findings"]), data.get("Dangling", 0), data.get("Candidates", 0)
    )
