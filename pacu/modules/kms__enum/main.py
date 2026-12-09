#!/usr/bin/env python3
import argparse
import json
from copy import deepcopy

from pacu.core.lib import strip_lines
from pacu import Main

module_info = {
    "name": "kms__enum",
    "author": "Prince Aikins Baidoo (@PrinceAikinsBaidoo)",
    "category": "ENUM",
    "one_liner": "Enumerate KMS keys, key policies, grants, rotation, and exposure",
    "description": strip_lines(
        """
        This module enumerates AWS Key Management Service (KMS) keys across all session regions
        (or a user-supplied list). For each key it collects metadata (ARN, key manager, state,
        spec, usage, origin, multi-region), aliases, resource tags, and key-rotation status. It
        parses each key's key policy and lists its grants, flagging keys that are publicly
        accessible (Principal "*") or that grant access to external AWS accounts via either the
        key policy or a grant. A permissive KMS key policy is a high-impact misconfiguration: it
        can allow decryption of every resource protected by that key, so these findings are worth
        close review.
        """
    ),
    "services": ["KMS"],
    "prerequisite_modules": [],
    "arguments_to_autocomplete": ["--regions"],
}

parser = argparse.ArgumentParser(add_help=False, description=module_info["description"])

parser.add_argument(
    "--regions",
    required=False,
    default=None,
    help=strip_lines(
        """
    One or more (comma separated) AWS regions in the format "us-east-1". Defaults to all session regions.
"""
    ),
)


def parse_account_id_from_arn(arn):
    """Return the account id embedded in an ARN, or None if it cannot be parsed."""
    try:
        return arn.split(":")[4]
    except (AttributeError, IndexError):
        return None


def analyze_policy(policy_str, owner_account_id):
    """Parse a KMS key policy and return a list of exposure findings."""
    findings = []
    if not policy_str:
        return findings
    try:
        policy = json.loads(policy_str)
    except (ValueError, TypeError):
        return findings

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue

        principal = stmt.get("Principal")
        has_condition = bool(stmt.get("Condition"))

        # Normalize the principal into a list of principal strings.
        principals = []
        if principal == "*":
            principals = ["*"]
        elif isinstance(principal, dict):
            aws_principal = principal.get("AWS", [])
            if isinstance(aws_principal, str):
                aws_principal = [aws_principal]
            principals = aws_principal

        for p in principals:
            if p == "*":
                findings.append({
                    "type": "public",
                    "severity": "high" if not has_condition else "medium",
                    "principal": "*",
                    "conditioned": has_condition,
                    "actions": stmt.get("Action"),
                    "sid": stmt.get("Sid"),
                })
                continue

            principal_account = parse_account_id_from_arn(p) if ":" in str(p) else str(p)
            if owner_account_id and principal_account and principal_account != owner_account_id:
                findings.append({
                    "type": "cross-account",
                    "severity": "medium",
                    "principal": p,
                    "conditioned": has_condition,
                    "actions": stmt.get("Action"),
                    "sid": stmt.get("Sid"),
                })
    return findings


def analyze_grants(grants, owner_account_id):
    """Return findings for grants whose grantee is in another AWS account."""
    findings = []
    for grant in grants:
        grantee = grant.get("GranteePrincipal")
        grantee_account = (
            parse_account_id_from_arn(grantee) if grantee and ":" in str(grantee) else None
        )
        if owner_account_id and grantee_account and grantee_account != owner_account_id:
            findings.append({
                "type": "cross-account-grant",
                "severity": "medium",
                "grantee": grantee,
                "operations": grant.get("Operations"),
                "grant_id": grant.get("GrantId"),
            })
    return findings


def main(args, pacu_main: "Main"):
    session = pacu_main.get_active_session()

    args = parser.parse_args(args)
    print = pacu_main.print

    get_regions = pacu_main.get_regions
    if not args.regions:
        regions = get_regions("kms")
    else:
        regions = args.regions.split(",")

    summary_data = {"kms": {}}

    for region in regions:
        print("Starting region {}...".format(region))
        region_data = {}

        try:
            client = pacu_main.get_boto3_client("kms", region)
        except Exception as error:
            print("Unable to connect to KMS service. Error: {}".format(error))
            continue

        # Map each key id to its aliases (one pass over the region's aliases).
        alias_map = {}
        try:
            alias_paginator = client.get_paginator("list_aliases")
            for page in alias_paginator.paginate():
                for alias in page.get("Aliases", []):
                    target = alias.get("TargetKeyId")
                    if target:
                        alias_map.setdefault(target, []).append(alias.get("AliasName"))
        except Exception as error:
            print("  Unable to list aliases (kms:ListAliases). Error: {}".format(error))

        keys = []
        try:
            key_paginator = client.get_paginator("list_keys")
            for page in key_paginator.paginate():
                keys.extend(page.get("Keys", []) or [])
        except Exception as error:
            print("  Unable to list keys; check permissions (kms:ListKeys). Error: {}".format(error))
            continue

        print("  Found {} key(s)".format(len(keys)))
        if not keys:
            continue

        for key in keys:
            key_id = key.get("KeyId")

            try:
                metadata = client.describe_key(KeyId=key_id)["KeyMetadata"]
            except Exception as error:
                print("    Error describing key {} (kms:DescribeKey). Error: {}".format(key_id, error))
                continue

            key_arn = metadata.get("Arn")
            owner_account_id = parse_account_id_from_arn(key_arn)

            record = {
                "KeyId": key_id,
                "KeyArn": key_arn,
                "OwnerAccountId": owner_account_id,
                "KeyManager": metadata.get("KeyManager"),
                "KeyState": metadata.get("KeyState"),
                "Enabled": metadata.get("Enabled"),
                "KeySpec": metadata.get("KeySpec"),
                "KeyUsage": metadata.get("KeyUsage"),
                "Origin": metadata.get("Origin"),
                "MultiRegion": metadata.get("MultiRegion"),
                "CreationDate": metadata.get("CreationDate"),
                "Aliases": alias_map.get(key_id, []),
            }
            if metadata.get("DeletionDate"):
                record["DeletionDate"] = metadata.get("DeletionDate")

            # Key-rotation status (supported only for customer symmetric keys).
            try:
                rotation = client.get_key_rotation_status(KeyId=key_id)
                record["KeyRotationEnabled"] = rotation.get("KeyRotationEnabled")
            except Exception:
                pass

            # Key policy plus exposure analysis.
            try:
                policy_str = client.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"]
                try:
                    record["Policy"] = json.loads(policy_str)
                except (ValueError, TypeError):
                    record["Policy"] = policy_str
                exposure = analyze_policy(policy_str, owner_account_id)
                if exposure:
                    record["ExposureFindings"] = exposure
            except Exception as error:
                print("    Error getting key policy for {} (kms:GetKeyPolicy). Error: {}".format(key_id, error))

            # Grants, including any that reach another account.
            try:
                grants = []
                grant_paginator = client.get_paginator("list_grants")
                for page in grant_paginator.paginate(KeyId=key_id):
                    grants.extend(page.get("Grants", []) or [])
                if grants:
                    record["Grants"] = [
                        {
                            "GrantId": g.get("GrantId"),
                            "GranteePrincipal": g.get("GranteePrincipal"),
                            "Operations": g.get("Operations"),
                            "Name": g.get("Name"),
                        }
                        for g in grants
                    ]
                    grant_findings = analyze_grants(grants, owner_account_id)
                    if grant_findings:
                        record.setdefault("ExposureFindings", []).extend(grant_findings)
            except Exception as error:
                print("    Error listing grants for {} (kms:ListGrants). Error: {}".format(key_id, error))

            # Resource tags.
            try:
                tag_resp = client.list_resource_tags(KeyId=key_id)
                tags = {t["TagKey"]: t["TagValue"] for t in tag_resp.get("Tags", [])}
                if tags:
                    record["Tags"] = tags
            except Exception as error:
                print("    Error listing tags for {} (kms:ListResourceTags). Error: {}".format(key_id, error))

            region_data[key_arn or key_id] = record

        if region_data:
            summary_data["kms"][region] = region_data

    # Persist to the session database.
    kms_data = deepcopy(session.KMS)
    for key, value in summary_data.items():
        kms_data[key] = value
    session.update(pacu_main.database, KMS=kms_data)

    return summary_data


def summary(data, pacu_main):
    regions_data = data.get("kms", {})

    total_keys = 0
    customer_keys = 0
    pending_deletion = 0
    rotation_disabled = 0
    public_keys = 0
    cross_account_keys = 0

    for region in regions_data:
        for _key, record in regions_data[region].items():
            total_keys += 1
            is_customer = record.get("KeyManager") == "CUSTOMER"
            if is_customer:
                customer_keys += 1
            if record.get("KeyState") == "PendingDeletion":
                pending_deletion += 1
            if is_customer and record.get("KeyRotationEnabled") is False:
                rotation_disabled += 1
            findings = record.get("ExposureFindings", [])
            if any(f["type"] == "public" for f in findings):
                public_keys += 1
            if any(f["type"] in ("cross-account", "cross-account-grant") for f in findings):
                cross_account_keys += 1

    out = ""
    out += "KMS keys found: {}\n".format(total_keys)
    out += "  Customer-managed keys: {}\n".format(customer_keys)
    out += "  Keys pending deletion: {}\n".format(pending_deletion)
    out += "  Customer keys with rotation disabled: {}\n".format(rotation_disabled)
    out += "  Publicly accessible (Principal \"*\"): {}\n".format(public_keys)
    out += "  Cross-account access (policy or grant): {}\n".format(cross_account_keys)
    if public_keys or cross_account_keys:
        out += "Review keys with ExposureFindings using the data KMS command.\n"
    return out
