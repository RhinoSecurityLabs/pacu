#!/usr/bin/env python3
import argparse
import json
from copy import deepcopy

from pacu.core.lib import strip_lines
from pacu import Main

module_info = {
    "name": "sqs__enum",
    "author": "Prince Aikins Baidoo (@PrinceAikinsBaidoo)",
    "category": "ENUM",
    "one_liner": "Enumerate SQS queues, their attributes, access policies, encryption, and DLQ links",
    "description": strip_lines(
        """
        This module enumerates Amazon Simple Queue Service (SQS) queues across all session regions
        (or a user-supplied list). For each queue it collects queue attributes (ARN, FIFO status,
        timers, approximate message counts), encryption posture (unencrypted, SSE-SQS, or SSE-KMS),
        resource tags, and dead-letter queue (redrive) relationships. It also parses each queue's
        resource-based access policy and flags queues that are publicly accessible (Principal "*")
        or that grant access to external AWS accounts, both common misconfigurations worth review.
        """
    ),
    "services": ["SQS"],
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
    """Parse an SQS resource policy and return a list of exposure findings."""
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


def encryption_posture(attributes):
    """Classify a queue's encryption-at-rest posture from its attributes."""
    if attributes.get("KmsMasterKeyId"):
        return "SSE-KMS"
    if str(attributes.get("SqsManagedSseEnabled", "")).lower() == "true":
        return "SSE-SQS"
    return "none"


def main(args, pacu_main: "Main"):
    session = pacu_main.get_active_session()

    args = parser.parse_args(args)
    print = pacu_main.print

    get_regions = pacu_main.get_regions
    if not args.regions:
        regions = get_regions("sqs")
    else:
        regions = args.regions.split(",")

    summary_data = {"sqs": {}}

    for region in regions:
        print("Starting region {}...".format(region))
        region_data = {}

        try:
            client = pacu_main.get_boto3_client("sqs", region)
        except Exception as error:
            print("Unable to connect to SQS service. Error: {}".format(error))
            continue

        queue_urls = []
        try:
            paginator = client.get_paginator("list_queues")
            for page in paginator.paginate():
                queue_urls.extend(page.get("QueueUrls", []) or [])
        except Exception as error:
            print("  Unable to list queues; check permissions (sqs:ListQueues). Error: {}".format(error))
            continue

        print("  Found {} queue(s)".format(len(queue_urls)))
        if not queue_urls:
            continue

        for queue_url in queue_urls:
            queue_record = {"QueueUrl": queue_url}

            try:
                attr_resp = client.get_queue_attributes(QueueUrl=queue_url, AttributeNames=["All"])
                attributes = attr_resp.get("Attributes", {})
            except Exception as error:
                print("    Error getting attributes for {} (sqs:GetQueueAttributes). Error: {}".format(queue_url, error))
                attributes = {}

            queue_arn = attributes.get("QueueArn")
            owner_account_id = parse_account_id_from_arn(queue_arn)

            queue_record["QueueArn"] = queue_arn
            queue_record["OwnerAccountId"] = owner_account_id
            queue_record["FifoQueue"] = str(attributes.get("FifoQueue", "false")).lower() == "true"
            queue_record["Encryption"] = encryption_posture(attributes)
            queue_record["KmsMasterKeyId"] = attributes.get("KmsMasterKeyId")
            queue_record["ApproximateNumberOfMessages"] = attributes.get("ApproximateNumberOfMessages")
            queue_record["VisibilityTimeout"] = attributes.get("VisibilityTimeout")
            queue_record["MessageRetentionPeriod"] = attributes.get("MessageRetentionPeriod")
            queue_record["CreatedTimestamp"] = attributes.get("CreatedTimestamp")

            # Dead-letter queue (redrive) relationship.
            redrive = attributes.get("RedrivePolicy")
            if redrive:
                try:
                    redrive_parsed = json.loads(redrive)
                except (ValueError, TypeError):
                    redrive_parsed = {"raw": redrive}
                queue_record["RedrivePolicy"] = redrive_parsed
                if isinstance(redrive_parsed, dict):
                    queue_record["DeadLetterTargetArn"] = redrive_parsed.get("deadLetterTargetArn")

            # Raw resource policy plus exposure analysis.
            policy_str = attributes.get("Policy")
            if policy_str:
                try:
                    queue_record["Policy"] = json.loads(policy_str)
                except (ValueError, TypeError):
                    queue_record["Policy"] = policy_str
                exposure = analyze_policy(policy_str, owner_account_id)
                if exposure:
                    queue_record["ExposureFindings"] = exposure

            # Resource tags.
            try:
                tag_resp = client.list_queue_tags(QueueUrl=queue_url)
                tags = tag_resp.get("Tags", {})
                if tags:
                    queue_record["Tags"] = tags
            except Exception as error:
                print("    Error listing tags for {} (sqs:ListQueueTags). Error: {}".format(queue_url, error))

            region_data[queue_arn or queue_url] = queue_record

        if region_data:
            summary_data["sqs"][region] = region_data

    # Persist to the session database.
    sqs_data = deepcopy(session.SQS)
    for key, value in summary_data.items():
        sqs_data[key] = value
    session.update(pacu_main.database, SQS=sqs_data)

    return summary_data


def summary(data, pacu_main):
    regions_data = data.get("sqs", {})

    total_queues = 0
    fifo_queues = 0
    unencrypted = 0
    public_queues = 0
    cross_account_queues = 0
    dlq_links = 0

    for region in regions_data:
        for _key, queue in regions_data[region].items():
            total_queues += 1
            if queue.get("FifoQueue"):
                fifo_queues += 1
            if queue.get("Encryption") == "none":
                unencrypted += 1
            if queue.get("DeadLetterTargetArn"):
                dlq_links += 1
            findings = queue.get("ExposureFindings", [])
            if any(f["type"] == "public" for f in findings):
                public_queues += 1
            if any(f["type"] == "cross-account" for f in findings):
                cross_account_queues += 1

    out = ""
    out += "SQS queues found: {}\n".format(total_queues)
    out += "  FIFO queues: {}\n".format(fifo_queues)
    out += "  Unencrypted queues: {}\n".format(unencrypted)
    out += "  Publicly accessible (Principal \"*\"): {}\n".format(public_queues)
    out += "  Cross-account access granted: {}\n".format(cross_account_queues)
    out += "  Dead-letter queue relationships: {}\n".format(dlq_links)
    if public_queues or cross_account_queues:
        out += "Review queues with ExposureFindings using the data SQS command.\n"
    return out
