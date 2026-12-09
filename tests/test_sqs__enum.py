import json

import boto3
from moto import mock_aws

from pacu.main import Main
from pacu.modules.sqs__enum.main import (
    main,
    analyze_policy,
    encryption_posture,
    parse_account_id_from_arn,
)

REGION = "us-east-1"
OWNER = "123456789012"
OTHER = "999988887777"


def test_parse_account_id_from_arn():
    assert parse_account_id_from_arn("arn:aws:sqs:us-east-1:123456789012:my-queue") == OWNER
    assert parse_account_id_from_arn(None) is None
    assert parse_account_id_from_arn("not-an-arn") is None


def test_encryption_posture():
    assert encryption_posture({"KmsMasterKeyId": "alias/aws/sqs"}) == "SSE-KMS"
    assert encryption_posture({"SqsManagedSseEnabled": "true"}) == "SSE-SQS"
    assert encryption_posture({"SqsManagedSseEnabled": "false"}) == "none"
    assert encryption_posture({}) == "none"


def test_analyze_policy_public_unconditioned_is_high():
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sqs:SendMessage",
            "Resource": "arn:aws:sqs:us-east-1:123456789012:q",
        }],
    })
    findings = analyze_policy(policy, OWNER)
    assert len(findings) == 1
    assert findings[0]["type"] == "public"
    assert findings[0]["severity"] == "high"
    assert findings[0]["conditioned"] is False


def test_analyze_policy_public_conditioned_is_medium():
    policy = json.dumps({
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "*"},
            "Action": "sqs:SendMessage",
            "Condition": {
                "ArnEquals": {"aws:SourceArn": "arn:aws:sns:us-east-1:123456789012:t"}
            },
        }],
    })
    findings = analyze_policy(policy, OWNER)
    assert len(findings) == 1
    assert findings[0]["type"] == "public"
    assert findings[0]["severity"] == "medium"
    assert findings[0]["conditioned"] is True


def test_analyze_policy_cross_account():
    policy = json.dumps({
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
            "Action": "sqs:*",
        }],
    })
    findings = analyze_policy(policy, OWNER)
    assert len(findings) == 1
    assert findings[0]["type"] == "cross-account"
    assert findings[0]["principal"] == "arn:aws:iam::999988887777:root"


def test_analyze_policy_same_account_is_not_flagged():
    policy = json.dumps({
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "sqs:*",
        }],
    })
    assert analyze_policy(policy, OWNER) == []


def test_analyze_policy_deny_is_ignored():
    policy = json.dumps({
        "Statement": [{
            "Effect": "Deny",
            "Principal": "*",
            "Action": "sqs:*",
        }],
    })
    assert analyze_policy(policy, OWNER) == []


def test_analyze_policy_handles_missing_or_malformed_input():
    assert analyze_policy(None, OWNER) == []
    assert analyze_policy("", OWNER) == []
    assert analyze_policy("not valid json", OWNER) == []


@mock_aws
def test_sqs_enum_integration(pacu: Main):
    client = boto3.client("sqs", region_name=REGION)

    # Plain queue (no encryption, no policy).
    client.create_queue(QueueName="plain-queue")

    # KMS-encrypted queue.
    kms_q = client.create_queue(QueueName="kms-queue")
    client.set_queue_attributes(
        QueueUrl=kms_q["QueueUrl"],
        Attributes={"KmsMasterKeyId": "alias/aws/sqs"},
    )

    # Publicly accessible queue, with a tag.
    pub_q = client.create_queue(QueueName="public-queue")
    public_policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "AllowAll",
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sqs:SendMessage",
            "Resource": "*",
        }],
    })
    client.set_queue_attributes(
        QueueUrl=pub_q["QueueUrl"], Attributes={"Policy": public_policy}
    )
    client.tag_queue(QueueUrl=pub_q["QueueUrl"], Tags={"env": "test"})

    # Dead-letter queue plus a source queue that redrives to it.
    dlq = client.create_queue(QueueName="dlq")
    dlq_arn = client.get_queue_attributes(
        QueueUrl=dlq["QueueUrl"], AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    src = client.create_queue(QueueName="src-queue")
    client.set_queue_attributes(
        QueueUrl=src["QueueUrl"],
        Attributes={
            "RedrivePolicy": json.dumps(
                {"deadLetterTargetArn": dlq_arn, "maxReceiveCount": 5}
            )
        },
    )

    result = main(["--regions", REGION], pacu)

    region_data = result["sqs"][REGION]
    assert len(region_data) == 5

    pub = [q for q in region_data.values() if q["QueueUrl"].endswith("public-queue")][0]
    assert any(f["type"] == "public" for f in pub.get("ExposureFindings", []))
    assert pub["Tags"] == {"env": "test"}

    kms = [q for q in region_data.values() if q["QueueUrl"].endswith("kms-queue")][0]
    assert kms["Encryption"] == "SSE-KMS"

    srcq = [q for q in region_data.values() if q["QueueUrl"].endswith("src-queue")][0]
    assert srcq["DeadLetterTargetArn"] == dlq_arn

    # Data was persisted to the active session.
    session = pacu.get_active_session()
    assert "sqs" in session.SQS
    assert REGION in session.SQS["sqs"]
