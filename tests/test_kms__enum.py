import json

import boto3
from moto import mock_aws

from pacu.main import Main
from pacu.modules.kms__enum.main import (
    main,
    analyze_policy,
    analyze_grants,
    parse_account_id_from_arn,
)

REGION = "us-east-1"
OWNER = "123456789012"
OTHER = "999988887777"


def test_parse_account_id_from_arn():
    arn = "arn:aws:kms:us-east-1:123456789012:key/abcd"
    assert parse_account_id_from_arn(arn) == OWNER
    assert parse_account_id_from_arn(None) is None
    assert parse_account_id_from_arn("not-an-arn") is None


def test_analyze_policy_public_unconditioned_is_high():
    policy = json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "kms:Decrypt",
            "Resource": "*",
        }],
    })
    findings = analyze_policy(policy, OWNER)
    assert len(findings) == 1
    assert findings[0]["type"] == "public"
    assert findings[0]["severity"] == "high"


def test_analyze_policy_root_same_account_is_not_flagged():
    # The default statement KMS adds grants the owning account's root; not a finding.
    policy = json.dumps({
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
            "Action": "kms:*",
            "Resource": "*",
        }],
    })
    assert analyze_policy(policy, OWNER) == []


def test_analyze_policy_cross_account():
    policy = json.dumps({
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": "arn:aws:iam::999988887777:root"},
            "Action": "kms:Decrypt",
        }],
    })
    findings = analyze_policy(policy, OWNER)
    assert len(findings) == 1
    assert findings[0]["type"] == "cross-account"
    assert findings[0]["principal"] == "arn:aws:iam::999988887777:root"


def test_analyze_policy_handles_missing_or_malformed_input():
    assert analyze_policy(None, OWNER) == []
    assert analyze_policy("", OWNER) == []
    assert analyze_policy("not valid json", OWNER) == []


def test_analyze_grants_flags_cross_account_only():
    grants = [
        {
            "GrantId": "g-local",
            "GranteePrincipal": "arn:aws:iam::123456789012:role/local",
            "Operations": ["Decrypt"],
        },
        {
            "GrantId": "g-ext",
            "GranteePrincipal": "arn:aws:iam::999988887777:role/ext",
            "Operations": ["Decrypt", "Encrypt"],
        },
    ]
    findings = analyze_grants(grants, OWNER)
    assert len(findings) == 1
    assert findings[0]["type"] == "cross-account-grant"
    assert findings[0]["grant_id"] == "g-ext"


@mock_aws
def test_kms_enum_integration(pacu: Main):
    client = boto3.client("kms", region_name=REGION)

    # A plain customer key.
    client.create_key(Description="plain")

    # A publicly accessible key with an alias, rotation on, a cross-account grant, and a tag.
    exposed = client.create_key(Description="exposed")
    exposed_id = exposed["KeyMetadata"]["KeyId"]
    client.create_alias(AliasName="alias/exposed", TargetKeyId=exposed_id)
    client.enable_key_rotation(KeyId=exposed_id)
    client.tag_resource(
        KeyId=exposed_id, Tags=[{"TagKey": "env", "TagValue": "test"}]
    )
    public_policy = json.dumps({
        "Version": "2012-10-17",
        "Id": "key-default",
        "Statement": [
            {
                "Sid": "Root",
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                "Action": "kms:*",
                "Resource": "*",
            },
            {
                "Sid": "Public",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "kms:Decrypt",
                "Resource": "*",
            },
        ],
    })
    client.put_key_policy(KeyId=exposed_id, PolicyName="default", Policy=public_policy)
    client.create_grant(
        KeyId=exposed_id,
        GranteePrincipal="arn:aws:iam::999988887777:role/ext",
        Operations=["Decrypt"],
    )

    result = main(["--regions", REGION], pacu)

    region_data = result["kms"][REGION]
    assert len(region_data) >= 2

    exposed_rec = [
        r for r in region_data.values() if r.get("KeyId") == exposed_id
    ][0]
    finding_types = {f["type"] for f in exposed_rec.get("ExposureFindings", [])}
    assert "public" in finding_types
    assert "cross-account-grant" in finding_types
    assert "alias/exposed" in exposed_rec["Aliases"]
    assert exposed_rec["KeyRotationEnabled"] is True
    assert exposed_rec["Tags"] == {"env": "test"}

    # Data was persisted to the active session.
    session = pacu.get_active_session()
    assert "kms" in session.KMS
    assert REGION in session.KMS["kms"]
