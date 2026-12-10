import boto3
from moto import mock_aws

from pacu.main import Main
from pacu.modules.route53__takeover.main import (
    main,
    classify_target,
    extract_targets,
    s3_bucket_from_target,
    bucket_exists,
)

REGION = "us-east-1"


def test_classify_target():
    assert classify_target("d111.cloudfront.net") == "cloudfront"
    assert classify_target("app.us-east-1.elasticbeanstalk.com") == "elasticbeanstalk"
    assert classify_target("abc.execute-api.us-east-1.amazonaws.com") == "apigateway"
    assert classify_target("my-lb-123.us-east-1.elb.amazonaws.com") == "elb"
    assert classify_target("bucket.s3-website-us-east-1.amazonaws.com") == "s3"
    assert classify_target("bucket.s3.amazonaws.com") == "s3"
    assert classify_target("www.example.com") is None
    assert classify_target(None) is None


def test_extract_targets_cname_and_alias():
    cname = {"Type": "CNAME", "ResourceRecords": [{"Value": "d111.cloudfront.net"}]}
    assert extract_targets(cname) == ["d111.cloudfront.net"]

    alias = {"Type": "A", "AliasTarget": {"DNSName": "bucket.s3-website-us-east-1.amazonaws.com"}}
    assert extract_targets(alias) == ["bucket.s3-website-us-east-1.amazonaws.com"]

    empty = {"Type": "A"}
    assert extract_targets(empty) == []


def test_s3_bucket_from_target():
    assert s3_bucket_from_target("mybucket.s3.amazonaws.com") == "mybucket"
    assert s3_bucket_from_target("mybucket.s3-website-us-east-1.amazonaws.com") == "mybucket"
    assert s3_bucket_from_target("api.example.com") is None


@mock_aws
def test_bucket_exists(pacu: Main):
    client = boto3.client("s3", region_name=REGION)
    client.create_bucket(Bucket="present-bucket")
    assert bucket_exists(client, "present-bucket") is True
    assert bucket_exists(client, "this-bucket-should-not-exist-pacu") is False


@mock_aws
def test_takeover_integration(pacu: Main):
    s3 = boto3.client("s3", region_name=REGION)
    # A bucket that still exists -> NOT a takeover.
    s3.create_bucket(Bucket="owned-bucket")

    # Seed Route53 session data as route53__enum would have produced it.
    route53_data = {
        "ZONEID1": {
            "ResourceRecordSets": [
                # Dangling S3 website target (bucket does not exist) -> confirmed.
                {
                    "Name": "gone.example.com.",
                    "Type": "A",
                    "AliasTarget": {"DNSName": "missing-bucket-pacu.s3-website-us-east-1.amazonaws.com"},
                },
                # Existing S3 bucket -> should be skipped.
                {
                    "Name": "live.example.com.",
                    "Type": "A",
                    "AliasTarget": {"DNSName": "owned-bucket.s3-website-us-east-1.amazonaws.com"},
                },
                # CloudFront CNAME -> candidate (unverified).
                {
                    "Name": "cdn.example.com.",
                    "Type": "CNAME",
                    "ResourceRecords": [{"Value": "d111abcdef8.cloudfront.net"}],
                },
                # Unrelated record -> ignored.
                {
                    "Name": "mail.example.com.",
                    "Type": "MX",
                    "ResourceRecords": [{"Value": "10 mail.example.com"}],
                },
            ]
        }
    }
    session = pacu.get_active_session()
    session.update(pacu.database, Route53=route53_data)

    result = main([], pacu)

    statuses = {(f["Name"], f["Status"], f["Service"]) for f in result["Findings"]}
    assert ("gone.example.com.", "dangling", "s3") in statuses
    assert ("cdn.example.com.", "candidate", "cloudfront") in statuses
    # The owned bucket and the MX record must not appear.
    names = {f["Name"] for f in result["Findings"]}
    assert "live.example.com." not in names
    assert "mail.example.com." not in names

    assert result["Dangling"] == 1
    assert result["Candidates"] == 1


@mock_aws
def test_takeover_only_confirmed_filter(pacu: Main):
    boto3.client("s3", region_name=REGION)
    route53_data = {
        "Z": {
            "ResourceRecordSets": [
                {
                    "Name": "gone.example.com.",
                    "Type": "A",
                    "AliasTarget": {"DNSName": "missing-bucket-xyz-pacu.s3.amazonaws.com"},
                },
                {
                    "Name": "cdn.example.com.",
                    "Type": "CNAME",
                    "ResourceRecords": [{"Value": "d2.cloudfront.net"}],
                },
            ]
        }
    }
    session = pacu.get_active_session()
    session.update(pacu.database, Route53=route53_data)

    result = main(["--only-confirmed"], pacu)
    statuses = {f["Status"] for f in result["Findings"]}
    assert statuses == {"dangling"}
    assert result["Candidates"] == 0
    assert result["Dangling"] == 1
