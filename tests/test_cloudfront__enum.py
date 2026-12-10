import boto3
from moto import mock_aws

from pacu.main import Main
from pacu.modules.cloudfront__enum.main import (
    main,
    origin_is_s3,
    origin_exposed,
    analyze_distribution,
)


def test_origin_is_s3():
    assert origin_is_s3("bucket.s3.amazonaws.com") is True
    assert origin_is_s3("bucket.s3.us-east-1.amazonaws.com") is True
    assert origin_is_s3("bucket.s3-website-us-east-1.amazonaws.com") is True
    assert origin_is_s3("api.example.com") is False
    assert origin_is_s3(None) is False


def test_origin_exposed_s3_without_oai_or_oac():
    origin = {"DomainName": "bucket.s3.amazonaws.com", "S3OriginConfig": {"OriginAccessIdentity": ""}}
    assert origin_exposed(origin) is True


def test_origin_not_exposed_with_oai():
    origin = {
        "DomainName": "bucket.s3.amazonaws.com",
        "S3OriginConfig": {"OriginAccessIdentity": "origin-access-identity/cloudfront/ABC"},
    }
    assert origin_exposed(origin) is False


def test_origin_not_exposed_with_oac():
    origin = {
        "DomainName": "bucket.s3.amazonaws.com",
        "S3OriginConfig": {"OriginAccessIdentity": ""},
        "OriginAccessControlId": "oac-123",
    }
    assert origin_exposed(origin) is False


def test_custom_origin_never_exposed():
    origin = {"DomainName": "api.example.com", "CustomOriginConfig": {}}
    assert origin_exposed(origin) is False


def test_analyze_distribution_flags_all_weaknesses():
    dist = {
        "WebACLId": "",
        "DefaultCacheBehavior": {"ViewerProtocolPolicy": "allow-all"},
        "Origins": {
            "Items": [
                {"DomainName": "bucket.s3.amazonaws.com", "S3OriginConfig": {"OriginAccessIdentity": ""}}
            ]
        },
    }
    findings = analyze_distribution(dist, logging_enabled=False)
    types = {f["type"] for f in findings}
    assert types == {"no-waf", "viewer-http-allowed", "logging-disabled", "s3-origin-no-oac"}


def test_analyze_distribution_clean_config_has_no_findings():
    dist = {
        "WebACLId": "arn:aws:wafv2:us-east-1:111122223333:global/webacl/x/y",
        "DefaultCacheBehavior": {"ViewerProtocolPolicy": "redirect-to-https"},
        "Origins": {
            "Items": [
                {
                    "DomainName": "bucket.s3.amazonaws.com",
                    "S3OriginConfig": {"OriginAccessIdentity": "origin-access-identity/cloudfront/ABC"},
                }
            ]
        },
    }
    assert analyze_distribution(dist, logging_enabled=True) == []


def _distribution_config(caller_ref, viewer_policy="allow-all"):
    return {
        "CallerReference": caller_ref,
        "Comment": "test",
        "Enabled": True,
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "origin1",
                    "DomainName": "bucket.s3.amazonaws.com",
                    "S3OriginConfig": {"OriginAccessIdentity": ""},
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "origin1",
            "ViewerProtocolPolicy": viewer_policy,
            "MinTTL": 0,
            "ForwardedValues": {
                "QueryString": False,
                "Cookies": {"Forward": "none"},
            },
            "TrustedSigners": {"Enabled": False, "Quantity": 0},
        },
    }


@mock_aws
def test_cloudfront_enum_integration(pacu: Main):
    client = boto3.client("cloudfront", region_name="us-east-1")
    created = client.create_distribution(
        DistributionConfig=_distribution_config("pacu-test-ref")
    )
    dist_id = created["Distribution"]["Id"]

    result = main([], pacu)

    records = result["cloudfront"]
    assert dist_id in records
    rec = records[dist_id]
    finding_types = {f["type"] for f in rec["ExposureFindings"]}
    # No WAF, HTTP allowed, and an exposed S3 origin should all be flagged.
    assert "no-waf" in finding_types
    assert "viewer-http-allowed" in finding_types
    assert "s3-origin-no-oac" in finding_types

    # Persisted to the active session.
    session = pacu.get_active_session()
    assert "cloudfront" in session.CloudFront
    assert dist_id in session.CloudFront["cloudfront"]
