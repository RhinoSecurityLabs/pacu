import boto3
from moto import mock_aws

from pacu.main import Main
from pacu.modules.sqs__receive_messages.main import (
    main,
    region_from_queue_url,
    poll_queue,
)

REGION = "us-east-1"


def test_region_from_queue_url():
    url = "https://sqs.us-east-1.amazonaws.com/123456789012/my-queue"
    assert region_from_queue_url(url) == "us-east-1"
    assert region_from_queue_url(None) is None
    assert region_from_queue_url("garbage") is None


@mock_aws
def test_poll_queue_reads_without_deleting(pacu: Main):
    client = boto3.client("sqs", region_name=REGION)
    url = client.create_queue(QueueName="q")["QueueUrl"]
    for i in range(3):
        client.send_message(QueueUrl=url, MessageBody="msg-{}".format(i))

    messages = poll_queue(
        client, url, max_messages=10, visibility_timeout=0, wait_time=0, delete=False
    )
    bodies = sorted(m["Body"] for m in messages)
    assert bodies == ["msg-0", "msg-1", "msg-2"]


@mock_aws
def test_poll_queue_delete_removes_messages(pacu: Main):
    client = boto3.client("sqs", region_name=REGION)
    url = client.create_queue(QueueName="q")["QueueUrl"]
    client.send_message(QueueUrl=url, MessageBody="secret")

    messages = poll_queue(
        client, url, max_messages=10, visibility_timeout=0, wait_time=0, delete=True
    )
    assert len(messages) == 1
    assert messages[0]["Body"] == "secret"

    remaining = client.get_queue_attributes(
        QueueUrl=url, AttributeNames=["ApproximateNumberOfMessages"]
    )["Attributes"]["ApproximateNumberOfMessages"]
    assert int(remaining) == 0


@mock_aws
def test_poll_queue_respects_max_messages(pacu: Main):
    client = boto3.client("sqs", region_name=REGION)
    url = client.create_queue(QueueName="q")["QueueUrl"]
    for i in range(15):
        client.send_message(QueueUrl=url, MessageBody="m-{}".format(i))

    messages = poll_queue(
        client, url, max_messages=5, visibility_timeout=30, wait_time=0, delete=False
    )
    assert len(messages) == 5


@mock_aws
def test_receive_messages_integration(pacu: Main):
    client = boto3.client("sqs", region_name=REGION)
    url = client.create_queue(QueueName="target")["QueueUrl"]
    client.send_message(QueueUrl=url, MessageBody="exfil-me")

    result = main(["--queue-urls", url, "--max-messages", "10"], pacu)

    assert result["TotalMessages"] == 1
    assert result["Queues"][url]["count"] == 1
    assert result["Queues"][url]["messages"][0]["Body"] == "exfil-me"
    # Collected messages were written out.
    assert "OutputFile" in result


@mock_aws
def test_receive_messages_bad_url(pacu: Main):
    result = main(["--queue-urls", "not-a-url"], pacu)
    assert result["TotalMessages"] == 0
    assert result["Queues"]["not-a-url"]["error"] == "could not parse region"
