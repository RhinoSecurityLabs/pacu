import boto3
from moto import mock_aws

from pacu.main import Main
from pacu.modules.sqs__send_message.main import (
    main,
    region_from_queue_url,
    is_fifo_queue,
    build_send_kwargs,
)

REGION = "us-east-1"


def test_region_from_queue_url():
    url = "https://sqs.us-east-1.amazonaws.com/123456789012/my-queue"
    assert region_from_queue_url(url) == "us-east-1"
    assert region_from_queue_url("https://sqs.eu-west-2.amazonaws.com/1/q") == "eu-west-2"
    assert region_from_queue_url(None) is None
    assert region_from_queue_url("not-a-url") is None
    assert region_from_queue_url("https://example.com/foo") is None


def test_is_fifo_queue():
    assert is_fifo_queue("https://sqs.us-east-1.amazonaws.com/1/q.fifo") is True
    assert is_fifo_queue("https://sqs.us-east-1.amazonaws.com/1/q") is False
    assert is_fifo_queue(None) is False


def test_build_send_kwargs_standard_queue():
    url = "https://sqs.us-east-1.amazonaws.com/1/q"
    kwargs, error = build_send_kwargs(url, "hello", None, None, None)
    assert error is None
    assert kwargs["QueueUrl"] == url
    assert kwargs["MessageBody"] == "hello"
    assert "MessageGroupId" not in kwargs


def test_build_send_kwargs_standard_queue_with_delay():
    url = "https://sqs.us-east-1.amazonaws.com/1/q"
    kwargs, error = build_send_kwargs(url, "hi", None, None, 10)
    assert error is None
    assert kwargs["DelaySeconds"] == 10


def test_build_send_kwargs_fifo_requires_group_id():
    url = "https://sqs.us-east-1.amazonaws.com/1/q.fifo"
    kwargs, error = build_send_kwargs(url, "hi", None, None, None)
    assert kwargs is None
    assert "group-id" in error


def test_build_send_kwargs_fifo_rejects_delay():
    url = "https://sqs.us-east-1.amazonaws.com/1/q.fifo"
    kwargs, error = build_send_kwargs(url, "hi", "group1", "dedup1", 5)
    assert kwargs is None
    assert "FIFO" in error


def test_build_send_kwargs_fifo_dedup_index_suffix():
    url = "https://sqs.us-east-1.amazonaws.com/1/q.fifo"
    first, _ = build_send_kwargs(url, "hi", "group1", "dedup1", None, copy_index=0)
    second, _ = build_send_kwargs(url, "hi", "group1", "dedup1", None, copy_index=1)
    assert first["MessageDeduplicationId"] == "dedup1"
    assert second["MessageDeduplicationId"] == "dedup1-1"
    assert first["MessageGroupId"] == "group1"


@mock_aws
def test_send_message_integration(pacu: Main):
    client = boto3.client("sqs", region_name=REGION)
    queue_url = client.create_queue(QueueName="target")["QueueUrl"]

    result = main(["--queue-urls", queue_url, "--message", "pwned", "--count", "2"], pacu)

    assert result["Sent"] == 2
    assert result["Failed"] == 0
    assert len(result["MessageIds"]) == 2
    assert result["Queues"][queue_url]["sent"] == 2

    # The messages actually landed in the queue.
    received = client.receive_message(QueueUrl=queue_url, MaxNumberOfMessages=2)
    bodies = [m["Body"] for m in received.get("Messages", [])]
    assert "pwned" in bodies


@mock_aws
def test_send_message_bad_url_is_counted_as_failure(pacu: Main):
    result = main(["--queue-urls", "not-a-valid-url", "--message", "x"], pacu)
    assert result["Sent"] == 0
    assert result["Failed"] == 1


@mock_aws
def test_send_message_requires_body(pacu: Main):
    client = boto3.client("sqs", region_name=REGION)
    queue_url = client.create_queue(QueueName="target")["QueueUrl"]
    # No --message and no --message-file.
    result = main(["--queue-urls", queue_url], pacu)
    assert result is None
