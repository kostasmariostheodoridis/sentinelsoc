import json
from datetime import UTC, datetime, timedelta

import httpx
import pytest
from openai import APITimeoutError, OpenAI
from pydantic import ValidationError

from app.assistant import Analysis, MockAIProvider, OpenAIProvider
from app.db import Event
from app.detection import Condition, evaluate
from app.ingestion import BYTE_LIMIT, parse
from app.reports import safe_cell


def test_normalization_and_malformed_records():
    record = {
        "timestamp": "2024-01-01T04:05:00+02:00",
        "kind": "auth_failure",
        "message": "password=secret",
        "metadata": {"token": "secret"},
        "ip": "192.0.2.1",
    }
    rows, malformed = parse((json.dumps(record) + "\n[]\n{wrong").encode(), "jsonl")
    assert len(rows) == 1 and malformed == 2
    assert rows[0]["timestamp"] == datetime(2024, 1, 1, 2, 5, tzinfo=UTC)
    assert "secret" not in repr(rows)


@pytest.mark.parametrize(
    ("kind", "line", "expected"),
    [
        (
            "auth",
            "2024-01-01T10:00:00Z host.example sshd[1]: Failed password for demo from 192.0.2.1 port 22 ssh2",
            "auth_failure",
        ),
        (
            "access",
            '192.0.2.1 - - [01/Jan/2024:10:00:00 +0000] "GET /?token=redacted HTTP/1.1" 404 42',
            "http_error",
        ),
        (
            "csv",
            "timestamp,kind,message\n2024-01-01T10:00:00Z,app_error,raw",
            "app_error",
        ),
    ],
)
def test_supported_parsers(kind, line, expected):
    rows, malformed = parse(line.encode(), kind)
    assert malformed == 0 and rows[0]["kind"] == expected
    assert "token" not in repr(rows)


def test_ingestion_limits_and_csv_safety():
    with pytest.raises(ValueError, match="size"):
        parse(b"x" * (BYTE_LIMIT + 1), "jsonl")
    with pytest.raises(ValueError, match="record"):
        parse(b"x\n" * 5001, "jsonl")
    assert safe_cell("  =1+2") == "'  =1+2"
    assert safe_cell("valid") == "valid"


def test_rule_window_includes_boundary():
    start = datetime(2024, 1, 1, tzinfo=UTC)
    config = Condition(mode="count", kind="auth_failure", threshold=2, window_minutes=5)
    first = Event(id=1, source_id=1, kind="auth_failure", timestamp=start)
    inclusive = Event(
        id=2, source_id=1, kind="auth_failure", timestamp=start + timedelta(minutes=5)
    )
    outside = Event(
        id=3,
        source_id=1,
        kind="auth_failure",
        timestamp=inclusive.timestamp + timedelta(microseconds=1),
    )
    assert list(evaluate([first, inclusive], config)) == [[first, inclusive]]
    assert list(evaluate([first, outside], config)) == []
    with pytest.raises(ValidationError):
        Condition.model_validate(
            {"mode": "count", "kind": "auth_failure", "threshold": "5"}
        )


def test_mock_analysis_is_deterministic():
    item = {"target": "incident", "id": 42, "severity": "High", "state": "Triage"}
    provider = MockAIProvider()
    result = provider.analyze(item)
    assert result == provider.analyze(item)
    assert "#42" in result.confirmed[0]
    with pytest.raises(ValidationError):
        Analysis.model_validate(
            {"confirmed": [], "hypotheses": [], "defensive_steps": []}
        )


def test_openai_http_is_mocked():
    evidence = {"target": "event", "id": 1, "severity": "Low", "state": "auth_failure"}
    analysis = MockAIProvider().analyze(evidence)

    def serve(request):
        payload = json.loads(request.content)
        assert request.url.path == "/v1/responses"
        assert payload["store"] is False
        assert payload["text"]["format"]["type"] == "json_schema"
        assert "untrusted evidence" in payload["instructions"]
        return httpx.Response(
            200,
            json={
                "id": "resp_mock",
                "object": "response",
                "created_at": 1,
                "model": "mock-model",
                "output": [
                    {
                        "id": "msg_mock",
                        "type": "message",
                        "role": "assistant",
                        "status": "completed",
                        "content": [
                            {
                                "type": "output_text",
                                "annotations": [],
                                "text": analysis.model_dump_json(),
                            }
                        ],
                    }
                ],
            },
        )

    client = OpenAI(
        api_key="mock-test-key",
        max_retries=0,
        http_client=httpx.Client(transport=httpx.MockTransport(serve)),
    )
    assert OpenAIProvider(client, "mock-model").analyze(evidence) == analysis


def test_openai_timeout_is_mocked():
    def timeout(request):
        raise httpx.ReadTimeout("mock timeout", request=request)

    client = OpenAI(
        api_key="mock-test-key",
        max_retries=0,
        http_client=httpx.Client(transport=httpx.MockTransport(timeout)),
    )
    with pytest.raises(APITimeoutError):
        OpenAIProvider(client, "mock-model").analyze({})
