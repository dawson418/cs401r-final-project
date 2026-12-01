"""Unit tests for the GreyNoise ingest Lambda. No AWS or network access needed."""

import gzip
import json
from datetime import datetime, timedelta, timezone

import pytest

import handler

NOW = datetime(2026, 11, 10, 12, 0, 0, tzinfo=timezone.utc)


def make_cfg(**overrides):
    cfg = handler.load_config(
        {
            "SECRET_ARN": "arn:secret",
            "BUCKET": "bkt",
            "PAGE_SIZE": "2",
            "MAX_PAGES": "3",
            "MAX_WINDOWS_PER_RUN": "1",
        }
    )
    cfg.update(overrides)
    return cfg


class FakeS3:
    def __init__(self):
        self.objects = {}

    def put_object(self, Bucket, Key, Body, **_):
        self.objects[Key] = Body

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            err = Exception("missing")
            err.response = {"Error": {"Code": "NoSuchKey"}}
            raise err
        body = self.objects[Key]

        class _Body:
            def read(self_inner):
                return body

        return {"Body": _Body()}


class FakeSecrets:
    def __init__(self, value):
        self.value = value

    def get_secret_value(self, SecretId):
        return {"SecretString": self.value}


def paged_get(pages):
    """Return a fake http getter that serves `pages` in order and records URLs."""
    calls = []

    def _get(url, headers):
        calls.append((url, headers))
        return pages[len(calls) - 1] if len(calls) <= len(pages) else {"sessions": []}

    _get.calls = calls
    return _get


def test_extract_records_shapes():
    assert handler.extract_records([{"a": 1}]) == [{"a": 1}]
    assert handler.extract_records({"sessions": [1, 2]}) == [1, 2]
    assert handler.extract_records({"meta": {}, "weird": [3]}) == [3]
    assert handler.extract_records({"error": "x"}) == []
    assert handler.extract_records("nope") == []


def test_compute_window_first_run_and_overlap():
    start, end = handler.compute_window(NOW, None, 60, 10, 2)
    assert end == NOW - timedelta(minutes=2)
    assert start == end - timedelta(minutes=60)
    last = NOW - timedelta(minutes=17)
    start, end = handler.compute_window(NOW, last, 60, 10, 2)
    assert start == last - timedelta(minutes=10)


def test_compute_window_never_empty_or_reversed():
    start, end = handler.compute_window(NOW, NOW, 60, 0, 2)
    assert start < end


def test_parse_api_key_variants():
    assert handler.parse_api_key("  abc \n") == "abc"
    assert handler.parse_api_key('{"api_key": "xyz"}') == "xyz"
    with pytest.raises(ValueError):
        handler.parse_api_key("")
    with pytest.raises(ValueError):
        handler.parse_api_key('{"other": 1}')


def test_fetch_sessions_paginates_until_short_page():
    get = paged_get([{"sessions": [1, 2]}, {"sessions": [3]}])
    records, pages, capped = handler.fetch_sessions(
        get, make_cfg(), {"key": "k"}, NOW - timedelta(hours=1), NOW
    )
    assert records == [1, 2, 3] and pages == 2 and capped is False
    assert "page=2" in get.calls[1][0] and "page_size=2" in get.calls[1][0]


def test_fetch_sessions_flags_cap():
    get = paged_get([{"sessions": [1, 2]}] * 3)
    records, pages, capped = handler.fetch_sessions(
        get, make_cfg(), {}, NOW - timedelta(hours=1), NOW
    )
    assert pages == 3 and capped is True and len(records) == 6


def test_run_writes_data_state_and_schema_sample():
    s3, secrets = FakeS3(), FakeSecrets('{"api_key": "k"}')
    get = paged_get([{"sessions": [{"_id": "a"}, {"_id": "b"}]}, {"sessions": [{"_id": "c"}]}])
    summary = handler.run({}, make_cfg(), s3, secrets, get=get, now=NOW)

    assert summary["records"] == 3 and summary["windows"] == 1
    assert get.calls[0][1]["key"] == "k"  # configured header carries the key
    window = summary["summaries"][0]
    rows = gzip.decompress(s3.objects[window["data_key"]]).decode().strip().splitlines()
    assert [json.loads(r)["_id"] for r in rows] == ["a", "b", "c"]
    assert json.loads(s3.objects[handler.STATE_KEY])["last_end"] == summary["end"]
    assert json.loads(s3.objects[handler.SCHEMA_SAMPLE_KEY]) == {"_id": "a"}
    assert window["data_key"].startswith("raw/greynoise/sessions/dt=2026-11-09/hh=12/")


def test_run_second_pass_uses_watermark_and_empty_run_writes_no_data():
    s3, secrets = FakeS3(), FakeSecrets("k")
    handler.run({}, make_cfg(), s3, secrets, get=paged_get([{"sessions": []}]), now=NOW)
    later = NOW + timedelta(minutes=15)
    summary = handler.run({}, make_cfg(), s3, secrets, get=paged_get([{"sessions": []}]), now=later)
    assert summary["summaries"][0]["data_key"] is None and summary["records"] == 0
    first_end = NOW - timedelta(minutes=2) - timedelta(minutes=1440) + timedelta(minutes=60)
    expected_start = first_end - timedelta(minutes=10)
    assert summary["start"] == handler.iso(expected_start)


def test_scheduled_run_checkpoints_multiple_bounded_windows():
    s3, secrets = FakeS3(), FakeSecrets("k")
    cfg = make_cfg(
        lookback_minutes=60,
        window_minutes=15,
        max_windows_per_run=3,
    )
    summary = handler.run({}, cfg, s3, secrets, get=paged_get([{"sessions": []}] * 3), now=NOW)

    assert summary["windows"] == 3
    assert summary["caught_up"] is False
    assert summary["start"] == "2026-11-10T10:58:00Z"
    assert summary["end"] == "2026-11-10T11:43:00Z"
    assert json.loads(s3.objects[handler.STATE_KEY])["last_end"] == summary["end"]


def test_capped_window_does_not_advance_watermark():
    s3, secrets = FakeS3(), FakeSecrets("k")
    cfg = make_cfg(max_pages=1)

    with pytest.raises(RuntimeError, match="MAX_PAGES"):
        handler.run(
            {},
            cfg,
            s3,
            secrets,
            get=paged_get([{"sessions": [{"_id": "a"}, {"_id": "b"}]}]),
            now=NOW,
        )

    assert handler.STATE_KEY not in s3.objects
    assert not any(key.startswith("raw/") for key in s3.objects)


def test_manual_window_does_not_move_watermark():
    s3, secrets = FakeS3(), FakeSecrets("k")
    event = {"start_time": "2026-11-09T00:00:00Z", "end_time": "2026-11-09T06:00:00Z"}
    summary = handler.run(event, make_cfg(), s3, secrets, get=paged_get([{"sessions": [{"_id": 1}]}]), now=NOW)
    assert summary["manual"] is True and summary["start"] == "2026-11-09T00:00:00Z"
    assert handler.STATE_KEY not in s3.objects
