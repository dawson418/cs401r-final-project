"""Daily refresh Lambda steps (src/refresh/refresh.py), run against fakes."""

import io
import json
from datetime import date, datetime, timezone

import pytest

import refresh

NOW = datetime(2026, 12, 14, 2, 0, tzinfo=timezone.utc)


class FakeS3:
    class exceptions:
        class NoSuchKey(Exception):
            pass

    def __init__(self, objects=None, listing=()):
        self.objects, self.listing, self.deleted, self.puts = objects or {}, list(listing), [], []

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise self.exceptions.NoSuchKey()
        return {"Body": io.BytesIO(self.objects[Key])}

    def put_object(self, Bucket, Key, Body, **kw):
        self.puts.append((Key, json.loads(Body)))
        self.objects[Key] = Body

    def get_paginator(self, name):
        listing = self.listing
        return type("P", (), {"paginate": lambda self, **kw: [{"Contents": [{"Key": k} for k in listing]}]})()

    def delete_objects(self, Bucket, Delete):
        self.deleted += [o["Key"] for o in Delete["Objects"]]


class FakeRuntime:
    def __init__(self, fail_on=None):
        self.records, self.fail_on = [], fail_on

    def put_record(self, FeatureGroupName, Record):
        if self.fail_on and any(r["ValueAsString"] == self.fail_on for r in Record):
            raise RuntimeError("throttled")
        self.records.append((FeatureGroupName, {r["FeatureName"]: r["ValueAsString"] for r in Record}))


def test_yesterday_defaults_to_the_previous_utc_day_and_can_be_overridden():
    assert refresh.yesterday({}, NOW) == date(2026, 12, 13)
    assert refresh.yesterday({"date": "2026-12-01"}, NOW) == date(2026, 12, 1)


def watermark(value):
    return FakeS3({"state/watermark.json": json.dumps({"last_end": value}).encode()})


def test_check_ingest_passes_when_the_watermark_is_past_the_end_of_yesterday():
    out = refresh.check_ingest({}, now=NOW, s3=watermark("2026-12-14T01:58:04Z"))
    assert out["day"] == "2026-12-13"


def test_check_ingest_fails_when_yesterday_is_not_fully_ingested():
    with pytest.raises(refresh.IngestLagging, match="catch-up"):
        refresh.check_ingest({}, now=NOW, s3=watermark("2026-12-13T22:00:00Z"))


def stub_rows(monkeypatch, rows):
    monkeypatch.setattr(refresh, "query_rows", lambda sql, **kw: rows)


def test_validate_curated_accepts_a_clean_table(monkeypatch):
    stub_rows(monkeypatch, [{"rows": "10", "sessions": "10", "sensors": "2", "profiles": "1", "latest": "2026-12-13"}])
    assert refresh.validate_curated({"date": "2026-12-13"})["rows"] == 10


@pytest.mark.parametrize("row,message", [
    ({"rows": "11", "sessions": "10", "sensors": "2", "profiles": "1", "latest": "2026-12-13"}, "distinct session"),
    ({"rows": "10", "sessions": "10", "sensors": "1", "profiles": "1", "latest": "2026-12-13"}, "1 sensors"),
    ({"rows": "10", "sessions": "10", "sensors": "2", "profiles": "2", "latest": "2026-12-13"}, "2 profiles"),
    ({"rows": "10", "sessions": "10", "sensors": "2", "profiles": "1", "latest": "2026-12-11"}, "newest curated day"),
])
def test_validate_curated_names_each_problem(monkeypatch, row, message):
    stub_rows(monkeypatch, [row])
    with pytest.raises(refresh.RefreshError, match=message):
        refresh.validate_curated({"date": "2026-12-13"})


def test_validate_features_checks_keys_and_yesterday(monkeypatch):
    good = {"rows": "5", "ids": "5", "nulls": "0", "latest": "2026-12-13", "yesterday_rows": "3"}
    stub_rows(monkeypatch, [good])
    assert refresh.validate_features({"date": "2026-12-13"})["yesterday_rows"] == 3
    for change, message in [({"ids": "4"}, "distinct ip_day_id"), ({"nulls": "1"}, "null key"),
                            ({"yesterday_rows": "0"}, "no rows for"), ({"rows": "0", "ids": "0"}, "empty")]:
        stub_rows(monkeypatch, [{**good, **change}])
        with pytest.raises(refresh.RefreshError, match=message):
            refresh.validate_features({"date": "2026-12-13"})


def test_build_features_drops_clears_then_creates_from_the_packaged_sql(monkeypatch):
    calls = []
    monkeypatch.setattr(refresh, "run_query", lambda sql, **kw: calls.append(sql) or "q")
    monkeypatch.setattr(refresh, "clear_prefix", lambda prefix, **kw: calls.append("clear") or 7)
    monkeypatch.setattr(refresh, "BUCKET", "bkt")
    out = refresh.build_features({})
    assert out == {"cleared_objects": 7}
    assert calls[0].startswith("DROP TABLE IF EXISTS") and calls[1] == "clear"
    assert calls[2].startswith("CREATE TABLE") and "external_location = 's3://bkt/features/ip_daily_v3/'" in calls[2]
    assert "partitioned_by = ARRAY['event_date']" in calls[2] and "ip_day_id" in calls[2]


def test_clear_prefix_deletes_only_the_feature_prefix():
    s3 = FakeS3(listing=["features/ip_daily_v3/event_date=2026-12-01/a.parquet", "features/ip_daily_v3/event_date=2026-12-02/b.parquet"])
    assert refresh.clear_prefix("features/ip_daily_v3/", s3=s3) == 2
    assert len(s3.deleted) == 2
    for bad in ("", "raw/greynoise/sessions/", "features/", "curated/"):
        with pytest.raises(refresh.RefreshError, match="refusing"):
            refresh.clear_prefix(bad, s3=s3)


def test_run_query_reports_failure_and_timeout():
    class Athena:
        def __init__(self, state):
            self.state = state

        def start_query_execution(self, **kw):
            return {"QueryExecutionId": "q1"}

        def get_query_execution(self, QueryExecutionId):
            return {"QueryExecution": {"Status": {"State": self.state, "StateChangeReason": "boom"}}}

    assert refresh.run_query("select 1", athena=Athena("SUCCEEDED")) == "q1"
    with pytest.raises(refresh.RefreshError, match="FAILED: boom"):
        refresh.run_query("select 1", athena=Athena("FAILED"))
    with pytest.raises(refresh.RefreshError, match="timed out"):
        refresh.run_query("select 1", wait_s=6, athena=Athena("RUNNING"), sleep=lambda s: None)


def test_to_record_omits_blanks_and_plain_numbers_stay():
    record = refresh.to_record({"source_ip": "1.2.3.4", "f_a": "", "f_b": "1.0E-4", "f_c": "5", "f_d": "2.5"})
    assert {r["FeatureName"]: r["ValueAsString"] for r in record} == {"source_ip": "1.2.3.4", "f_b": "0.0001", "f_c": "5", "f_d": "2.5"}


def test_days_to_load_first_run_catch_up_override_and_cap():
    last = date(2026, 12, 13)
    assert refresh.days_to_load({}, {}, last) == [date(2026, 12, 11), date(2026, 12, 12), date(2026, 12, 13)]
    assert refresh.days_to_load({}, {"loaded_through": "2026-12-12"}, last) == [date(2026, 12, 11), date(2026, 12, 12), date(2026, 12, 13)]
    assert refresh.days_to_load({}, {"loaded_through": "2026-12-09"}, last)[0] == date(2026, 12, 8)
    assert refresh.days_to_load({"from": "2026-12-13"}, {"loaded_through": "2026-12-01"}, last) == [last]
    assert len(refresh.days_to_load({"from": "2026-01-01"}, {}, last)) == refresh.MAX_LOAD_DAYS


def test_load_puts_each_days_rows_and_records_progress(monkeypatch):
    monkeypatch.setattr(refresh, "query_rows", lambda sql, **kw: [{"ip_day_id": "a#" + sql[-12:-2], "source_ip": "1.1.1.1", "f_x": "1.0E-3"}])
    s3, runtime = FakeS3(), FakeRuntime()
    out = refresh.load_feature_store({"date": "2026-12-13"}, s3=s3, runtime=runtime)
    assert out["loaded_through"] == "2026-12-13" and out["records"] == 3 and len(out["per_day"]) == 3
    assert all(group == refresh.FEATURE_GROUP for group, _ in runtime.records)
    assert runtime.records[0][1]["f_x"] == "0.001"
    assert s3.puts[-1][0] == "state/feature_refresh.json" and s3.puts[-1][1]["loaded_through"] == "2026-12-13"


def test_load_failure_raises_and_does_not_advance_the_state(monkeypatch):
    monkeypatch.setattr(refresh, "query_rows", lambda sql, **kw: [{"ip_day_id": "ok", "f_x": "1"}, {"ip_day_id": "bad", "f_x": "2"}])
    s3, runtime = FakeS3(), FakeRuntime(fail_on="bad")
    with pytest.raises(refresh.RefreshError, match="failed to load"):
        refresh.load_feature_store({"date": "2026-12-13"}, s3=s3, runtime=runtime)
    assert s3.puts == []


def test_load_with_saved_state_starts_the_day_before_it(monkeypatch):
    seen = []
    monkeypatch.setattr(refresh, "query_rows", lambda sql, **kw: seen.append(sql) or [])
    s3 = FakeS3({"state/feature_refresh.json": json.dumps({"loaded_through": "2026-12-12"}).encode()})
    refresh.load_feature_store({"date": "2026-12-13"}, s3=s3, runtime=FakeRuntime())
    assert [s.split("'")[1] for s in seen] == ["2026-12-11", "2026-12-12", "2026-12-13"]


def test_lambda_handler_dispatches_and_rejects_unknown_actions(monkeypatch):
    monkeypatch.setitem(refresh.ACTIONS, "check_ingest", lambda event: {"ok": True})
    assert refresh.lambda_handler({"action": "check_ingest"}) == {"ok": True}
    with pytest.raises(refresh.RefreshError, match="unknown action"):
        refresh.lambda_handler({"action": "drop_everything"})
