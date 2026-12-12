import json

import pytest

from casezero import reader
from casezero.reader import iter_records


def _read(path):
    issues = []
    records = list(iter_records(path, path.name, issues))
    return records, issues


@pytest.fixture
def small_chunks(monkeypatch):
    monkeypatch.setattr(reader, "CHUNK_CHARS", 7)


def test_array_split_across_many_chunks(tmp_path, small_chunks):
    items = [{"Id": n, "Text": "a, b ] } [ { \"q\"", "Nested": {"list": [1, 2, {"x": "]"}]}} for n in range(200)]
    path = tmp_path / "a.json"
    path.write_text(json.dumps(items, indent=2), encoding="utf-8-sig")
    records, issues = _read(path)
    assert issues == []
    assert [r for _, r in records] == items
    assert records[5][0] == "index:5"


def test_compact_array_and_empty_array(tmp_path, small_chunks):
    path = tmp_path / "a.json"
    path.write_text(json.dumps([{"a": 1}, {"b": 2}], separators=(",", ":")))
    assert [r for _, r in _read(path)[0]] == [{"a": 1}, {"b": 2}]
    path.write_text("  [ \n ]  ")
    assert _read(path) == ([], [])


def test_unclosed_array_keeps_complete_records(tmp_path, small_chunks):
    path = tmp_path / "a.json"
    path.write_text('[{"a": 1}, {"b": 2}')
    records, issues = _read(path)
    assert [r for _, r in records] == [{"a": 1}, {"b": 2}]
    assert issues[0].reason == "invalid JSON: the array is not closed"


def test_truncated_record_is_reported(tmp_path, small_chunks):
    path = tmp_path / "a.json"
    path.write_text('[{"a": 1}, {"b": ')
    records, issues = _read(path)
    assert len(records) == 1
    assert issues[0].locator == "index:1"
    assert issues[0].reason.startswith("invalid JSON")


def test_non_object_items_are_reported(tmp_path):
    path = tmp_path / "a.json"
    path.write_text('[{"a": 1}, 7, "x", {"b": 2}]')
    records, issues = _read(path)
    assert [loc for loc, _ in records] == ["index:0", "index:3"]
    assert [i.locator for i in issues] == ["index:1", "index:2"]


def test_oversized_record_stops_the_file(tmp_path, monkeypatch, small_chunks):
    monkeypatch.setattr(reader, "MAX_LINE_BYTES", 50)
    path = tmp_path / "a.json"
    path.write_text(json.dumps([{"a": 1}, {"big": "x" * 500}, {"c": 3}]))
    records, issues = _read(path)
    assert [r for _, r in records] == [{"a": 1}]
    assert "size limit" in issues[0].reason


def test_large_array_streams_without_whole_file_buffer(tmp_path):
    items = [{"Id": n, "Payload": "y" * 200} for n in range(30_000)]  # ~7 MB, several chunks
    path = tmp_path / "a.json"
    path.write_text(json.dumps(items))
    count = 0
    for _, record in iter_records(path, "a.json", []):
        assert record["Id"] == count
        count += 1
    assert count == len(items)
