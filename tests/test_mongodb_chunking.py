"""Oversized reports: MongoDB.run() must store them (chunked or lossy) instead of dropping them."""

from types import SimpleNamespace

import pytest
from bson import BSON
from pymongo.errors import DocumentTooLarge

import lib.cuckoo.common.hooks as hooks_mod
import modules.reporting.mongodb as mongodb_mod
from lib.cuckoo.common.exceptions import CuckooReportError

# Stand-in for MongoDB's 16MB cap, enforced the way pymongo does: client-side DocumentTooLarge.
LIMIT = 20000


@pytest.fixture
def db(monkeypatch):
    stored = {"analysis": [], "analysis_chunks": []}

    def insert_one(coll, doc):
        if len(BSON.encode(doc)) > LIMIT:
            raise DocumentTooLarge(f"BSON document too large ({len(BSON.encode(doc))} bytes)")
        stored[coll].append(doc)
        return SimpleNamespace(inserted_id=len(stored[coll]))

    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", insert_one)
    monkeypatch.setattr(mongodb_mod, "mongo_delete_data", lambda ids: None)
    monkeypatch.setattr(mongodb_mod, "mongo_delete_many", lambda coll, query: None)
    monkeypatch.setattr(mongodb_mod, "get_json_document", lambda results, path: results)
    monkeypatch.setattr(mongodb_mod, "insert_calls", lambda report, mongodb: [])
    monkeypatch.setattr(mongodb_mod.MongoDB, "_ensure_schema", classmethod(lambda cls: None))
    monkeypatch.setattr(hooks_mod, "run_report_hooks", lambda *a, **k: None)
    monkeypatch.setitem(mongodb_mod.reporting_conf.mongodb, "dump_iocs", False)
    return stored


def big_report():
    return {"info": {"id": 4242}, "strings": ["A" * 10000] * 3, "network": {"hosts": ["1.2.3.4"]}}


def run(options):
    reporter = mongodb_mod.MongoDB()
    reporter.options = options
    reporter.run(big_report())


def test_chunking_off_fix_large_docs_on_stores_report_without_largest_key(db):
    run({"chunk_large_docs": False, "fix_large_docs": True})
    assert len(db["analysis"]) == 1
    doc = db["analysis"][0]
    assert "strings" not in doc
    assert doc["network"]["hosts"] == ["1.2.3.4"]


def test_both_off_raises_instead_of_storing(db):
    with pytest.raises(CuckooReportError):
        run({"chunk_large_docs": False, "fix_large_docs": False})
    assert db["analysis"] == []


def test_chunking_on_moves_largest_section_to_chunks(db):
    run({"chunk_large_docs": True, "chunk_large_docs_target_bytes": 10000, "chunk_large_docs_min_section_bytes": 1000, "analysis_chunks_bytes": 8000})
    doc = db["analysis"][0]
    assert doc["strings"]["__chunked__"] is True
    assert b"".join(part["data"] for part in db["analysis_chunks"]).count(b"A" * 10000) == 3
    assert doc["network"]["hosts"] == ["1.2.3.4"]


def test_field_update_chunks_on_client_side_too_large(monkeypatch):
    updates, chunks = [], []

    def update_one(coll, query, update, **kwargs):
        if len(BSON.encode(update)) > LIMIT:
            raise DocumentTooLarge("BSON document too large")
        updates.append(update)

    monkeypatch.setattr(mongodb_mod, "mongo_update_one", update_one)
    monkeypatch.setattr(mongodb_mod, "mongo_insert_one", lambda coll, doc: chunks.append(doc) or SimpleNamespace(inserted_id=len(chunks)))
    monkeypatch.setattr(mongodb_mod, "mongo_delete_many", lambda coll, query: None)

    reporter = mongodb_mod.MongoDB()
    reporter.options = {"chunk_large_docs": False}
    with pytest.raises(DocumentTooLarge):
        reporter._set_analysis_field_with_chunk_fallback(obj_id=1, task_id=4242, field_path="strings", value=["A" * 10000] * 3)
    assert chunks == []

    reporter.options = {"chunk_large_docs": True}
    reporter._set_analysis_field_with_chunk_fallback(obj_id=1, task_id=4242, field_path="strings", value=["A" * 10000] * 3)
    assert updates[0]["$set"]["strings"]["__chunked__"] is True
    assert chunks

