import json

import pytest

from strix.core import manager_handoff


def test_a_request_is_filed_and_reads_back_as_requested(tmp_path):
    manager_handoff.request(tmp_path, "vuln-0001", "SQL injection", "Please fix it")
    assert manager_handoff.states(tmp_path) == {
        "vuln-0001": {
            "status": "requested",
            "requested_at": pytest.approx(manager_handoff.states(tmp_path)["vuln-0001"]["requested_at"]),
            "sent_at": None,
            "project": None,
        }
    }
    saved = json.loads((tmp_path / "manager" / "vuln-0001.json").read_text())
    assert saved["message"] == "Please fix it" and saved["title"] == "SQL injection"


def test_asking_again_before_pickup_replaces_the_message(tmp_path):
    manager_handoff.request(tmp_path, "v1", "t", "old")
    manager_handoff.request(tmp_path, "v1", "t", "new")
    assert json.loads((tmp_path / "manager" / "v1.json").read_text())["message"] == "new"


def test_a_finding_already_sent_is_not_queued_again(tmp_path):
    manager_handoff.request(tmp_path, "v1", "t", "msg")
    path = tmp_path / "manager" / "v1.json"
    record = json.loads(path.read_text())
    path.write_text(json.dumps({**record, "status": "sent", "sent_at": 5, "project": "Shop"}))

    again = manager_handoff.request(tmp_path, "v1", "t", "msg again")

    assert again["status"] == "sent"
    assert json.loads(path.read_text())["message"] == "msg"
    assert manager_handoff.states(tmp_path)["v1"]["project"] == "Shop"


@pytest.mark.parametrize("bad", ["", "../x", "a/b", "a b", "x" * 81, ".."])
def test_unsafe_finding_ids_are_refused(tmp_path, bad):
    with pytest.raises(ValueError):
        manager_handoff.request(tmp_path, bad, "t", "m")
    assert not (tmp_path / "manager").exists()


def test_no_requests_reads_as_empty_and_junk_files_are_skipped(tmp_path):
    assert manager_handoff.states(tmp_path) == {}
    (tmp_path / "manager").mkdir()
    (tmp_path / "manager" / "bad.json").write_text("not json")
    assert manager_handoff.states(tmp_path) == {}
