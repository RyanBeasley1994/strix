import asyncio
import json
import time

from strix.core import steering


class FakeCoordinator:
    def __init__(self, known):
        self.known = set(known)
        self.sent = []

    async def send(self, agent_id, message):
        if agent_id not in self.known:
            return False
        self.sent.append((agent_id, message))
        return True


def test_queued_message_reaches_the_agent_and_is_filed(tmp_path):
    steering.enqueue(tmp_path, "root", "look at the admin panel")
    coord = FakeCoordinator({"root"})
    assert asyncio.run(steering.deliver_pending(tmp_path, coord)) == 1
    assert coord.sent == [
        ("root", {"from": "user", "content": "look at the admin panel", "type": "instruction"})
    ]
    assert not list(steering.inbox_dir(tmp_path).glob("*.json"))
    (done,) = steering.done_dir(tmp_path).glob("*.json")
    assert json.loads(done.read_text())["status"] == "delivered"


def test_unknown_agent_is_retried_then_filed_failed(tmp_path):
    steering.enqueue(tmp_path, "ghost", "hello")
    coord = FakeCoordinator({"root"})
    assert asyncio.run(steering.deliver_pending(tmp_path, coord)) == 0
    assert len(list(steering.inbox_dir(tmp_path).glob("*.json"))) == 1
    later = time.time() + steering.GIVE_UP_SECONDS + 5
    assert asyncio.run(steering.deliver_pending(tmp_path, coord, now=later)) == 0
    assert not list(steering.inbox_dir(tmp_path).glob("*.json"))
    (done,) = steering.done_dir(tmp_path).glob("*.json")
    assert json.loads(done.read_text())["status"] == "failed"


def test_messages_arrive_in_order_and_junk_is_dropped(tmp_path):
    steering.enqueue(tmp_path, "root", "first")
    steering.enqueue(tmp_path, "root", "second")
    (steering.inbox_dir(tmp_path) / "0-bad.json").write_text("not json")
    coord = FakeCoordinator({"root"})
    assert asyncio.run(steering.deliver_pending(tmp_path, coord)) == 2
    assert [m["content"] for _, m in coord.sent] == ["first", "second"]


def test_request_resume_writes_a_file_the_runner_can_pick_up(tmp_path):
    steering.request_resume(tmp_path, "go deeper on the admin panel")
    saved = json.loads(steering.resume_request_path(tmp_path).read_text())
    assert saved["message"] == "go deeper on the admin panel"
    assert "requested_at" in saved
    # A later request overwrites rather than piling up: only one resume makes sense at a time.
    steering.request_resume(tmp_path, "actually focus on the API")
    assert json.loads(steering.resume_request_path(tmp_path).read_text())["message"] == "actually focus on the API"


def test_a_resume_request_carries_only_valid_depth_and_caps(tmp_path):
    steering.request_resume(
        tmp_path, "go deeper", {"mode": "deep", "budget": 25, "minutes": 180, "extra": "x"}
    )
    saved = json.loads(steering.resume_request_path(tmp_path).read_text())
    assert (saved["message"], saved["mode"], saved["budget"], saved["minutes"]) == ("go deeper", "deep", 25.0, 180)
    assert "extra" not in saved


def test_bad_resume_options_are_dropped_not_trusted(tmp_path):
    cleaned = steering.clean_resume_options(
        {"mode": "insane", "budget": -3, "minutes": 99999}
    )
    assert cleaned == {}
    assert steering.clean_resume_options({"budget": True, "minutes": "60"}) == {}
    assert steering.clean_resume_options(None) == {}


def test_a_resume_request_carries_aggressive_only_when_it_is_really_a_bool(tmp_path):
    steering.request_resume(tmp_path, "go deeper", {"aggressive": True})
    saved = json.loads(steering.resume_request_path(tmp_path).read_text())
    assert saved["aggressive"] is True
    assert steering.clean_resume_options({"aggressive": "yes"}) == {}
    assert steering.clean_resume_options({"aggressive": False}) == {"aggressive": False}
