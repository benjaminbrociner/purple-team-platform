"""Multi-step operations and blind exercises (offensive/operations.py)."""

import asyncio
import os
import random
from datetime import datetime, timezone

import pytest

from offensive import operations as ops
from offensive.command_generator import CATALOG


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr(ops, "OPS_DIR", str(tmp_path / "ops"))
    monkeypatch.setattr(ops, "ACTIVE_FILE", str(tmp_path / "active.json"))


def fake_run(record):
    async def run_fn(tid, target, op_id):
        record.append((tid, op_id))
        return 200, {"executed_at": datetime.now(timezone.utc).isoformat(), "outcome": "executed", "command": f"run {tid}"}
    return run_fn


def finish(op, record=None):
    op["delay"] = 0
    asyncio.run(ops.run(op, fake_run(record if record is not None else [])))
    return ops.load(op["id"])


def test_every_scenario_uses_real_catalog_techniques():
    for sid, s in ops.SCENARIOS.items():
        assert len(s["steps"]) >= 4, sid
        for t in s["steps"]:
            assert t in CATALOG, (sid, t)


def test_open_operation_runs_every_step_in_order():
    op = ops.create("privesc-hunt", delay=1)
    record = []
    op = finish(op, record)
    assert [t for t, _ in record] == ops.SCENARIOS["privesc-hunt"]["steps"]
    assert all(oid == op["id"] for _, oid in record)                     # receipts tagged with the operation
    assert op["status"] == "finished" and all(s["status"] == "done" for s in op["steps"])


def test_only_one_operation_at_a_time():
    ops.create("recon-sweep")
    with pytest.raises(ValueError):
        ops.create("lotl-c2")


def test_blind_exercise_hides_the_answer_until_submitted():
    op = ops.create("random", blind=True, size=3, rng=random.Random(7))
    assert os.path.exists(ops.ACTIVE_FILE)                                # validation API withholds attribution
    pub = ops.public(op)
    assert pub["name"] == "Blind exercise" and "scenario" not in pub
    assert all(set(s) == {"n", "status"} for s in pub["steps"])
    with pytest.raises(ValueError):
        ops.create("recon-sweep")                                          # must answer first
    finish(op)
    done = ops.submit(op["id"], [], lambda t, since: {"detected": False})
    assert done["revealed"] and not os.path.exists(ops.ACTIVE_FILE)


def test_size_trims_but_keeps_attack_order():
    op = ops.create("cred-theft-exfil", size=3, rng=random.Random(1))
    steps = [s["technique_id"] for s in op["steps"]]
    full = ops.SCENARIOS["cred-theft-exfil"]["steps"]
    assert len(steps) == 3 and steps == [t for t in full if t in steps]


def test_size_can_pad_with_other_host_techniques():
    op = ops.create("privesc-hunt", size=8, rng=random.Random(3))
    ids = [s["technique_id"] for s in op["steps"]]
    assert len(ids) == len(set(ids)) == 8
    assert all(CATALOG[t].get("scope", "host") == "host" for t in ids)


def test_scoring_separates_sensor_gaps_from_analyst_gaps():
    op = finish(ops.create("privesc-hunt", blind=True))
    key = [s["technique_id"] for s in op["steps"]]          # T1083 T1548.001 T1574.006 T1078 T1003.008
    detected = {key[0], key[1]}
    detect = lambda tid, since: {"detected": tid in detected, "rule_name": "r"}
    answer = [key[0], key[2], "T1059"]                       # found one detected, one undetected; one wrong
    sc = ops.submit(op["id"], answer, detect)["score"]
    assert sc["found"] == [key[0], key[2]] and sc["wrong"] == ["T1059"]
    assert sc["recall"] == 0.4 and sc["precision"] == round(2 / 3, 3)
    lessons = {s["technique_id"]: s["lesson"] for s in sc["steps"]}
    assert lessons[key[0]] == "caught by sensors and by you"
    assert lessons[key[1]] == "sensors alerted, but you missed it: a triage gap"
    assert lessons[key[2]] == "no alert, yet you found it: good hunting"
    assert lessons[key[3]] == "no alert and not found: a detection gap"


def test_naming_the_parent_technique_counts():
    op = finish(ops.create("lotl-c2"))                       # contains T1059.006
    sc = ops.score(op, ["T1059"], lambda t, s: {"detected": False})
    assert "T1059.006" in sc["found"] and sc["wrong"] == []


def test_cannot_answer_twice_or_while_running():
    op = ops.create("recon-sweep", blind=True)
    with pytest.raises(ValueError):
        ops.submit(op["id"], ["T1082"], lambda t, s: {"detected": True})   # still running
    finish(op)
    ops.submit(op["id"], ["T1082"], lambda t, s: {"detected": True})
    with pytest.raises(ValueError):
        ops.submit(op["id"], ["T1033"], lambda t, s: {"detected": True})


def test_restart_marks_running_operations_interrupted():
    op = ops.create("recon-sweep")
    ops.mark_interrupted()
    assert ops.load(op["id"])["status"] == "interrupted"


def test_noise_commands_are_recorded_for_the_reveal():
    op = ops.create("privesc-hunt", blind=True, noise=True)
    op = finish(op)
    assert op["noise_runs"] and all(n["command"] in ops.NOISE for n in op["noise_runs"])


def test_padding_never_reorders_the_scenarios_own_steps():
    for seed in range(20):
        op = ops.create("cred-theft-exfil", size=9, rng=random.Random(seed))
        ids = [s["technique_id"] for s in op["steps"]]
        own = [t for t in ids if t in ops.SCENARIOS["cred-theft-exfil"]["steps"]]
        assert own == ops.SCENARIOS["cred-theft-exfil"]["steps"], seed
        os.remove(ops._path(op["id"]))           # one operation at a time
