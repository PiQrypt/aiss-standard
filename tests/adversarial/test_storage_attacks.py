# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
"""
Attacks on the local event storage: damaged files, concurrent writers, hostile agent names.
Every test runs in a temporary home: the real ~/.aiss is never touched.
"""

import json
import logging
import os
import stat
import subprocess
import sys
import textwrap
import time
import traceback
from pathlib import Path

import pytest

import aiss
import aiss.agent_registry as reg
import aiss.memory as mem
from aiss import statefile

REPO_ROOT = Path(__file__).resolve().parents[2]
MARKER = "PAYLOAD-MARKER-7f3a9c"


@pytest.fixture(autouse=True)
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("HOME", str(h))
    monkeypatch.setenv("USERPROFILE", str(h))
    pd = h / ".aiss"
    monkeypatch.setattr(mem, "AISS_DIR", pd)
    monkeypatch.setattr(mem, "EVENTS_PLAIN_DIR", pd / "events" / "plain")
    monkeypatch.setattr(mem, "EVENTS_ENC_DIR", pd / "events" / "encrypted")
    monkeypatch.setattr(mem, "CONFIG_FILE", pd / "config.json")
    monkeypatch.setattr(reg, "PIQRYPT_DIR", pd)
    monkeypatch.setattr(reg, "AGENTS_DIR", pd / "agents")
    monkeypatch.setattr(reg, "REGISTRY_FILE", pd / "registry.json")
    return h


def _event(payload):
    priv, pub = aiss.generate_keypair()
    return aiss.stamp_event(priv, aiss.derive_agent_id(pub), payload)


def _truncate(path):
    path.write_bytes(path.read_bytes()[:-20])
    return path.read_bytes()


def _store_target(kind, tmp_path):
    """Return (keyword arguments for store/load, folder of the month files)."""
    if kind == "agent":
        return {"agent_name": "victim"}, mem._get_plain_dir("victim")
    base = tmp_path / "base"
    return {"base_dir": str(base)}, base / "events" / "plain"


@pytest.mark.parametrize("kind", ["agent", "base_dir"])
def test_damaged_month_file_is_never_overwritten(kind, tmp_path):
    kwargs, folder = _store_target(kind, tmp_path)
    mem.store_event(_event({"n": 0}), **kwargs)
    month_file = next(folder.glob("*.json"))
    before = _truncate(month_file)

    with pytest.raises(statefile.StateFileUnreadable):
        mem.store_event(_event({"n": 1}), **kwargs)

    assert month_file.read_bytes() == before


@pytest.mark.parametrize("kind", ["agent", "base_dir"])
def test_refusal_reveals_no_payload_content(kind, tmp_path, monkeypatch, capfd):
    """Neither the error nor any log line may carry what a payload contains."""
    records = []

    class Collect(logging.Handler):
        def emit(self, record):
            records.append(record.getMessage())

    handler = Collect(level=logging.DEBUG)
    for name, logger in list(logging.Logger.manager.loggerDict.items()):
        if name.startswith("aiss") and isinstance(logger, logging.Logger):
            monkeypatch.setattr(logger, "level", logging.DEBUG)
            monkeypatch.setattr(logger, "handlers", logger.handlers + [handler])
            logger.manager._clear_cache()

    kwargs, folder = _store_target(kind, tmp_path)
    mem.store_event(_event({"secret": MARKER}), **kwargs)
    month_file = next(folder.glob("*.json"))
    _truncate(month_file)
    assert MARKER.encode() in month_file.read_bytes()

    with pytest.raises(statefile.StateFileUnreadable) as caught:
        mem.store_event(_event({"secret": MARKER}), **kwargs)
    with pytest.raises(statefile.StateFileUnreadable) as strict:
        mem.load_events(strict=True, **kwargs)
    mem.load_events(**kwargs)

    for info in (caught, strict):
        error = info.value
        assert MARKER not in str(error)
        assert MARKER not in repr(error)
        assert MARKER not in "".join(
            traceback.format_exception(type(error), error, error.__traceback__)
        )
    out, err = capfd.readouterr()
    assert MARKER not in out + err
    assert not [line for line in records if MARKER in line]
    if kind == "agent":
        # Proves the capture works: the tolerant load warns about the damaged file.
        assert any(month_file.name in line for line in records)


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
@pytest.mark.parametrize("kind", ["agent", "base_dir"])
def test_month_file_is_owner_only(kind, tmp_path):
    kwargs, folder = _store_target(kind, tmp_path)
    mem.store_event(_event({"n": 0}), **kwargs)

    month_file = next(folder.glob("*.json"))
    assert stat.S_IMODE(month_file.stat().st_mode) == 0o600


def test_four_processes_lose_no_event(home, tmp_path):
    priv, pub = aiss.generate_keypair()
    agent_id = aiss.derive_agent_id(pub)
    gate = tmp_path / "gate"
    gate.mkdir()
    # Start barrier: no writer begins before all four have imported the package.
    code = textwrap.dedent("""
        import sys, time
        from pathlib import Path
        import aiss
        from aiss import memory
        priv = bytes.fromhex(sys.argv[1]); agent_id = sys.argv[2]
        worker = sys.argv[3]; gate = Path(sys.argv[4])
        (gate / ("ready" + worker)).write_text("x")
        deadline = time.time() + 60
        while not (gate / "go").exists() and time.time() < deadline:
            time.sleep(0.005)
        for i in range(25):
            event = aiss.stamp_event(priv, agent_id, {"w": worker, "i": i},
                                     previous_hash="0" * 64)
            memory.store_event(event, agent_name="busy")
    """)
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home),
               PYTHONPATH=str(REPO_ROOT), PYTHONUTF8="1")
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", code, priv.hex(), agent_id, str(k), str(gate)],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        for k in range(4)
    ]
    deadline = time.time() + 60
    while len(list(gate.glob("ready*"))) < 4 and time.time() < deadline:
        time.sleep(0.02)
    (gate / "go").write_text("x")
    for p in procs:
        _, err = p.communicate(timeout=240)
        assert p.returncode == 0, err.decode("utf-8", "replace")

    events = []
    for month_file in mem._get_plain_dir("busy").glob("*.json"):
        events.extend(json.loads(month_file.read_text(encoding="utf-8")))
    assert len(events) == 100
    assert len({e["nonce"] for e in events}) == 100


@pytest.mark.parametrize("kind", ["agent", "base_dir"])
def test_strict_load_raises_on_a_damaged_file(kind, tmp_path):
    kwargs, folder = _store_target(kind, tmp_path)
    mem.store_event(_event({"n": 0}), **kwargs)
    _truncate(next(folder.glob("*.json")))

    with pytest.raises(statefile.StateFileUnreadable):
        mem.load_events(strict=True, **kwargs)


def test_default_load_keeps_readable_files_and_warns(monkeypatch):
    warnings = []
    monkeypatch.setattr(mem.logger, "warning", lambda msg, *a, **k: warnings.append(msg))
    mem.store_event(_event({"n": "current"}), agent_name="victim")
    folder = mem._get_plain_dir("victim")
    (folder / "2001-01.json").write_text('[{"truncated": ', encoding="utf-8")

    events = mem.load_events(agent_name="victim")

    assert [e["payload"]["n"] for e in events] == ["current"]
    assert any("2001-01.json" in w for w in warnings)


def test_default_base_dir_load_skips_a_damaged_file(tmp_path):
    kwargs, folder = _store_target("base_dir", tmp_path)
    mem.store_event(_event({"n": "current"}), **kwargs)
    (folder / "2001-01.json").write_text('[{"truncated": ', encoding="utf-8")

    assert [e["payload"]["n"] for e in mem.load_events(**kwargs)] == ["current"]


@pytest.mark.parametrize("name", ["../escape", "..\\escape", "/tmp/abs_escape"])
def test_hostile_agent_name_stays_inside_the_agents_folder(name, tmp_path):
    # A first store creates whatever is shared by all agents, so it is not counted below.
    mem.store_event(_event({"n": 0}), agent_name="control")
    before = set(tmp_path.rglob("*"))
    absolute = Path("/tmp/abs_escape")
    absolute_existed = absolute.exists()

    mem.init_memory_dirs(agent_name=name)
    mem.store_event(_event({"n": 1}), agent_name=name)

    agents = reg.AGENTS_DIR.resolve()
    created = set(tmp_path.rglob("*")) - before
    assert created
    assert all(agents in p.resolve().parents for p in created), created
    assert absolute.exists() == absolute_existed
