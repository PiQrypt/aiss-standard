# SPDX-License-Identifier: MIT
# Copyright (c) 2026 PiQrypt Inc.
# e-Soleau: DSO2026006483 (19/02/2026) -- DSO2026009143 (12/03/2026)
"""
Attacks on signed event chains, for AISS-1 (Ed25519) and AISS-2.1 (Ed25519 + ML-DSA-65).

Every test runs offline: socket connections fail while chains are created, stamped and
verified. Hybrid cases need the native post-quantum backend. They are skipped with a stated
reason when it is missing or when an aiss.license module from another install is visible;
when the CI environment variable is set, that skip is a failure instead.
"""

import base64
import copy
import importlib.util
import os
import socket
from pathlib import Path

import pytest

import aiss
import aiss.agent_registry as reg
import aiss.memory as mem
from aiss.crypto import dilithium_liboqs
from aiss.exceptions import InvalidCanonicalJSONError, InvalidChainError
from aiss.identity import (
    derive_agent_id_aiss21,
    export_identity_aiss21,
    generate_keypair,
)
from aiss.stamp_aiss2 import stamp_event_aiss2_hybrid, stamp_genesis_event_aiss2_hybrid

ED25519_ORDER = 2**252 + 27742317777372353535851937790883648493


class NetworkAttempt(Exception):
    pass


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    attempts = []

    def deny(*args, **kwargs):
        attempts.append(args)
        raise NetworkAttempt("network access is not allowed in this test")

    monkeypatch.setattr(socket.socket, "connect", deny)
    monkeypatch.setattr(socket.socket, "connect_ex", deny)
    monkeypatch.setattr(socket, "create_connection", deny)
    yield attempts
    assert not attempts, "the package tried to reach the network"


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


def _hybrid_unavailable():
    if not dilithium_liboqs.NATIVE_AVAILABLE:
        return "native ML-DSA-65 backend missing (needs cryptography>=48)"
    spec = importlib.util.find_spec("aiss.license")
    if spec is not None and Path(spec.origin).parent != Path(aiss.__file__).parent:
        return "a foreign aiss.license is visible: %s" % spec.origin
    return None


class Chain:
    """A four-event chain, its identity, and how to extend or re-identify it."""

    def __init__(self, hybrid):
        self.hybrid = hybrid
        if hybrid:
            self.private, public = generate_keypair()
            self.private_pq, public_pq = dilithium_liboqs.generate_keypair()
            self.agent_id = derive_agent_id_aiss21(public, public_pq)
            self.identity = export_identity_aiss21(self.agent_id, public, public_pq)
            self.events = [stamp_genesis_event_aiss2_hybrid(
                self.private, self.private_pq, public, self.agent_id, {"n": 0},
                public_key_pq=public_pq, tsa_stamp_after=False,
            )]
        else:
            self.private, public = aiss.generate_keypair()
            self.agent_id = aiss.derive_agent_id(public)
            self.identity = aiss.export_identity(self.agent_id, public)
            self.events = [aiss.stamp_genesis_event(
                self.private, public, self.agent_id, {"n": 0}
            )]
        for i in range(1, 4):
            self.events.append(self.stamp({"n": i}, self.events[-1]))

    def stamp(self, payload, previous):
        previous_hash = aiss.compute_event_hash(previous)
        if self.hybrid:
            return stamp_event_aiss2_hybrid(
                self.private, self.private_pq, self.agent_id, payload,
                previous_hash=previous_hash, tsa_stamp_after=False,
            )
        return aiss.stamp_event(
            self.private, self.agent_id, payload, previous_hash=previous_hash
        )

    def copy(self):
        return copy.deepcopy(self.events)

    def verify(self, events, identity=None):
        return aiss.verify_chain(events, identity or self.identity)

    def refuses(self, events, identity=None):
        with pytest.raises(InvalidChainError):
            self.verify(events, identity)


def _require_hybrid():
    reason = _hybrid_unavailable()
    if reason:
        if os.environ.get("CI"):
            pytest.fail("hybrid cases must not be skipped in CI: " + reason)
        pytest.skip(reason)


@pytest.fixture(params=["aiss1", "hybrid"])
def chain(request):
    if request.param == "hybrid":
        _require_hybrid()
    return Chain(hybrid=request.param == "hybrid")


@pytest.fixture
def aiss1():
    return Chain(hybrid=False)


@pytest.fixture
def hybrid():
    _require_hybrid()
    return Chain(hybrid=True)


def test_network_is_blocked(offline):
    with pytest.raises(NetworkAttempt):
        socket.create_connection(("localhost", 9))
    offline.clear()


def test_identity_creation_is_offline(tmp_path):
    created = aiss.create_agent_identity("offline", base_dir=str(tmp_path / "base"))
    assert created["agent_id"]


# ── both profiles ──────────────────────────────────────────────────────────────

def test_intact_chain_verifies(chain):
    assert chain.verify(chain.events)


def test_payload_altered(chain):
    events = chain.copy()
    events[2]["payload"]["n"] = 99
    chain.refuses(events)


def test_timestamp_altered(chain):
    events = chain.copy()
    events[2]["timestamp"] += 1
    chain.refuses(events)


def test_signature_removed(chain):
    events = chain.copy()
    del events[2]["signatures" if chain.hybrid else "signature"]
    chain.refuses(events)


def test_agent_id_replaced(chain):
    events = chain.copy()
    events[2]["agent_id"] = "A" * len(chain.agent_id)
    chain.refuses(events)


def test_other_agents_identity(chain):
    other = Chain(chain.hybrid)
    chain.refuses(chain.events, other.identity)


def test_unsigned_field_injected(chain):
    events = chain.copy()
    events[2]["note"] = "injected"
    chain.refuses(events)


def test_last_event_replayed(chain):
    chain.refuses(chain.events + [copy.deepcopy(chain.events[-1])])


def test_fork_inserted(chain):
    fork = chain.stamp({"n": "fork"}, chain.events[1])
    chain.refuses(chain.events[:3] + [fork] + chain.events[3:])


def test_fake_trusted_timestamp_is_accepted_by_design(chain):
    """
    trusted_timestamp is outside the signed message, so chain verification accepts any
    value there. It proves nothing on its own: only a verified TSA token does.
    """
    events = chain.copy()
    events[2]["trusted_timestamp"] = {"tsa": "fake", "token": "AAAA", "time": 1}
    assert chain.verify(events)


def test_nan_refused_at_stamp_time(chain):
    with pytest.raises(InvalidCanonicalJSONError):
        chain.stamp({"x": float("nan")}, chain.events[-1])


# ── AISS-1 ─────────────────────────────────────────────────────────────────────

def test_aiss1_relabelled_as_aiss21(aiss1):
    events = aiss1.copy()
    events[1]["version"] = "AISS-2.1"
    aiss1.refuses(events)


def test_non_canonical_ed25519_signature(aiss1):
    """s + L verifies under the raw equation and must still be refused."""
    events = aiss1.copy()
    encoded = events[2]["signature"]
    prefix = "base64:" if encoded.startswith("base64:") else ""
    raw = base64.b64decode(encoded[len(prefix):])
    assert len(raw) == 64
    s = int.from_bytes(raw[32:], "little") + ED25519_ORDER
    forged = raw[:32] + s.to_bytes(32, "little")
    events[2]["signature"] = prefix + base64.b64encode(forged).decode("ascii")
    aiss1.refuses(events)


# ── AISS-2.1 ───────────────────────────────────────────────────────────────────

def test_hybrid_all_signatures_removed(hybrid):
    events = hybrid.copy()
    for event in events:
        del event["signatures"]
    hybrid.refuses(events)


def test_hybrid_post_quantum_signature_removed(hybrid):
    events = hybrid.copy()
    for event in events:
        del event["signatures"]["post_quantum"]
    hybrid.refuses(events)


def test_hybrid_relabelled_as_aiss1(hybrid):
    events = hybrid.copy()
    for event in events:
        event["version"] = "AISS-1.0"
    hybrid.refuses(events)


@pytest.mark.parametrize("value", [2**53 + 1, 2**70])
def test_hybrid_large_integer_refused_at_stamp_time(hybrid, value):
    with pytest.raises(InvalidCanonicalJSONError):
        hybrid.stamp({"x": value}, hybrid.events[-1])
