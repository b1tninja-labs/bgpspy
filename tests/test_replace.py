"""An atomic replace waits out a Windows sharing conflict, and still fails if it persists."""

from __future__ import annotations

import hashlib
import os
import pathlib
import sys
from typing import IO

import pytest

from bgpspy import _replace
from bgpspy.archive.indexfile import DumpIndex, read_index, write_index
from bgpspy.feeds.routeviews import Ledger
from bgpspy.feeds.state import Checkpoint, StateStore

windows = pytest.mark.skipif(sys.platform != "win32", reason="Windows sharing rules")
H = hashlib.sha256(b"consumed").hexdigest()


def cp(offset):
    return Checkpoint("s", "p", offset, H, "2026-11-12T10:00:00+00:00")


class Holder:
    """Holds files open as a reader does, and lets go at the first retry delay."""

    def __init__(self, monkeypatch, *, release=True):
        self.held: list[IO[bytes]] = []
        self.delays = 0
        self.release = release
        monkeypatch.setattr(_replace.time, "sleep", self.sleep)

    def hold(self, path):
        self.held.append(open(path, "rb"))  # noqa: SIM115 - closed by sleep or close

    def sleep(self, _seconds):
        self.delays += 1
        if self.release:
            self.close()

    def close(self):
        while self.held:
            self.held.pop().close()


@windows
def test_checkpoint_outlasts_a_reader_of_the_target(tmp_path, monkeypatch):
    store = StateStore(tmp_path)
    store.checkpoint(cp(1))
    holder = Holder(monkeypatch)
    holder.hold(store._path("s"))
    store.checkpoint(cp(2))
    assert holder.delays == 1
    assert store.resume("s") == cp(2)
    assert list(tmp_path.iterdir()) == [store._path("s")]


@windows
def test_checkpoint_outlasts_a_holder_of_the_temporary_file(tmp_path, monkeypatch):
    holder = Holder(monkeypatch)
    real = os.replace

    def scanned(source, target):
        if not holder.delays:
            holder.hold(source)
        real(source, target)

    monkeypatch.setattr(os, "replace", scanned)
    store = StateStore(tmp_path)
    store.checkpoint(cp(1))
    assert holder.delays == 1
    assert store.resume("s") == cp(1)
    assert list(tmp_path.iterdir()) == [store._path("s")]


@windows
def test_checkpoint_still_raises_and_keeps_the_old_one_if_held(tmp_path, monkeypatch):
    store = StateStore(tmp_path)
    store.checkpoint(cp(1))
    holder = Holder(monkeypatch, release=False)
    holder.hold(store._path("s"))
    try:
        with pytest.raises(PermissionError):
            store.checkpoint(cp(2))
    finally:
        holder.close()
    assert holder.delays == len(_replace._DELAYS)
    assert store.resume("s") == cp(1)
    assert list(tmp_path.iterdir()) == [store._path("s")]


@windows
def test_ledger_outlasts_a_reader_of_the_target(tmp_path, monkeypatch):
    data = tmp_path / "updates.bz2"
    data.write_bytes(b"x")
    ledger = Ledger(tmp_path / "ledger.json")
    ledger.check(data, collector="a")
    holder = Holder(monkeypatch)
    holder.hold(ledger.path)
    ledger.check(data, collector="b")
    assert holder.delays == 1
    assert Ledger(ledger.path).pinned(data.name, collector="b") is not None


@windows
def test_index_write_outlasts_a_reader_of_the_target(tmp_path, monkeypatch):
    path = tmp_path / "dump.idx"
    write_index(path, DumpIndex("c", "old", 1, 0, 0, 0, {}, {}))
    holder = Holder(monkeypatch)
    holder.hold(path)
    write_index(path, DumpIndex("c", "new", 2, 0, 0, 0, {}, {}))
    assert holder.delays == 1
    assert read_index(path).name == "new"
    assert list(tmp_path.iterdir()) == [path]


def test_resume_reads_again_after_a_sharing_conflict(tmp_path, monkeypatch):
    store = StateStore(tmp_path)
    store.checkpoint(cp(1))
    real = pathlib.Path.read_bytes
    calls = []

    def denied_once(path):
        calls.append(path)
        if len(calls) == 1:
            raise PermissionError("sharing conflict")
        return real(path)

    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(_replace.time, "sleep", lambda _s: None)
    monkeypatch.setattr(pathlib.Path, "read_bytes", denied_once)
    assert store.resume("s") == cp(1)


def test_permission_error_is_not_retried_off_windows(monkeypatch):
    calls = []

    def denied():
        calls.append(1)
        raise PermissionError("no")

    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(PermissionError):
        _replace.retry_denied(denied)
    assert len(calls) == 1
