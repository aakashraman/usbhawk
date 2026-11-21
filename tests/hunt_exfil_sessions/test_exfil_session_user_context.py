"""Who was at the PC when the stick went in? Account attribution and the state of each logon at plug-in time.

USBHawk attributes a session to Windows accounts, not people. Two things make that honest:
  * a lock (4800) does not end a logon: a stick plugged in after the matching unlock (4801) is still that user's;
  * each account carries its state when the stick was connected: console or RDP (4624 LogonType 10), and the screen
    locked or unlocked (4800/4801, which need "Audit Other Logon/Logoff Events"; without them the state is unknown).
A stick plugged into a locked PC, or while the only session is remote, was not necessarily plugged in by that account.
"""

import csv
import json

from usbhawk.model import CONNECT, DISCONNECT, Event, Evidence
from usbhawk.output import print_sessions, session_to_ecs, write_csv
from usbhawk.parsers.evtx_logs import _on_logon
from usbhawk.sessions import build_sessions

from conftest import utc

SERIAL = "60A44C413D5FF380E95A0B7D"


def logon(ev, ts, logon_type=2, user="j.doe", lid="0x3e7a1"):
    _on_logon(ev, ts, 4624, {"TargetUserName": user, "TargetDomainName": "NW", "LogonType": str(logon_type),
                             "TargetLogonId": lid})


def lock(ev, ts, user="j.doe", lid="0x3e7a1"):
    _on_logon(ev, ts, 4800, {"TargetUserName": user, "TargetDomainName": "NW", "TargetLogonId": lid})


def unlock(ev, ts, user="j.doe", lid="0x3e7a1"):
    _on_logon(ev, ts, 4801, {"TargetUserName": user, "TargetDomainName": "NW", "TargetLogonId": lid})


def logoff(ev, ts, user="j.doe", lid="0x3e7a1"):
    _on_logon(ev, ts, 4634, {"TargetUserName": user, "TargetDomainName": "NW", "TargetLogonId": lid})


def stick(ev, start, end):
    dev = ev.device("0951", "1666", SERIAL, "test")
    dev.device_class = "usbstor"
    ev.add(Event(start, CONNECT, "registry:Enum\\USBSTOR:0066", dev.key))
    ev.add(Event(end, DISCONNECT, "registry:Enum\\USBSTOR:0067", dev.key))


def only_session(ev):
    sessions = build_sessions(ev)
    assert len(sessions) == 1
    return sessions[0]


def test_a_stick_plugged_in_after_an_unlock_is_still_the_users():
    ev = Evidence()
    logon(ev, utc(2026, 10, 30, 8, 0))
    lock(ev, utc(2026, 10, 30, 12, 0))
    unlock(ev, utc(2026, 10, 30, 12, 30))
    stick(ev, utc(2026, 10, 30, 13, 0), utc(2026, 10, 30, 13, 20))
    s = only_session(ev)
    assert s.users == ["NW\\j.doe"]
    assert s.user_context == [{"user": "NW\\j.doe", "logon_type": 2, "remote": False, "screen": "unlocked"}]


def test_a_stick_plugged_into_a_locked_pc_says_so():
    ev = Evidence()
    logon(ev, utc(2026, 10, 30, 8, 0))
    lock(ev, utc(2026, 10, 30, 12, 0))
    stick(ev, utc(2026, 10, 30, 12, 10), utc(2026, 10, 30, 12, 20))
    unlock(ev, utc(2026, 10, 30, 12, 30))
    s = only_session(ev)
    assert s.users == ["NW\\j.doe"]                     # still logged on: a candidate, not proof
    assert s.user_context[0]["screen"] == "locked"


def test_an_rdp_session_is_marked_remote():
    ev = Evidence()
    logon(ev, utc(2026, 10, 30, 8, 0), logon_type=10)
    stick(ev, utc(2026, 10, 30, 13, 0), utc(2026, 10, 30, 13, 20))
    ctx = only_session(ev).user_context
    assert ctx == [{"user": "NW\\j.doe", "logon_type": 10, "remote": True, "screen": "unknown"}]


def test_screen_state_is_unknown_without_lock_auditing():
    ev = Evidence()                                     # no 4800/4801 anywhere: the policy was probably off
    logon(ev, utc(2026, 10, 30, 8, 0))
    stick(ev, utc(2026, 10, 30, 13, 0), utc(2026, 10, 30, 13, 20))
    assert only_session(ev).user_context[0]["screen"] == "unknown"


def test_screen_is_unlocked_when_lock_auditing_is_on_and_no_lock_came_before():
    ev = Evidence()
    logon(ev, utc(2026, 10, 30, 8, 0))
    stick(ev, utc(2026, 10, 30, 9, 0), utc(2026, 10, 30, 9, 20))
    lock(ev, utc(2026, 10, 30, 12, 0))                  # auditing is on: the screen was unlocked at 09:00
    assert only_session(ev).user_context[0]["screen"] == "unlocked"


def test_a_logoff_still_ends_the_logon():
    ev = Evidence()
    logon(ev, utc(2026, 10, 30, 8, 0))
    logoff(ev, utc(2026, 10, 30, 12, 0))
    stick(ev, utc(2026, 10, 30, 13, 0), utc(2026, 10, 30, 13, 20))
    s = only_session(ev)
    assert s.users == [] and s.user_context == []


def test_two_accounts_each_get_their_own_state():
    ev = Evidence()
    logon(ev, utc(2026, 10, 30, 8, 0))
    lock(ev, utc(2026, 10, 30, 11, 0))
    logon(ev, utc(2026, 10, 30, 11, 5), user="a.smith", lid="0x5b2c0")        # fast user switching
    stick(ev, utc(2026, 10, 30, 11, 30), utc(2026, 10, 30, 11, 50))
    ctx = {c["user"]: c["screen"] for c in only_session(ev).user_context}
    assert ctx == {"NW\\j.doe": "locked", "NW\\a.smith": "unlocked"}


def test_context_reaches_jsonl_csv_and_the_table_marker(tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("COLUMNS", "240")                # wide enough that the Users cell is not folded
    ev = Evidence()
    logon(ev, utc(2026, 10, 30, 8, 0), logon_type=10)
    lock(ev, utc(2026, 10, 30, 12, 0))
    stick(ev, utc(2026, 10, 30, 12, 10), utc(2026, 10, 30, 12, 20))
    s = only_session(ev)
    doc = json.loads(json.dumps(session_to_ecs(s), default=str))
    assert doc["user"]["names"] == ["NW\\j.doe"]        # the SIEM contract is unchanged
    assert doc["usbhawk"]["user_context"] == [{"user": "NW\\j.doe", "logon_type": 10, "remote": True,
                                              "screen": "locked"}]
    path = tmp_path / "s.csv"
    write_csv([s], str(path))
    row = next(csv.DictReader(open(path, encoding="utf-8")))
    assert row["user_context"] == "NW\\j.doe: RDP, locked"
    print_sessions([s], ev)
    assert "(RDP, locked)" in capsys.readouterr().out
