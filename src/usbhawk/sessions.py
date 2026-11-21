"""Build connect -> remove sessions per device and attach users and file activity.

Why sessions and not devices? "A Kingston stick exists" is inventory. "A never-seen Kingston
stick was connected for 26 minutes after hours while 312 files were written to it, then the
volume was reformatted" is a finding. Sessions are the unit an analyst actually triages.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from datetime import timedelta

from .model import (CONNECT, DISCONNECT, FILE_DELETE, FILE_READ, FILE_WRITE, FIRST_INSTALL,
                    LOCK, LOGOFF, LOGON, MTP, UNLOCK, OTHER, UASP, USBSTOR, Event, Evidence, Session)
from .util import iso

STORAGE_CLASSES = {USBSTOR, UASP, MTP}
FILE_KINDS = {FILE_WRITE, FILE_READ, FILE_DELETE}


def _direction(e: Event) -> str | None:
    if e.kind in (CONNECT, FIRST_INSTALL):
        return "in"
    if e.kind == DISCONNECT:
        return "out"
    return None


def _dedupe(events: list[Event], seconds: int) -> list[tuple[str, Event, list[str], object]]:
    """Collapse same-direction events from different artifacts that describe the same moment
    (e.g. Enum\\USB 0066, Enum\\USBSTOR 0066 and 1006 all written within a second).
    Returns (direction, representative_event, sources, earliest_ts)."""
    out: list[list] = []
    for e in events:
        d = _direction(e)
        if d is None:
            continue
        if out and out[-1][0] == d and (e.ts - out[-1][3]).total_seconds() <= seconds:
            prev = out[-1]
            prev[2].append(e.source)
            # prefer the event that carries volume details (1006) as the representative
            if e.details.get("vsns") and not prev[1].details.get("vsns"):
                prev[1] = e
            continue
        out.append([d, e, [e.source], e.ts])
    return [tuple(x) for x in out]


def _layout(e: Event):
    if not e.details.get("capacity"):
        return None
    return (tuple(e.details.get("vsns") or ()), tuple(tuple(p) for p in e.details.get("partitions") or ()))


def build_sessions(ev: Evidence, *, include_all_classes: bool = False, dedupe_seconds: int = 10,
                   open_cap_hours: int = 24) -> list[Session]:
    by_dev: dict[str, list[Event]] = defaultdict(list)
    for e in ev.events:
        if e.device_key:
            by_dev[e.device_key].append(e)

    sessions: list[Session] = []
    for key, events in by_dev.items():
        dev = ev.devices.get(key)
        if dev is None:
            continue
        has_disk_events = any(e.source.startswith("evtx:Partition") for e in events)
        if not include_all_classes and dev.device_class not in STORAGE_CLASSES and not has_disk_events:
            continue
        if dev.device_class == OTHER and has_disk_events:
            dev.device_class = USBSTOR
        events.sort(key=lambda e: e.ts)
        first_install = min((e.ts for e in events if e.kind == FIRST_INSTALL), default=None)

        cur: Session | None = None
        last_in = None
        prev_layout = None
        seen_any = False             # has any connect or removal of this device been paired yet?
        repeat_removals = 0          # removals with no connect before them, after the first
        dev_sessions: list[Session] = []

        def open_session(ts, srcs):
            s = Session(session_id="", host=ev.host.hostname, device=dev, start=ts,
                        start_sources=sorted(set(srcs)), connect_events=1)
            dev_sessions.append(s)
            return s

        for direction, e, srcs, ts in _dedupe(events, dedupe_seconds):
            if direction == "in":
                if cur is not None and last_in and ts - last_in > timedelta(hours=open_cap_hours):
                    cur = None  # missing disconnect; start a fresh session
                if cur is None:
                    cur = open_session(ts, srcs)
                else:
                    cur.connect_events += 1
                last_in = ts
                lay = _layout(e)
                if lay is not None:
                    if prev_layout is not None and lay != prev_layout:
                        cur.reasons.append({"_layout_change": iso(e.ts)})
                    prev_layout = lay
                    for v in e.details.get("vsns") or []:
                        if v not in cur.vsns:
                            cur.vsns.append(v)
                    for f in e.details.get("filesystems") or []:
                        if f and f not in cur.filesystems:
                            cur.filesystems.append(f)
                    cur.capacity_bytes = e.details.get("capacity") or cur.capacity_bytes
            else:
                if cur is None and not seen_any:
                    # The device's history starts with a removal: it was connected before the evidence begins.
                    s = Session(session_id="", host=ev.host.hostname, device=dev, start=None, end=ts,
                                end_sources=sorted(set(srcs)))
                    dev_sessions.append(s)
                elif cur is None:
                    # A removal after a removal, with no connect in between: not a session. Real-data case: an
                    # empty card-reader slot logs Partition/Diagnostic 1006 "no media" (capacity 0) on every
                    # poll, which used to become 1,600+ sessions on one PC.
                    repeat_removals += 1
                else:
                    cur.end = ts
                    cur.end_sources = sorted(set(srcs))
                    cur = None
            seen_any = True

        if repeat_removals:
            name = " ".join(x for x in (dev.vendor, dev.product) if x) or dev.key
            ev.warnings.append(
                f"{name} ({dev.key}): {repeat_removals} removal records with no connect before them were not "
                f"counted as sessions (typical of a card reader polling an empty slot, or of missing connect "
                f"records)")

        for s in dev_sessions:
            if first_install and s.start:
                hi = (s.end or s.start) + timedelta(minutes=2)
                s.first_seen = s.start - timedelta(minutes=2) <= first_install <= hi
        sessions.extend(dev_sessions)

    for s in sessions:
        basis = f"{s.host}|{s.device.key}|{iso(s.start) or iso(s.end)}"
        s.session_id = hashlib.sha1(basis.encode()).hexdigest()[:16]

    sessions.sort(key=lambda s: s.start or s.end)
    _attach_users(ev, sessions)
    _attach_files(ev, sessions, open_cap_hours)
    return sessions


def _window(s: Session, cap_hours: int):
    start = s.start or (s.end - timedelta(minutes=1) if s.end else None)
    end = s.end or (s.start + timedelta(hours=cap_hours) if s.start else None)
    return start, end


REMOTE_LOGON_TYPES = {10}             # RemoteInteractive (RDP): that account cannot be the one at the USB port


def _screen_at(locks: list[tuple], ts, auditing: bool) -> str:
    """locked / unlocked / unknown for one logon at `ts`, from its 4800/4801 events (sorted)."""
    if not auditing:
        return "unknown"                      # no 4800/4801 anywhere: "Audit Other Logon/Logoff Events" was off
    state = "unlocked"                        # a logon starts unlocked
    for when, kind in locks:
        if when > ts:
            break
        state = "locked" if kind == LOCK else "unlocked"
    return state


def _attach_users(ev: Evidence, sessions: list[Session]) -> None:
    """Accounts, not people: every account logged on during the session, plus its state when the stick went in.

    A lock (4800) does not end a logon; only a logoff (4634/4647) does. Each account gets its logon type (RDP is
    remote) and whether its screen was locked at the connect time, so an analyst can see when the logged-on
    account is unlikely to be the person who plugged the stick in.
    """
    logons: dict[str, dict] = {}
    events = sorted((e for e in ev.events if e.kind in (LOGON, LOGOFF, LOCK, UNLOCK)), key=lambda e: e.ts)
    auditing = any(e.kind in (LOCK, UNLOCK) for e in events)
    for e in events:
        lid = e.details.get("logon_id") or e.user
        if e.kind == LOGON:
            logons.setdefault(lid, {"user": e.user, "on": e.ts, "off": None,
                                    "type": e.details.get("logon_type"), "locks": []})
        elif e.kind in (LOCK, UNLOCK) and lid not in logons:
            # its 4624 rolled out of the Security log: the account was logged on at least from here
            logons[lid] = {"user": e.user, "on": e.ts, "off": None, "type": None, "locks": [(e.ts, e.kind)]}
        elif lid not in logons or logons[lid]["off"] is not None:
            continue
        elif e.kind == LOGOFF:
            logons[lid]["off"] = e.ts
        else:
            logons[lid]["locks"].append((e.ts, e.kind))
    for s in sessions:
        start, end = _window(s, 24)
        users, context = [], []
        if start:
            for lo in logons.values():
                if not (lo["on"] <= end and (lo["off"] is None or lo["off"] >= start)):
                    continue
                if lo["user"] not in users:
                    users.append(lo["user"])
                at = s.start           # state when the stick went in (end-only sessions have no such moment)
                if at and lo["on"] <= at and (lo["off"] is None or lo["off"] >= at) \
                        and not any(c["user"] == lo["user"] for c in context):
                    context.append({"user": lo["user"], "logon_type": lo["type"],
                                    "remote": lo["type"] in REMOTE_LOGON_TYPES,
                                    "screen": _screen_at(lo["locks"], at, auditing)})
        for u in sorted(s.device.users):            # MountPoints2 attribution (USBSTOR only)
            tag = f"{u} (MountPoints2)"
            if not any(x.lower().endswith(u.lower()) for x in users):
                users.append(tag)
        s.users, s.user_context = users, context


def _attach_files(ev: Evidence, sessions: list[Session], cap_hours: int) -> None:
    file_events = [e for e in ev.events if e.kind in FILE_KINDS]
    if not file_events:
        return
    windows = [(s, *_window(s, cap_hours)) for s in sessions if s.start or s.end]

    def inside(ts):
        return [s for s, a, b in windows if a and b and a <= ts <= b]

    # 4663 gives \Device\HarddiskVolumeN, not a serial. A volume whose activity happens
    # (almost) only while a USB session is open is treated as removable.
    vol_in, vol_all = defaultdict(int), defaultdict(int)
    for e in file_events:
        vol = e.details.get("volume")
        if vol is not None:
            vol_all[vol] += 1
            if inside(e.ts):
                vol_in[vol] += 1
    removable_vols = {v for v, n in vol_all.items() if vol_in[v] and vol_in[v] / n >= 0.8}

    for e in file_events:
        hits = inside(e.ts)
        if not hits:
            continue
        vol = e.details.get("volume")
        letter = e.details.get("drive_letter")
        vsn = e.details.get("vsn")
        if vol is not None and vol not in removable_vols:
            continue
        if vsn:
            hits = [s for s in hits if vsn in s.vsns or vsn in s.device.vsns] or []
        elif letter:
            matched = [s for s in hits if letter in s.device.drive_letters]
            hits = matched or [s for s in hits if not s.device.drive_letters and letter != "C:"]
        if not hits:
            continue
        if len({s.device.key for s in hits}) > 1:
            e.details["ambiguous_device"] = True
        for s in hits:
            s.file_events.append(e)
