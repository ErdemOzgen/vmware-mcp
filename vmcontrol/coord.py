"""Cross-process lease, stop latch, crash fence and one-use approval ledger."""

import contextlib
import hashlib
import hmac
import json
import secrets
import sqlite3
import time
from datetime import UTC, datetime
from pathlib import Path

import portalocker

from .config import create_file, directory, private
from .errors import Fault

SAFE_APPROVAL_KEYS = {
    "action",
    "name",
    "device_id",
    "iso_id",
    "file_id",
    "overwrite",
    "profile",
    "x",
    "y",
    "button",
    "count",
    "effect",
    "display_id",
    "to_x",
    "to_y",
    "key",
    "repeat",
    "interval_ms",
    "keys",
    "delta",
    "duration_ms",
    "element_id",
}
_FORBIDDEN_DETAIL_KEYS = {"text", "value", "data", "password", "secret", "token"}
_RUNTIME_ERROR_CODES = {"TIMEOUT", "OUTCOME_UNKNOWN", "CANCELLED", "PROVIDER_ERROR"}


def token():
    return secrets.token_hex(18)


def fingerprint(*items):
    return hashlib.sha256(json.dumps(items, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, UTC).isoformat()


def _lock_path(path: Path) -> Path:
    if path.exists() or path.is_symlink() or path.is_junction():
        return private(path)
    try:
        create_file(path, b"")
    except FileExistsError:
        private(path)
    return path


class Authority:
    def __init__(self, home: Path):
        self.home = directory(home)
        self.db = home / "coord.sqlite"
        init_lock = _lock_path(home / ".initialize.lock")
        # Serialize first-start initialization when several independent clients launch together.
        try:
            with portalocker.Lock(str(init_lock), mode="a", timeout=3):
                key_path = home / ".binding.key"
                for path, data in ((self.db, b""), (key_path, secrets.token_bytes(32))):
                    if not path.exists():
                        create_file(path, data)
                    private(path)
                self.key = key_path.read_bytes()
        except portalocker.exceptions.LockException:
            raise Fault("TIMEOUT", "Coordinator initialization is busy.", True) from None
        if len(self.key) != 32:
            raise Fault("POLICY_DENIED", "Invalid coordinator key.")
        with self.transaction() as con:
            for stmt in (
                "CREATE TABLE IF NOT EXISTS vm(id TEXT PRIMARY KEY,epoch INTEGER DEFAULT 0,writer TEXT,expires REAL DEFAULT 0,paused INTEGER DEFAULT 0,uncertain INTEGER DEFAULT 0,inflight TEXT)",
                "CREATE TABLE IF NOT EXISTS actions(id TEXT PRIMARY KEY, ts REAL)",
                "CREATE TABLE IF NOT EXISTS inventory(id TEXT PRIMARY KEY,binding TEXT UNIQUE,guest TEXT UNIQUE)",
                "CREATE TABLE IF NOT EXISTS pauses(id TEXT PRIMARY KEY,stamp TEXT)",
                "CREATE TABLE IF NOT EXISTS evidence(vm TEXT,client TEXT,expires REAL,info TEXT)",
                "CREATE TABLE IF NOT EXISTS approvals(id TEXT PRIMARY KEY,vm TEXT,client TEXT,tool TEXT,binding TEXT UNIQUE,expires REAL,approved INTEGER DEFAULT 0,details TEXT)",
                "CREATE TABLE IF NOT EXISTS audit(ts REAL,client TEXT,vm TEXT,category TEXT,duration_ms INTEGER,decision TEXT,status TEXT,correlation TEXT)",
                "INSERT OR IGNORE INTO vm(id) VALUES('*')",
            ):
                con.execute(stmt)

    @contextlib.contextmanager
    def transaction(self, readonly: bool = False):
        con = sqlite3.connect(self.db, timeout=3, isolation_level=None)
        con.row_factory = sqlite3.Row
        try:
            con.execute("BEGIN DEFERRED" if readonly else "BEGIN IMMEDIATE")
            yield con
            if not readonly:
                con.commit()
        except sqlite3.OperationalError as exc:
            if "locked" in str(exc).lower() or "busy" in str(exc).lower():
                raise Fault("TIMEOUT", "Coordinator database is busy.", True) from None
            raise
        finally:
            con.close()

    @contextlib.contextmanager
    def serial(self, vm, check=lambda: None, seconds=15):
        path = _lock_path(self.home / (fingerprint(vm) + ".lock"))
        end = time.monotonic() + seconds
        lock = portalocker.Lock(str(path), mode="a", timeout=0)
        while True:
            check()
            try:
                lock.acquire()
                break
            except portalocker.exceptions.LockException:
                if time.monotonic() > end:
                    raise Fault("TIMEOUT", "VM dispatch is busy.", True)
                time.sleep(0.025)
        try:
            check()
            yield
        finally:
            lock.release()

    def _row(self, con, vm, writing=True, create=True):
        if create:
            con.execute("INSERT OR IGNORE INTO vm(id) VALUES(?)", (vm,))
        row = con.execute("SELECT * FROM vm WHERE id=?", (vm,)).fetchone()
        if row is None:
            row = {
                "id": vm,
                "epoch": 0,
                "writer": None,
                "expires": 0,
                "paused": 0,
                "uncertain": 0,
                "inflight": None,
            }
        if writing:
            global_row = con.execute("SELECT paused FROM vm WHERE id='*'").fetchone()
            if row["paused"] or (global_row and global_row[0]):
                raise Fault("PAUSED", "Operator stop is latched. Local resume required.")
            if row["uncertain"]:
                raise Fault(
                    "OUTCOME_UNKNOWN",
                    "Input quarantined. Confirm release and state at the VM before local reset.",
                )
        return row

    def bind(self, targets):
        # A renamed VM or duplicate enrollment must not bypass a pending stop or quarantine.
        with self.transaction() as c:
            for vm, t in targets.items():
                binding = self.seal(t["provider"], t["instance"], t["uuid"])
                c.execute(
                    "INSERT OR IGNORE INTO inventory VALUES(?,?,?)", (vm, binding, self.seal(t["uuid"]))
                )
                if not c.execute(
                    "SELECT 1 FROM inventory WHERE id=? AND binding=?", (vm, binding)
                ).fetchone():
                    raise Fault(
                        "VM_NOT_ALLOWED",
                        "Conflicting enrollment. Keep the original opaque ID for each provider and BIOS UUID.",
                    )

    def _pause_stamp(self, c, vm):
        return tuple(
            r[0] for r in c.execute("SELECT stamp FROM pauses WHERE id IN ('*',?) ORDER BY id", (vm,))
        )

    def status(self, vm):
        with self.transaction(readonly=True) as c:
            r = self._row(c, vm, False, create=False)
            g = self._row(c, "*", False, create=False)
            return {
                "paused": bool(r["paused"] or g["paused"]),
                "quarantine": bool(r["uncertain"]),
                "busy": bool(r["writer"] and r["expires"] > time.time()),
                "submitted": r["inflight"],
            }

    def acquire(self, s, client=None, action_id=None):
        with self.transaction() as c:
            r = self._row(c, s.vm, s.writer)
            if r["paused"] or self._row(c, "*", False)["paused"]:
                raise Fault("PAUSED", "Operator stop is latched.")
            s.pause_stamp = self._pause_stamp(c, s.vm)
            s.epoch = r["epoch"]
            if s.writer:
                if r["inflight"]:
                    raise Fault(
                        "OUTCOME_UNKNOWN", "An earlier dispatch is unresolved. Inspect before resetting."
                    )
                if r["writer"] and r["expires"] > time.time():
                    raise Fault(
                        "LEASE_BUSY",
                        "Another session holds this VM.",
                        True,
                        "Wait for release or expiry.",
                    )
            if client is not None and action_id is not None:
                self._unique(c, client, s.vm, action_id)
            if s.writer:
                s.epoch += 1
                c.execute(
                    "UPDATE vm SET writer=?,expires=?,epoch=? WHERE id=?",
                    (fingerprint(s.sid), s.expires, s.epoch, s.vm),
                )

    def _check(self, c, s, create=True):
        r = self._row(c, s.vm, s.writer, create=create)
        if r["paused"] or self._row(c, "*", False, create=create)["paused"]:
            raise Fault("PAUSED", "Operator stop is latched.")
        if (
            s.pause_stamp != self._pause_stamp(c, s.vm)
            or s.closed
            or s.expires <= time.time()
            or (
                s.writer
                and (
                    r["epoch"] != s.epoch
                    or r["writer"] != fingerprint(s.sid)
                    or r["expires"] <= time.time()
                )
            )
        ):
            raise Fault("SESSION_MISMATCH", "Lease expired, closed or transferred. Reopen and observe.")
        return r

    def check(self, s):
        with self.transaction(readonly=True) as c:
            self._check(c, s, create=False)

    def renew(self, s, seconds, client=None, action_id=None):
        with self.transaction() as c:
            self._check(c, s)
            if client is not None and action_id is not None:
                self._unique(c, client, s.vm, action_id)
            s.expires = min(s.until, time.time() + seconds)
            if s.writer:
                c.execute("UPDATE vm SET expires=? WHERE id=?", (s.expires, s.vm))

    def extend_for_job(self, s, deadline_wall: float):
        """Keep an active in-flight job's lease alive through its bounded job deadline."""
        with self.transaction() as c:
            self._check(c, s)
            new_exp = max(s.expires, deadline_wall)
            s.expires = new_exp
            if s.writer:
                c.execute(
                    "UPDATE vm SET expires=? WHERE id=? AND writer=?",
                    (s.expires, s.vm, fingerprint(s.sid)),
                )

    def close(self, s):
        s.closed = True
        with self.transaction() as c:
            c.execute(
                "UPDATE vm SET writer=NULL,expires=0 WHERE id=? AND writer=?", (s.vm, fingerprint(s.sid))
            )

    def invalidate(self, vm):
        # Even a fast reboot that leaves the same VMX and power state retires all prior frames.
        with self.transaction() as c:
            c.execute("INSERT OR REPLACE INTO pauses VALUES(?,?)", (vm, token()))
            c.execute("UPDATE vm SET writer=NULL,expires=0,epoch=epoch+1 WHERE id=?", (vm,))
            c.execute("DELETE FROM approvals WHERE vm=?", (vm,))

    def stop(self, vm="*", resume=False):
        with self.transaction() as c:
            if vm != "*":
                known = c.execute(
                    "SELECT 1 FROM vm WHERE id=? UNION SELECT 1 FROM inventory WHERE id=?", (vm, vm)
                ).fetchone()
                if not known:
                    raise Fault(
                        "VM_NOT_ALLOWED",
                        "Unknown VM ID. Check enrolled inventory before pausing or resuming.",
                    )
            self._row(c, vm, False)
            c.execute("INSERT OR REPLACE INTO pauses VALUES(?,?)", (vm, token()))
            c.execute("UPDATE vm SET paused=? WHERE id=?", (int(not resume), vm))
            cond = "WHERE id=? OR ?='*'"
            c.execute("UPDATE vm SET writer=NULL,expires=0,epoch=epoch+1 " + cond, (vm, vm))
            c.execute("DELETE FROM approvals WHERE vm=? OR ?='*'", (vm, vm))
            return [
                dict(row)
                for row in c.execute(
                    "SELECT id,inflight FROM vm WHERE inflight IS NOT NULL AND (id=? OR ?='*')", (vm, vm)
                )
            ]

    def reset(self, vm):
        with self.serial(vm, seconds=0.1), self.transaction() as c:
            if vm == "*" or not self._row(c, vm, False, create=False)["paused"]:
                raise Fault("POLICY_DENIED", "Pause the specific VM before confirming manual recovery.")
            c.execute(
                "UPDATE vm SET uncertain=0,inflight=NULL,epoch=epoch+1,writer=NULL WHERE id=?", (vm,)
            )

    def _unique(self, c, client, vm, action_id):
        try:
            c.execute("INSERT INTO actions VALUES(?,?)", (self.seal(client, vm, action_id), time.time()))
        except sqlite3.IntegrityError:
            raise Fault("DUPLICATE_ACTION", "Action ID already consumed. Inspect state. No replay.")

    def claim(self, client, vm, action_id):
        with self.transaction() as c:
            self._unique(c, client, vm, action_id)

    def seal(self, *items):
        return hmac.digest(self.key, fingerprint(*items).encode(), "sha256").hex()

    def dispatch(self, s, client, tool, args, state, need_approval, details=None, binding_args=None):
        # Consume the exact grant and write a crash fence in the same DB transaction.
        request = None
        effective_args = args if binding_args is None else binding_args
        with self.transaction() as c:
            row = self._check(c, s)
            if row["inflight"]:
                raise Fault("OUTCOME_UNKNOWN", "Previous dispatch may still be active.")
            used = self.seal(client, s.vm, args["action_id"])
            if c.execute("SELECT 1 FROM actions WHERE id=?", (used,)).fetchone():
                raise Fault("DUPLICATE_ACTION", "Action ID already consumed. No replay.")
            if need_approval:
                binding = self.seal(s.vm, client, s.epoch, tool, effective_args, state)
                c.execute("DELETE FROM approvals WHERE expires<=?", (time.time(),))
                grant = c.execute("SELECT * FROM approvals WHERE binding=?", (binding,)).fetchone()
                if grant and grant["approved"]:
                    c.execute("DELETE FROM approvals WHERE binding=?", (binding,))
                elif grant:
                    request = grant["id"]
                else:
                    request = token()
                    safe = {k: v for k, v in args.items() if k in SAFE_APPROVAL_KEYS}
                    if details:
                        for k, v in details.items():
                            if k not in _FORBIDDEN_DETAIL_KEYS and v is not None:
                                safe[k] = v
                    expires = min(s.expires, time.time() + 60)
                    c.execute(
                        "INSERT INTO approvals VALUES(?,?,?,?,?,?,0,?)",
                        (
                            request,
                            s.vm,
                            client,
                            tool,
                            binding,
                            expires,
                            json.dumps(safe, sort_keys=True),
                        ),
                    )
            if request is None:
                self._unique(c, client, s.vm, args["action_id"])
                c.execute("UPDATE vm SET inflight=? WHERE id=?", (tool, s.vm))
        if request:
            err = Fault(
                "APPROVAL_REQUIRED",
                "Single-use local operator approval needed.",
                False,
                "Have the operator inspect this request. Only resubmit unchanged after approval.",
            )
            err.request_id = request
            raise err

    def mark_uncertain(self, vm):
        with self.transaction() as c:
            self._row(c, vm, False)
            c.execute("UPDATE vm SET uncertain=1 WHERE id=?", (vm,))

    def finish(self, vm, uncertain):
        with self.transaction() as c:
            c.execute(
                "UPDATE vm SET inflight=NULL,uncertain=max(uncertain,?) WHERE id=?", (int(uncertain), vm)
            )

    def pending(self):
        with self.transaction(readonly=True) as c:
            rows = []
            for r in c.execute("SELECT * FROM approvals WHERE approved=0 AND expires>?", (time.time(),)):
                item = dict(r)
                item["expires_utc"] = _iso(item["expires"])
                try:
                    item["details"] = json.loads(item["details"])
                except (TypeError, ValueError):
                    item["details"] = {}
                rows.append(item)
            return rows

    def approve(self, request):
        with self.transaction() as c:
            now = time.time()
            row = c.execute(
                "SELECT id,vm,client,tool,expires,details FROM approvals WHERE id=? AND approved=0 AND expires>?",
                (request, now),
            ).fetchone()
            if not row:
                raise Fault("APPROVAL_REQUIRED", "Grant not pending or expired.")
            c.execute(
                "UPDATE approvals SET approved=1 WHERE id=? AND approved=0 AND expires>?",
                (request, now),
            )
            try:
                details = json.loads(row["details"])
            except (TypeError, ValueError):
                details = {}
            return {
                "approved": True,
                "request_id": row["id"],
                "vm_id": row["vm"],
                "client": row["client"],
                "tool": row["tool"],
                "expires_utc": _iso(row["expires"]),
                "details": details,
            }

    def evidence(self, vm, client=None, record=None, days=1):
        # An opt-in structural record only, without pixels, labels or stable element handles.
        if record is not None:
            with self.transaction() as c:
                c.execute("DELETE FROM evidence WHERE expires<=?", (time.time(),))
                safe = {
                    "captured_at": record["captured_at"],
                    "native_width": record["native_width"],
                    "native_height": record["native_height"],
                    "elements": len(record["elements"]),
                    "focused": sum(int(e["focused"]) for e in record["elements"]),
                    "condition_matched": record["condition_matched"],
                    "shared_pixels": record["image_returned"],
                }
                c.execute(
                    "INSERT INTO evidence VALUES(?,?,?,?)",
                    (vm, client, time.time() + days * 86400, json.dumps(safe)),
                )
            return
        with self.transaction(readonly=True) as c:
            return [
                dict(client=r[0], **json.loads(r[1]))
                for r in c.execute(
                    "SELECT client,info FROM evidence WHERE vm=? AND expires>? ORDER BY rowid DESC LIMIT 100",
                    (vm, time.time()),
                )
            ]

    def audit(self, client, vm, tool, start, status, days, decision=None, prune=True):
        if decision is None:
            if status == "OK" or status in _RUNTIME_ERROR_CODES:
                decision = "allow"
            elif status == "APPROVAL_REQUIRED":
                decision = "approval_required"
            else:
                decision = "deny"
        with self.transaction() as c:
            correlation = token()
            now = time.time()
            if prune and days is not None:
                c.execute("DELETE FROM audit WHERE ts<?", (now - days * 86400,))
                c.execute("DELETE FROM evidence WHERE expires<=?", (now,))
                c.execute("DELETE FROM approvals WHERE expires<=?", (now,))
                c.execute("DELETE FROM actions WHERE ts<?", (now - max(days, 7) * 86400,))
            c.execute(
                "INSERT INTO audit VALUES(?,?,?,?,?,?,?,?)",
                (
                    now,
                    client,
                    vm,
                    tool,
                    max(0, int(1000 * (time.monotonic() - start))),
                    decision,
                    status,
                    correlation,
                ),
            )
            return correlation

    def history(self, client, vm, limit):
        with self.transaction(readonly=True) as c:
            return [
                dict(r)
                for r in c.execute(
                    "SELECT * FROM audit WHERE client=? AND vm=? ORDER BY ts DESC LIMIT ?",
                    (client, vm, limit),
                )
            ]
