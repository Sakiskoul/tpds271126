from __future__ import annotations

import ctypes as ct
import csv
import hashlib
import hmac
import json
import multiprocessing as mp
import os
import random
import socket
import socketserver
import sqlite3
import statistics
import struct
import sys
import time
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SNAPSHOT = ROOT.parent / "artifact/distributed/snapshot"
if not SNAPSHOT.exists():
    SNAPSHOT = ROOT / "snapshot"
sys.path.insert(0, str(SNAPSHOT))

from deploy import recv, rpc
from ossl import Key, fn, P, I, version
from protocol import (
    Sealer,
    b64,
    canonical,
    decision,
    digest,
    feasible,
    make_report,
    merkle_levels,
    next_cohort,
    unb64,
    validate_context,
    validate_registry,
    verify_headers,
    verify_report,
)

TICKET_DOMAIN = b"otbc-admission/2026\x00"
ENCODE_KEY = fn("i2d_PrivateKey", I, P, ct.POINTER(P))
DECODE_KEY = fn("d2i_AutoPrivateKey", P, P, ct.POINTER(P), ct.c_long)

MAJORITY = {"DM", "ES-QM", "ES-S"}


def default_cap(policy: str, f: int, c: int) -> int:
    if policy in MAJORITY:
        return 2 * f + 1
    if policy == "T2":
        return (4 * f + 2 * c) // 3 + 1
    return f + c + 1


def seeded(*parts) -> random.Random:
    h = hashlib.sha256(":".join(map(str, parts)).encode()).digest()[:8]
    return random.Random(int.from_bytes(h, "big"))


def labels(reports: list) -> tuple[set[int], set[int]]:
    return (
        {r["body"]["worker"] for r in reports if r["body"]["result"] == 1},
        {r["body"]["worker"] for r in reports if r["body"]["result"] == 0},
    )


def threshold(pair: tuple[set[int], set[int]], f: int):
    return 1 if len(pair[0]) > f else 0 if len(pair[1]) > f else None


def signed_history(entries, reg, pub, ctx):
    verify_headers([e["header"] for e in entries], pub, ctx, reg)
    hist = []
    for e in entries:
        b = e["header"]["body"]
        r = e["reports"]
        ids = [x["body"]["worker"] for x in r]
        assert ids == sorted(set(ids)) and len(ids) == b["report_count"]
        assert merkle_levels(r)[-1][0].hex() == b["merkle_root"]
        for x in r:
            verify_report(x, reg, ctx, b["epoch"], b["cohort"])
        hist.append(labels(r))
    return hist


def state_store(path):
    db = sqlite3.connect(path)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA journal_mode=WAL")
    db.execute("PRAGMA synchronous=FULL")
    return db


def encode_private(key):
    length = ENCODE_KEY(key.p, None)
    if length <= 0:
        raise ValueError("key encoding")
    buf = ct.create_string_buffer(length)
    cursor = P(ct.addressof(buf))
    if ENCODE_KEY(key.p, ct.byref(cursor)) != length:
        raise ValueError("key encoding")
    return b64(buf.raw)


def decode_private(text):
    buf = ct.create_string_buffer(unb64(text))
    cursor = P(ct.addressof(buf))
    return Key(DECODE_KEY(None, ct.byref(cursor), len(buf.raw) - 1))


def fields(value, *names):
    if type(value) is not dict or set(value) != set(names):
        raise ValueError(f"unexpected interface fields: {set(value) if isinstance(value, dict) else type(value)}")


def auth_tag(key, body):
    return hmac.new(key, canonical(body), hashlib.sha256).hexdigest()


def _suffix_list(history, bit, c):
    t = len(history)
    out = [(set(), 0, 0)]
    u = set()
    for idx, j in enumerate(range(t - 1, -1, -1), 1):
        u = u | history[j][bit]
        out.append((u, c * idx, idx))
    return out


def terminal_cohort_exact(history, n, f, c, s, order=None):
    order = list(range(n)) if order is None else list(order)
    s0 = _suffix_list(history, 0, c)
    s1 = _suffix_list(history, 1, c)
    best = None
    best_pair = None
    for U, cu, a in s0:
        for V, cv, d in s1:
            need = 2 * f + cu + cv - len(U) - len(V) + 1
            if need <= 0 or need > s:
                continue
            banned = U | V
            avail = [i for i in order if i not in banned]
            if need <= len(avail) and (best is None or need < len(best)):
                best = sorted(avail[:need])
                best_pair = (a, d)
    return best, best_pair


def terminal_cohort_simple(history, n, f, c, s, order=None):
    order = list(range(n)) if order is None else list(order)
    s0 = _suffix_list(history, 0, c)
    s1 = _suffix_list(history, 1, c)
    pairs = [((set(), 0, 0), (set(), 0, 0))]
    for item in s0[1:]:
        pairs.append((item, (set(), 0, 0)))
    for item in s1[1:]:
        pairs.append(((set(), 0, 0), item))
    best = None
    best_pair = None
    for (U, cu, a), (V, cv, d) in pairs:
        need = 2 * f + cu + cv - len(U) - len(V) + 1
        if need <= 0 or need > s:
            continue
        banned = U | V
        avail = [i for i in order if i not in banned]
        if need <= len(avail) and (best is None or need < len(best)):
            best = sorted(avail[:need])
            best_pair = (a, d)
    return best, best_pair


def _fallback_cohort(history, n, f, c, s, order, allow_partial=False):
    t = len(history)
    h = f + c
    if t == 0:
        return sorted(order[:h])
    if t == 1:
        seen = history[0][0] | history[0][1]
        outsiders = [i for i in order if i not in seen]
        return sorted(outsiders[:s])
    if t == 2:
        U = history[0][0] | history[1][0]
        V = history[0][1] | history[1][1]
        if not allow_partial and len(U) == len(V) == h and not (U & V):
            return sorted(i for i in order if i not in U)
        larger = U if len(U) >= len(V) else V
        cand = [i for i in order if i not in larger]
        if len(cand) >= s:
            return sorted(cand[:s])
        return sorted(cand)
    if t == 3:
        if not allow_partial and len(history[2][1]) == f:
            return sorted([i for i in order if i not in history[2][1]][:s])
        larger = history[2][1] if len(history[2][1]) >= len(history[2][0]) else history[2][0]
        cand = [i for i in order if i not in larger]
        return sorted(cand[:s])
    return None


def plan_with_telemetry(policy, history, n, f, c, cap, order):
    t = len(history)
    info = {
        "oracle_ns": 0,
        "oracle_fired": 0,
        "oracle_pair": "",
        "diff_from_nooracle": 0,
        "diff_from_simple": 0,
    }
    if policy in MAJORITY:
        return (list(order[: 2 * f + 1]) if t == 0 else None), info
    if policy == "Authority":
        return (list(order[:cap]) if t == 0 else None), info
    if policy == "Disjoint-43":
        assert n >= 2 * f + 2 * c + 1 and cap >= f + c + 1
        h = f + c
        if t == 0:
            return sorted(order[:h]), info
        if t == 1:
            return sorted(order[h : h + cap]), info
        return None, info
    if policy == "T2":
        return next_cohort("adaptive_two", history, n, f, c), info
    if policy == "L4":
        rule = "adaptive_four_work" if f >= c + 5 else "adaptive_four_disjoint"
        return next_cohort(rule, history, n, f, c), info

    if policy in {"O-TBC", "O-TBC-Cont", "O-TBC-Cont-Full", "O-TBC-Cont-Simple", "O-TBC-Simple", "O-TBC-NoOracle"}:
        if t == 0:
            return sorted(order[: f + c]), info
        if t >= 4:
            return None, info
        allow_partial = policy in {"O-TBC-Cont", "O-TBC-Cont-Full", "O-TBC-Cont-Simple"}
        fb = _fallback_cohort(history, n, f, c, cap, order, allow_partial=allow_partial)

        if policy == "O-TBC-NoOracle":
            return fb, info

        if policy in {"O-TBC-Simple", "O-TBC-Cont-Simple"}:
            t0 = time.process_time_ns()
            sep, pair = terminal_cohort_simple(history, n, f, c, cap, order)
            info["oracle_ns"] = time.process_time_ns() - t0
            if sep is not None:
                info["oracle_fired"] = 1
                info["oracle_pair"] = f"{pair[0]},{pair[1]}"
                info["diff_from_nooracle"] = int(sep != fb)
                return sep, info
            return fb, info

        t0 = time.process_time_ns()
        sep, pair = terminal_cohort_exact(history, n, f, c, cap, order)
        info["oracle_ns"] = time.process_time_ns() - t0
        chosen = sep if sep is not None else fb
        if sep is not None:
            info["oracle_fired"] = 1
            info["oracle_pair"] = f"{pair[0]},{pair[1]}"
        simp, _ = terminal_cohort_simple(history, n, f, c, cap, order)
        simp_chosen = simp if simp is not None else fb
        info["diff_from_nooracle"] = int(chosen != fb)
        info["diff_from_simple"] = int(chosen != simp_chosen)
        return chosen, info

    raise ValueError(f"unknown policy: {policy}")


class Authority:
    def __init__(self, path, registry, control_key, window_ms, faults, churn, gated, index_deadlines=True):
        self.db_path = Path(path)
        self.control_key = control_key
        self.gated = gated
        self.index_deadlines = bool(index_deadlines)
        self.parameters = (len(registry), faults, churn)
        self.window_ns = int(window_ms) * 1_000_000
        self.registry = {int(i): Key.from_der(unb64(v)) for i, v in registry.items()}
        self.expirations_total = 0
        self.db = state_store(path)
        ddl = """
            CREATE TABLE IF NOT EXISTS meta(name TEXT PRIMARY KEY, value TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS attempts(
                attempt TEXT PRIMARY KEY, cid TEXT UNIQUE, context TEXT NOT NULL,
                policy TEXT NOT NULL, cap INTEGER NOT NULL, gated INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS epochs(
                cid TEXT, epoch INTEGER, plan TEXT NOT NULL, opened INTEGER NOT NULL,
                deadline INTEGER NOT NULL, closed TEXT, closed_ns INTEGER,
                PRIMARY KEY(cid, epoch));
            CREATE TABLE IF NOT EXISTS admitted(
                cid TEXT, epoch INTEGER, worker INTEGER, PRIMARY KEY(cid, epoch, worker));
            CREATE TABLE IF NOT EXISTS reports(
                cid TEXT, epoch INTEGER, worker INTEGER, report TEXT NOT NULL,
                PRIMARY KEY(cid, epoch, worker));
        """
        self.db.executescript(ddl)
        if self.index_deadlines:
            self.db.execute("CREATE INDEX IF NOT EXISTS deadlines_to_close ON epochs(deadline) WHERE closed IS NULL")
            self.db.commit()
        metadata = {
            "boot": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "registry": digest(canonical(registry)),
            "control": digest(control_key),
            "window_ns": str(self.window_ns),
            "mode": str(self.gated),
            "parameters": str(self.parameters),
            "index_deadlines": str(self.index_deadlines),
        }
        old = dict(self.db.execute("SELECT name, value FROM meta").fetchall())
        if old:
            if any(old.get(name) != value for name, value in metadata.items()):
                raise ValueError("changed boot or authority configuration")
            self.key = decode_private(old["private"])
        else:
            self.key = Key.generate("Ed25519")
            with self.db:
                self.db.executemany("INSERT INTO meta VALUES (?, ?)", metadata.items())
                self.db.execute("INSERT INTO meta VALUES ('private', ?)", (encode_private(self.key),))

    def registered(self, cid):
        row = self.db.execute("SELECT * FROM attempts WHERE cid=?", (cid,)).fetchone()
        if row is None:
            raise ValueError("unregistered attempt")
        return row

    def epoch(self, cid, epoch):
        if type(epoch) is not int or not 1 <= epoch <= 4:
            raise ValueError("invalid epoch")
        row = self.db.execute("SELECT * FROM epochs WHERE cid=? AND epoch=?", (cid, epoch)).fetchone()
        if row is None:
            raise ValueError("epoch absent")
        return row

    def ids(self, cid, epoch):
        return [
            r[0]
            for r in self.db.execute(
                "SELECT worker FROM admitted WHERE cid=? AND epoch=? ORDER BY worker", (cid, epoch)
            )
        ]

    def reports(self, cid, epoch):
        return [
            json.loads(r[0])
            for r in self.db.execute(
                "SELECT report FROM reports WHERE cid=? AND epoch=? ORDER BY worker", (cid, epoch)
            )
        ]

    def db_stats(self):
        db_b = self.db_path.stat().st_size if self.db_path.exists() else 0
        wal = Path(str(self.db_path) + "-wal")
        wal_b = wal.stat().st_size if wal.exists() else 0
        open_n = self.db.execute("SELECT count(*) FROM epochs WHERE closed IS NULL").fetchone()[0]
        closed_n = self.db.execute("SELECT count(*) FROM epochs WHERE closed IS NOT NULL").fetchone()[0]
        plan_rows = self.db.execute(
            "EXPLAIN QUERY PLAN SELECT * FROM epochs WHERE closed IS NULL AND deadline<=?", (0,)
        ).fetchall()
        qplan = " | ".join(str(r[-1]) for r in plan_rows)
        return dict(
            db_bytes=db_b,
            wal_bytes=wal_b,
            open_epochs=open_n,
            closed_epochs=closed_n,
            expirations_total=self.expirations_total,
            query_plan=qplan,
        )

    def close(self, attempt, epoch, cohort, reports, reason):
        cid, index = attempt["cid"], epoch["epoch"]
        ctx = json.loads(attempt["context"])
        sealer = Sealer(self.key, self.registry, ctx)
        if index > 1:
            previous = json.loads(self.epoch(cid, index - 1)["closed"])["entry"]
            sealer.previous = digest(canonical(previous["header"]))
        sealer.next_epoch = index
        start = time.monotonic_ns()
        entry = sealer.close(index, cohort, reports)
        ended = time.monotonic_ns()
        result = dict(
            entry=entry,
            closure_ns=ended - start,
            reason=reason,
            window_ns=ended - epoch["opened"],
            opened_ns=epoch["opened"],
            closed_ns=ended,
            deadline_ns=epoch["deadline"],
        )
        p0 = time.monotonic_ns()
        with self.db:
            self.db.execute(
                "UPDATE epochs SET closed=?, closed_ns=? WHERE cid=? AND epoch=?",
                (canonical(result).decode(), ended, cid, index),
            )
        result["persist_ns"] = time.monotonic_ns() - p0
        return result

    def tick(self):
        t0 = time.monotonic_ns()
        rows = self.db.execute(
            "SELECT * FROM epochs WHERE closed IS NULL AND deadline<=?", (t0,)
        ).fetchall()
        for row in rows:
            attempt = self.registered(row["cid"])
            admitted = self.ids(row["cid"], row["epoch"]) if attempt["gated"] else json.loads(row["plan"])
            self.close(attempt, row, admitted, self.reports(row["cid"], row["epoch"]), "deadline")
            self.expirations_total += 1
        return time.monotonic_ns() - t0

    def handle(self, q):
        h0 = time.monotonic_ns()
        tick_ns = self.tick()
        if q.get("op") == "report":
            res = self.accept_report(q)
            res.update(tick_ns=tick_ns, handler_ns=time.monotonic_ns() - h0)
            return res
        fields(q, "control", "tag")
        control = q["control"]
        if not hmac.compare_digest(q["tag"], auth_tag(self.control_key, control)):
            raise ValueError("control authentication")
        op = control["op"]
        if op == "stats":
            res = self.db_stats()
            res.update(tick_ns=tick_ns, handler_ns=time.monotonic_ns() - h0)
            return res
        if op == "register":
            fields(control, "op", "context", "policy", "cap")
            ctx = control["context"]
            validate_context(ctx)
            validate_registry(self.registry, ctx)
            policy = control["policy"]
            cap = int(control["cap"])
            if tuple(ctx[k] for k in ("n", "f", "c")) != self.parameters or not 1 <= cap <= ctx["n"]:
                raise ValueError("unsupported trusted contract")
            cid = digest(canonical(ctx))
            p0 = time.monotonic_ns()
            with self.db:
                self.db.execute(
                    "INSERT INTO attempts VALUES (?, ?, ?, ?, ?, ?)",
                    (ctx["attempt_id"], cid, canonical(ctx).decode(), policy, cap, self.gated),
                )
            p_ns = time.monotonic_ns() - p0
            return dict(cid=cid, cap=cap, tick_ns=tick_ns, persist_ns=p_ns, handler_ns=time.monotonic_ns() - h0)
        cid, index = control["cid"], control["epoch"]
        attempt = self.registered(cid)
        if op == "open":
            fields(control, "op", "cid", "epoch", "plan")
            plan = control["plan"]
            if (
                type(index) is not int
                or not 1 <= index <= 4
                or not isinstance(plan, list)
                or any(type(i) is not int for i in plan)
                or plan != sorted(set(plan))
                or not 1 <= len(plan) <= attempt["cap"]
                or not set(plan) <= self.registry.keys()
            ):
                raise ValueError("invalid cohort or cap")
            highest = self.db.execute("SELECT max(epoch) FROM epochs WHERE cid=?", (cid,)).fetchone()[0] or 0
            if index != highest + 1 or (highest and self.epoch(cid, highest)["closed"] is None):
                raise ValueError("overlapping or nonconsecutive epoch")
            now = time.monotonic_ns()
            deadline = now + self.window_ns
            p0 = time.monotonic_ns()
            with self.db:
                self.db.execute(
                    "INSERT INTO epochs VALUES (?, ?, ?, ?, ?, NULL, NULL)",
                    (cid, index, canonical(plan).decode(), now, deadline),
                )
            return dict(
                opened=now,
                deadline=deadline,
                tick_ns=tick_ns,
                persist_ns=time.monotonic_ns() - p0,
                handler_ns=time.monotonic_ns() - h0,
            )
        row = self.epoch(cid, index)
        if op == "get":
            fields(control, "op", "cid", "epoch")
            return dict(
                closed=json.loads(row["closed"]) if row["closed"] else None,
                tick_ns=tick_ns,
                handler_ns=time.monotonic_ns() - h0,
            )
        if row["closed"] and op != "finish":
            raise ValueError("epoch closed")
        plan = json.loads(row["plan"])
        if op == "admit":
            fields(control, "op", "cid", "epoch", "worker")
            worker = control["worker"]
            if not attempt["gated"] or type(worker) is not int or worker not in plan:
                raise ValueError("worker not eligible in this contract")
            start = time.monotonic_ns()
            if start >= row["deadline"]:
                raise ValueError("epoch expired")
            p0 = time.monotonic_ns()
            with self.db:
                self.db.execute("INSERT INTO admitted VALUES (?, ?, ?)", (cid, index, worker))
                body = dict(
                    cid=cid,
                    epoch=index,
                    worker=worker,
                    deadline=row["deadline"],
                    synthetic=attempt["policy"] == "Authority",
                )
                ticket = dict(body=body, signature=b64(self.key.sign(TICKET_DOMAIN + canonical(body))))
            persist_ns = time.monotonic_ns() - p0
            return dict(
                ticket=ticket,
                issue_ns=time.monotonic_ns() - start,
                persist_ns=persist_ns,
                tick_ns=tick_ns,
                handler_ns=time.monotonic_ns() - h0,
            )
        if op == "finish":
            fields(control, "op", "cid", "epoch", "started", "early_close")
            if row["closed"]:
                out = json.loads(row["closed"])
                out.update(tick_ns=tick_ns, handler_ns=time.monotonic_ns() - h0)
                return out
            started = control["started"]
            if (
                not isinstance(started, list)
                or any(type(i) is not int for i in started)
                or started != sorted(set(started))
                or not set(started) <= set(plan)
            ):
                raise ValueError("invalid started cohort")
            if not control["early_close"]:
                return dict(entry=None, tick_ns=tick_ns, handler_ns=time.monotonic_ns() - h0)
            admitted = self.ids(cid, index) if attempt["gated"] else started
            reports = self.reports(cid, index)
            if [r["body"]["worker"] for r in reports] != admitted:
                return dict(entry=None, tick_ns=tick_ns, handler_ns=time.monotonic_ns() - h0)
            majority = max(sum(r["body"]["result"] == bit for r in reports) for bit in (0, 1))
            authorizes_early = attempt["policy"] in MAJORITY and majority > json.loads(attempt["context"])["f"]
            if admitted != plan and not authorizes_early:
                return dict(entry=None, tick_ns=tick_ns, handler_ns=time.monotonic_ns() - h0)
            out = self.close(attempt, row, admitted, reports, "complete")
            out.update(tick_ns=tick_ns, handler_ns=time.monotonic_ns() - h0)
            return out
        raise ValueError("unknown authority operation")

    def accept_report(self, q):
        fields(q, "op", "cid", "epoch", "report")
        cid, index = q["cid"], q["epoch"]
        attempt, row = self.registered(cid), self.epoch(cid, index)
        if row["closed"] or time.monotonic_ns() >= row["deadline"]:
            return dict(timely=False, persist_ns=0)
        ctx, report = json.loads(attempt["context"]), q["report"]
        admitted = self.ids(cid, index) if attempt["gated"] else json.loads(row["plan"])
        verify_report(report, self.registry, ctx, index, admitted)
        p0 = time.monotonic_ns()
        with self.db:
            self.db.execute(
                "INSERT INTO reports VALUES (?, ?, ?, ?)",
                (cid, index, report["body"]["worker"], canonical(report).decode()),
            )
        return dict(timely=True, persist_ns=time.monotonic_ns() - p0)


class Worker:
    def __init__(self, worker_id, path, report_key, authority_addr, authority_key, task_pub, gated):
        self.worker_id = worker_id
        self.report_key = report_key
        self.authority_addr = authority_addr
        self.authority_pub = Key.from_der(authority_key)
        self.task_pub = Key.from_der(task_pub)
        self.task_key_digest = digest(task_pub)
        self.gated = gated
        self.db = state_store(path)
        self.db.execute("CREATE TABLE IF NOT EXISTS consumed(cid TEXT, epoch INTEGER, PRIMARY KEY(cid, epoch))")

    def handle(self, q):
        ctx, epoch, batch = q["context"], q["epoch"], q["batch"]
        delay_ms = float(q.get("delay_ms", 0.0))
        withhold = bool(q.get("withhold", False))
        cid = digest(canonical(ctx))
        gate_ns = 0
        if self.gated:
            started = time.monotonic_ns()
            ticket = q["ticket"]
            fields(ticket, "body", "signature")
            body = ticket["body"]
            fields(body, "cid", "epoch", "worker", "deadline", "synthetic")
            self.authority_pub.verify(unb64(ticket["signature"]), TICKET_DOMAIN + canonical(body))
            if (
                body["cid"] != cid
                or body["epoch"] != epoch
                or body["worker"] != self.worker_id
                or body["synthetic"] != (batch is None)
                or time.monotonic_ns() >= body["deadline"]
            ):
                raise ValueError("invalid worker, context, epoch or window")
            with self.db:
                self.db.execute("INSERT INTO consumed VALUES (?, ?)", (cid, epoch))
            gate_ns = time.monotonic_ns() - started
        if batch is None and not self.gated:
            raise ValueError("missing task payload")
        if batch is not None and (
            digest(canonical(batch)) != ctx["object_digest"]
            or self.task_key_digest != ctx["credential_key_digest"]
        ):
            raise ValueError("wrong task or credential")
        truth = 1
        cpu_start = time.process_time_ns()
        if batch is not None:
            for msg, sig in batch:
                try:
                    self.task_pub.verify(unb64(sig), unb64(msg))
                except ValueError:
                    truth = 0
        elapsed = time.process_time_ns() - cpu_start
        if delay_ms > 0:
            time.sleep(delay_ms / 1000.0)
        if withhold:
            return dict(
                i=self.worker_id,
                bit="",
                truth=truth,
                timely=False,
                withheld=True,
                task_cpu_ns=elapsed,
                gate_ns=gate_ns,
                deposit_wire=0,
                checks=0 if batch is None else len(batch),
            )
        bit = truth if q["override"] is None else q["override"]
        report = make_report(self.report_key, ctx, epoch, self.worker_id, bit)
        response, wire = rpc(self.authority_addr, dict(op="report", cid=cid, epoch=epoch, report=report))
        if not response["ok"]:
            raise ValueError(response["error"])
        return dict(
            i=self.worker_id,
            bit=bit,
            truth=truth,
            timely=response["timely"],
            withheld=False,
            task_cpu_ns=elapsed,
            gate_ns=gate_ns,
            deposit_wire=wire,
            checks=0 if batch is None else len(batch),
        )


def _service(pipe, kind, args):
    os.umask(0o077)
    target = Authority(*args) if kind == "authority" else Worker(*args)

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            self.request.settimeout(10)
            try:
                result = dict(ok=True, **target.handle(json.loads(recv(self.request))))
            except (ValueError, TypeError, KeyError, sqlite3.IntegrityError, OSError, EOFError) as exc:
                result = dict(ok=False, error=f"{type(exc).__name__}: {exc}")
            body = canonical(result)
            self.request.sendall(struct.pack("!I", len(body)) + body)

    class Server(socketserver.TCPServer):
        allow_reuse_address = True
        request_queue_size = 256

        def service_actions(self):
            if kind == "authority":
                target.tick()

    with Server(("127.0.0.1", 0), Handler) as server:
        public = target.key.public_bytes() if kind == "authority" else None
        pipe.send((server.server_address, public))
        pipe.close()
        server.serve_forever(poll_interval=0.005)


def launch(kind, *args):
    parent, child = mp.Pipe(False)
    proc = mp.Process(target=_service, args=(child, kind, args))
    proc.start()
    child.close()
    try:
        if not parent.poll(20):
            raise TimeoutError(f"{kind} startup timeout")
        addr, public = parent.recv()
    except BaseException:
        proc.terminate()
        proc.join()
        raise
    finally:
        parent.close()
    return proc, addr, public


class Control:
    def __init__(self, addr, secret):
        self.addr, self.secret = addr, secret

    def send(self, **control):
        return rpc(self.addr, dict(control=control, tag=auth_tag(self.secret, control)))

    def call(self, **control):
        response, wire = self.send(**control)
        if not response["ok"]:
            raise ValueError(response["error"])
        return response, wire


def cpu_seconds(pids):
    ticks = os.sysconf("SC_CLK_TCK")
    total = 0
    for pid in pids:
        fields_row = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        total += int(fields_row[11]) + int(fields_row[12])
    return total / ticks


def quantile(values, fraction):
    if not values:
        return ""
    s = sorted(values)
    pos = (len(s) - 1) * fraction
    lo = int(pos)
    return s[lo] + (s[min(lo + 1, len(s) - 1)] - s[lo]) * (pos - lo)


def write_csv(path: Path, records: list[dict]):
    if not records:
        return
    empty = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(records[0].keys()))
        if empty:
            writer.writeheader()
        writer.writerows(records)


def make_batches(seed_tag, n, batch_size):
    tx = Key.generate("ML-DSA-65")
    rng = seeded(seed_tag, n, batch_size)
    valid = []
    for _ in range(batch_size):
        msg = rng.randbytes(128)
        valid.append([b64(msg), b64(tx.sign(msg))])
    invalid = [entry.copy() for entry in valid]
    bad = bytearray(unb64(invalid[-1][1]))
    bad[-1] ^= 1
    invalid[-1][1] = b64(bad)
    return tx, {0: invalid, 1: valid}


def run_groups(policy, plan, submit, slots, f):
    if policy not in {"ES-QM", "ES-S"}:
        return [fut.result() for fut in list(map(submit, plan))]
    outcomes = []
    counts = [0, 0]
    remaining = iter(plan)

    def add(fut):
        job = fut.result()
        outcomes.append(job)
        if job["timely"] and job["bit"] in (0, 1):
            counts[job["bit"]] += 1

    if policy == "ES-QM":
        while max(counts) <= f:
            wave = list(itertools.islice(remaining, max(1, f + 1 - max(counts))))
            if not wave:
                break
            for fut in list(map(submit, wave)):
                add(fut)
    else:
        pending = set(map(submit, itertools.islice(remaining, slots)))
        while pending:
            done, pending = wait(pending, return_when=FIRST_COMPLETED)
            for fut in done:
                add(fut)
            if max(counts) <= f:
                pending.update(map(submit, itertools.islice(remaining, slots - len(pending))))
    return outcomes


import itertools


def execute_trial(
    control,
    addr,
    registry,
    seal_public,
    pool,
    ctx,
    batch,
    policy,
    gated,
    cap,
    truth,
    slots,
    window_ms,
    order,
    fault_fn,
    early_close=True,
):
    n, f, c = ctx["n"], ctx["f"], ctx["c"]
    start = time.monotonic_ns()
    registered, wire = control.call(op="register", context=ctx, policy=policy, cap=cap)
    cid = registered["cid"]
    assert registered["cap"] == cap
    epochs_out, jobs_out, entries, history = [], [], [], []
    result, reason = None, "horizon"
    horizon = 1 if policy in MAJORITY or policy == "Authority" else 2 if policy in {"T2", "Disjoint-43"} else 4
    allow_partial_continue = policy in {"O-TBC-Cont", "O-TBC-Cont-Full", "O-TBC-Cont-Simple"}

    for epoch in range(1, horizon + 1):
        plan, tel = plan_with_telemetry(policy, history, n, f, c, cap, order)
        if not plan:
            break
        assert len(plan) <= cap and len(set(plan)) == len(plan)
        fspec = fault_fn(epoch, plan, history, truth)
        exposed = set(fspec.get("exposed", ()))
        withheld = set(fspec.get("withheld", ()))
        delayed = dict(fspec.get("delayed", {}))
        overrides = dict(fspec.get("overrides", {}))

        now = time.monotonic_ns()
        opened, overhead = control.call(op="open", cid=cid, epoch=epoch, plan=sorted(plan))
        wire += overhead

        def run_worker(i, queued):
            running = time.monotonic_ns()
            row = dict(
                attempt=ctx["attempt_id"],
                epoch=epoch,
                worker=i,
                queue_ns=running - queued,
                ticket_rpc_ns=0,
                ticket_issue_ns=0,
                ticket_tick_ns=0,
                ticket_persist_ns=0,
                ticket_handler_ns=0,
                ticket_queue_wait_ns=0,
                ticket_verify_ns=0,
                ticket_wire=0,
                task_wire=0,
                task_cpu_ns=0,
                task_rpc_ns=0,
                checks=0,
                started=0,
                admitted=0,
                timely=0,
                withheld=0,
                exposed=int(i in exposed),
                honest_delayed=int(i not in exposed and i in delayed),
                bit="",
                error="",
            )
            try:
                if running >= opened["deadline"]:
                    raise ValueError("work queued past deadline")
                ticket = None
                if gated:
                    issued, tw = control.call(op="admit", cid=cid, epoch=epoch, worker=i)
                    ticket = issued["ticket"]
                    gate_rpc = time.monotonic_ns() - running
                    row.update(
                        admitted=1,
                        ticket_rpc_ns=gate_rpc,
                        ticket_issue_ns=issued["issue_ns"],
                        ticket_tick_ns=issued["tick_ns"],
                        ticket_persist_ns=issued["persist_ns"],
                        ticket_handler_ns=issued["handler_ns"],
                        ticket_queue_wait_ns=max(0, gate_rpc - issued["handler_ns"]),
                        ticket_wire=tw,
                    )
                before_task = time.monotonic_ns()
                if i in overrides:
                    ov = overrides[i]
                elif i in exposed:
                    ov = 1 - truth
                else:
                    ov = None
                outgoing_batch = None if policy == "Authority" else batch
                if policy == "Authority":
                    ov = truth
                row["started"] = 1
                reply, task_w = rpc(
                    addr[i],
                    dict(
                        context=ctx,
                        epoch=epoch,
                        batch=outgoing_batch,
                        ticket=ticket,
                        override=ov,
                        delay_ms=delayed.get(i, 0.0),
                        withhold=(i in withheld),
                    ),
                )
                row.update(task_rpc_ns=time.monotonic_ns() - before_task, task_wire=task_w)
                if not reply["ok"]:
                    raise ValueError(reply["error"])
                if policy != "Authority" and reply["truth"] != truth:
                    raise AssertionError("worker computed wrong underlying result")
                row.update(
                    ticket_verify_ns=reply["gate_ns"],
                    task_wire=task_w + reply["deposit_wire"],
                    task_cpu_ns=reply["task_cpu_ns"],
                    checks=reply["checks"],
                    timely=int(reply["timely"]),
                    withheld=int(reply["withheld"]),
                    bit=reply["bit"],
                )
            except (ValueError, TimeoutError, OSError) as exc:
                row["error"] = str(exc)
            return row

        epoch_jobs = run_groups(policy, plan, lambda i: pool.submit(run_worker, i, time.monotonic_ns()), slots, f)
        jobs_out.extend(epoch_jobs)
        selected = sorted(r["worker"] for r in epoch_jobs if r["started"])
        sealed, overhead = control.call(
            op="finish", cid=cid, epoch=epoch, started=selected, early_close=bool(early_close)
        )
        wire += overhead
        poll_deadline = time.monotonic_ns() + max(window_ms, 2000) * 1_000_000 + 2_000_000_000
        while sealed.get("entry") is None:
            now_ns = time.monotonic_ns()
            if now_ns >= poll_deadline:
                raise TimeoutError("authority did not seal")
            rem_s = (opened["deadline"] - now_ns) / 1e9
            time.sleep(max(0.01, min(rem_s + 0.005, 0.25)) if rem_s > 0.01 else 0.015)
            envelope, overhead = control.call(op="get", cid=cid, epoch=epoch)
            sealed = envelope.get("closed") or {}
            wire += overhead
        entry = sealed["entry"]
        entries.append(entry)
        lbls = signed_history(entries, registry, seal_public, ctx)
        pair = lbls[-1]
        history.append(pair)
        actual_cohort = len(entry["header"]["body"]["cohort"])
        reports_cnt = len(entry["reports"])
        assert actual_cohort <= cap
        epochs_out.append(
            dict(
                attempt=ctx["attempt_id"],
                policy=policy,
                epoch=epoch,
                planned=len(plan),
                admitted=actual_cohort,
                reports=reports_cnt,
                positives=len(pair[0]),
                negatives=len(pair[1]),
                opened_ns=sealed.get("opened_ns", opened["opened"]),
                deadline_ns=sealed.get("deadline_ns", opened["deadline"]),
                closed_ns=sealed.get("closed_ns", time.monotonic_ns()),
                close_reason=sealed["reason"],
                seal_ns=sealed["closure_ns"],
                window_ns=sealed["window_ns"],
                epoch_wall_ns=time.monotonic_ns() - now,
                oracle_ns=tel["oracle_ns"],
                oracle_fired=tel["oracle_fired"],
                oracle_pair=tel["oracle_pair"],
                diff_from_nooracle=tel["diff_from_nooracle"],
                diff_from_simple=tel["diff_from_simple"],
                exposed_ids=" ".join(map(str, sorted(exposed))),
                withheld_ids=" ".join(map(str, sorted(withheld))),
            )
        )
        try:
            result = threshold(pair, f) if policy in MAJORITY else decision(history, f, c)
        except ValueError:
            result = None
            reason = "contract_violation"
            break
        if policy == "Authority":
            result = truth
            reason = "synthetic-control"
            break
        if result is not None:
            reason = "decided"
            break
        if reports_cnt != len(plan) and not allow_partial_continue:
            reason = "incomplete"
            break

    wall = time.monotonic_ns() - start
    metrics = dict(
        attempt=ctx["attempt_id"],
        policy=policy,
        gated=int(gated),
        n=n,
        f=f,
        c=c,
        cap=cap,
        truth=truth,
        correct=int(result == truth and policy != "Authority"),
        incorrect=int(result is not None and result != truth),
        unresolved=int(result is None),
        reason=reason,
        epochs=len(epochs_out),
        jobs=sum(r["checks"] > 0 for r in jobs_out),
        started_rpc=sum(r["started"] for r in jobs_out),
        timely_reports=sum(r["timely"] for r in jobs_out),
        withheld_cnt=sum(r["withheld"] for r in jobs_out),
        late_cnt=sum(r["bit"] != "" and not r["timely"] for r in jobs_out),
        rejected_cnt=sum(bool(r["error"]) for r in jobs_out),
        checks=sum(r["checks"] for r in jobs_out),
        peak_admitted=max([r["admitted"] for r in epochs_out], default=0),
        wall_ns=wall,
        oracle_ns_total=sum(e["oracle_ns"] for e in epochs_out),
        oracle_fired_epochs=sum(e["oracle_fired"] for e in epochs_out),
        diff_from_nooracle_epochs=sum(e["diff_from_nooracle"] for e in epochs_out),
        diff_from_simple_epochs=sum(e["diff_from_simple"] for e in epochs_out),
        wire_bytes=wire + sum(r["ticket_wire"] + r["task_wire"] for r in jobs_out),
        worker_task_cpu_ns=sum(r["task_cpu_ns"] for r in jobs_out),
    )
    assert not metrics["incorrect"], f"SOUNDNESS VIOLATION: {metrics}"
    return metrics, epochs_out, jobs_out
