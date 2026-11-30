from __future__ import annotations

import argparse
import concurrent.futures
import copy
import csv
import itertools
import json
import multiprocessing
import os
import platform
import queue
import signal
import socket
import socketserver
import sqlite3
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SNAP = ROOT / "snapshot"
if not SNAP.exists():
    SNAP = ROOT.parent / "artifact/distributed/snapshot"
sys.path.insert(0, str(SNAP))

import benchmark_v6 as benchmark
from deploy import checked, launch as launch_ungated, recv
from ossl import Key, lib as _ossl_lib, version
_ossl_lib.ERR_clear_error.restype = None
_ossl_lib.ERR_clear_error.argtypes = []
from protocol import b64, canonical, decision, digest, public_bytes, unb64


def frame(sock, payload) -> int:
    encoded = canonical(payload)
    sock.sendall(struct.pack("!I", len(encoded)) + encoded)
    return len(encoded) + 4


def stop_processes(processes):
    for p in processes:
        if p.is_alive():
            p.terminate()
    for p in processes:
        p.join(timeout=5)


def env_info():
    cpu = Path("/proc/cpuinfo").read_text().splitlines()
    mem = Path("/proc/meminfo").read_text().splitlines()
    return dict(
        os=platform.freedesktop_os_release().get("PRETTY_NAME", platform.platform()),
        kernel=platform.release(),
        cpu=next((s.split(":", 1)[1].strip() for s in cpu if s.startswith("model name")), ""),
        cpus=len(os.sched_getaffinity(0)),
        memory=mem[0].split(":", 1)[1].strip(),
        python=platform.python_version(),
        signature_library=version(0).decode(),
        tls_library=ssl.OPENSSL_VERSION,
    )


def tls_context(cert, key, trust, server_side: bool):
    purpose = ssl.Purpose.CLIENT_AUTH if server_side else ssl.Purpose.SERVER_AUTH
    ctx = ssl.create_default_context(purpose, cafile=str(trust))
    ctx.load_cert_chain(str(cert), str(key))
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


class PersistentGatewayHandler(socketserver.BaseRequestHandler):

    def handle(self):
        self.request.settimeout(60)
        try:
            self.request.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            secured = self.server.context.wrap_socket(self.request, server_side=True)
        except (OSError, ssl.SSLError):
            return
        with secured:
            while True:
                try:
                    raw = recv(secured)
                except (EOFError, OSError, ssl.SSLError, TimeoutError):
                    break
                try:
                    msg = json.loads(raw)
                    keep_alive = bool(msg.get("keep_alive", False))
                    reply = self.server.dispatch(msg)
                except Exception as exc:
                    keep_alive = False
                    reply = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
                try:
                    frame(secured, reply)
                except (OSError, ssl.SSLError):
                    break
                if not keep_alive:
                    break


class WanServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address, tls_ctx, allowed_ips):
        self.context = tls_ctx
        self.allowed_ips = set(allowed_ips)
        self.workers = {}
        self.processes = []
        self.registry = None
        self.sealer = None
        self.gate_storage = None
        self.gate_keys = {}
        self.gate_workers = {}
        self.gate_procs = []
        super().__init__(address, PersistentGatewayHandler)

    def verify_request(self, request, address):
        return address[0] in self.allowed_ips

    def reset_ungated(self):
        stop_processes(self.processes)
        self.processes.clear()
        self.workers.clear()
        self.registry = None
        self.sealer = None

    def reset_gated(self):
        stop_processes(self.gate_procs)
        self.gate_procs.clear()
        self.gate_workers.clear()
        self.gate_keys.clear()
        if self.gate_storage:
            self.gate_storage.cleanup()
            self.gate_storage = None

    def reset_all(self):
        self.reset_ungated()
        self.reset_gated()

    def dispatch(self, msg):
        op = msg["operation"]
        if op == "ping":
            return {"ok": True}
        if op == "profile":
            return {"ok": True, "environment": env_info()}
        if op == "configure":
            identities = msg["identities"]
            self.reset_ungated()
            for ident in identities:
                proc, st = launch_ungated("worker", {"id": ident, "tx_key": msg["tx_key"]})
                self.processes.append(proc)
                self.workers[ident] = st
            return {"ok": True, "registry": {str(i): st["public"] for i, st in self.workers.items()}}
        if op == "work":
            st = self.workers[msg["identity"]]
            res, _ = checked(st["addr"], msg["request"])
            return res
        if op == "configure-consumer":
            self.registry = {int(i): Key.from_der(unb64(k)) for i, k in msg["registry"].items()}
            self.sealer = Key.from_der(unb64(msg["seal_key"]))
            return {"ok": True}
        if op == "observe":
            if self.registry is None:
                raise ValueError("consumer uninitialized")
            ctx = msg["context"]
            t0 = time.thread_time_ns()
            hist = benchmark.signed_history(msg["entries"], self.registry, self.sealer, ctx)
            res = decision(hist, ctx["f"], ctx["c"])
            return {"ok": True, "result": res, "verify_cpu_ns": time.thread_time_ns() - t0}
        if op == "gate-prepare":
            self.reset_gated()
            self.gate_storage = tempfile.TemporaryDirectory(prefix="e06-gate-w-")
            reg = {}
            for ident in msg["identities"]:
                k = Key.generate()
                self.gate_keys[ident] = k
                reg[str(ident)] = b64(k.public_bytes())
            return {"ok": True, "registry": reg}
        if op == "gate-configure":
            auth_pub = Key.from_der(unb64(msg["authority_der"]))
            task_pub = Key.from_der(unb64(msg["task_der"]))
            task_key_dig = digest(unb64(msg["task_der"]))
            for ident, rkey in self.gate_keys.items():
                db_path = Path(self.gate_storage.name) / f"gw-{ident}.db"
                db = sqlite3.connect(db_path, check_same_thread=False)
                db.execute("PRAGMA journal_mode=WAL")
                db.execute("PRAGMA synchronous=FULL")
                db.execute("CREATE TABLE IF NOT EXISTS consumed(cid TEXT, epoch INTEGER, PRIMARY KEY(cid, epoch))")
                db.execute("CREATE TABLE IF NOT EXISTS executions(cid TEXT, epoch INTEGER)")
                db.commit()
                self.gate_workers[ident] = dict(
                    id=ident, key=rkey, auth_pub=auth_pub, task_pub=task_pub,
                    task_key_dig=task_key_dig, db=db, lock=threading.Lock(),
                )
            self.gate_keys.clear()
            return {"ok": True}
        if op == "gate-work":
            from protocol import make_report
            TICKET_DOMAIN = b"otbc-admission/2026\x00"
            gw = self.gate_workers[msg["identity"]]
            req = msg["request"]
            ctx, epoch, batch = req["context"], req["epoch"], req["batch"]
            cid = digest(canonical(ctx))
            gated = bool(req["gated"])
            gate_ns = 0
            with gw["lock"]:
                if gated:
                    t0 = time.monotonic_ns()
                    ticket = req.get("ticket")
                    if not isinstance(ticket, dict) or set(ticket) != {"body", "signature"}:
                        return {"ok": False, "error": "missing or malformed ticket"}
                    body = ticket["body"]
                    try:
                        gw["auth_pub"].verify(unb64(ticket["signature"]), TICKET_DOMAIN + canonical(body))
                    except Exception:
                        return {"ok": False, "error": "invalid ticket signature"}
                    if body["cid"] != cid or body["epoch"] != epoch or body["worker"] != gw["id"]:
                        return {"ok": False, "error": "ticket binding mismatch"}
                    try:
                        with gw["db"]:
                            gw["db"].execute("INSERT INTO consumed VALUES (?, ?)", (cid, epoch))
                    except sqlite3.IntegrityError:
                        return {"ok": False, "error": "ticket replay rejected"}
                    gate_ns = time.monotonic_ns() - t0
                if digest(canonical(batch)) != ctx["object_digest"] or gw["task_key_dig"] != ctx["credential_key_digest"]:
                    return {"ok": False, "error": "wrong task or credential"}
                with gw["db"]:
                    gw["db"].execute("INSERT INTO executions VALUES (?, ?)", (cid, epoch))
            truth = 1
            c0 = time.process_time_ns()
            for m, s in batch:
                try:
                    gw["task_pub"].verify(unb64(s), unb64(m))
                except ValueError:
                    truth = 0
            cpu_ns = time.process_time_ns() - c0
            bit = truth if req["override"] is None else req["override"]
            rep = make_report(gw["key"], ctx, epoch, gw["id"], bit)
            return {
                "ok": True,
                "report": rep,
                "truth": truth,
                "bit": bit,
                "checks": len(batch),
                "task_cpu_ns": cpu_ns,
                "gate_ns": gate_ns,
            }
        if op == "gate-count":
            gw = self.gate_workers[msg["identity"]]
            with gw["lock"]:
                cnt = gw["db"].execute("SELECT count(*) FROM executions").fetchone()[0]
            return {"ok": True, "executions": cnt}
        if op == "reset":
            self.reset_all()
            return {"ok": True}
        raise ValueError(f"unsupported op {op}")


class TransportClient:

    def __init__(self, host, port, peer_name, tls_ctx, persistent: bool):
        self.host, self.port, self.peer_name = host, port, peer_name
        self.tls = tls_ctx
        self.persistent = persistent
        self._pool: queue.LifoQueue = queue.LifoQueue()
        self._lock = threading.Lock()
        self.connections_opened = 0

    def _open_conn(self):
        tcp = socket.create_connection((self.host, self.port), timeout=15)
        tcp.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        conn = self.tls.wrap_socket(tcp, server_hostname=self.peer_name)
        with self._lock:
            self.connections_opened += 1
        return conn

    def send(self, msg: dict):
        payload = dict(msg, keep_alive=self.persistent)
        if not self.persistent:
            with self._open_conn() as conn:
                out_b = frame(conn, payload)
                resp = recv(conn)
            reply = json.loads(resp)
            if not reply.get("ok"):
                raise RuntimeError(reply.get("error", "gateway error"))
            return reply, out_b + 4 + len(resp)

        for attempt in range(2):
            conn = None
            try:
                conn = self._pool.get_nowait()
            except queue.Empty:
                conn = self._open_conn()
            try:
                out_b = frame(conn, payload)
                resp = recv(conn)
                self._pool.put(conn)
                reply = json.loads(resp)
                if not reply.get("ok"):
                    raise RuntimeError(reply.get("error", "gateway error"))
                return reply, out_b + 4 + len(resp)
            except (EOFError, OSError, ssl.SSLError) as exc:
                print(f"[E06-net-retry] op={msg.get('operation')} attempt={attempt} err={type(exc).__name__}: {exc}", flush=True)
                try:
                    conn.close()
                except Exception:
                    pass
                if attempt == 1:
                    raise

    def reset_counter(self):
        with self._lock:
            c = self.connections_opened
            self.connections_opened = 0
            return c

    def close_all(self):
        while True:
            try:
                conn = self._pool.get_nowait()
                conn.close()
            except queue.Empty:
                break


@dataclass(frozen=True)
class RemoteWorker:
    identity: int
    client: TransportClient


def corpus_variants(tx, n, size):
    rng = benchmark.seeded("e06-data", n, size)
    pos = []
    for _ in range(size):
        m = rng.randbytes(128)
        pos.append([b64(m), b64(tx.sign(m))])
    neg = copy.deepcopy(pos)
    b = bytearray(unb64(neg[-1][1]))
    b[-1] ^= 1
    neg[-1][1] = b64(b)
    return {1: pos, 0: neg}


def write_csv(path: Path, rows: list[dict]):
    if not rows:
        return
    empty = not path.exists()
    with path.open("a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        if empty:
            w.writeheader()
        w.writerows(rows)


def quantile(values, fraction):
    if not values:
        return ""
    s = sorted(values)
    pos = (len(s) - 1) * fraction
    lo = int(pos)
    return s[lo] + (s[min(lo + 1, len(s) - 1)] - s[lo]) * (pos - lo)


def run_part_a(args, tls_cli, out: Path):
    for n in args.populations:
        f, c = n // 2 - 1, 1
        tx = Key.generate("ML-DSA-65")
        tx_key = b64(public_bytes(tx))
        batches = corpus_variants(tx, n, args.batch)
        remote_ids = list(range(1, n, 2))

        for mode_name, persistent in [("fresh_mtls", False), ("persistent_mtls", True)]:
            client = TransportClient(args.host, args.port, args.peer_name, tls_cli, persistent=persistent)
            cfg, _ = client.send({"operation": "configure", "identities": remote_ids, "tx_key": tx_key})
            raw_reg = cfg["registry"]
            procs, addrs = [], []
            captured = {}
            orig_hist = benchmark.signed_history
            orig_chk = benchmark.checked

            def capture(entries, registry, seal_pub, context):
                captured.clear()
                captured.update(entries=entries, context=context)
                return orig_hist(entries, registry, seal_pub, context)

            def routed(addr, req):
                if isinstance(addr, RemoteWorker):
                    return addr.client.send({"operation": "work", "identity": addr.identity, "request": req})
                return orig_chk(addr, req)

            benchmark.checked = routed
            benchmark.signed_history = capture
            try:
                for ident in range(n):
                    if ident in remote_ids:
                        addrs.append(RemoteWorker(ident, client))
                    else:
                        pr, st = launch_ungated("worker", {"id": ident, "tx_key": tx_key})
                        procs.append(pr)
                        addrs.append(st["addr"])
                        raw_reg[str(ident)] = st["public"]
                reg = {int(i): Key.from_der(unb64(k)) for i, k in raw_reg.items()}
                seal = Key.generate()
                seal_pub = seal.public_key()
                client.send({"operation": "configure-consumer", "registry": raw_reg, "seal_key": b64(public_bytes(seal))})
                ctx = dict(
                    chain_id=f"e06-{mode_name}", height=1, prestate_root="1" * 64, credential_version=1,
                    credential_key_digest=digest(unb64(tx_key)), policy_id="all-ML-DSA-65", policy_version=1,
                    component="batch", implementation_id="OpenSSL-EVP", registry_digest=digest(canonical(raw_reg)),
                    n=n, f=f, c=c,
                )
                with tempfile.TemporaryDirectory(prefix="e06-sealer-") as td:
                    pr, sealer = launch_ungated("sealer", {"key": seal, "registry": raw_reg, "db": str(Path(td) / "s.db")})
                    procs.append(pr)
                    with concurrent.futures.ThreadPoolExecutor(max_workers=args.slots) as pool:
                        wctx = dict(ctx, attempt_id="warm", object_digest=digest(canonical(batches[1][:1])))
                        list(pool.map(lambda a: routed(a, {"op": "verify", "context": wctx, "batch": batches[1][:1], "epoch": 1, "override": None}), addrs))
                        client.reset_counter()

                        for rep in range(args.seq_repeats):
                            conds = [(pol, sc, tr) for pol in args.policies for sc in args.scenarios for tr in (0, 1)]
                            benchmark.seeded("e06-order", n, mode_name, rep).shuffle(conds)
                            for pol, sc, tr in conds:
                                c_before = client.connections_opened
                                t0 = time.monotonic_ns()
                                row, _, _ = benchmark.trial(
                                    n, args.batch, args.slots, 0, 100, pol, sc, tr, rep,
                                    batches[tr], addrs, sealer["addr"], reg, seal_pub, ctx, tx.public_key(), pool,
                                )
                                t_obs = time.monotonic_ns()
                                ev, obs_b = client.send({"operation": "observe", **captured})
                                assert ev["result"] == row["result"]
                                obs_ms = (time.monotonic_ns() - t_obs) / 1e6
                                e2e_ms = (time.monotonic_ns() - t0) / 1e6
                                conns_used = client.connections_opened - c_before
                                rec = dict(
                                    part="A_transport",
                                    transport=mode_name,
                                    n=n,
                                    batch=args.batch,
                                    slots=args.slots,
                                    policy=pol,
                                    scenario=sc,
                                    truth=tr,
                                    repeat=rep,
                                    correct=row["correct"],
                                    epochs=row["epochs"],
                                    jobs=row["jobs"],
                                    peak=row["peak"],
                                    producer_ms=row["wall_ms"],
                                    consumer_ms=obs_ms,
                                    consumer_cpu_ms=ev["verify_cpu_ns"] / 1e6,
                                    end_to_end_ms=e2e_ms,
                                    tls_connections_opened=conns_used,
                                    app_bytes=row["wire_bytes"] + obs_b,
                                )
                                write_csv(out / "part_a_trials.csv", [rec])
                            print(f"[E06-A] n={n} {mode_name:15s} block {rep + 1}/{args.seq_repeats} conns={client.connections_opened}", flush=True)
            finally:
                benchmark.checked = orig_chk
                benchmark.signed_history = orig_hist
                stop_processes(procs)
                client.close_all()


def run_part_b(args, tls_cli, out: Path):
    n, f, c = 14, 6, 1
    tx = Key.generate("ML-DSA-65")
    tx_key = b64(public_bytes(tx))
    batches = corpus_variants(tx, n, args.batch)
    remote_ids = list(range(1, n, 2))
    client = TransportClient(args.host, args.port, args.peer_name, tls_cli, persistent=True)
    cfg, _ = client.send({"operation": "configure", "identities": remote_ids, "tx_key": tx_key})
    raw_reg = cfg["registry"]
    procs, addrs = [], []
    orig_chk = benchmark.checked
    orig_hist = benchmark.signed_history

    def routed(addr, req):
        if isinstance(addr, RemoteWorker):
            return addr.client.send({"operation": "work", "identity": addr.identity, "request": req})
        return orig_chk(addr, req)

    benchmark.checked = routed
    try:
        for ident in range(n):
            if ident in remote_ids:
                addrs.append(RemoteWorker(ident, client))
            else:
                pr, st = launch_ungated("worker", {"id": ident, "tx_key": tx_key})
                procs.append(pr)
                addrs.append(st["addr"])
                raw_reg[str(ident)] = st["public"]
        reg = {int(i): Key.from_der(unb64(k)) for i, k in raw_reg.items()}
        seal = Key.generate()
        seal_pub = seal.public_key()
        client.send({"operation": "configure-consumer", "registry": raw_reg, "seal_key": b64(public_bytes(seal))})
        base_ctx = dict(
            chain_id="e06-wan-conc", height=1, prestate_root="1" * 64, credential_version=1,
            credential_key_digest=digest(unb64(tx_key)), policy_id="all-ML-DSA-65", policy_version=1,
            component="batch", implementation_id="OpenSSL-EVP", registry_digest=digest(canonical(raw_reg)),
            n=n, f=f, c=c,
        )
        with tempfile.TemporaryDirectory(prefix="e06-conc-sealer-") as td:
            pr, sealer = launch_ungated("sealer", {"key": seal, "registry": raw_reg, "db": str(Path(td) / "s.db")})
            procs.append(pr)
            with concurrent.futures.ThreadPoolExecutor(max_workers=args.slots) as wpool:
                wctx = dict(base_ctx, attempt_id="warm", object_digest=digest(canonical(batches[1][:1])))
                list(wpool.map(lambda a: routed(a, {"op": "verify", "context": wctx, "batch": batches[1][:1], "epoch": 1, "override": None}), addrs))

            for rep in range(args.conc_repeats):
                grid = list(itertools.product([1, 2, 4], ["O-TBC", "Direct", "L4"]))
                benchmark.seeded("e06-conc-order", rep).shuffle(grid)
                for clients, pol in grid:
                    attempts = args.conc_attempts
                    conns_0 = client.connections_opened
                    barrier = threading.Barrier(clients + 1)

                    def worker_client(ci, job_pool):
                        barrier.wait()
                        out_rows = []
                        for task in range(ci, attempts, clients):
                            tr = (task // clients + ci + rep) % 2
                            t0 = time.monotonic_ns()
                            row, _, _ = benchmark.trial(
                                n, args.batch, args.slots, 0, 100, pol, "mobile", tr, rep * 10000 + clients * 100 + task,
                                batches[tr], addrs, sealer["addr"], reg, seal_pub, base_ctx, tx.public_key(), job_pool,
                            )
                            wall_ms = (time.monotonic_ns() - t0) / 1e6
                            out_rows.append(dict(row, wall_total_ms=wall_ms))
                        return out_rows

                    with concurrent.futures.ThreadPoolExecutor(max_workers=args.slots) as jpool, \
                         concurrent.futures.ThreadPoolExecutor(max_workers=clients) as cpool:
                        futs = [cpool.submit(worker_client, ci, jpool) for ci in range(clients)]
                        t0 = time.monotonic_ns()
                        barrier.wait()
                        all_r = [r for f_ in futs for r in f_.result()]
                        elapsed = (time.monotonic_ns() - t0) / 1e9

                    ok = sum(r["correct"] for r in all_r)
                    blk = dict(
                        part="B_wan_concurrency",
                        n=n,
                        batch=args.batch,
                        slots=args.slots,
                        clients=clients,
                        policy=pol,
                        scenario="mobile",
                        repeat=rep,
                        attempts=len(all_r),
                        correct=ok,
                        seconds=elapsed,
                        goodput=ok / elapsed,
                        median_ms=statistics.median(r["wall_total_ms"] for r in all_r),
                        p95_ms=quantile([r["wall_total_ms"] for r in all_r], 0.95),
                        median_jobs=statistics.median(r["jobs"] for r in all_r),
                        new_tls_conns=client.connections_opened - conns_0,
                    )
                    write_csv(out / "part_b_wan_concurrency.csv", [blk])
                    print(
                        f"[E06-B] WAN C={clients} {pol:6s} r={rep}: ok={ok}/{len(all_r)} "
                        f"gp={blk['goodput']:.2f}/s med={blk['median_ms']:.0f}ms p95={blk['p95_ms']:.0f}ms conns+={blk['new_tls_conns']}",
                        flush=True,
                    )
    finally:
        benchmark.checked = orig_chk
        benchmark.signed_history = orig_hist
        stop_processes(procs)
        client.close_all()


def run_part_c_unified(args, tls_cli, out: Path):
    from protocol import Sealer, make_report, verify_report
    from scheduler import optimistic
    from protocol import next_cohort
    TICKET_DOMAIN = b"otbc-admission/2026\x00"

    n, f, c, cap = 14, 6, 1, 8
    batch_sz = 8
    tx = Key.generate("ML-DSA-65")
    batches = corpus_variants(tx, n, batch_sz)
    remote_ids = list(range(1, n, 2))
    client = TransportClient(args.host, args.port, args.peer_name, tls_cli, persistent=True)

    try:
        prep, _ = client.send({"operation": "gate-prepare", "identities": remote_ids})
        raw_reg = dict(prep["registry"])
        local_keys = {i: Key.generate() for i in range(n) if i not in remote_ids}
        for i, k in local_keys.items():
            raw_reg[str(i)] = b64(k.public_bytes())
        reg = {int(i): Key.from_der(unb64(v)) for i, v in raw_reg.items()}
        auth_key = Key.generate("Ed25519")
        auth_pub = auth_key.public_key()

        client.send({
            "operation": "gate-configure",
            "authority_der": b64(auth_key.public_bytes()),
            "task_der": b64(tx.public_bytes()),
        })
        client.send({
            "operation": "configure-consumer",
            "registry": raw_reg,
            "seal_key": b64(auth_key.public_bytes()),
        })

        base_ctx = dict(
            chain_id="e06-unified", height=1, prestate_root="1" * 64, credential_version=1,
            credential_key_digest=digest(tx.public_bytes()), policy_id="all-ML-DSA-65", policy_version=1,
            component="batch", implementation_id="OpenSSL-EVP", registry_digest=digest(canonical(raw_reg)),
            n=n, f=f, c=c,
        )

        ctrl_ctx = dict(base_ctx, attempt_id="e06-ctrl", object_digest=digest(canonical(batches[1])))
        cid_c = digest(canonical(ctrl_ctx))
        tbody = dict(cid=cid_c, epoch=1, worker=1, deadline=time.monotonic_ns() + 30_000_000_000, synthetic=False)
        tkt = dict(body=tbody, signature=b64(auth_key.sign(TICKET_DOMAIN + canonical(tbody))))
        c0 = client.send({"operation": "gate-count", "identity": 1})[0]["executions"]
        r_miss = None
        try:
            client.send({"operation": "gate-work", "identity": 1, "request": dict(context=ctrl_ctx, epoch=1, batch=batches[1], gated=True, ticket=None, override=None)})
        except RuntimeError as e:
            r_miss = str(e)
        c1 = client.send({"operation": "gate-count", "identity": 1})[0]["executions"]
        r_ok, _ = client.send({"operation": "gate-work", "identity": 1, "request": dict(context=ctrl_ctx, epoch=1, batch=batches[1], gated=True, ticket=tkt, override=None)})
        c2 = client.send({"operation": "gate-count", "identity": 1})[0]["executions"]
        r_rep = None
        try:
            client.send({"operation": "gate-work", "identity": 1, "request": dict(context=ctrl_ctx, epoch=1, batch=batches[1], gated=True, ticket=tkt, override=None)})
        except RuntimeError as e:
            r_rep = str(e)
        c3 = client.send({"operation": "gate-count", "identity": 1})[0]["executions"]
        assert r_miss and r_rep and r_ok["ok"] and [c0, c1, c2, c3] == [0, 0, 1, 1]
        (out / "part_c_rejections.json").write_text(json.dumps(dict(
            missing_error=r_miss, replay_error=r_rep, counts=[c0, c1, c2, c3], verified_checks=r_ok["checks"]
        ), indent=2) + "\n")

        with tempfile.TemporaryDirectory(prefix="e06-auth-") as td:
            auth_db = sqlite3.connect(Path(td) / "auth.db", check_same_thread=False)
            auth_db.execute("PRAGMA journal_mode=WAL")
            auth_db.execute("PRAGMA synchronous=FULL")
            auth_db.execute("CREATE TABLE admitted(cid TEXT, epoch INTEGER, worker INTEGER, PRIMARY KEY(cid, epoch, worker))")
            auth_db.execute("CREATE TABLE closures(cid TEXT, epoch INTEGER, header TEXT, PRIMARY KEY(cid, epoch))")
            auth_db.commit()
            auth_lock = threading.Lock()

            for block in range(args.unified_blocks):
                for case_name, pol, gated in [("O-TBC-gated", "O-TBC", True), ("L4-gated", "L4", True), ("O-TBC-ungated", "O-TBC", False)]:
                    t_blk = time.monotonic_ns()
                    trials_out = []
                    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
                        for task in range(4):
                            truth = (task + block) % 2
                            batch = batches[truth]
                            ctx = dict(base_ctx, attempt_id=f"e06-{case_name}-b{block}-t{task}", object_digest=digest(canonical(batch)))
                            cid = digest(canonical(ctx))
                            rng = benchmark.seeded("e06-unified", block, task)
                            order = list(range(n))
                            rng.shuffle(order)
                            sealer = Sealer(auth_key, reg, ctx)
                            history, entries = [], []
                            prev_exp = set()
                            jobs_cnt, remote_cnt = 0, 0
                            t_att = time.monotonic_ns()
                            result = None
                            for ep in range(1, 5):
                                plan = optimistic(history, n, f, c) if pol == "O-TBC" else next_cohort("adaptive_four_disjoint", history, n, f, c)
                                if not plan:
                                    break
                                assert len(plan) <= cap
                                if ep == 1:
                                    sel = set(plan[: min(f, len(plan))])
                                    prev_exp = sel | set(rng.sample(sorted(set(order) - sel), f - len(sel)))
                                else:
                                    ent = [i for i in plan if i not in prev_exp][:c]
                                    drp = sorted(prev_exp, key=lambda i: plan.index(i) if i in set(plan) else n, reverse=True)[: len(ent)]
                                    prev_exp = (prev_exp - set(drp)) | set(ent)

                                def call_w(wid):
                                    tkt_w = None
                                    if gated:
                                        with auth_lock:
                                            with auth_db:
                                                auth_db.execute("INSERT INTO admitted VALUES (?, ?, ?)", (cid, ep, wid))
                                            tb = dict(cid=cid, epoch=ep, worker=wid, deadline=time.monotonic_ns() + 8_000_000_000, synthetic=False)
                                            tkt_w = dict(body=tb, signature=b64(auth_key.sign(TICKET_DOMAIN + canonical(tb))))
                                    ov = 1 - truth if wid in prev_exp else None
                                    if wid in remote_ids:
                                        rep_r, _ = client.send({
                                            "operation": "gate-work", "identity": wid,
                                            "request": dict(context=ctx, epoch=ep, batch=batch, gated=gated, ticket=tkt_w, override=ov),
                                        })
                                        return wid, rep_r["report"], 1
                                    b_val = 1
                                    for m, s in batch:
                                        try:
                                            tx.public_key().verify(unb64(s), unb64(m))
                                        except ValueError:
                                            _ossl_lib.ERR_clear_error()
                                            b_val = 0
                                    _ossl_lib.ERR_clear_error()
                                    assert b_val == truth
                                    bit_w = b_val if ov is None else ov
                                    return wid, make_report(local_keys[wid], ctx, ep, wid, bit_w), 0

                                reps = list(pool.map(call_w, plan))
                                jobs_cnt += len(reps)
                                remote_cnt += sum(r[2] for r in reps)
                                reports = [r[1] for r in reps]
                                entry = sealer.close(ep, sorted(plan), reports)
                                with auth_lock, auth_db:
                                    auth_db.execute("INSERT INTO closures VALUES (?, ?, ?)", (cid, ep, canonical(entry["header"]).decode()))
                                entries.append(entry)
                                history.append(benchmark.labels(reports))
                                result = decision(history, f, c)
                                if result is not None:
                                    break
                            t_cons = time.monotonic_ns()
                            obs, obs_b = client.send({"operation": "observe", "context": ctx, "entries": entries})
                            cons_ms = (time.monotonic_ns() - t_cons) / 1e6
                            assert obs["result"] == result == truth
                            e2e_ms = (time.monotonic_ns() - t_att) / 1e6
                            trials_out.append(dict(
                                part="C_unified_r10",
                                case=case_name,
                                policy=pol,
                                gated=int(gated),
                                block=block,
                                task=task,
                                truth=truth,
                                correct=int(obs["result"] == truth),
                                epochs=len(entries),
                                jobs=jobs_cnt,
                                remote_jobs=remote_cnt,
                                peak_admitted=max(len(e["header"]["body"]["cohort"]) for e in entries),
                                end_to_end_ms=e2e_ms,
                                remote_consumer_ms=cons_ms,
                                remote_consumer_cpu_ms=obs["verify_cpu_ns"] / 1e6,
                            ))
                    write_csv(out / "part_c_unified.csv", trials_out)
                    print(
                        f"[E06-C] b={block} {case_name:14s}: ok=4/4 med_e2e={statistics.median(t['end_to_end_ms'] for t in trials_out):.1f}ms "
                        f"med_cons={statistics.median(t['remote_consumer_ms'] for t in trials_out):.1f}ms "
                        f"jobs={sum(t['jobs'] for t in trials_out)} remote={sum(t['remote_jobs'] for t in trials_out)}",
                        flush=True,
                    )
    finally:
        client.send({"operation": "reset"})
        client.close_all()


def main():
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    gw = sub.add_parser("gateway")
    gw.add_argument("--listen", required=True)
    gw.add_argument("--port", type=int, default=0)
    gw.add_argument("--peer-ip", nargs="+", required=True)
    gw.add_argument("--cert", required=True)
    gw.add_argument("--key", required=True)
    gw.add_argument("--trust", required=True)

    run = sub.add_parser("run")
    run.add_argument("--host", required=True)
    run.add_argument("--port", type=int, required=True)
    run.add_argument("--peer-name", required=True)
    run.add_argument("--cert", required=True)
    run.add_argument("--key", required=True)
    run.add_argument("--trust", required=True)
    run.add_argument("--output", type=Path, required=True)
    run.add_argument("--populations", type=int, nargs="+", default=[14, 42])
    run.add_argument("--batch", type=int, default=32)
    run.add_argument("--slots", type=int, default=4)
    run.add_argument("--seq-repeats", type=int, default=5)
    run.add_argument("--conc-repeats", type=int, default=3)
    run.add_argument("--conc-attempts", type=int, default=8)
    run.add_argument("--unified-blocks", type=int, default=4)
    run.add_argument("--policies", nargs="+", default=["O-TBC", "Direct", "L4", "T2"])
    run.add_argument("--scenarios", nargs="+", default=["honest", "mobile"])
    run.add_argument("--resume-bc", action="store_true")
    run.add_argument("--only-c", action="store_true")
    args = p.parse_args()

    if args.cmd == "gateway":
        multiprocessing.set_start_method("spawn")
        ctx = tls_context(args.cert, args.key, args.trust, server_side=True)
        with WanServer((args.listen, args.port), ctx, args.peer_ip) as srv:
            signal.signal(signal.SIGTERM, lambda *_: (_ for _ in ()).throw(KeyboardInterrupt()))
            print("ready", srv.server_address[1], flush=True)
            try:
                srv.serve_forever()
            except KeyboardInterrupt:
                pass
            finally:
                srv.reset_all()
        return

    tls_cli = tls_context(args.cert, args.key, args.trust, server_side=False)
    if (args.resume_bc or args.only_c) and (args.output / "environment.json").exists():
        meta = json.loads((args.output / "environment.json").read_text())
        clean_list = ("part_c_unified.csv", "part_c_rejections.json") if args.only_c else ("part_b_wan_concurrency.csv", "part_c_unified.csv", "part_c_rejections.json")
        for fn in clean_list:
            fp = args.output / fn
            if fp.exists():
                fp.unlink()
    else:
        args.output.mkdir(parents=True, exist_ok=False)
        probe_c = TransportClient(args.host, args.port, args.peer_name, tls_cli, persistent=False)
        remote_env, _ = probe_c.send({"operation": "profile"})
        fresh_rtt = []
        for _ in range(10):
            t0 = time.monotonic_ns()
            probe_c.send({"operation": "ping"})
            fresh_rtt.append((time.monotonic_ns() - t0) / 1e6)
        pers_c = TransportClient(args.host, args.port, args.peer_name, tls_cli, persistent=True)
        pers_c.send({"operation": "ping"})
        pers_rtt = []
        for _ in range(10):
            t0 = time.monotonic_ns()
            pers_c.send({"operation": "ping"})
            pers_rtt.append((time.monotonic_ns() - t0) / 1e6)
        pers_c.close_all()

        meta = dict(
            experiment="E06_wan_persistent_mtls_and_unified",
            controller=env_info(),
            remote=remote_env["environment"],
            fresh_tls_rtt_ms=fresh_rtt,
            persistent_tls_rtt_ms=pers_rtt,
            args={k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()},
            status="running",
        )
        (args.output / "environment.json").write_text(json.dumps(meta, indent=2) + "\n")
        print(
            f"[E06] Fresh mTLS median RTT: {statistics.median(fresh_rtt):.1f} ms | "
            f"Persistent mTLS median RTT: {statistics.median(pers_rtt):.1f} ms",
            flush=True,
        )
        run_part_a(args, tls_cli, args.output)
    if not args.only_c:
        run_part_b(args, tls_cli, args.output)
    run_part_c_unified(args, tls_cli, args.output)
    meta["status"] = "complete"
    (args.output / "environment.json").write_text(json.dumps(meta, indent=2) + "\n")


if __name__ == "__main__":
    main()
