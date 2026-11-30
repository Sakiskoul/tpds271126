from __future__ import annotations

import argparse
import json
import os
import platform
import statistics
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from common_gate import (
    Control,
    Key,
    b64,
    canonical,
    default_cap,
    digest,
    execute_trial,
    launch,
    make_batches,
    quantile,
    seeded,
    version,
    write_csv,
)


def mixed_fault(truth: int, n: int, f: int, c: int, order: list[int], task_idx: int):
    if task_idx % 2 == 0:
        return lambda e, pl, h, tr: dict(exposed=set())
    first_bad = set(order[:f])
    e2_bad = (first_bad - {order[0]}) | {order[f + c]}
    return lambda e, pl, h, tr: dict(exposed=first_bad if e == 1 else e2_bad)


def run_part_a_durable(out: Path, work_root: Path, tx, corpora, blocks: int, block_len: int, slots: int, clients: int, window_ms: int):
    n, f, c = 42, 20, 1
    cap = default_cap("O-TBC", f, c)

    for label, idx_flag in [("unindexed_ext4", False), ("indexed_ext4", True)]:
        processes = []
        with tempfile.TemporaryDirectory(prefix=f"e04d-a-{label}-", dir=work_root) as tmp:
            try:
                keys = [Key.generate() for _ in range(n)]
                raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                reg = {i: k.public_key() for i, k in enumerate(keys)}
                base = dict(
                    chain_id=f"otbc-e04d-a-{label}",
                    height=1,
                    prestate_root="4" * 64,
                    credential_version=1,
                    credential_key_digest=digest(tx.public_bytes()),
                    policy_id="all-ML-DSA-65",
                    policy_version=1,
                    component="batch",
                    implementation_id="OpenSSL-EVP",
                    registry_digest=digest(canonical(raw_reg)),
                    n=n,
                    f=f,
                    c=c,
                )
                secret = os.urandom(32)
                ap, aaddr, sder = launch(
                    "authority", Path(tmp) / "authority.db", raw_reg, secret, window_ms, f, c, True, idx_flag
                )
                processes.append(ap)
                ctl = Control(aaddr, secret)
                spub = Key.from_der(sder)
                workers = []
                for i, k in enumerate(keys):
                    wp, waddr, _ = launch(
                        "worker", i, Path(tmp) / f"w{i}.db", k, aaddr, sder, tx.public_bytes(), True
                    )
                    processes.append(wp)
                    workers.append(waddr)

                for blk in range(blocks):
                    barrier = threading.Barrier(clients + 1)

                    def client_fn(ci, pool):
                        barrier.wait()
                        rows = []
                        for task in range(ci, block_len, clients):
                            truth = (blk + task) % 2
                            rng = seeded("e04d-a", blk, task)
                            order = list(range(n))
                            rng.shuffle(order)
                            ctx = dict(
                                base,
                                attempt_id=f"{label}-b{blk}-t{task}",
                                object_digest=digest(canonical(corpora[truth])),
                            )
                            ff = mixed_fault(truth, n, f, c, order, task)
                            rows.append(
                                execute_trial(
                                    ctl, workers, reg, spub, pool, ctx, corpora[truth], "O-TBC", True, cap,
                                    truth, slots, window_ms, order, ff, early_close=True,
                                )
                            )
                        return rows

                    with ThreadPoolExecutor(max_workers=slots) as pool, ThreadPoolExecutor(max_workers=clients) as epool:
                        futs = [epool.submit(client_fn, ci, pool) for ci in range(clients)]
                        t0 = time.monotonic_ns()
                        barrier.wait()
                        res = [row for fut in futs for row in fut.result()]
                        elapsed = (time.monotonic_ns() - t0) / 1e9

                    stats, _ = ctl.call(op="stats")
                    trials = [dict(r[0], arm=label, block=blk) for r in res]
                    jobs = [j for r in res for j in r[2]]
                    ok = sum(r["correct"] for r in trials)
                    unres = sum(r["unresolved"] for r in trials)
                    wrong = sum(r["incorrect"] for r in trials)
                    assert wrong == 0
                    row = dict(
                        arm=label,
                        indexed=int(idx_flag),
                        block=blk,
                        attempts=len(trials),
                        correct=ok,
                        unresolved=unres,
                        seconds=elapsed,
                        goodput=ok / elapsed,
                        median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                        p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
                        gate_rpc_ms_med=statistics.median(j["ticket_rpc_ns"] for j in jobs) / 1e6,
                        tick_ms_med=statistics.median(j["ticket_tick_ns"] for j in jobs) / 1e6,
                        persist_ms_med=statistics.median(j["ticket_persist_ns"] for j in jobs) / 1e6,
                        issue_ms_med=statistics.median(j["ticket_issue_ns"] for j in jobs) / 1e6,
                        closed_epochs=stats["closed_epochs"],
                        db_mb=round(stats["db_bytes"] / (1024 * 1024), 3),
                        wal_mb=round(stats["wal_bytes"] / (1024 * 1024), 3),
                        query_plan=stats["query_plan"],
                    )
                    write_csv(out / "part_a_durable_blocks.csv", [row])
                    write_csv(out / "part_a_durable_trials.csv", trials)
                    print(
                        f"[E04-Dur-A] {label:14s} blk={blk:2d} ok={ok}/{len(trials)} "
                        f"closed={stats['closed_epochs']:3d} db={row['db_mb']:.1f}MB "
                        f"tick={row['tick_ms_med']*1000:.1f}us persist={row['persist_ms_med']:.2f}ms "
                        f"rpc={row['gate_rpc_ms_med']:.2f}ms gp={row['goodput']:.2f}",
                        flush=True,
                    )
            finally:
                for p in processes:
                    if p.is_alive():
                        p.terminate()
                for p in processes:
                    p.join(timeout=5)


def run_part_b_durable(out: Path, work_root: Path, tx, corpora, c_list: list[int], blocks_per_c: int, block_len: int, slots: int, window_ms: int):
    n, f, c = 42, 20, 1
    cap = default_cap("O-TBC", f, c)

    for pol in ["O-TBC", "L4"]:
        processes = []
        with tempfile.TemporaryDirectory(prefix=f"e04d-b-{pol}-", dir=work_root) as tmp:
            try:
                keys = [Key.generate() for _ in range(n)]
                raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                reg = {i: k.public_key() for i, k in enumerate(keys)}
                base = dict(
                    chain_id=f"otbc-e04d-b-{pol}",
                    height=1,
                    prestate_root="5" * 64,
                    credential_version=1,
                    credential_key_digest=digest(tx.public_bytes()),
                    policy_id="all-ML-DSA-65",
                    policy_version=1,
                    component="batch",
                    implementation_id="OpenSSL-EVP",
                    registry_digest=digest(canonical(raw_reg)),
                    n=n,
                    f=f,
                    c=c,
                )
                secret = os.urandom(32)
                ap, aaddr, sder = launch(
                    "authority", Path(tmp) / "authority.db", raw_reg, secret, window_ms, f, c, True, True
                )
                processes.append(ap)
                ctl = Control(aaddr, secret)
                spub = Key.from_der(sder)
                workers = []
                for i, k in enumerate(keys):
                    wp, waddr, _ = launch(
                        "worker", i, Path(tmp) / f"w{i}.db", k, aaddr, sder, tx.public_bytes(), True
                    )
                    processes.append(wp)
                    workers.append(waddr)

                with ThreadPoolExecutor(max_workers=slots) as wpool:
                    for wi in range(4):
                        ctx_w = dict(base, attempt_id=f"warm-{wi}", object_digest=digest(canonical(corpora[wi % 2])))
                        execute_trial(
                            ctl, workers, reg, spub, wpool, ctx_w, corpora[wi % 2], pol, True, cap,
                            wi % 2, slots, window_ms, list(range(n)), lambda e, pl, h, tr: dict(exposed=set()), early_close=True,
                        )

                for cli in c_list:
                    for rep in range(blocks_per_c):
                        barrier = threading.Barrier(cli + 1)

                        def client_fn(ci, pool):
                            barrier.wait()
                            rows = []
                            for task in range(ci, block_len, cli):
                                truth = (rep + task) % 2
                                rng = seeded("e04d-b", pol, cli, rep, task)
                                order = list(range(n))
                                rng.shuffle(order)
                                ctx = dict(
                                    base,
                                    attempt_id=f"{pol}-c{cli}-r{rep}-t{task}",
                                    object_digest=digest(canonical(corpora[truth])),
                                )
                                ff = mixed_fault(truth, n, f, c, order, task)
                                rows.append(
                                    execute_trial(
                                        ctl, workers, reg, spub, pool, ctx, corpora[truth], pol, True, cap,
                                        truth, slots, window_ms, order, ff, early_close=True,
                                    )
                                )
                            return rows

                        with ThreadPoolExecutor(max_workers=slots) as pool, ThreadPoolExecutor(max_workers=cli) as epool:
                            futs = [epool.submit(client_fn, ci, pool) for ci in range(cli)]
                            t0 = time.monotonic_ns()
                            barrier.wait()
                            res = [row for fut in futs for row in fut.result()]
                            elapsed = (time.monotonic_ns() - t0) / 1e9

                        stats, _ = ctl.call(op="stats")
                        trials = [dict(r[0], policy=pol, clients=cli, repeat=rep) for r in res]
                        jobs = [j for r in res for j in r[2]]
                        ok = sum(r["correct"] for r in trials)
                        unres = sum(r["unresolved"] for r in trials)
                        wrong = sum(r["incorrect"] for r in trials)
                        assert wrong == 0
                        row = dict(
                            policy=pol,
                            clients=cli,
                            repeat=rep,
                            attempts=len(trials),
                            correct=ok,
                            unresolved=unres,
                            deadline_misses=stats["expirations_total"],
                            seconds=elapsed,
                            goodput=ok / elapsed,
                            median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                            p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
                            gate_rpc_ms_med=statistics.median(j["ticket_rpc_ns"] for j in jobs) / 1e6,
                            tick_ms_med=statistics.median(j["ticket_tick_ns"] for j in jobs) / 1e6,
                            persist_ms_med=statistics.median(j["ticket_persist_ns"] for j in jobs) / 1e6,
                            worker_q_ms_med=statistics.median(j["queue_ns"] for j in jobs) / 1e6,
                            closed_epochs=stats["closed_epochs"],
                            db_mb=round(stats["db_bytes"] / (1024 * 1024), 3),
                            wal_mb=round(stats["wal_bytes"] / (1024 * 1024), 3),
                        )
                        write_csv(out / "part_b_durable_sweep.csv", [row])
                        write_csv(out / "part_b_durable_trials.csv", trials)
                        print(
                            f"[E04-Dur-B] {pol:5s} C={cli:2d} rep={rep} ok={ok}/{len(trials)} unres={unres} "
                            f"gp={row['goodput']:.2f} med={row['median_ms']:.0f}ms p95={row['p95_ms']:.0f}ms "
                            f"persist={row['persist_ms_med']:.2f}ms closed={stats['closed_epochs']}",
                            flush=True,
                        )
            finally:
                for p in processes:
                    if p.is_alive():
                        p.terminate()
                for p in processes:
                    p.join(timeout=5)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--blocks-a", type=int, default=12)
    p.add_argument("--blocks-b", type=int, default=3)
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--slots", type=int, default=4)
    p.add_argument("--window-ms", type=int, default=8000)
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    work_root = a.out / "_ext4_work"
    work_root.mkdir(exist_ok=True)

    tx, corpora = make_batches("e04-durable-ext4", 42, a.batch)
    env = dict(
        experiment="E04_durable_ext4_state",
        host=platform.node(),
        os=platform.platform(),
        cpu_affinity=sorted(os.sched_getaffinity(0)),
        python=platform.python_version(),
        openssl=version(0).decode(),
        storage="durable_ext4_wal_synchronous_full",
        batch_size=a.batch,
        slots=a.slots,
        window_ms=a.window_ms,
        warmup_attempts_part_b=4,
        resets_during_run=0,
    )
    (a.out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")

    run_part_a_durable(a.out, work_root, tx, corpora, a.blocks_a, 8, a.slots, 4, a.window_ms)
    run_part_b_durable(a.out, work_root, tx, corpora, [1, 2, 4, 8], a.blocks_b, 16, a.slots, a.window_ms)
    try:
        work_root.rmdir()
    except OSError:
        pass


if __name__ == "__main__":
    main()
