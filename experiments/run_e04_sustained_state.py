from __future__ import annotations

import argparse
import itertools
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
    cpu_seconds,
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


def mobile_fault_fn(n, f, c, order, rng):
    prev_exposed = []

    def fn(epoch, plan, history, truth):
        S = set(plan)
        if epoch == 1:
            sel = set(plan[: min(f, len(plan))])
            rem = sorted(set(order) - sel)
            exp = sel | set(rng.sample(rem, f - len(sel)))
        else:
            prev = prev_exposed[-1]
            entrants = [i for i in plan if i not in prev][:c]
            dropped = sorted(prev, key=lambda i: plan.index(i) if i in S else n, reverse=True)[: len(entrants)]
            exp = (prev - set(dropped)) | set(entrants)
        prev_exposed.append(exp)
        return dict(exposed=exp)

    return fn


def run_part_a(out: Path, tx, corpora, args):
    n, f, c = 42, 20, 1
    policies = ["O-TBC", "L4", "DM", "ES-S"]
    schedule = list(itertools.product(range(args.diag_repeats), policies))
    seeded("e04-diag-order", args.batch).shuffle(schedule)

    for arm_name, idx_flag in [("unindexed", False), ("indexed", True)]:
        processes = []
        with tempfile.TemporaryDirectory(prefix=f"otbc-e04-{arm_name}-") as tmp:
            try:
                keys = [Key.generate() for _ in range(n)]
                raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                reg = {i: k.public_key() for i, k in enumerate(keys)}
                base = dict(
                    chain_id=f"otbc-e04-{arm_name}",
                    height=1,
                    prestate_root="1" * 64,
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
                auth_proc, auth_addr, seal_der = launch(
                    "authority", Path(tmp) / "authority.db", raw_reg, secret, args.window_ms, f, c, True, idx_flag
                )
                processes.append(auth_proc)
                ctl = Control(auth_addr, secret)
                seal_pub = Key.from_der(seal_der)
                workers, wpids = [], []
                for i, k in enumerate(keys):
                    p, a, _ = launch(
                        "worker", i, Path(tmp) / f"w{i}.db", k, auth_addr, seal_der, tx.public_bytes(), True
                    )
                    processes.append(p)
                    workers.append(a)
                    wpids.append(p.pid)

                with ThreadPoolExecutor(max_workers=args.slots) as wpool:
                    for tr_w in (0, 1):
                        bw = corpora[tr_w]
                        ctx_w = dict(base, attempt_id=f"warm-{tr_w}", object_digest=digest(canonical(bw)))
                        execute_trial(
                            ctl, workers, reg, seal_pub, wpool, ctx_w, bw, "O-TBC", True, default_cap("O-TBC", f, c),
                            tr_w, args.slots, args.window_ms, list(range(n)),
                            lambda e, pl, h, tr: dict(exposed=set()),
                        )

                for seq_idx, (repeat, policy) in enumerate(schedule):
                    cap = default_cap(policy, f, c)
                    block_id = f"{arm_name}-b{seq_idx:02d}-{policy}-r{repeat}"
                    barrier = threading.Barrier(args.clients + 1)

                    def client_fn(ci, pool):
                        barrier.wait()
                        rows = []
                        for task in range(ci, args.diag_attempts, args.clients):
                            truth = (task // args.clients + ci + repeat) % 2
                            batch_data = corpora[truth]
                            ctx = dict(base, attempt_id=f"{block_id}-t{task}", object_digest=digest(canonical(batch_data)))
                            rng = seeded("e04-a", seq_idx, task)
                            order = list(range(n))
                            rng.shuffle(order)
                            ff = mobile_fault_fn(n, f, c, order, rng)
                            rows.append(
                                execute_trial(
                                    ctl, workers, reg, seal_pub, pool, ctx, batch_data, policy, True, cap,
                                    truth, args.slots, args.window_ms, order, ff,
                                )
                            )
                        return rows

                    with ThreadPoolExecutor(max_workers=args.slots) as pool, ThreadPoolExecutor(max_workers=args.clients) as epool:
                        futs = [epool.submit(client_fn, ci, pool) for ci in range(args.clients)]
                        a0, w0, s0 = cpu_seconds([auth_proc.pid]), cpu_seconds(wpids), time.process_time_ns()
                        t0 = time.monotonic_ns()
                        barrier.wait()
                        res = [row for fut in futs for row in fut.result()]
                        elapsed = (time.monotonic_ns() - t0) / 1e9
                        s1, a1, w1 = time.process_time_ns(), cpu_seconds([auth_proc.pid]), cpu_seconds(wpids)

                    st, _ = ctl.call(op="stats")
                    trials = [dict(r[0], arm=arm_name, seq_idx=seq_idx, block_id=block_id) for r in res]
                    jobs = [dict(j, arm=arm_name, seq_idx=seq_idx, block_id=block_id) for r in res for j in r[2]]
                    admitted_jobs = [j for j in jobs if j["admitted"]]
                    ok = sum(r["correct"] for r in trials)
                    unres = sum(r["unresolved"] for r in trials)
                    row = dict(
                        part="A_diagnosis",
                        arm=arm_name,
                        index_deadlines=int(idx_flag),
                        seq_idx=seq_idx,
                        block_id=block_id,
                        policy=policy,
                        clients=args.clients,
                        attempts=len(trials),
                        correct=ok,
                        unresolved=unres,
                        seconds=elapsed,
                        goodput=ok / elapsed,
                        median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                        p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
                        med_gate_rpc_ms=quantile([j["ticket_rpc_ns"] / 1e6 for j in admitted_jobs], 0.5),
                        med_tick_ms=quantile([j["ticket_tick_ns"] / 1e6 for j in admitted_jobs], 0.5),
                        med_issue_ms=quantile([j["ticket_issue_ns"] / 1e6 for j in admitted_jobs], 0.5),
                        med_persist_ms=quantile([j["ticket_persist_ns"] / 1e6 for j in admitted_jobs], 0.5),
                        med_queue_wait_ms=quantile([j["ticket_queue_wait_ns"] / 1e6 for j in admitted_jobs], 0.5),
                        db_mb=st["db_bytes"] / (1024 * 1024),
                        wal_mb=st["wal_bytes"] / (1024 * 1024),
                        closed_epochs=st["closed_epochs"],
                        open_epochs=st["open_epochs"],
                        expirations_total=st["expirations_total"],
                        authority_cpu_s=max(0.0, a1 - a0),
                        worker_cpu_s=max(0.0, w1 - w0),
                        scheduler_cpu_s=(s1 - s0) / 1e9,
                    )
                    write_csv(out / "part_a_blocks.csv", [row])
                    write_csv(out / "part_a_trials.csv", trials)
                    print(
                        f"[E04-A] {arm_name} #{seq_idx:02d} {policy:5s}: ok={ok}/{len(trials)} unres={unres} "
                        f"closed_ep={st['closed_epochs']:3d} db={row['db_mb']:.1f}MB "
                        f"gate={row['med_gate_rpc_ms']:.2f}ms tick={row['med_tick_ms']:.2f}ms "
                        f"issue={row['med_issue_ms']:.2f}ms qwait={row['med_queue_wait_ms']:.2f}ms gp={row['goodput']:.2f}/s",
                        flush=True,
                    )
            finally:
                for p in processes:
                    if p.is_alive():
                        p.terminate()
                for p in processes:
                    p.join(3)


def run_part_b(out: Path, tx, corpora, args):
    n, f, c = 42, 20, 1
    client_levels = [1, 2, 4, 8, 12, 16]
    for policy in ["O-TBC", "L4"]:
        cap = default_cap(policy, f, c)
        processes = []
        with tempfile.TemporaryDirectory(prefix=f"otbc-e04-sweep-{policy}-") as tmp:
            try:
                keys = [Key.generate() for _ in range(n)]
                raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                reg = {i: k.public_key() for i, k in enumerate(keys)}
                base = dict(
                    chain_id=f"otbc-e04-sweep-{policy}",
                    height=1,
                    prestate_root="1" * 64,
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
                auth_proc, auth_addr, seal_der = launch(
                    "authority", Path(tmp) / "authority.db", raw_reg, secret, args.window_ms, f, c, True, True
                )
                processes.append(auth_proc)
                ctl = Control(auth_addr, secret)
                seal_pub = Key.from_der(seal_der)
                workers, wpids = [], []
                for i, k in enumerate(keys):
                    p, a, _ = launch(
                        "worker", i, Path(tmp) / f"w{i}.db", k, auth_addr, seal_der, tx.public_bytes(), True
                    )
                    processes.append(p)
                    workers.append(a)
                    wpids.append(p.pid)

                with ThreadPoolExecutor(max_workers=args.slots) as wpool:
                    bw = corpora[1]
                    ctx_w = dict(base, attempt_id="warm", object_digest=digest(canonical(bw)))
                    execute_trial(
                        ctl, workers, reg, seal_pub, wpool, ctx_w, bw, policy, True, cap,
                        1, args.slots, args.window_ms, list(range(n)),
                        lambda e, pl, h, tr: dict(exposed=set()),
                    )

                for repeat in range(args.sweep_repeats):
                    for clients in client_levels:
                        attempts = max(args.sweep_attempts, clients * 2)
                        block_id = f"sweep-{policy}-c{clients}-r{repeat}"
                        barrier = threading.Barrier(clients + 1)

                        def client_fn(ci, pool):
                            barrier.wait()
                            rows = []
                            for task in range(ci, attempts, clients):
                                truth = (task // clients + ci + repeat) % 2
                                batch_data = corpora[truth]
                                ctx = dict(base, attempt_id=f"{block_id}-t{task}", object_digest=digest(canonical(batch_data)))
                                rng = seeded("e04-b", policy, clients, repeat, task)
                                order = list(range(n))
                                rng.shuffle(order)
                                ff = mobile_fault_fn(n, f, c, order, rng)
                                rows.append(
                                    execute_trial(
                                        ctl, workers, reg, seal_pub, pool, ctx, batch_data, policy, True, cap,
                                        truth, args.slots, args.window_ms, order, ff,
                                    )
                                )
                            return rows

                        with ThreadPoolExecutor(max_workers=args.slots) as pool, ThreadPoolExecutor(max_workers=clients) as epool:
                            futs = [epool.submit(client_fn, ci, pool) for ci in range(clients)]
                            a0, w0, s0 = cpu_seconds([auth_proc.pid]), cpu_seconds(wpids), time.process_time_ns()
                            t0 = time.monotonic_ns()
                            barrier.wait()
                            res = [row for fut in futs for row in fut.result()]
                            elapsed = (time.monotonic_ns() - t0) / 1e9
                            s1, a1, w1 = time.process_time_ns(), cpu_seconds([auth_proc.pid]), cpu_seconds(wpids)

                        st, _ = ctl.call(op="stats")
                        trials = [dict(r[0], policy=policy, clients=clients, repeat=repeat, block_id=block_id) for r in res]
                        jobs = [dict(j, policy=policy, clients=clients, block_id=block_id) for r in res for j in r[2]]
                        adm = [j for j in jobs if j["admitted"]]
                        ok = sum(r["correct"] for r in trials)
                        unres = sum(r["unresolved"] for r in trials)
                        row = dict(
                            part="B_sweep",
                            policy=policy,
                            clients=clients,
                            repeat=repeat,
                            block_id=block_id,
                            attempts=len(trials),
                            correct=ok,
                            unresolved=unres,
                            seconds=elapsed,
                            goodput=ok / elapsed,
                            median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                            p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
                            med_gate_rpc_ms=quantile([j["ticket_rpc_ns"] / 1e6 for j in adm], 0.5),
                            med_tick_ms=quantile([j["ticket_tick_ns"] / 1e6 for j in adm], 0.5),
                            med_worker_q_ms=quantile([j["queue_ns"] / 1e6 for j in jobs], 0.5),
                            db_mb=st["db_bytes"] / (1024 * 1024),
                            wal_mb=st["wal_bytes"] / (1024 * 1024),
                            closed_epochs=st["closed_epochs"],
                            expirations_total=st["expirations_total"],
                            authority_cpu_s=max(0.0, a1 - a0),
                            worker_cpu_s=max(0.0, w1 - w0),
                            scheduler_cpu_s=(s1 - s0) / 1e9,
                        )
                        write_csv(out / "part_b_sweep.csv", [row])
                        write_csv(out / "part_b_trials.csv", trials)
                        print(
                            f"[E04-B] {policy:5s} C={clients:2d} r={repeat}: ok={ok}/{len(trials)} unres={unres} "
                            f"gp={row['goodput']:.2f}/s p95={row['p95_ms']:.0f}ms q={row['med_worker_q_ms']:.0f}ms "
                            f"gate={row['med_gate_rpc_ms']:.2f}ms closed_ep={st['closed_epochs']}",
                            flush=True,
                        )
            finally:
                for p in processes:
                    if p.is_alive():
                        p.terminate()
                for p in processes:
                    p.join(3)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True)
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--slots", type=int, default=4)
    p.add_argument("--clients", type=int, default=4)
    p.add_argument("--window-ms", type=int, default=4000)
    p.add_argument("--diag-repeats", type=int, default=6)
    p.add_argument("--diag-attempts", type=int, default=8)
    p.add_argument("--sweep-repeats", type=int, default=2)
    p.add_argument("--sweep-attempts", type=int, default=24)
    args = p.parse_args()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=False)
    tx, corpora = make_batches("e04-state", 42, args.batch)
    env = dict(
        experiment="E04_sustained_state_and_index_ablation",
        args=vars(args),
        openssl=version(0).decode(),
        platform=platform.platform(),
        python=platform.python_version(),
        cpus=sorted(os.sched_getaffinity(0)),
        status="running",
    )
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")
    run_part_a(out, tx, corpora, args)
    run_part_b(out, tx, corpora, args)
    env["status"] = "complete"
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")


if __name__ == "__main__":
    main()
