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
    digest,
    execute_trial,
    feasible,
    launch,
    make_batches,
    quantile,
    seeded,
    version,
    write_csv,
)

ARMS = [
    ("O-TBC-42", "O-TBC", 42),
    ("Disjoint-43", "Disjoint-43", 43),
    ("L4-42", "L4", 42),
]

SCENARIOS = ["honest", "concentrated", "balanced", "adverse4"]


def make_fault_fn(scenario: str, n: int, f: int, c: int, order: list[int], rng):
    prev_exposed: list[set[int]] = []
    h = f + c
    union_pos: set[int] = set()
    union_neg: set[int] = set()
    adverse_pos_target: set[int] = set()

    def fault_fn(epoch: int, plan: list[int], history, truth: int):
        nonlocal union_pos, union_neg, adverse_pos_target
        S = set(plan)
        if scenario == "honest":
            exposed = set()
            prev_exposed.append(exposed)
            return dict(exposed=exposed)

        if scenario == "concentrated":
            if epoch == 1:
                sel = set(plan[: min(f, len(plan))])
                rem = sorted(set(order) - sel)
                exposed = sel | set(rng.sample(rem, f - len(sel)))
            else:
                prev = prev_exposed[-1]
                entrants = [i for i in plan if i not in prev][:c]
                dropped = sorted(prev, key=lambda i: plan.index(i) if i in S else n, reverse=True)[: len(entrants)]
                exposed = (prev - set(dropped)) | set(entrants)
            assert len(exposed) <= f and (not prev_exposed or len(exposed - prev_exposed[-1]) <= c)
            prev_exposed.append(exposed)
            return dict(exposed=exposed)

        if scenario == "balanced":
            if epoch == 1:
                k1 = h // 2
                first_false = set(order[:k1])
                second_pool = order[h : 2 * h]
                second_false = set(second_pool[: f - k1])
                exposed = first_false | second_false
                assert len(exposed) == f
            else:
                prev = prev_exposed[-1]
                entrants = [i for i in plan if i not in prev][:c]
                leave_pool = sorted(prev - S) + sorted(prev & S)
                dropped = leave_pool[: len(entrants)]
                exposed = (prev - set(dropped)) | set(entrants)
            assert len(exposed) <= f and (not prev_exposed or len(exposed - prev_exposed[-1]) <= c)
            prev_exposed.append(exposed)
            return dict(exposed=exposed)

        if scenario == "adverse4":
            if epoch == 1:
                s_in = sorted(plan, key=lambda x: order.index(x))
                half_pos = len(s_in) // 2
                a1 = set(s_in[:half_pos])
                z1 = set(s_in[half_pos:])
                rest = [i for i in order[: 2 * h] if i not in S]
                need_a = h - len(a1)
                adverse_pos_target = a1 | set(rest[:need_a])
                overrides = {i: (1 if i in adverse_pos_target else 0) for i in plan}
                if n > 2 * h:
                    for i in plan:
                        if i not in set(order[: 2 * h]):
                            overrides[i] = truth
                mismatches = {i for i, v in overrides.items() if v != truth}
                assert len(mismatches) <= f
                other_m = [i for i in order[: 2 * h] if i not in S and ((1 if i in adverse_pos_target else 0) != truth)]
                exposed = mismatches | set(other_m[: f - len(mismatches)])
                prev_exposed.append(exposed)
                return dict(exposed=exposed, overrides=overrides)
            if epoch == 2:
                overrides = {}
                for i in plan:
                    if i in set(order[: 2 * h]):
                        overrides[i] = 1 if i in adverse_pos_target else 0
                    else:
                        overrides[i] = truth
                mismatches = {i for i, v in overrides.items() if v != truth}
                prev = prev_exposed[-1]
                new_needed = mismatches - prev
                assert len(new_needed) <= c, f"epoch2 new_needed={len(new_needed)} > c={c}"
                keep = [i for i in prev if i in mismatches] + [i for i in prev if i not in mismatches]
                exposed = set(keep[: f - len(new_needed)]) | new_needed
                prev_exposed.append(exposed)
                return dict(exposed=exposed, overrides=overrides)
            if epoch == 3:
                prev = prev_exposed[-1]
                in_prev = [i for i in plan if i in prev]
                not_in_prev = [i for i in plan if i not in prev]
                need_ent = min(c, max(0, f - len(in_prev)), len(not_in_prev))
                entrants = not_in_prev[:need_ent]
                keep = in_prev + [i for i in prev if i not in S]
                exposed = set(keep[: f - len(entrants)]) | set(entrants)
                overrides = {i: (1 - truth if i in exposed else truth) for i in plan}
                assert len(exposed) <= f and len(exposed - prev) <= c
                prev_exposed.append(exposed)
                return dict(exposed=exposed, overrides=overrides)
            prev = prev_exposed[-1]
            exposed = set(prev)
            prev_exposed.append(exposed)
            return dict(exposed=exposed)

        raise ValueError(scenario)

    return fault_fn


def run(args):
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=False)
    f, c, cap = args.faults, args.churn, args.faults + args.churn + 1
    assert f == 20 and c == 1 and cap == 22, "E01 fixes f=20, c=1, s=22 across n=42 and n=43"

    tx, corpora = make_batches("e01-pop43", 43, args.batch)
    cases = list(itertools.product(range(args.repeats), SCENARIOS, [a[0] for a in ARMS]))
    seeded("e01-block-order", args.batch).shuffle(cases)
    arm_map = {name: (pol, n) for name, pol, n in ARMS}

    env = dict(
        experiment="E01_pop42_vs_pop43",
        args=vars(args),
        f=f,
        c=c,
        s=cap,
        openssl=version(0).decode(),
        platform=platform.platform(),
        python=platform.python_version(),
        cpus=sorted(os.sched_getaffinity(0)),
        status="running",
        notes="Matched f=20, c=1, s=22, slots, clients, batch, gate, and host across O-TBC-42 (n=42), Disjoint-43 (n=43), and L4-42 (n=42).",
    )
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")

    for repeat, scenario, arm_name in cases:
        policy, n = arm_map[arm_name]
        block_id = f"{arm_name}-{scenario}-r{repeat}"
        processes = []
        with tempfile.TemporaryDirectory(prefix="otbc-e01-") as tmp:
            try:
                keys = [Key.generate() for _ in range(n)]
                raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                reg = {i: k.public_key() for i, k in enumerate(keys)}
                base = dict(
                    chain_id="otbc-e01",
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
                    for truth_w in (0, 1):
                        b_w = corpora[truth_w]
                        ctx_w = dict(base, attempt_id=f"warm-{truth_w}", object_digest=digest(canonical(b_w)))
                        ord_w = list(range(n))
                        execute_trial(
                            ctl, workers, reg, seal_pub, wpool, ctx_w, b_w, policy, True, cap,
                            truth_w, args.slots, args.window_ms, ord_w,
                            lambda e, pl, h, tr: dict(exposed=set()),
                        )

                barrier = threading.Barrier(args.clients + 1)

                def client_fn(cid_idx, pool):
                    barrier.wait()
                    out_rows = []
                    for task in range(cid_idx, args.attempts, args.clients):
                        truth = (task // args.clients + cid_idx + repeat) % 2
                        batch_data = corpora[truth]
                        ctx = dict(base, attempt_id=f"{block_id}-t{task}", object_digest=digest(canonical(batch_data)))
                        rng = seeded("e01-task", scenario, repeat, task)
                        order = list(range(n))
                        rng.shuffle(order)
                        ff = make_fault_fn(scenario, n, f, c, order, rng)
                        out_rows.append(
                            execute_trial(
                                ctl, workers, reg, seal_pub, pool, ctx, batch_data, policy, True, cap,
                                truth, args.slots, args.window_ms, order, ff,
                            )
                        )
                    return out_rows

                with ThreadPoolExecutor(max_workers=args.slots) as pool, ThreadPoolExecutor(max_workers=args.clients) as epool:
                    futs = [epool.submit(client_fn, ci, pool) for ci in range(args.clients)]
                    a0, w0, s0 = cpu_seconds([auth_proc.pid]), cpu_seconds(wpids), time.process_time_ns()
                    t0 = time.monotonic_ns()
                    barrier.wait()
                    res = [row for fut in futs for row in fut.result()]
                    elapsed = (time.monotonic_ns() - t0) / 1e9
                    s1, a1, w1 = time.process_time_ns(), cpu_seconds([auth_proc.pid]), cpu_seconds(wpids)

                trials = [dict(r[0], block_id=block_id, arm=arm_name, scenario=scenario, repeat=repeat) for r in res]
                epochs = [dict(e, block_id=block_id, arm=arm_name, scenario=scenario) for r in res for e in r[1]]
                jobs = [dict(j, block_id=block_id, arm=arm_name, scenario=scenario) for r in res for j in r[2]]
                ok = sum(r["correct"] for r in trials)
                block = dict(
                    block_id=block_id,
                    arm=arm_name,
                    policy=policy,
                    n=n,
                    f=f,
                    c=c,
                    cap=cap,
                    scenario=scenario,
                    repeat=repeat,
                    clients=args.clients,
                    slots=args.slots,
                    batch=args.batch,
                    attempts=len(trials),
                    correct=ok,
                    incorrect=sum(r["incorrect"] for r in trials),
                    unresolved=sum(r["unresolved"] for r in trials),
                    seconds=elapsed,
                    goodput=ok / elapsed,
                    median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                    p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
                    median_jobs=statistics.median(r["jobs"] for r in trials),
                    median_epochs=statistics.median(r["epochs"] for r in trials),
                    max_admitted=max(r["peak_admitted"] for r in trials),
                    authority_cpu_s=max(0.0, a1 - a0),
                    worker_cpu_s=max(0.0, w1 - w0),
                    scheduler_cpu_s=(s1 - s0) / 1e9,
                    total_bytes=sum(r["wire_bytes"] for r in trials),
                )
                write_csv(out / "blocks.csv", [block])
                write_csv(out / "trials.csv", trials)
                write_csv(out / "epochs.csv", epochs)
                write_csv(out / "jobs.csv", jobs)
                print(
                    f"[E01] {block_id}: {ok}/{len(trials)} gp={block['goodput']:.2f}/s "
                    f"jobs={block['median_jobs']:.0f} ep={block['median_epochs']:.0f} peak={block['max_admitted']} "
                    f"med={block['median_ms']:.1f}ms p95={block['p95_ms']:.1f}ms",
                    flush=True,
                )
            finally:
                for p in processes:
                    if p.is_alive():
                        p.terminate()
                for p in processes:
                    p.join(3)

    env["status"] = "complete"
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--output", required=True)
    p.add_argument("--faults", type=int, default=20)
    p.add_argument("--churn", type=int, default=1)
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--slots", type=int, default=4)
    p.add_argument("--clients", type=int, default=4)
    p.add_argument("--repeats", type=int, default=8)
    p.add_argument("--attempts", type=int, default=16)
    p.add_argument("--window-ms", type=int, default=4000)
    run(p.parse_args())


if __name__ == "__main__":
    main()
