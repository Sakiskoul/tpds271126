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

ARMS = [
    ("O-TBC-Abort", "O-TBC"),
    ("O-TBC-Cont", "O-TBC-Cont"),
    ("DM", "DM"),
    ("ES-S", "ES-S"),
]

SCENARIOS = [
    ("omit1_e1_honest", 1800),
    ("omit1_e1_mobile", 1800),
    ("omit_later", 1800),
    ("omit_multi", 1800),
    ("straggler_deadline", 1800),
]


def make_omission_fault_fn(scenario: str, n: int, f: int, c: int, order: list[int], rng):
    prev_exposed: list[set[int]] = []

    def fault_fn(epoch: int, plan: list[int], history, truth: int):
        S = set(plan)
        if scenario == "omit1_e1_honest":
            if epoch == 1:
                w = plan[0]
                exposed = {w}
                prev_exposed.append(exposed)
                return dict(exposed=exposed, withheld={w})
            exposed = prev_exposed[-1]
            prev_exposed.append(exposed)
            return dict(exposed=set())

        if scenario == "omit1_e1_mobile":
            if epoch == 1:
                sel = set(plan[: min(f, len(plan))])
                rem = sorted(set(order) - sel)
                exposed = sel | set(rng.sample(rem, f - len(sel)))
                withheld = {plan[0]}
                prev_exposed.append(exposed)
                return dict(exposed=exposed, withheld=withheld)
            prev = prev_exposed[-1]
            entrants = [i for i in plan if i not in prev][:c]
            dropped = sorted(prev, key=lambda i: plan.index(i) if i in S else n, reverse=True)[: len(entrants)]
            exposed = (prev - set(dropped)) | set(entrants)
            prev_exposed.append(exposed)
            return dict(exposed=exposed)

        if scenario == "omit_later":
            if epoch == 1:
                sel = set(plan[: min(f, len(plan))])
                rem = sorted(set(order) - sel)
                exposed = sel | set(rng.sample(rem, f - len(sel)))
                prev_exposed.append(exposed)
                return dict(exposed=exposed)
            prev = prev_exposed[-1]
            entrants = [i for i in plan if i not in prev][:c]
            dropped = sorted(prev, key=lambda i: plan.index(i) if i in S else n, reverse=True)[: len(entrants)]
            exposed = (prev - set(dropped)) | set(entrants)
            prev_exposed.append(exposed)
            in_plan_exp = [i for i in plan if i in exposed]
            in_plan_hon = [i for i in plan if i not in exposed]
            withheld = set(in_plan_exp[:1]) if epoch == 2 else set()
            delayed = {in_plan_hon[0]: 2050.0} if (epoch == 2 and in_plan_hon) else {}
            return dict(exposed=exposed, withheld=withheld, delayed=delayed)

        if scenario == "omit_multi":
            if epoch == 1:
                withheld = set(plan[:3])
                exposed = set(withheld)
                prev_exposed.append(exposed)
                return dict(exposed=exposed, withheld=withheld)
            prev = prev_exposed[-1]
            entrants = [i for i in plan if i not in prev][:c]
            exposed = prev | set(entrants)
            prev_exposed.append(exposed)
            withheld = set(entrants) if epoch == 2 else set()
            return dict(exposed=exposed, withheld=withheld)

        if scenario == "straggler_deadline":
            if epoch == 1:
                honest_pool = [i for i in plan]
                stragglers = set(honest_pool[:2])
                avail_for_fault = [i for i in order if i not in stragglers]
                exposed = set(rng.sample(avail_for_fault, min(10, f)))
                prev_exposed.append(exposed)
                return dict(exposed=exposed, delayed={i: 2050.0 for i in stragglers})
            exposed = prev_exposed[-1]
            prev_exposed.append(exposed)
            return dict(exposed=exposed)

        raise ValueError(scenario)

    return fault_fn


def run(args):
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=False)
    n, f, c = 42, 20, 1
    tx, corpora = make_batches("e02-omissions", n, args.batch)
    cases = list(itertools.product(range(args.repeats), SCENARIOS, [a[0] for a in ARMS]))
    seeded("e02-order", args.batch).shuffle(cases)
    arm_map = dict(ARMS)

    env = dict(
        experiment="E02_omissions_and_continuation",
        args=vars(args),
        n=n,
        f=f,
        c=c,
        openssl=version(0).decode(),
        platform=platform.platform(),
        python=platform.python_version(),
        cpus=sorted(os.sched_getaffinity(0)),
        status="running",
    )
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")

    for repeat, (scenario, win_ms), arm_name in cases:
        policy = arm_map[arm_name]
        cap = default_cap(policy, f, c)
        block_id = f"{arm_name}-{scenario}-r{repeat}"
        processes = []
        with tempfile.TemporaryDirectory(prefix="otbc-e02-") as tmp:
            try:
                keys = [Key.generate() for _ in range(n)]
                raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                reg = {i: k.public_key() for i, k in enumerate(keys)}
                base = dict(
                    chain_id="otbc-e02",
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
                    "authority", Path(tmp) / "authority.db", raw_reg, secret, win_ms, f, c, True, True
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
                    b_w = corpora[1]
                    ctx_w = dict(base, attempt_id="warm", object_digest=digest(canonical(b_w)))
                    execute_trial(
                        ctl, workers, reg, seal_pub, wpool, ctx_w, b_w, policy, True, cap,
                        1, args.slots, win_ms, list(range(n)),
                        lambda e, pl, h, tr: dict(exposed=set()),
                    )

                barrier = threading.Barrier(args.clients + 1)

                def client_fn(ci, pool):
                    barrier.wait()
                    rows = []
                    for task in range(ci, args.attempts, args.clients):
                        truth = (task // args.clients + ci + repeat) % 2
                        batch_data = corpora[truth]
                        ctx = dict(base, attempt_id=f"{block_id}-t{task}", object_digest=digest(canonical(batch_data)))
                        rng = seeded("e02-task", scenario, repeat, task)
                        order = list(range(n))
                        rng.shuffle(order)
                        ff = make_omission_fault_fn(scenario, n, f, c, order, rng)
                        rows.append(
                            execute_trial(
                                ctl, workers, reg, seal_pub, pool, ctx, batch_data, policy, True, cap,
                                truth, args.slots, win_ms, order, ff,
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

                trials = [dict(r[0], block_id=block_id, arm=arm_name, scenario=scenario, repeat=repeat) for r in res]
                epochs = [dict(e, block_id=block_id, arm=arm_name, scenario=scenario) for r in res for e in r[1]]
                jobs = [dict(j, block_id=block_id, arm=arm_name, scenario=scenario) for r in res for j in r[2]]
                ok = sum(r["correct"] for r in trials)
                wrong = sum(r["incorrect"] for r in trials)
                unres = sum(r["unresolved"] for r in trials)
                assert wrong == 0
                block = dict(
                    block_id=block_id,
                    arm=arm_name,
                    policy=policy,
                    cap=cap,
                    scenario=scenario,
                    window_ms=win_ms,
                    repeat=repeat,
                    attempts=len(trials),
                    correct=ok,
                    wrong=wrong,
                    unresolved=unres,
                    seconds=elapsed,
                    goodput=ok / elapsed,
                    median_ms_all=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                    median_ms_ok=statistics.median(r["wall_ns"] for r in trials if r["correct"]) / 1e6 if ok else "",
                    median_ms_unres=statistics.median(r["wall_ns"] for r in trials if r["unresolved"]) / 1e6 if unres else "",
                    median_jobs=statistics.median(r["jobs"] for r in trials),
                    median_epochs=statistics.median(r["epochs"] for r in trials),
                    exposed_omissions=sum(j["withheld"] and j["exposed"] for j in jobs),
                    honest_stragglers=sum(j["honest_delayed"] for j in jobs),
                    late_reports=sum(r["late_cnt"] for r in trials),
                    authority_cpu_s=max(0.0, a1 - a0),
                    worker_cpu_s=max(0.0, w1 - w0),
                    scheduler_cpu_s=(s1 - s0) / 1e9,
                )
                write_csv(out / "blocks.csv", [block])
                write_csv(out / "trials.csv", trials)
                write_csv(out / "epochs.csv", epochs)
                write_csv(out / "jobs.csv", jobs)
                print(
                    f"[E02] {block_id}: ok={ok}/{len(trials)} unres={unres} wrong={wrong} "
                    f"gp={block['goodput']:.2f}/s jobs={block['median_jobs']:.0f} ep={block['median_epochs']:.0f} "
                    f"med={block['median_ms_all']:.1f}ms",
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
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--slots", type=int, default=4)
    p.add_argument("--clients", type=int, default=2)
    p.add_argument("--repeats", type=int, default=6)
    p.add_argument("--attempts", type=int, default=12)
    run(p.parse_args())


if __name__ == "__main__":
    main()
