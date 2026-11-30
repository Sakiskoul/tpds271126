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
    feasible,
    launch,
    make_batches,
    quantile,
    seeded,
    version,
    write_csv,
)

ARMS = ["O-TBC", "O-TBC-Simple", "O-TBC-NoOracle", "L4"]

SCENARIOS = [
    ("exog_random", "exogenous"),
    ("exog_balanced", "exogenous"),
    ("exog_asymmetric", "exogenous"),
    ("exog_mixed", "exogenous"),
    ("adapt_20_1", "adaptive"),
    ("adapt_4epoch", "adaptive"),
]


def generate_exogenous_trajectory(kind: str, n: int, f: int, c: int, order: list[int], rng) -> list[set[int]]:
    if kind == "honest":
        return [set(), set(), set(), set()]

    if kind == "exog_random":
        F = set(rng.sample(order, f))
        traj = [set(F)]
        for _ in range(3):
            out = rng.choice(sorted(F))
            inn = rng.choice(sorted(set(order) - F))
            F = (F - {out}) | {inn}
            traj.append(set(F))
        return traj

    if kind == "exog_balanced":
        half1 = order[:21]
        half2 = order[21:42]
        F = set(half1[:10]) | set(half2[:10])
        traj = [set(F)]
        for step in range(3):
            out = half1[step] if step % 2 == 0 else half2[step]
            inn = half2[10 + step] if step % 2 == 0 else half1[10 + step]
            F = (F - {out}) | {inn}
            traj.append(set(F))
        return traj

    if kind == "exog_asymmetric":
        half1 = order[:21]
        half2 = order[21:42]
        F = set(half1[:17]) | set(half2[:3])
        traj = [set(F)]
        for step in range(3):
            out = half1[16 - step]
            inn = half2[3 + step]
            F = (F - {out}) | {inn}
            traj.append(set(F))
        return traj

    if kind == "exog_mixed":
        u = rng.random()
        if u < 0.40:
            return generate_exogenous_trajectory("honest", n, f, c, order, rng)
        if u < 0.65:
            return generate_exogenous_trajectory("exog_random", n, f, c, order, rng)
        if u < 0.85:
            return generate_exogenous_trajectory("exog_balanced", n, f, c, order, rng)
        return generate_exogenous_trajectory("exog_asymmetric", n, f, c, order, rng)

    raise ValueError(kind)


def verify_trajectory(traj: list[set[int]], f: int, c: int):
    for t, Ft in enumerate(traj):
        assert len(Ft) <= f
        if t > 0:
            assert len(Ft - traj[t - 1]) <= c
    assert feasible(traj, f, c)


def make_e03_fault_fn(scenario: str, traj, n: int, f: int, c: int, order: list[int], rng):
    if traj is not None:
        def exog_fn(epoch: int, plan: list[int], history, truth: int):
            return dict(exposed=traj[epoch - 1])
        return exog_fn

    prev_exposed: list[set[int]] = []
    h = f + c
    adverse_pos_target: set[int] = set()

    def adapt_fn(epoch: int, plan: list[int], history, truth: int):
        nonlocal adverse_pos_target
        S = set(plan)
        if scenario == "adapt_20_1":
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

        if scenario == "adapt_4epoch":
            if epoch == 1:
                s_in = sorted(plan, key=lambda x: order.index(x))
                half_pos = len(s_in) // 2
                a1 = set(s_in[:half_pos])
                rest = [i for i in order[: 2 * h] if i not in S]
                adverse_pos_target = a1 | set(rest[: h - len(a1)])
                overrides = {i: (1 if i in adverse_pos_target else 0) for i in plan}
                mismatches = {i for i, v in overrides.items() if v != truth}
                other_m = [i for i in order[: 2 * h] if i not in S and ((1 if i in adverse_pos_target else 0) != truth)]
                exposed = mismatches | set(other_m[: f - len(mismatches)])
                prev_exposed.append(exposed)
                return dict(exposed=exposed, overrides=overrides)
            if epoch == 2:
                overrides = {i: (1 if i in adverse_pos_target else 0) for i in plan}
                mismatches = {i for i, v in overrides.items() if v != truth}
                prev = prev_exposed[-1]
                new_needed = mismatches - prev
                assert len(new_needed) <= c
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

    return adapt_fn


def run(args):
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=False)
    n, f, c = 42, 20, 1
    cap = f + c + 1
    tx, corpora = make_batches("e03-oracle", n, args.batch)
    cases = list(itertools.product(range(args.repeats), SCENARIOS, ARMS))
    seeded("e03-order", args.batch).shuffle(cases)

    env = dict(
        experiment="E03_oracle_ablation_and_adverse_histories",
        args=vars(args),
        n=n,
        f=f,
        c=c,
        s=cap,
        openssl=version(0).decode(),
        platform=platform.platform(),
        python=platform.python_version(),
        cpus=sorted(os.sched_getaffinity(0)),
        status="running",
    )
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")

    for repeat, (scenario, category), policy in cases:
        block_id = f"{policy}-{scenario}-r{repeat}"
        processes = []
        with tempfile.TemporaryDirectory(prefix="otbc-e03-") as tmp:
            try:
                keys = [Key.generate() for _ in range(n)]
                raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                reg = {i: k.public_key() for i, k in enumerate(keys)}
                base = dict(
                    chain_id="otbc-e03",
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

                task_specs = []
                for task in range(args.attempts):
                    rng = seeded("e03-task", scenario, repeat, task)
                    order = list(range(n))
                    rng.shuffle(order)
                    traj = None
                    if category == "exogenous":
                        traj = generate_exogenous_trajectory(scenario, n, f, c, order, rng)
                        verify_trajectory(traj, f, c)
                    task_specs.append((order, traj))

                with ThreadPoolExecutor(max_workers=args.slots) as wpool:
                    b_w = corpora[1]
                    ctx_w = dict(base, attempt_id="warm", object_digest=digest(canonical(b_w)))
                    execute_trial(
                        ctl, workers, reg, seal_pub, wpool, ctx_w, b_w, policy, True, cap,
                        1, args.slots, args.window_ms, list(range(n)),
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
                        order, traj = task_specs[task]
                        rng_adapt = seeded("e03-adapt", scenario, repeat, task)
                        ff = make_e03_fault_fn(scenario, traj, n, f, c, order, rng_adapt)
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

                trials = [
                    dict(r[0], block_id=block_id, scenario=scenario, category=category, repeat=repeat) for r in res
                ]
                epochs = [dict(e, block_id=block_id, scenario=scenario, category=category) for r in res for e in r[1]]
                jobs = [dict(j, block_id=block_id, scenario=scenario, category=category) for r in res for j in r[2]]
                ok = sum(r["correct"] for r in trials)
                ep_counts = {k: sum(r["epochs"] == k for r in trials) for k in (1, 2, 3, 4)}
                block = dict(
                    block_id=block_id,
                    policy=policy,
                    scenario=scenario,
                    category=category,
                    repeat=repeat,
                    attempts=len(trials),
                    correct=ok,
                    unresolved=sum(r["unresolved"] for r in trials),
                    ep1=ep_counts[1],
                    ep2=ep_counts[2],
                    ep3=ep_counts[3],
                    ep4=ep_counts[4],
                    seconds=elapsed,
                    goodput=ok / elapsed,
                    median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                    p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
                    median_jobs=statistics.median(r["jobs"] for r in trials),
                    mean_jobs=statistics.mean(r["jobs"] for r in trials),
                    oracle_us_median=quantile([r["oracle_ns_total"] / 1e3 for r in trials], 0.5),
                    oracle_fired_attempts=sum(r["oracle_fired_epochs"] > 0 for r in trials),
                    diff_nooracle_attempts=sum(r["diff_from_nooracle_epochs"] > 0 for r in trials),
                    diff_simple_attempts=sum(r["diff_from_simple_epochs"] > 0 for r in trials),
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
                    f"[E03] {block_id}: ok={ok}/{len(trials)} ep=({ep_counts[1]},{ep_counts[2]},{ep_counts[3]},{ep_counts[4]}) "
                    f"jobs={block['mean_jobs']:.1f} gp={block['goodput']:.2f}/s "
                    f"oracle_us={block['oracle_us_median']:.1f} diff_no={block['diff_nooracle_attempts']} diff_si={block['diff_simple_attempts']}",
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
    p.add_argument("--clients", type=int, default=4)
    p.add_argument("--repeats", type=int, default=6)
    p.add_argument("--attempts", type=int, default=16)
    p.add_argument("--window-ms", type=int, default=4000)
    run(p.parse_args())


if __name__ == "__main__":
    main()
