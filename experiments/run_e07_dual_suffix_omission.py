from __future__ import annotations

import argparse
import itertools
import json
import os
import platform
import statistics
import tempfile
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

P_ROLES = set(range(0, 10)) | set(range(21, 31))
Q_ROLES = set(range(10, 21)) | set(range(31, 40))

F_TRAJ = {
    0: [
        set(range(0, 10)) | set(range(21, 30)) | {31},
        set(range(1, 10)) | set(range(21, 31)) | {31},
        set(range(1, 10)) | set(range(21, 30)) | {31, 32},
        set(range(1, 10)) | set(range(21, 31)) | {32},
    ],
    1: [
        set(Q_ROLES),
        set(Q_ROLES),
        (Q_ROLES - {32}) | {40},
        ((Q_ROLES - {32}) | {40} - {40}) | {0},
    ],
}

for _b, _traj in F_TRAJ.items():
    for _t in range(4):
        assert len(_traj[_t]) == 20
        if _t > 0:
            assert len(_traj[_t] - _traj[_t - 1]) <= 1

TIE_PERMS = list(itertools.permutations([31, 32, 41]))


def make_witness_fault(role_to_id: list[int], truth: int):
    traj_ids = [{role_to_id[r] for r in F_TRAJ[truth][ep]} for ep in range(4)]

    ep_spec = {
        1: (
            {role_to_id[r] for r in range(0, 10)},
            {role_to_id[r] for r in range(10, 21)},
            set(),
        ),
        2: (
            {role_to_id[r] for r in range(21, 31)},
            {role_to_id[r] for r in range(31, 40)},
            {role_to_id[40], role_to_id[41]},
        ),
        3: (
            {role_to_id[31], role_to_id[32]},
            {role_to_id[r] for r in list(range(10, 21)) + list(range(33, 41))},
            {role_to_id[41]},
        ),
    }

    def fault_fn(epoch, plan, history, tr):
        exposed = traj_ids[epoch - 1]
        if epoch in ep_spec:
            pos_set, neg_set, omit_set = ep_spec[epoch]
            overrides = {}
            for w in plan:
                if w in omit_set:
                    continue
                target = 1 if w in pos_set else 0
                if target != tr:
                    assert w in exposed, f"Non-exposed worker asked to lie: ep={epoch} truth={tr}"
                overrides[w] = target
            return dict(exposed=exposed, withheld=omit_set, overrides=overrides)
        overrides = {w: 1 - tr for w in plan if w in exposed}
        return dict(exposed=exposed, withheld=set(), overrides=overrides)

    return fault_fn


def run_e07(out: Path, blocks_ordered: int, blocks_perm: int, window_ms: int, batch_size: int, slots: int):
    out.mkdir(parents=True, exist_ok=True)
    n, f, c = 42, 20, 1
    cap = default_cap("O-TBC", f, c)
    tx, corpora = make_batches("e07-dual-suffix", n, batch_size)
    policies = ["O-TBC-Cont-Full", "O-TBC-Cont-Simple", "O-TBC-Abort"]

    env = dict(
        experiment="E07_dual_suffix_partial_history",
        host=platform.node(),
        os=platform.platform(),
        cpu_affinity=sorted(os.sched_getaffinity(0)),
        python=platform.python_version(),
        openssl=version(0).decode(),
        n=n,
        f=f,
        c=c,
        s=cap,
        batch_size=batch_size,
        slots=slots,
        window_ms=window_ms,
        storage="durable_ext4_wal_full",
        policies=policies,
        blocks_ordered=blocks_ordered,
        blocks_perm=blocks_perm,
    )
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")

    regimes = [
        ("witness_ordered", blocks_ordered, 6),
        ("witness_perm_tie", blocks_perm, 6),
    ]
    base_dir = out / "_ext4_work"
    base_dir.mkdir(exist_ok=True)

    for regime, n_blocks, block_len in regimes:
        for rep in range(n_blocks):
            arm_order = list(policies)
            seeded("e07-arm-order", regime, rep).shuffle(arm_order)
            for pol in arm_order:
                exec_pol = "O-TBC" if pol == "O-TBC-Abort" else pol
                processes = []
                with tempfile.TemporaryDirectory(prefix=f"e07-{regime}-{pol}-", dir=base_dir) as tmp:
                    try:
                        keys = [Key.generate() for _ in range(n)]
                        raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
                        reg = {i: k.public_key() for i, k in enumerate(keys)}
                        base = dict(
                            chain_id=f"otbc-e07-{regime}-{pol}-r{rep}",
                            height=1,
                            prestate_root="7" * 64,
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

                        with ThreadPoolExecutor(max_workers=slots) as pool:
                            t0 = time.monotonic_ns()
                            trials, epochs, jobs = [], [], []
                            for task in range(block_len):
                                truth = task % 2
                                rng = seeded("e07-idmap", regime, rep, task)
                                role_to_id = list(range(n))
                                rng.shuffle(role_to_id)
                                if regime == "witness_ordered":
                                    sched_order = list(role_to_id)
                                else:
                                    tp = TIE_PERMS[task % len(TIE_PERMS)]
                                    base_roles = [r for r in range(n) if r not in {31, 32, 41}]
                                    first21 = list(range(0, 21))
                                    second21 = [r for r in range(21, 42) if r not in {31, 32, 41}] + list(tp)
                                    sched_order = [role_to_id[r] for r in first21 + second21]

                                ctx = dict(
                                    base,
                                    attempt_id=f"{regime}-{pol}-r{rep}-t{task}",
                                    object_digest=digest(canonical(corpora[truth])),
                                )
                                fault_fn = make_witness_fault(role_to_id, truth)
                                tr, eps, jbs = execute_trial(
                                    ctl, workers, reg, spub, pool, ctx, corpora[truth], exec_pol, True, cap,
                                    truth, slots, window_ms, sched_order, fault_fn, early_close=True,
                                )
                                tr.update(regime=regime, arm=pol, repeat=rep, truth=truth, tie_perm=task % 6 if regime == "witness_perm_tie" else 0)
                                trials.append(tr)
                                epochs.extend(dict(e, regime=regime, arm=pol, repeat=rep) for e in eps)
                                jobs.extend(dict(j, regime=regime, arm=pol, repeat=rep) for j in jbs)
                            elapsed = (time.monotonic_ns() - t0) / 1e9

                        ok = sum(r["correct"] for r in trials)
                        wrong = sum(r["incorrect"] for r in trials)
                        unres = sum(r["unresolved"] for r in trials)
                        assert wrong == 0, f"Safety violation in E07! {pol} {regime}"
                        block_row = dict(
                            regime=regime,
                            arm=pol,
                            repeat=rep,
                            attempts=len(trials),
                            correct=ok,
                            wrong=wrong,
                            unresolved=unres,
                            completion_pct=round(100.0 * ok / len(trials), 2),
                            b0_ok=sum(r["correct"] for r in trials if r["truth"] == 0),
                            b1_ok=sum(r["correct"] for r in trials if r["truth"] == 1),
                            seconds=elapsed,
                            goodput=ok / elapsed if elapsed > 0 else 0.0,
                            median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                            p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
                            mean_jobs=statistics.mean(r["jobs"] for r in trials),
                            median_epochs=statistics.median(r["epochs"] for r in trials),
                            oracle_us_med=statistics.median(r["oracle_ns_total"] for r in trials) / 1e3,
                            oracle_fired_pct=round(100.0 * sum(1 for r in trials if r["oracle_fired_epochs"] > 0) / len(trials), 2),
                        )
                        write_csv(out / "blocks.csv", [block_row])
                        write_csv(out / "trials.csv", trials)
                        write_csv(out / "epochs.csv", epochs)
                        write_csv(out / "jobs.csv", jobs)
                        print(
                            f"[E07] {regime:16s} {pol:18s} rep={rep} ok={ok}/{len(trials)} "
                            f"unres={unres} jobs={block_row['mean_jobs']:.1f} "
                            f"med={block_row['median_ms']:.0f}ms oracle={block_row['oracle_us_med']:.1f}us",
                            flush=True,
                        )
                    finally:
                        for p in processes:
                            if p.is_alive():
                                p.terminate()
                        for p in processes:
                            p.join(timeout=5)
    try:
        base_dir.rmdir()
    except OSError:
        pass


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--blocks-ordered", type=int, default=4)
    p.add_argument("--blocks-perm", type=int, default=3)
    p.add_argument("--window-ms", type=int, default=1200)
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--slots", type=int, default=4)
    a = p.parse_args()
    run_e07(a.out, a.blocks_ordered, a.blocks_perm, a.window_ms, a.batch, a.slots)


if __name__ == "__main__":
    main()
