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


class SharedPhysicalAdversary:
    def __init__(self, n: int, f_simult: int, c: int, step_ms: float, seed: int):
        self.n, self.f_simult, self.c = n, f_simult, c
        self.step_s = step_ms / 1000.0
        self.rng = seeded("e05v2-phys", seed)
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.exposed = set(self.rng.sample(range(n), f_simult))
        self.cred_version = {i: 1 for i in range(n)}
        t0 = time.monotonic_ns()
        self.events = [
            dict(
                ts_ns=t0,
                step=0,
                exposed=sorted(self.exposed),
                entered=[],
                recovered_and_retired=[],
            )
        ]
        self.thread = None

    def start(self):
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_event.set()
        if self.thread:
            self.thread.join(timeout=3)

    def _loop(self):
        step = 0
        while not self.stop_event.wait(self.step_s):
            step += 1
            with self.lock:
                leave = self.rng.sample(sorted(self.exposed), self.c)
                enter = self.rng.sample(sorted(set(range(self.n)) - self.exposed), self.c)
                for wid in leave:
                    self.cred_version[wid] += 1
                self.exposed = (self.exposed - set(leave)) | set(enter)
                ts = time.monotonic_ns()
                self.events.append(
                    dict(
                        ts_ns=ts,
                        step=step,
                        exposed=sorted(self.exposed),
                        entered=sorted(enter),
                        recovered_and_retired=sorted(leave),
                    )
                )

    def snapshot(self) -> set[int]:
        with self.lock:
            return set(self.exposed)


def independent_check_trace(epochs: list[dict], events: list[dict], f: int, c: int, guard_ns: int):
    by_attempt: dict[str, list[dict]] = {}
    for row in epochs:
        by_attempt.setdefault(row["attempt"], []).append(row)

    results = []
    for attempt, ep_rows in by_attempt.items():
        ep_rows.sort(key=lambda r: int(r["epoch"]))
        interval_sets = []
        max_f = 0
        max_c = 0
        f_viol = 0
        c_viol = 0
        transitions_in_attempt = 0
        for row in ep_rows:
            t_start = int(row["opened_ns"])
            t_end = int(row["closed_ns"]) + guard_ns
            active = set()
            base_ev = events[0]
            for ev in events:
                if ev["ts_ns"] <= t_start:
                    base_ev = ev
                else:
                    break
            active.update(base_ev["exposed"])
            for ev in events:
                if t_start < ev["ts_ns"] <= t_end:
                    active.update(ev["exposed"])
                    transitions_in_attempt += 1
            interval_sets.append(active)
            max_f = max(max_f, len(active))
            if len(active) > f:
                f_viol += 1
        for idx in range(1, len(interval_sets)):
            delta = len(interval_sets[idx] - interval_sets[idx - 1])
            max_c = max(max_c, delta)
            if delta > c:
                c_viol += 1
        results.append(
            dict(
                attempt=attempt,
                epochs=len(ep_rows),
                max_interval_exposed=max_f,
                max_transition_new=max_c,
                transitions_overlapped=transitions_in_attempt,
                f_violations=f_viol,
                c_violations=c_viol,
                model_compliant=int(f_viol == 0 and c_viol == 0),
            )
        )
    return results


def run_config(out: Path, tx, corpora, name: str, early_close: bool, f_simult: int, window_ms: int, adv_step_ms: float, clients: int, attempts: int, slots: int):
    n, f, c = 42, 20, 1
    cap = default_cap("O-TBC", f, c)
    guard_ns = 10_000_000
    processes = []
    with tempfile.TemporaryDirectory(prefix=f"otbc-e05v2-{name}-") as tmp:
        try:
            keys = [Key.generate() for _ in range(n)]
            raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
            reg = {i: k.public_key() for i, k in enumerate(keys)}
            base = dict(
                chain_id=f"otbc-e05v2-{name}",
                height=1,
                prestate_root="9" * 64,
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
                ctx_w = dict(base, attempt_id="warm", object_digest=digest(canonical(corpora[1])))
                execute_trial(
                    ctl, workers, reg, spub, wpool, ctx_w, corpora[1], "O-TBC", True, cap,
                    1, slots, window_ms, list(range(n)), lambda e, pl, h, tr: dict(exposed=set()), early_close=True,
                )

            adv = SharedPhysicalAdversary(n, f_simult, c, step_ms=adv_step_ms, seed=abs(hash(name)) & 0xFFFF)
            adv.start()
            barrier = threading.Barrier(clients + 1)

            def client_fn(ci, pool):
                barrier.wait()
                rows = []
                for task in range(ci, attempts, clients):
                    truth = (task // clients + ci) % 2
                    ctx = dict(base, attempt_id=f"{name}-t{task}", object_digest=digest(canonical(corpora[truth])))
                    rng = seeded("e05v2-ord", name, task)
                    order = list(range(n))
                    rng.shuffle(order)

                    def live_fault(epoch, plan, history, tr):
                        return dict(exposed=adv.snapshot())

                    rows.append(
                        execute_trial(
                            ctl, workers, reg, spub, pool, ctx, corpora[truth], "O-TBC", True, cap,
                            truth, slots, window_ms, order, live_fault, early_close=early_close,
                        )
                    )
                return rows

            with ThreadPoolExecutor(max_workers=slots) as pool, ThreadPoolExecutor(max_workers=clients) as epool:
                futs = [epool.submit(client_fn, ci, pool) for ci in range(clients)]
                t0 = time.monotonic_ns()
                barrier.wait()
                res = [row for fut in futs for row in fut.result()]
                elapsed = (time.monotonic_ns() - t0) / 1e9
            adv.stop()

            trials = [dict(r[0], config=name, f_simult=f_simult, early_close=int(early_close), window_ms=window_ms, adv_step_ms=adv_step_ms) for r in res]
            epochs = [dict(e, config=name) for r in res for e in r[1]]
            audit = independent_check_trace(epochs, adv.events, f, c, guard_ns)
            compliant = sum(a["model_compliant"] for a in audit)
            f_viols = sum(a["f_violations"] for a in audit)
            c_viols = sum(a["c_violations"] for a in audit)
            ok = sum(r["correct"] for r in trials)
            unres = sum(r["unresolved"] for r in trials)
            wrong = sum(r["incorrect"] for r in trials)
            assert wrong == 0
            max_ep_ms = max((int(e["closed_ns"]) - int(e["opened_ns"])) for e in epochs) / 1e6

            summary = dict(
                config=name,
                early_close=int(early_close),
                f_simult=f_simult,
                window_ms=window_ms,
                adv_step_ms=adv_step_ms,
                clients=clients,
                attempts=len(trials),
                correct=ok,
                wrong=wrong,
                unresolved=unres,
                compliant_attempts=compliant,
                f_interval_violations=f_viols,
                c_transition_violations=c_viols,
                max_exposed_observed=max(a["max_interval_exposed"] for a in audit),
                max_new_observed=max(a["max_transition_new"] for a in audit),
                adversary_transitions=len(adv.events) - 1,
                attempts_overlapping_transition=sum(1 for a in audit if a["transitions_overlapped"] > 0),
                max_epoch_ms=round(max_ep_ms, 2),
                seconds=round(elapsed, 3),
                goodput=round(ok / elapsed, 3),
                median_ms=round(statistics.median(r["wall_ns"] for r in trials) / 1e6, 2),
                p95_ms=round(quantile([r["wall_ns"] / 1e6 for r in trials], 0.95), 2),
            )
            write_csv(out / "summary.csv", [summary])
            write_csv(out / "trials.csv", trials)
            write_csv(out / "epochs.csv", epochs)
            write_csv(out / "audit.csv", [dict(a, config=name) for a in audit])
            (out / f"adversary_events_{name}.json").write_text(json.dumps(adv.events, indent=2) + "\n")
            print(
                f"[E05-v2] {name:26s} f0={f_simult} ok={ok}/{len(trials)} "
                f"compliant={compliant}/{len(trials)} real_trans={summary['adversary_transitions']} "
                f"overlap_att={summary['attempts_overlapping_transition']} "
                f"f_viol={f_viols} c_viol={c_viols} maxEp={max_ep_ms:.1f}ms med={summary['median_ms']:.1f}ms",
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
    p.add_argument("--batch", type=int, default=8)
    p.add_argument("--slots", type=int, default=4)
    a = p.parse_args()
    a.out.mkdir(parents=True, exist_ok=True)
    tx, corpora = make_batches("e05v2-phys", 42, a.batch)

    env = dict(
        experiment="E05v2_physical_time_headroom_mobility",
        host=platform.node(),
        os=platform.platform(),
        cpu_affinity=sorted(os.sched_getaffinity(0)),
        python=platform.python_version(),
        openssl=version(0).decode(),
        storage="tmpfs_volatile_for_timing_isolation",
        guard_ms=10,
        n=42,
        f=20,
        c=1,
    )
    (a.out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")

    run_config(a.out, tx, corpora, "early_headroom_mobile", True, 19, 4000, 500.0, 2, 80, a.slots)
    run_config(a.out, tx, corpora, "early_zero_headroom", True, 20, 4000, 500.0, 2, 80, a.slots)
    run_config(a.out, tx, corpora, "early_fast_churn", True, 19, 4000, 50.0, 2, 30, a.slots)
    run_config(a.out, tx, corpora, "fixed500_headroom_mobile", False, 19, 500, 650.0, 4, 16, a.slots)


if __name__ == "__main__":
    main()
