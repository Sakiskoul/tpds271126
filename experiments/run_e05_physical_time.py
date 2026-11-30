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

    def __init__(self, n: int, f: int, c: int, step_ms: float, seed: int):
        self.n, self.f, self.c = n, f, c
        self.step_s = step_ms / 1000.0
        self.rng = seeded("e05-phys-adv", seed)
        self.lock = threading.Lock()
        self.stop_event = threading.Event()
        self.exposed = set(self.rng.sample(range(n), f))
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
                f_violations=f_viol,
                c_violations=c_viol,
                model_compliant=int(f_viol == 0 and c_viol == 0),
            )
        )
    return results


def run_config(out: Path, tx, corpora, name: str, early_close: bool, window_ms: int, adv_step_ms: float, clients: int, attempts: int, slots: int):
    n, f, c = 42, 20, 1
    cap = default_cap("O-TBC", f, c)
    guard_ns = 10_000_000
    processes = []
    with tempfile.TemporaryDirectory(prefix=f"otbc-e05-{name}-") as tmp:
        try:
            keys = [Key.generate() for _ in range(n)]
            raw_reg = {str(i): b64(k.public_bytes()) for i, k in enumerate(keys)}
            reg = {i: k.public_key() for i, k in enumerate(keys)}
            base = dict(
                chain_id=f"otbc-e05-{name}",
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
                "authority", Path(tmp) / "authority.db", raw_reg, secret, window_ms, f, c, True, True
            )
            processes.append(auth_proc)
            ctl = Control(auth_addr, secret)
            seal_pub = Key.from_der(seal_der)
            workers = []
            for i, k in enumerate(keys):
                p, a, _ = launch("worker", i, Path(tmp) / f"w{i}.db", k, auth_addr, seal_der, tx.public_bytes(), True)
                processes.append(p)
                workers.append(a)

            with ThreadPoolExecutor(max_workers=slots) as wpool:
                bw = corpora[1]
                ctx_w = dict(base, attempt_id="warm", object_digest=digest(canonical(bw)))
                execute_trial(
                    ctl, workers, reg, seal_pub, wpool, ctx_w, bw, "O-TBC", True, cap,
                    1, slots, window_ms, list(range(n)), lambda e, pl, h, tr: dict(exposed=set()), early_close=True,
                )

            adv = SharedPhysicalAdversary(n, f, c, step_ms=adv_step_ms, seed=hash(name) & 0xFFFF)
            adv.start()
            barrier = threading.Barrier(clients + 1)

            def client_fn(ci, pool):
                barrier.wait()
                rows = []
                for task in range(ci, attempts, clients):
                    truth = (task // clients + ci) % 2
                    batch_data = corpora[truth]
                    ctx = dict(base, attempt_id=f"{name}-t{task}", object_digest=digest(canonical(batch_data)))
                    rng = seeded("e05-ord", name, task)
                    order = list(range(n))
                    rng.shuffle(order)

                    def live_fault(epoch, plan, history, tr):
                        return dict(exposed=adv.snapshot())

                    rows.append(
                        execute_trial(
                            ctl, workers, reg, seal_pub, pool, ctx, batch_data, "O-TBC", True, cap,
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

            trials = [dict(r[0], config=name, early_close=int(early_close), window_ms=window_ms, adv_step_ms=adv_step_ms) for r in res]
            epochs = [dict(e, config=name) for r in res for e in r[1]]
            audit = independent_check_trace(epochs, adv.events, f, c, guard_ns)
            compliant = sum(a["model_compliant"] for a in audit)
            f_viols = sum(a["f_violations"] for a in audit)
            c_viols = sum(a["c_violations"] for a in audit)
            ok = sum(r["correct"] for r in trials)
            unres = sum(r["unresolved"] for r in trials)
            wrong = sum(r["incorrect"] for r in trials)
            assert wrong == 0

            summary = dict(
                config=name,
                early_close=int(early_close),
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
                seconds=elapsed,
                goodput=ok / elapsed,
                median_ms=statistics.median(r["wall_ns"] for r in trials) / 1e6,
                p95_ms=quantile([r["wall_ns"] / 1e6 for r in trials], 0.95),
            )
            write_csv(out / "summary.csv", [summary])
            write_csv(out / "trials.csv", trials)
            write_csv(out / "epochs.csv", epochs)
            write_csv(out / "audit.csv", [dict(a, config=name) for a in audit])
            (out / f"adversary_events_{name}.json").write_text(json.dumps(adv.events, indent=2) + "\n")
            print(
                f"[E05] {name:22s}: ok={ok}/{len(trials)} compliant={compliant}/{len(audit)} "
                f"f_viol={f_viols} c_viol={c_viols} maxF={summary['max_exposed_observed']} "
                f"med={summary['median_ms']:.1f}ms gp={summary['goodput']:.2f}/s",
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
    p.add_argument("--attempts", type=int, default=20)
    args = p.parse_args()
    out = Path(args.output)
    out.mkdir(parents=True, exist_ok=False)
    tx, corpora = make_batches("e05-phys", 42, args.batch)
    env = dict(
        experiment="E05_physical_time_shared_adversary",
        args=vars(args),
        openssl=version(0).decode(),
        platform=platform.platform(),
        python=platform.python_version(),
        status="running",
    )
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")
    run_config(out, tx, corpora, "early_close_slow_adv", True, 4000, 2500.0, 4, args.attempts, args.slots)
    run_config(out, tx, corpora, "early_close_fast_adv", True, 4000, 80.0, 4, args.attempts, args.slots)
    run_config(out, tx, corpora, "fixed_win500_slow_adv", False, 500, 2500.0, 4, 12, args.slots)
    run_config(out, tx, corpora, "fixed_win500_match_adv", False, 500, 550.0, 4, 12, args.slots)
    env["status"] = "complete"
    (out / "environment.json").write_text(json.dumps(env, indent=2) + "\n")


if __name__ == "__main__":
    main()
