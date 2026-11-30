from __future__ import annotations

import argparse
import csv
import json
import random
from collections import defaultdict
from pathlib import Path
from statistics import mean, median


def read_csv(path: Path) -> list[dict]:
    with path.open(newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))


def paired_bootstrap_ci(ratios: list[float], n_boot: int = 10000, seed: int = 20261127):
    if not ratios:
        return None
    med = median(ratios)
    if len(ratios) < 4:
        return dict(n_pairs=len(ratios), median_paired_ratio=round(med, 4),
                    min=round(min(ratios), 4), max=round(max(ratios), 4), ci95=None)
    rng = random.Random(seed)
    k = len(ratios)
    boots = sorted(median(rng.choices(ratios, k=k)) for _ in range(n_boot))
    lo = boots[int(0.025 * n_boot)]
    hi = boots[int(0.975 * n_boot)]
    return dict(n_pairs=k, median_paired_ratio=round(med, 4),
                min=round(min(ratios), 4), max=round(max(ratios), 4),
                ci95=[round(lo, 4), round(hi, 4)])


def analyze_e01(d: Path) -> dict:
    blocks = read_csv(d / "blocks.csv")
    by_as = defaultdict(list)
    for r in blocks:
        by_as[(r["arm"], r["scenario"])].append(r)
    cells = {}
    for (arm, sc), rows in sorted(by_as.items()):
        gps = [float(r["goodput"]) for r in rows]
        meds = [float(r["median_ms"]) for r in rows]
        p95s = [float(r["p95_ms"]) for r in rows]
        jobs = [float(r["median_jobs"]) for r in rows]
        eps = [float(r["median_epochs"]) for r in rows]
        cpus = [(float(r["authority_cpu_s"]) + float(r["worker_cpu_s"]) + float(r["scheduler_cpu_s"])) / int(r["correct"])
                for r in rows if int(r["correct"]) > 0]
        cells[f"{arm}|{sc}"] = dict(
            blocks=len(rows),
            attempts=sum(int(r["attempts"]) for r in rows),
            correct=sum(int(r["correct"]) for r in rows),
            unresolved=sum(int(r["unresolved"]) for r in rows),
            goodput_med=round(median(gps), 3),
            goodput_range=[round(min(gps), 3), round(max(gps), 3)],
            median_ms=round(median(meds), 1),
            p95_ms=round(median(p95s), 1),
            median_jobs=round(median(jobs), 1),
            median_epochs=round(median(eps), 1),
            max_admitted=max(int(r["max_admitted"]) for r in rows),
            cpu_ms_per_dec=round(median(cpus) * 1000, 1) if cpus else None,
        )
    pairs = {}
    for sc in ("honest", "concentrated", "balanced", "adverse4"):
        m_o = {int(r["repeat"]): float(r["goodput"]) for r in by_as[("O-TBC-42", sc)]}
        m_d = {int(r["repeat"]): float(r["goodput"]) for r in by_as[("Disjoint-43", sc)]}
        m_l = {int(r["repeat"]): float(r["goodput"]) for r in by_as[("L4-42", sc)]}
        common_od = sorted(set(m_o) & set(m_d))
        common_ol = sorted(set(m_o) & set(m_l))
        pairs[f"Disjoint43_over_OTBC42|{sc}"] = dict(
            ratio_of_medians=round(median(m_d.values()) / median(m_o.values()), 4),
            **paired_bootstrap_ci([m_d[k] / m_o[k] for k in common_od]),
        )
        pairs[f"OTBC42_over_L4_42|{sc}"] = dict(
            ratio_of_medians=round(median(m_o.values()) / median(m_l.values()), 4),
            **paired_bootstrap_ci([m_o[k] / m_l[k] for k in common_ol]),
        )
    return dict(cells=cells, paired_goodput=pairs)


def analyze_e02(d: Path) -> dict:
    blocks = read_csv(d / "blocks.csv")
    by_as = defaultdict(list)
    for r in blocks:
        by_as[(r["arm"], r["scenario"])].append(r)
    cells = {}
    for (arm, sc), rows in sorted(by_as.items()):
        att = sum(int(r["attempts"]) for r in rows)
        ok = sum(int(r["correct"]) for r in rows)
        wrong = sum(int(r["wrong"]) for r in rows)
        unres = sum(int(r["unresolved"]) for r in rows)
        gps = [float(r["goodput"]) for r in rows]
        m_all = [float(r["median_ms_all"]) for r in rows]
        m_unres = [float(r["median_ms_unres"]) for r in rows if r["median_ms_unres"] != ""]
        cells[f"{arm}|{sc}"] = dict(
            blocks=len(rows),
            attempts=att,
            correct=ok,
            wrong=wrong,
            unresolved=unres,
            completion_pct=round(100.0 * ok / att, 1),
            goodput_med=round(median(gps), 3),
            median_ms_all=round(median(m_all), 1),
            median_ms_unres=round(median(m_unres), 1) if m_unres else None,
            median_jobs=round(median(float(r["median_jobs"]) for r in rows), 1),
            median_epochs=round(median(float(r["median_epochs"]) for r in rows), 1),
            exposed_omissions=sum(int(r["exposed_omissions"]) for r in rows),
            honest_stragglers=sum(int(r["honest_stragglers"]) for r in rows),
        )
    return dict(cells=cells)


def analyze_e03(d: Path) -> dict:
    blocks = read_csv(d / "blocks.csv")
    by_ps = defaultdict(list)
    for r in blocks:
        by_ps[(r["policy"], r["scenario"])].append(r)
    cells = {}
    for (pol, sc), rows in sorted(by_ps.items()):
        att = sum(int(r["attempts"]) for r in rows)
        gps = [float(r["goodput"]) for r in rows]
        cpus = [(float(r["authority_cpu_s"]) + float(r["worker_cpu_s"]) + float(r["scheduler_cpu_s"])) / int(r["correct"])
                for r in rows if int(r["correct"]) > 0]
        cells[f"{pol}|{sc}"] = dict(
            category=rows[0]["category"],
            blocks=len(rows),
            attempts=att,
            correct=sum(int(r["correct"]) for r in rows),
            ep_dist=[sum(int(r[f"ep{k}"]) for r in rows) for k in (1, 2, 3, 4)],
            goodput_med=round(median(gps), 3),
            goodput_range=[round(min(gps), 3), round(max(gps), 3)],
            mean_jobs=round(mean(float(r["mean_jobs"]) for r in rows), 2),
            oracle_us_med=round(median(float(r["oracle_us_median"]) for r in rows), 1),
            oracle_fired_pct=round(100.0 * sum(int(r["oracle_fired_attempts"]) for r in rows) / att, 1),
            diff_nooracle_pct=round(100.0 * sum(int(r["diff_nooracle_attempts"]) for r in rows) / att, 1),
            diff_simple_pct=round(100.0 * sum(int(r["diff_simple_attempts"]) for r in rows) / att, 1),
            cpu_ms_per_dec=round(median(cpus) * 1000, 1) if cpus else None,
            bytes_per_dec=round(mean(int(r["total_bytes"]) / int(r["correct"]) for r in rows if int(r["correct"]) > 0) / 1e6, 3),
        )
    return dict(cells=cells)


def analyze_e04(d: Path) -> dict:
    pa = read_csv(d / "part_a_blocks.csv")
    pb = read_csv(d / "part_b_sweep.csv")
    diag = {}
    for arm in ("unindexed", "indexed"):
        rows = sorted([r for r in pa if r["arm"] == arm], key=lambda r: int(r["seq_idx"]))
        first, last = rows[0], rows[-1]
        diag[arm] = dict(
            blocks=len(rows),
            attempts=sum(int(r["attempts"]) for r in rows),
            correct=sum(int(r["correct"]) for r in rows),
            unresolved=sum(int(r["unresolved"]) for r in rows),
            final_closed_epochs=int(last["closed_epochs"]),
            final_db_mb=round(float(last["db_mb"]), 2),
            final_wal_mb=round(float(last["wal_mb"]), 2),
            first_gate_rpc_ms=round(float(first["med_gate_rpc_ms"]), 3),
            last_gate_rpc_ms=round(float(last["med_gate_rpc_ms"]), 3),
            max_gate_rpc_ms=round(max(float(r["med_gate_rpc_ms"]) for r in rows), 3),
            first_tick_ms=round(float(first["med_tick_ms"]), 3),
            last_tick_ms=round(float(last["med_tick_ms"]), 3),
            max_tick_ms=round(max(float(r["med_tick_ms"]) for r in rows), 3),
            med_issue_ms=round(median(float(r["med_issue_ms"]) for r in rows), 3),
            expirations_total=int(last["expirations_total"]),
        )
    by_pc = defaultdict(list)
    for r in pb:
        by_pc[(r["policy"], int(r["clients"]))].append(r)
    sweep = {}
    for (pol, c), rows in sorted(by_pc.items()):
        sweep[f"{pol}|C={c}"] = dict(
            attempts=sum(int(r["attempts"]) for r in rows),
            correct=sum(int(r["correct"]) for r in rows),
            unresolved=sum(int(r["unresolved"]) for r in rows),
            goodput_med=round(median(float(r["goodput"]) for r in rows), 3),
            median_ms=round(median(float(r["median_ms"]) for r in rows), 1),
            p95_ms=round(median(float(r["p95_ms"]) for r in rows), 1),
            gate_rpc_ms=round(median(float(r["med_gate_rpc_ms"]) for r in rows), 2),
            tick_ms=round(median(float(r["med_tick_ms"]) for r in rows), 3),
            worker_q_ms=round(median(float(r["med_worker_q_ms"]) for r in rows), 1),
        )
    return dict(part_a_diagnosis=diag, part_b_sweep=sweep)


def analyze_e05(d: Path) -> dict:
    return dict(configs=read_csv(d / "summary.csv"))


def analyze_e06(d: Path) -> dict:
    env = json.loads((d / "environment.json").read_text())
    pa = read_csv(d / "part_a_trials.csv")
    by_a = defaultdict(list)
    for r in pa:
        by_a[(r["transport"], int(r["n"]), r["policy"], r["scenario"])].append(r)
    part_a = {}
    for (tr, n, pol, sc), rows in sorted(by_a.items()):
        e2e = [float(r["end_to_end_ms"]) for r in rows]
        prod = [float(r["producer_ms"]) for r in rows]
        cons = [float(r["consumer_ms"]) for r in rows]
        tot_s = sum(e2e) / 1000.0
        ok = sum(int(r["correct"]) for r in rows)
        part_a[f"{tr}|n={n}|{pol}|{sc}"] = dict(
            attempts=len(rows),
            correct=ok,
            seq_goodput=round(ok / tot_s, 3),
            e2e_med_ms=round(median(e2e), 1),
            prod_med_ms=round(median(prod), 1),
            cons_med_ms=round(median(cons), 1),
            jobs_med=round(median(int(r["jobs"]) for r in rows), 1),
            total_tls_conns=sum(int(r["tls_connections_opened"]) for r in rows),
            app_mb_per_dec=round(mean(int(r["app_bytes"]) for r in rows) / 1e6, 3),
        )
    part_b = {}
    if (d / "part_b_wan_concurrency.csv").exists():
        pb = read_csv(d / "part_b_wan_concurrency.csv")
        by_b = defaultdict(list)
        for r in pb:
            by_b[(r["policy"], int(r["clients"]))].append(r)
        for (pol, c), rows in sorted(by_b.items()):
            part_b[f"{pol}|C={c}"] = dict(
                blocks=len(rows),
                correct=sum(int(r["correct"]) for r in rows),
                attempts=sum(int(r["attempts"]) for r in rows),
                goodput_med=round(median(float(r["goodput"]) for r in rows), 3),
                goodput_range=[round(min(float(r["goodput"]) for r in rows), 3),
                               round(max(float(r["goodput"]) for r in rows), 3)],
                median_ms=round(median(float(r["median_ms"]) for r in rows), 1),
                p95_ms=round(median(float(r["p95_ms"]) for r in rows), 1),
                new_tls_conns=sum(int(r["new_tls_conns"]) for r in rows),
            )
    part_c = {}
    if (d / "part_c_unified.csv").exists():
        pc = read_csv(d / "part_c_unified.csv")
        by_c = defaultdict(list)
        for r in pc:
            by_c[r["case"]].append(r)
        for case, rows in sorted(by_c.items()):
            part_c[case] = dict(
                attempts=len(rows),
                correct=sum(int(r["correct"]) for r in rows),
                e2e_med_ms=round(median(float(r["end_to_end_ms"]) for r in rows), 1),
                cons_med_ms=round(median(float(r["remote_consumer_ms"]) for r in rows), 1),
                total_jobs=sum(int(r["jobs"]) for r in rows),
                remote_jobs=sum(int(r["remote_jobs"]) for r in rows),
                peak_admitted=max(int(r["peak_admitted"]) for r in rows),
            )
        rej = json.loads((d / "part_c_rejections.json").read_text()) if (d / "part_c_rejections.json").exists() else {}
        part_c["rejection_control"] = rej
    return dict(
        fresh_rtt_med_ms=round(median(env["fresh_tls_rtt_ms"]), 2),
        persistent_rtt_med_ms=round(median(env["persistent_tls_rtt_ms"]), 2),
        part_a_transport=part_a,
        part_b_wan_concurrency=part_b,
        part_c_unified_r10=part_c,
    )


def analyze_e04_durable(d: Path) -> dict:
    pa = read_csv(d / "part_a_durable_blocks.csv")
    pb = read_csv(d / "part_b_durable_sweep.csv")
    diag = {}
    for arm in ("unindexed_ext4", "indexed_ext4"):
        rows = sorted([r for r in pa if r["arm"] == arm], key=lambda r: int(r["block"]))
        first, last = rows[0], rows[-1]
        diag[arm] = dict(
            blocks=len(rows),
            attempts=sum(int(r["attempts"]) for r in rows),
            correct=sum(int(r["correct"]) for r in rows),
            unresolved=sum(int(r["unresolved"]) for r in rows),
            query_plan=first["query_plan"],
            final_closed_epochs=int(last["closed_epochs"]),
            final_db_mb=round(float(last["db_mb"]), 2),
            first_tick_us=round(float(first["tick_ms_med"]) * 1000.0, 2),
            last_tick_us=round(float(last["tick_ms_med"]) * 1000.0, 2),
            med_persist_ms=round(median(float(r["persist_ms_med"]) for r in rows), 2),
            med_gate_rpc_ms=round(median(float(r["gate_rpc_ms_med"]) for r in rows), 2),
            goodput_med=round(median(float(r["goodput"]) for r in rows), 3),
        )
    by_pc = defaultdict(list)
    for r in pb:
        by_pc[(r["policy"], int(r["clients"]))].append(r)
    sweep = {}
    for (pol, c), rows in sorted(by_pc.items()):
        gps = [float(r["goodput"]) for r in rows]
        sweep[f"{pol}|C={c}"] = dict(
            blocks=len(rows),
            attempts=sum(int(r["attempts"]) for r in rows),
            correct=sum(int(r["correct"]) for r in rows),
            unresolved=sum(int(r["unresolved"]) for r in rows),
            deadline_misses=max(int(r["deadline_misses"]) for r in rows),
            goodput_med=round(median(gps), 3),
            goodput_range=[round(min(gps), 3), round(max(gps), 3)],
            median_ms=round(median(float(r["median_ms"]) for r in rows), 1),
            p95_ms=round(median(float(r["p95_ms"]) for r in rows), 1),
            persist_ms=round(median(float(r["persist_ms_med"]) for r in rows), 2),
            gate_rpc_ms=round(median(float(r["gate_rpc_ms_med"]) for r in rows), 2),
            max_closed_epochs=max(int(r["closed_epochs"]) for r in rows),
            max_db_mb=round(max(float(r["db_mb"]) for r in rows), 2),
        )
    return dict(part_a_durable_index=diag, part_b_durable_sweep=sweep)


def analyze_e07(d: Path) -> dict:
    blocks = read_csv(d / "blocks.csv")
    trials = read_csv(d / "trials.csv")
    by_ra = defaultdict(list)
    for r in trials:
        by_ra[(r["regime"], r["arm"])].append(r)
    cells = {}
    for (reg, arm), rows in sorted(by_ra.items()):
        att = len(rows)
        ok = sum(int(r["correct"]) for r in rows)
        wrong = sum(int(r["incorrect"]) for r in rows)
        unres = sum(int(r["unresolved"]) for r in rows)
        b0 = [r for r in rows if int(r["truth"]) == 0]
        b1 = [r for r in rows if int(r["truth"]) == 1]
        cells[f"{reg}|{arm}"] = dict(
            attempts=att,
            correct=ok,
            wrong=wrong,
            unresolved=unres,
            completion_pct=round(100.0 * ok / att, 1),
            b0_ok=f"{sum(int(r['correct']) for r in b0)}/{len(b0)}",
            b1_ok=f"{sum(int(r['correct']) for r in b1)}/{len(b1)}",
            mean_jobs=round(mean(int(r["jobs"]) for r in rows), 2),
            median_ms=round(median(float(r["wall_ns"]) / 1e6 for r in rows), 1),
            oracle_us_med=round(median(float(r["oracle_ns_total"]) / 1e3 for r in rows), 1),
            oracle_fired_pct=round(100.0 * sum(1 for r in rows if int(r["oracle_fired_epochs"]) > 0) / att, 1),
        )
    return dict(cells=cells)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data-dir", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    summary = {}
    if (args.data_dir / "comet_conformance/conformance_summary.json").exists():
        summary["comet_conformance"] = json.loads((args.data_dir / "comet_conformance/conformance_summary.json").read_text())
    if (args.data_dir / "e01_pop43/blocks.csv").exists():
        summary["e01_pop43"] = analyze_e01(args.data_dir / "e01_pop43")
    if (args.data_dir / "e02_omissions/blocks.csv").exists():
        summary["e02_omissions"] = analyze_e02(args.data_dir / "e02_omissions")
    if (args.data_dir / "e03_oracle/blocks.csv").exists():
        summary["e03_oracle"] = analyze_e03(args.data_dir / "e03_oracle")
    if (args.data_dir / "e04_state/part_a_blocks.csv").exists():
        summary["e04_state"] = analyze_e04(args.data_dir / "e04_state")
    if (args.data_dir / "e04_durable_ext4/part_a_durable_blocks.csv").exists():
        summary["e04_durable_ext4"] = analyze_e04_durable(args.data_dir / "e04_durable_ext4")
    if (args.data_dir / "e05_physical/summary.csv").exists():
        summary["e05_physical"] = analyze_e05(args.data_dir / "e05_physical")
    if (args.data_dir / "e05_physical_v2/summary.csv").exists():
        summary["e05_physical_v2"] = analyze_e05(args.data_dir / "e05_physical_v2")
    if (args.data_dir / "e06_wan/part_a_trials.csv").exists():
        summary["e06_wan"] = analyze_e06(args.data_dir / "e06_wan")
    if (args.data_dir / "e07_dual_suffix/trials.csv").exists():
        summary["e07_dual_suffix"] = analyze_e07(args.data_dir / "e07_dual_suffix")
    args.out.write_text(json.dumps(summary, indent=2) + "\n")
    print("Wrote", args.out, "with sections:", list(summary.keys()))


if __name__ == "__main__":
    main()
