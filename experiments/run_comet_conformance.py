from __future__ import annotations

import argparse
import base64
import copy
import json
import platform
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
ARTIFACT = ROOT.parent / "artifact"
sys.path[:0] = [
    str(ARTIFACT / "cometbft"),
    str(ARTIFACT / "deployment"),
    str(ARTIFACT / "optimistic"),
]

import commits
import deploy
from fixture import Producer
from ledger import canonical
from ossl import Key, version
from run_comet import Cluster, sha, state, until
from scheduler import optimistic


class OpenSSLEd25519:
    @staticmethod
    def from_public_bytes(raw):
        if len(raw) != 32:
            raise ValueError("Expected 32-byte Ed25519 key")
        prefix = bytes.fromhex("302a300506032b6570032100")
        return Key.from_der(prefix + raw)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--comet", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--workers", type=int, nargs="+", default=[14, 42])
    p.add_argument("--batch", type=int, default=32)
    args = p.parse_args()

    binary = args.comet.resolve()
    release = subprocess.check_output([str(binary), "version"], text=True).strip()
    if release != "0.38.26":
        raise ValueError(f"Expected CometBFT 0.38.26, got {release}")

    out = args.output.resolve()
    out.mkdir(parents=True, exist_ok=False)

    commits.Ed25519PublicKey = OpenSSLEd25519
    default_cohort = deploy.cohort

    def select(policy, history, n, f, c):
        if policy == "O-TBC":
            return optimistic(history, n, f, c)
        return default_cohort(policy, history, n, f, c)

    deploy.cohort = select
    results = []
    try:
        for n in args.workers:
            cap = n // 2 + 1
            cell_out = out / f"n{n}"
            cell_out.mkdir()
            with tempfile.TemporaryDirectory(prefix=f"otbc-comet-conf-n{n}-") as tmp:
                home = Path(tmp)
                with Producer(n, "certificate", cap, home / "producer") as prod:
                    prod.pool.shutdown()
                    prod.pool = ThreadPoolExecutor(max_workers=4)
                    with Cluster(binary, home / "cluster", 4, prod.config, 45) as cl:
                        st0 = state(cl.nodes[0]["rpc"])
                        raw_valid, work = prod.make(st0, args.batch, "O-TBC", "honest")
                        assert raw_valid is not None
                        res1 = cl.submit(raw_valid, st0, cell_out / "01_valid_commit")
                        st1 = state(cl.nodes[0]["rpc"])
                        assert res1["outcome"] == "finalized" and res1["signers"] >= 3
                        assert st1["sequence"] == st0["sequence"] + 1
                        results.append(
                            dict(
                                workers=n,
                                check="valid_commit",
                                expected="finalized",
                                observed=res1["outcome"],
                                passed=True,
                                height=res1["height"],
                                signers=res1["signers"],
                                jobs=work["jobs"],
                                epochs=work["epochs"],
                                finality_ms=round(res1["finality_ns"] / 1e6, 2),
                                state_root=st1["root"],
                            )
                        )
                        print(f"[Comet] n={n} 01_valid_commit: PASS h={res1['height']} signers={res1['signers']}", flush=True)

                        def app_state_eq(a, b):
                            return (a["sequence"], a["root"]) == (b["sequence"], b["root"])

                        raw_for_tamper, _ = prod.make(st1, args.batch, "O-TBC", "honest")
                        obj = json.loads(raw_for_tamper)
                        sig_b = bytearray(base64.b64decode(obj["certificate"]["witnesses"][0]["report"]["signature"]))
                        sig_b[-1] ^= 1
                        obj["certificate"]["witnesses"][0]["report"]["signature"] = base64.b64encode(bytes(sig_b)).decode()
                        raw_tampered = canonical(obj)
                        res2 = cl.submit(raw_tampered, st1, cell_out / "02_invalid_cert")
                        st2 = state(cl.nodes[0]["rpc"])
                        assert res2["outcome"] == "checktx_rejected" and app_state_eq(st2, st1)
                        results.append(
                            dict(
                                workers=n,
                                check="invalid_cert",
                                expected="checktx_rejected",
                                observed=res2["outcome"],
                                passed=True,
                                height="",
                                signers="",
                                state_unchanged=True,
                            )
                        )
                        print(f"[Comet] n={n} 02_invalid_cert: PASS ({res2['outcome']})", flush=True)

                        try:
                            res3a = cl.submit(raw_valid, st1, cell_out / "03a_replay_exact")
                            obs3a = res3a["outcome"]
                            assert obs3a == "checktx_rejected"
                        except RuntimeError as exc:
                            assert "already exists in cache" in str(exc)
                            obs3a = "mempool_cache_rejected"
                            (cell_out / "03a_replay_exact").mkdir(exist_ok=True)
                            (cell_out / "03a_replay_exact/error.txt").write_text(str(exc) + "\n")
                        st3a = state(cl.nodes[0]["rpc"])
                        assert app_state_eq(st3a, st1)
                        results.append(
                            dict(
                                workers=n,
                                check="replay_exact_tx",
                                expected="rejected",
                                observed=obs3a,
                                passed=True,
                                state_unchanged=True,
                            )
                        )
                        print(f"[Comet] n={n} 03a_replay_exact: PASS ({obs3a})", flush=True)

                        old_attempt = json.loads(raw_valid)["attempt"]
                        att_rep, batch_rep = prod.batch(st1, args.batch, False, attempt=old_attempt)
                        raw_rep_abci = canonical(dict(attempt=att_rep, batch=batch_rep, certificate=json.loads(raw_valid)["certificate"]))
                        res3b = cl.submit(raw_rep_abci, st1, cell_out / "03b_replay_abci")
                        st3b = state(cl.nodes[0]["rpc"])
                        assert res3b["outcome"] == "checktx_rejected" and app_state_eq(st3b, st1)
                        results.append(
                            dict(
                                workers=n,
                                check="replay_abci_checktx",
                                expected="checktx_rejected",
                                observed=res3b["outcome"],
                                passed=True,
                                state_unchanged=True,
                            )
                        )
                        print(f"[Comet] n={n} 03b_replay_abci: PASS ({res3b['outcome']})", flush=True)

                        raw_stale, _ = prod.make(st0, args.batch, "O-TBC", "honest")
                        res4 = cl.submit(raw_stale, st1, cell_out / "04_wrong_prestate")
                        st4 = state(cl.nodes[0]["rpc"])
                        assert res4["outcome"] == "checktx_rejected" and app_state_eq(st4, st1)
                        results.append(
                            dict(
                                workers=n,
                                check="wrong_context_prestate",
                                expected="checktx_rejected",
                                observed=res4["outcome"],
                                passed=True,
                                state_unchanged=True,
                            )
                        )
                        print(f"[Comet] n={n} 04_wrong_prestate: PASS ({res4['outcome']})", flush=True)

                        cl.stop(3)
                        raw_degraded, work5 = prod.make(st1, args.batch, "O-TBC", "honest")
                        res5 = cl.submit(raw_degraded, st1, cell_out / "05_failstop_commit", online=[0, 1, 2])
                        assert res5["outcome"] == "finalized" and res5["signers"] == 3
                        target_state = state(cl.nodes[0]["rpc"])
                        t_restart = time.perf_counter_ns()
                        cl.start(3)
                        caught_up = until(
                            lambda: state(cl.nodes[3]["rpc"])
                            if state(cl.nodes[3]["rpc"])["root"] == target_state["root"]
                            and state(cl.nodes[3]["rpc"])["height"] >= target_state["height"]
                            else None,
                            45,
                            "validator 3 catch-up",
                        )
                        catchup_ms = (time.perf_counter_ns() - t_restart) / 1e6
                        (cell_out / "05_restart_catchup.json").write_text(
                            json.dumps(
                                dict(
                                    stopped_validator=3,
                                    commit_signers=res5["signers"],
                                    commit_height=res5["height"],
                                    catchup_ms=round(catchup_ms, 2),
                                    target_state=target_state,
                                    restarted_state=caught_up,
                                ),
                                indent=2,
                            )
                            + "\n"
                        )
                        results.append(
                            dict(
                                workers=n,
                                check="fail_stop_restart",
                                expected="finalized_3_and_catchup",
                                observed="finalized_3_and_catchup",
                                passed=True,
                                height=res5["height"],
                                signers=res5["signers"],
                                catchup_ms=round(catchup_ms, 2),
                                state_root=caught_up["root"],
                            )
                        )
                        print(
                            f"[Comet] n={n} 05_fail_stop_restart: PASS h={res5['height']} "
                            f"signers={res5['signers']} catchup={catchup_ms:.1f}ms",
                            flush=True,
                        )
    finally:
        deploy.cohort = default_cohort

    summary = dict(
        engine=release,
        engine_sha256=sha(binary),
        openssl=version(0).decode(),
        platform=platform.platform(),
        all_passed=all(r["passed"] for r in results),
        checks=results,
    )
    (out / "conformance_summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    print("CometBFT live conformance complete:", len(results), "checks passed =", summary["all_passed"], flush=True)


if __name__ == "__main__":
    main()
