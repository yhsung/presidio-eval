#!/usr/bin/env python3
from __future__ import annotations

import json
import os
import re
import statistics
import subprocess
import tempfile
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS_PATH = ROOT / "benchmarks" / "synthetic_corpus.json"
BENCH_CFG = ROOT / "benchmarks" / "bench_config.toml"
SIDECAR_CFG = ROOT / "sidecar" / "config.example.yaml"
PRESIDIO_GW = ROOT / "target" / "release" / "presidio-gw"


def percentile(values: list[float], q: float) -> float:
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
    return s[idx]


def iou(a_start: int, a_end: int, b_start: int, b_end: int) -> float:
    inter = max(0, min(a_end, b_end) - max(a_start, b_start))
    if inter == 0:
        return 0.0
    union = max(a_end, b_end) - min(a_start, b_start)
    return inter / union if union > 0 else 0.0


def score_predictions(corpus: list[dict], pred_samples: list[dict], overlap_mode: bool = False) -> dict:
    gt_by_id = {s["id"]: s for s in corpus}
    by_cat: dict[str, dict] = {}

    def bucket(cat: str) -> dict:
        if cat not in by_cat:
            by_cat[cat] = {
                "tp": 0,
                "fp": 0,
                "fn": 0,
                "samples": 0,
                "samples_with_fp": 0,
                "fp_examples": [],
                "fn_examples": [],
                "latencies": [],
            }
        return by_cat[cat]

    for ps in pred_samples:
        sid = ps["id"]
        cat = ps["category"]
        b = bucket(cat)
        b["samples"] += 1
        b["latencies"].append(ps["latency_ms"])

        gts = gt_by_id[sid]["ground_truth"]
        preds = ps["spans"]

        matched_gt = set()
        matched_pred = set()

        for pi, p in enumerate(preds):
            for gi, g in enumerate(gts):
                if gi in matched_gt:
                    continue
                is_match = (
                    (p["start"] == g["start"] and p["end"] == g["end"])
                    if not overlap_mode
                    else (iou(p["start"], p["end"], g["start"], g["end"]) >= 0.5)
                )
                if is_match:
                    matched_gt.add(gi)
                    matched_pred.add(pi)
                    break

        tp = len(matched_pred)
        fp = len(preds) - tp
        fn = len(gts) - len(matched_gt)

        b["tp"] += tp
        b["fp"] += fp
        b["fn"] += fn
        if fp > 0:
            b["samples_with_fp"] += 1
            for pi, p in enumerate(preds):
                if pi not in matched_pred:
                    b["fp_examples"].append({"id": sid, "kind": p["kind"], "text": p["text"], "score": p["score"], "source": p["source"]})
        if fn > 0:
            for gi, g in enumerate(gts):
                if gi not in matched_gt:
                    b["fn_examples"].append({"id": sid, "kind": g["kind"], "text": g["text"]})

    summary = {"categories": {}, "overall": {}}
    tot_tp = tot_fp = tot_fn = 0
    all_lat: list[float] = []

    for cat, b in by_cat.items():
        tp, fp, fn = b["tp"], b["fp"], b["fn"]
        tot_tp += tp
        tot_fp += fp
        tot_fn += fn
        all_lat.extend(b["latencies"])
        prec = tp / (tp + fp) if (tp + fp) else 1.0
        rec = tp / (tp + fn) if (tp + fn) else 1.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
        summary["categories"][cat] = {
            "tp": tp,
            "fp": fp,
            "fn": fn,
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1": round(f1, 4),
            "samples_with_fp": b["samples_with_fp"],
            "samples": b["samples"],
            "p50_ms": round(statistics.median(b["latencies"]), 3),
            "p95_ms": round(percentile(b["latencies"], 0.95), 3),
            "fp_examples": b["fp_examples"],
            "fn_examples": b["fn_examples"],
        }

    o_prec = tot_tp / (tot_tp + tot_fp) if (tot_tp + tot_fp) else 1.0
    o_rec = tot_tp / (tot_tp + tot_fn) if (tot_tp + tot_fn) else 1.0
    o_f1 = (2 * o_prec * o_rec / (o_prec + o_rec)) if (o_prec + o_rec) else 0.0
    summary["overall"] = {
        "tp": tot_tp,
        "fp": tot_fp,
        "fn": tot_fn,
        "precision": round(o_prec, 4),
        "recall": round(o_rec, 4),
        "f1": round(o_f1, 4),
        "p50_ms": round(statistics.median(all_lat), 3),
        "p95_ms": round(percentile(all_lat, 0.95), 3),
        "max_ms": round(max(all_lat), 3),
    }
    return summary


def measure_process_memory(pid: int) -> dict:
    rss_kb = 0
    phys_footprint = "unknown"
    p_ps = subprocess.run(["ps", "-o", "rss=", "-p", str(pid)], capture_output=True, text=True)
    if p_ps.returncode == 0 and p_ps.stdout.strip():
        rss_kb = int(p_ps.stdout.strip())
    p_vm = subprocess.run(["vmmap", "--summary", str(pid)], capture_output=True, text=True)
    if p_vm.returncode == 0:
        m = re.search(r"Physical footprint:\s+(\S+)", p_vm.stdout)
        if m:
            phys_footprint = m.group(1)
    return {"rss_kb": rss_kb, "physical_footprint": phys_footprint}


def main() -> None:
    corpus = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))

    env = os.environ.copy()
    env["UV_PYTHON_PREFERENCE"] = "only-managed"

    sidecar_bin = ROOT / "sidecar" / ".venv" / "bin" / "presidio-sidecar"
    sidecar_proc = subprocess.Popen(
        [
            str(sidecar_bin),
            "--host",
            "127.0.0.1",
            "--port",
            "18788",
            "--config",
            str(SIDECAR_CFG),
        ],
        cwd=str(ROOT / "sidecar"),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    try:
        health_info = None
        for _ in range(120):
            try:
                with urllib.request.urlopen("http://127.0.0.1:18788/health", timeout=1) as r:
                    if r.status == 200:
                        health_info = json.loads(r.read().decode("utf-8"))
                        break
            except Exception:
                time.sleep(0.2)
        if health_info is None:
            raise RuntimeError("sidecar failed to become healthy within 24s")

        modes = [
            (
                "rust-only",
                [
                    str(PRESIDIO_GW),
                    "bench",
                    "--corpus",
                    str(CORPUS_PATH),
                    "--config",
                    str(BENCH_CFG),
                ],
            ),
            (
                "hybrid-default",
                [
                    str(PRESIDIO_GW),
                    "bench",
                    "--corpus",
                    str(CORPUS_PATH),
                    "--config",
                    str(BENCH_CFG),
                    "--hybrid",
                    "--sidecar-url",
                    "http://127.0.0.1:18788",
                    "--sidecar-entities",
                    "PERSON,LOCATION,ORGANIZATION,CREDIT_CARD,EMAIL_ADDRESS,PHONE_NUMBER,IP_ADDRESS",
                    "--sidecar-threshold",
                    "0.5",
                    "--min-score",
                    "0.5",
                ],
            ),
            (
                "hybrid-tuned",
                [
                    str(PRESIDIO_GW),
                    "bench",
                    "--corpus",
                    str(CORPUS_PATH),
                    "--config",
                    str(BENCH_CFG),
                    "--hybrid",
                    "--sidecar-url",
                    "http://127.0.0.1:18788",
                    "--sidecar-entities",
                    "PERSON,CREDIT_CARD,EMAIL_ADDRESS,PHONE_NUMBER,IP_ADDRESS",
                    "--sidecar-threshold",
                    "0.75",
                    "--min-score",
                    "0.7",
                ],
            ),
        ]

        results = {"health": health_info, "modes": {}}
        with tempfile.TemporaryDirectory() as tmpdir:
            for name, cmd in modes:
                out_file = Path(tmpdir) / f"{name}.json"
                subprocess.run([*cmd, "--output", str(out_file)], check=True)
                pred_data = json.loads(out_file.read_text(encoding="utf-8"))
                results["modes"][name] = {
                    "exact": score_predictions(corpus, pred_data["samples"], overlap_mode=False),
                    "overlap": score_predictions(corpus, pred_data["samples"], overlap_mode=True),
                }

        results["sidecar_memory"] = measure_process_memory(sidecar_proc.pid)
        Path("/tmp/presidio-bench-results.json").write_text(
            json.dumps(results, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        print(json.dumps(results, ensure_ascii=False, indent=2))
    finally:
        sidecar_proc.terminate()
        sidecar_proc.wait(timeout=5)


if __name__ == "__main__":
    main()
