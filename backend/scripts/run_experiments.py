"""
Reproducible experiment runner.

Outputs (repo-root experiments/):
  results/config.json                   all settings, seeds, library versions, git commit
  results/heterogeneity.{json,csv}      IID vs Dirichlet non-IID, aggregation strategies, baselines
  results/poisoning.{json,csv}          label-flip poisoning on k clients x aggregation strategies
  results/dropout.{json,csv}            random client dropout x strategies
  results/production_explainability.json  frozen models: SHAP & gain ranking consistency (Kendall tau)
  results/production_robustness.{json,csv}  frozen models: simulated corrupted client outputs
  results/latency.json                  inference / explanation latency
  results/summary.json                  mean +- std across seeds (consumed by the UI)
  models/<partition>_seed<k>/client_<i>.json + metadata.json   experimental models (seed 0 only)

The eight production models are only read. Usage (from backend/):
  ./venv/bin/python scripts/run_experiments.py [--quick]
"""

import argparse
import json
import os
import platform
import subprocess
import sys
import time
import warnings

warnings.filterwarnings("ignore")

import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from core import aggregation, artifacts, datasets  # noqa: E402
from core import experiments as E  # noqa: E402
from core.explain import EnsembleExplainer  # noqa: E402

OUT_DIR = os.path.join(artifacts.REPO_DIR, "experiments")
RES_DIR = os.path.join(OUT_DIR, "results")
MODEL_DIR = os.path.join(OUT_DIR, "models")

N_CLIENTS = 8
STRATEGIES = ["weighted", "uniform", "median", "trimmed_mean"]
PARTITIONS = [("iid", None), ("dirichlet", 1.0), ("dirichlet", 0.5), ("dirichlet", 0.1)]


def pname(kind, alpha):
    return "iid" if kind == "iid" else f"dirichlet_a{alpha}"


def git_commit():
    try:
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=artifacts.REPO_DIR, text=True).strip()
    except Exception:
        return None


def flat(prefix, d, out):
    for k, v in d.items():
        if isinstance(v, dict):
            flat(f"{prefix}{k}.", v, out)
        elif not isinstance(v, list):
            out[prefix + k] = v
    return out


def write(name, rows, csv=True):
    with open(os.path.join(RES_DIR, f"{name}.json"), "w") as f:
        json.dump(rows, f, indent=1, default=float)
    if csv:
        pd.DataFrame([flat("", r, {}) for r in rows]).to_csv(os.path.join(RES_DIR, f"{name}.csv"), index=False)


def load_local():
    raw = pd.read_csv(datasets.DATASETS["local_dataset"]["path"])
    n_raw = len(raw)
    df = raw.drop_duplicates().reset_index(drop=True)
    df["y"] = [E.CLASSES.index(datasets.LOCAL_LABEL_MAP[l]) for l in df["Label"]]
    train, test = E.temporal_holdout(df, "Label", test_frac=0.25)
    return n_raw, df, train, test


def summarise(rows, keys, metrics):
    df = pd.DataFrame([flat("", r, {}) for r in rows])
    g = df.groupby(keys)[metrics].agg(["mean", "std"]).reset_index()
    out = []
    for _, r in g.iterrows():
        rec = {k: r[(k, "")] for k in keys}
        for m in metrics:
            rec[m] = {"mean": float(r[(m, "mean")]), "std": float(0 if pd.isna(r[(m, "std")]) else r[(m, "std")])}
        out.append(rec)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--quick", action="store_true", help="1 seed, fewer trials (smoke test)")
    args = ap.parse_args()
    seeds = [0] if args.quick else [0, 1, 2]
    dropout_trials = 5 if args.quick else 30
    os.makedirs(RES_DIR, exist_ok=True)
    t_start = time.time()

    features = artifacts.load_bundle(use_override=False).features
    n_raw, df, train, test = load_local()
    Xtr, ytr = train[features].values, train["y"].values
    Xte, yte = test[features].values, test["y"].values

    config = {
        "created_unix": time.time(),
        "git_commit": git_commit(),
        "quick_mode": args.quick,
        "seeds": seeds,
        "n_clients": N_CLIENTS,
        "partitions": [pname(k, a) for k, a in PARTITIONS],
        "strategies": STRATEGIES,
        "client_hyperparameters": dict(E.CLIENT_PARAMS, num_boost_round=E.NUM_ROUNDS,
                                       note="fixed a priori; no tuning performed"),
        "preprocessing": "none (tree models need no scaling); all 15 production features used; no feature selection",
        "dataset": {
            "source": "dataset_tools/dataset.csv",
            "rows_raw": n_raw, "rows_after_dedup": int(len(df)),
            "split": "per-class temporal holdout: last 25% of each class's capture block -> test (fixed for all seeds)",
            "train_rows": int(len(train)), "test_rows": int(len(test)),
            "train_class_counts": {E.CLASSES[c]: int((ytr == c).sum()) for c in range(4)},
            "test_class_counts": {E.CLASSES[c]: int((yte == c).sum()) for c in range(4)},
            "caveat": "77% of rows are sniffer-template generated; DoS and DDoS rows share one template. "
                      "Absolute metrics are NOT IDS performance estimates. See dataset_validation.json.",
        },
        "aggregation_note": "Probability-level soft voting of independently trained clients. Not FedAvg. "
                            "'weighted' here = weights proportional to client training-set size.",
        "versions": {"python": platform.python_version(), "numpy": np.__version__, "pandas": pd.__version__,
                     "xgboost": __import__("xgboost").__version__, "sklearn": __import__("sklearn").__version__,
                     "shap": __import__("shap").__version__},
    }
    with open(os.path.join(RES_DIR, "config.json"), "w") as f:
        json.dump(config, f, indent=2)

    # ---------------------------------------------------------------- 1. heterogeneity
    het, partitions_meta = [], []
    for seed in seeds:
        # centralised reference (same hyperparameters, all training data)
        central = E.train_client(Xtr, ytr, seed)
        Pc = E.predict_clients([central], Xte)
        m = E.evaluate_ensemble(Pc, yte, "uniform", None)
        het.append({"partition": "centralised", "seed": seed, "strategy": "n/a", **m})

        for kind, alpha in PARTITIONS:
            rng = np.random.default_rng(seed)
            parts = E.partition_iid(ytr, N_CLIENTS, rng) if kind == "iid" else \
                E.partition_dirichlet(ytr, N_CLIENTS, alpha, rng)
            boosters = [E.train_client(Xtr[p], ytr[p], seed * 100 + k) for k, p in enumerate(parts)]
            P = E.predict_clients(boosters, Xte)
            sizes = np.array([len(p) for p in parts], dtype=float)
            w = sizes / sizes.sum()
            name = pname(kind, alpha)
            partitions_meta.append({"partition": name, "seed": seed, "clients": E.partition_stats(ytr, parts)})

            local = [E.evaluate_ensemble(P[[k]], yte, "uniform", None) for k in range(N_CLIENTS)]
            het.append({"partition": name, "seed": seed, "strategy": "local_only_mean",
                        "accuracy": float(np.mean([l["accuracy"] for l in local])),
                        "macro_f1": float(np.mean([l["macro_f1"] for l in local])),
                        "balanced_accuracy": float(np.mean([l["balanced_accuracy"] for l in local])),
                        "mcc": float(np.mean([l["mcc"] for l in local]))})
            for s in STRATEGIES:
                het.append({"partition": name, "seed": seed, "strategy": s, **E.evaluate_ensemble(P, yte, s, w)})

            if seed == 0:
                d = os.path.join(MODEL_DIR, f"{name}_seed{seed}")
                os.makedirs(d, exist_ok=True)
                for k, b in enumerate(boosters):
                    b.save_model(os.path.join(d, f"client_{k}.json"))
                with open(os.path.join(d, "metadata.json"), "w") as f:
                    json.dump({"partition": name, "seed": seed, "classes": E.CLASSES, "features": features,
                               "aggregation_weights_by_size": w.tolist(),
                               "clients": E.partition_stats(ytr, parts),
                               "hyperparameters": config["client_hyperparameters"],
                               "purpose": "EXPERIMENTAL model - not used for production predictions"}, f, indent=2)
        print(f"[heterogeneity] seed {seed} done ({time.time() - t_start:.1f}s)")
    write("heterogeneity", het)
    with open(os.path.join(RES_DIR, "partitions.json"), "w") as f:
        json.dump(partitions_meta, f, indent=1)

    # ---------------------------------------------------------------- 2. poisoning (IID, label flip -> Normal)
    poison = []
    for seed in seeds:
        rng = np.random.default_rng(seed)
        parts = E.partition_iid(ytr, N_CLIENTS, rng)
        for k_mal in [0, 1, 2, 3]:
            boosters = []
            for k, p in enumerate(parts):
                yk = ytr[p].copy()
                if k < k_mal:
                    yk[:] = E.NORMAL_IDX       # malicious client labels every flow as Normal Traffic
                boosters.append(E.train_client(Xtr[p], yk, seed * 100 + k))
            P = E.predict_clients(boosters, Xte)
            w = np.full(N_CLIENTS, 1 / N_CLIENTS)
            for s in STRATEGIES:
                poison.append({"seed": seed, "malicious_clients": k_mal, "strategy": s,
                               **E.evaluate_ensemble(P, yte, s, w)})
        print(f"[poisoning] seed {seed} done ({time.time() - t_start:.1f}s)")
    write("poisoning", poison)

    # ---------------------------------------------------------------- 3. dropout
    drop = []
    for seed in seeds:
        for kind, alpha in [("iid", None), ("dirichlet", 0.5)]:
            rng = np.random.default_rng(seed)
            parts = E.partition_iid(ytr, N_CLIENTS, rng) if kind == "iid" else \
                E.partition_dirichlet(ytr, N_CLIENTS, alpha, rng)
            boosters = [E.train_client(Xtr[p], ytr[p], seed * 100 + k) for k, p in enumerate(parts)]
            P = E.predict_clients(boosters, Xte)
            sizes = np.array([len(p) for p in parts], dtype=float)
            for rate in [0.0, 0.25, 0.5, 0.75]:
                trng = np.random.default_rng(1000 + seed)
                for s in ["weighted", "uniform", "median"]:
                    accs, f1s, nact = [], [], []
                    for _ in range(dropout_trials):
                        mask = aggregation.simulate_availability(N_CLIENTS, rate, trng)
                        m = E.evaluate_ensemble(P, yte, s, sizes / sizes.sum(), active=mask)
                        accs.append(m["accuracy"]); f1s.append(m["macro_f1"]); nact.append(int(mask.sum()))
                    drop.append({"seed": seed, "partition": pname(kind, alpha), "dropout_rate": rate, "strategy": s,
                                 "trials": dropout_trials, "accuracy_mean": float(np.mean(accs)),
                                 "accuracy_std": float(np.std(accs)), "macro_f1_mean": float(np.mean(f1s)),
                                 "macro_f1_std": float(np.std(f1s)), "macro_f1_min": float(np.min(f1s)),
                                 "mean_active_clients": float(np.mean(nact))})
        print(f"[dropout] seed {seed} done ({time.time() - t_start:.1f}s)")
    write("dropout", drop)

    # ---------------------------------------------------------------- 4. production models (frozen)
    bundle = artifacts.load_bundle(use_override=False)
    ref = datasets.load("attack_examples", bundle.features)
    loc = datasets.load("local_dataset", bundle.features)
    explainer = EnsembleExplainer(ref.X, max_evals=400, seed=0)

    gain = np.array([[m.get_booster().get_score(importance_type="gain").get(f, 0.0) for f in bundle.features]
                     for m in bundle.models])
    shap_abs = np.array([np.abs(explainer.client_shap(i, m, ref.X)).mean(axis=(0, 2))
                         for i, m in enumerate(bundle.models)])
    per_class = {}
    for c, cname in enumerate(bundle.classes):
        rows = [i for i, l in enumerate(ref.y) if l == cname]
        imp = np.array([np.abs(explainer.client_shap(i, m, ref.X.iloc[rows]))[:, :, c].mean(axis=0)
                        for i, m in enumerate(bundle.models)])
        per_class[cname] = E.rank_consistency(imp, bundle.features)
    prod_exp = {
        "models": "8 frozen production clients (read-only)",
        "explanation_data": "attack_examples (40 reference flows, 10/class)",
        "shap_space": "client TreeSHAP, raw log-odds space, mean |phi| over samples and classes",
        "shap_rank_consistency": E.rank_consistency(shap_abs, bundle.features),
        "gain_rank_consistency": E.rank_consistency(gain, bundle.features),
        "per_class_shap_rank_consistency": per_class,
        "client_mean_abs_shap": {f"client_{i}": dict(zip(bundle.features, map(float, shap_abs[i]))) for i in range(8)},
        "client_gain_importance": {f"client_{i}": dict(zip(bundle.features, map(float, gain[i]))) for i in range(8)},
    }
    with open(os.path.join(RES_DIR, "production_explainability.json"), "w") as f:
        json.dump(prod_exp, f, indent=1)

    robust = []
    for data in (ref, loc):
        y_idx = np.array([bundle.classes.index(l) for l in data.y])
        P = aggregation.client_probabilities(bundle.models, data.X)
        for k in [0, 1, 2, 3, 4]:
            Q = E.corrupt_outputs(P, k)
            for s in STRATEGIES:
                m = E.evaluate_ensemble(Q, y_idx, s, bundle.weights)
                robust.append({"dataset": data.name, "corrupted_clients": k, "strategy": s,
                               "accuracy": m["accuracy"], "macro_f1": m["macro_f1"],
                               "attack_recall": m["attack_detection"]["attack_recall"],
                               "simulation": "first k clients report 100% Normal Traffic for every flow"})
    write("production_robustness", robust)

    x1 = ref.X.iloc[[0]]
    f_ens = lambda X: aggregation.aggregate(aggregation.client_probabilities(bundle.models, X), "weighted", bundle.weights)
    lat = {
        "hardware": platform.machine(), "platform": platform.platform(),
        "production_ensemble_single_flow": E.latency_ms(lambda: f_ens(x1)),
        "production_ensemble_batch_1778_flows": E.latency_ms(lambda: f_ens(loc.X), repeats=5),
        "production_single_client_single_flow": E.latency_ms(lambda: bundle.models[0].predict_proba(x1)),
        "ensemble_shap_single_flow": E.latency_ms(lambda: explainer.explain_ensemble(f_ens, x1, bundle.classes), repeats=5),
    }
    lat["production_ensemble_batch_1778_flows"]["per_flow_ms"] = lat["production_ensemble_batch_1778_flows"]["median_ms"] / len(loc.X)
    with open(os.path.join(RES_DIR, "latency.json"), "w") as f:
        json.dump(lat, f, indent=2)

    # ---------------------------------------------------------------- summary
    core = ["accuracy", "balanced_accuracy", "macro_f1", "mcc", "ece", "family_3class.accuracy",
            "family_3class.macro_f1", "attack_detection.attack_recall", "disagreement.mean_client_agreement",
            "disagreement.mean_js_divergence", "disagreement.auroc_disagreement_flags_error",
            "disagreement.auroc_low_confidence_flags_error"]
    het_fed = [r for r in het if r["strategy"] not in ("local_only_mean", "n/a")]
    summary = {
        "generated_unix": time.time(),
        "runtime_seconds": time.time() - t_start,
        "seeds": seeds,
        "caveat": config["dataset"]["caveat"],
        "heterogeneity": summarise(het_fed, ["partition", "strategy"], core),
        "baselines": summarise([r for r in het if r["strategy"] in ("local_only_mean", "n/a")],
                               ["partition", "strategy"], ["accuracy", "macro_f1", "mcc"]),
        "poisoning": summarise(poison, ["malicious_clients", "strategy"],
                               ["accuracy", "macro_f1", "attack_detection.attack_recall"]),
        "dropout": summarise(drop, ["partition", "dropout_rate", "strategy"],
                             ["accuracy_mean", "macro_f1_mean", "macro_f1_min", "mean_active_clients"]),
        "production_robustness": robust,
        "production_explainability": {
            "shap_mean_kendall_tau": prod_exp["shap_rank_consistency"]["mean_kendall_tau"],
            "shap_min_kendall_tau": prod_exp["shap_rank_consistency"]["min_kendall_tau"],
            "gain_mean_kendall_tau": prod_exp["gain_rank_consistency"]["mean_kendall_tau"],
            "top5_features_shared_by_all_clients": prod_exp["shap_rank_consistency"]["top5_overlap_all_clients"],
        },
        "latency": lat,
    }
    with open(os.path.join(RES_DIR, "summary.json"), "w") as f:
        json.dump(summary, f, indent=1, default=float)
    print(f"done in {time.time() - t_start:.1f}s -> {RES_DIR}")


if __name__ == "__main__":
    main()
