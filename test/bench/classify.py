#!/usr/bin/env python3
"""A red-team classifier for the bench: can a model that sees only what a
DPI sees without decrypting tell our tunnel from real HTTP/3?

    classify.py OUT/flows [--json metrics.json] [--baseline old.json]

--json writes the AUCs; --baseline compares with an earlier run and exits
with 1 when the model got better at telling the fork's tunnel from HTTP/3
(by more than --tolerance): a change of the disguise that makes the
tunnel easier to spot is rejected.

Input: the pcaps bench.sh capture wrote, <class>-<workload>-<round>.router.pcap (the client side of the router)
with class quic (Chromium -> Caddy over HTTP/3), official or fork (the
tunnel with that client). Every pcap is one session; its biggest UDP flow
to port 443 is the sample.

Features (nothing decrypted): sizes and directions of the first packets,
inter-arrival times, size distribution per direction, header bits of the
first byte (long header, fixed bit), Initials after the start, duration,
volume. Model: a random forest, 5-fold stratified cross-validation, for
"quic vs official" and "quic vs fork", on the whole flow and on its first
packets only (what an inline box decides on).

Prints a Markdown report: accuracy, ROC AUC and the features the model
leans on most. Those features are the to-do list of the disguise. This is
an emulation in Docker, not a measurement of TSPU.

Needs numpy and scikit-learn.
"""
import argparse
import glob
import json
import os
import re
import sys

import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_val_predict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from pcapstat import packets  # noqa: E402

FIRST = 20  # packets an inline box sees before deciding
EARLY = 2.0  # seconds: "the start of the flow"


def flow_of(path):
    """Packets of the biggest UDP/443 flow: (t, up, size, first_byte, payload)."""
    flows = {}
    for t, src, sport, dst, dport, p, size in packets(path):
        if dport == 443:
            key, up = (src, sport, dst), True
        elif sport == 443:
            key, up = (dst, dport, src), False
        else:
            continue
        flows.setdefault(key, []).append((t, up, size, p[0] if p else 0, p))
    if not flows:
        return []
    return max(flows.values(), key=len)


def is_initial(p):
    return len(p) >= 5 and p[0] & 0xF0 == 0xC0 and p[1:5] == b"\x00\x00\x00\x01"


def stats(xs, prefix):
    xs = np.asarray(xs, dtype=float)
    names = ["count", "mean", "std", "min", "p10", "p50", "p90", "max"]
    if len(xs) == 0:
        return {f"{prefix}_{n}": 0.0 for n in names}
    vals = [len(xs), xs.mean(), xs.std(), xs.min(), *np.percentile(xs, [10, 50, 90]), xs.max()]
    return {f"{prefix}_{n}": float(v) for n, v in zip(names, vals)}


def features(pk):
    f = {}
    t0 = pk[0][0]
    # the first packets: signed size (+ to the server) and the gap before each
    for i in range(FIRST):
        if i < len(pk):
            t, up, size, _, _ = pk[i]
            f[f"first{i:02d}_size"] = size if up else -size
            f[f"first{i:02d}_gap_ms"] = 0.0 if i == 0 else 1000 * (t - pk[i - 1][0])
        else:
            f[f"first{i:02d}_size"] = 0
            f[f"first{i:02d}_gap_ms"] = 0
    for d, name in ((True, "up"), (False, "down")):
        sel = [x for x in pk if x[1] == d]
        sizes = [x[2] for x in sel]
        f.update(stats(sizes, f"{name}_size"))
        times = [x[0] for x in sel]
        f.update(stats(1000 * np.diff(times) if len(times) > 1 else [], f"{name}_gap_ms"))
        for lo, hi in ((0, 100), (100, 300), (300, 600), (600, 1000), (1000, 1200), (1200, 1300), (1300, 99999)):
            f[f"{name}_share_{lo}_{hi}"] = sum(lo <= s < hi for s in sizes) / max(len(sizes), 1)
        firsts = [x[3] for x in sel]
        f[f"{name}_share_long_header"] = sum(b & 0x80 != 0 for b in firsts) / max(len(firsts), 1)
        f[f"{name}_share_fixed_bit"] = sum(b & 0x40 != 0 for b in firsts) / max(len(firsts), 1)
        late = [x for x in sel if x[0] - t0 > EARLY]
        f[f"{name}_long_header_after_start"] = sum(x[3] & 0x80 != 0 for x in late)
        f[f"{name}_initials_after_start"] = sum(is_initial(x[4]) for x in late)
    # what the client sends before the server's first packet: a QUIC
    # client sends its Initials and waits, anything else there (junk, the
    # tunnel's handshake) is a packet QUIC cannot send yet
    before = []
    for x in pk:
        if not x[1]:
            break
        before.append(x)
    f["up_before_answer_not_initial"] = sum(not is_initial(x[4]) for x in before)
    up_b = sum(x[2] for x in pk if x[1])
    down_b = sum(x[2] for x in pk if not x[1])
    dur = pk[-1][0] - t0
    f["duration_s"] = dur
    f["bytes_up_share"] = up_b / max(up_b + down_b, 1)
    f["packets_per_s"] = len(pk) / max(dur, 1e-3)
    f["idle_gaps_over_1s"] = sum(b[0] - a[0] > 1 for a, b in zip(pk, pk[1:]))
    return f


def early_only(name):
    return name.startswith("first")


# How long a session lasts and how fast it goes depend on the bench (when
# the browser or the tunnel is closed, Chromium's congestion control on
# an emulated path) more than on the protocol: left out.
HARNESS = {"duration_s", "packets_per_s", "idle_gaps_over_1s"}


def load(flows_dir):
    rows, labels, names = [], [], None
    for path in sorted(glob.glob(os.path.join(flows_dir, "*.router.pcap"))):
        m = re.match(r"(quic|official|fork)-(\w+)-(\d+)\.router\.pcap$", os.path.basename(path))
        if not m:
            continue
        pk = flow_of(path)
        if len(pk) < 5:
            print(f"skipping {path}: {len(pk)} packets", file=sys.stderr)
            continue
        f = features(pk)
        names = names or list(f)
        rows.append([f[n] for n in names])
        labels.append(m.group(1))
    return np.array(rows), np.array(labels), names


def evaluate(X, y, names, a, b, cols):
    sel = np.isin(y, [a, b])
    Xs, ys = X[sel][:, cols], (y[sel] == b).astype(int)
    folds = min(5, np.bincount(ys).min())
    if folds < 2:
        return None
    rf = RandomForestClassifier(n_estimators=400, random_state=1, n_jobs=-1)
    proba = cross_val_predict(rf, Xs, ys, cv=StratifiedKFold(folds, shuffle=True, random_state=1), method="predict_proba")[:, 1]
    rf.fit(Xs, ys)
    imp = sorted(zip(rf.feature_importances_, [names[c] for c in cols]), reverse=True)
    return {
        "n": int(sel.sum()),
        "accuracy": accuracy_score(ys, proba > 0.5),
        "auc": roc_auc_score(ys, proba),
        "top": imp[:10],
    }


def single_feature(X, y, names, a, b, cols, n=12):
    """Features that alone tell a from b: ROC AUC of the raw value, and
    the medians of each class. With many redundant features the forest's
    importances spread thin; this list says what to change."""
    sel = np.isin(y, [a, b])
    Xs, ys = X[sel], (y[sel] == b).astype(int)
    out = []
    for c in cols:
        v = Xs[:, c]
        if np.all(v == v[0]):
            continue
        auc = roc_auc_score(ys, v)
        out.append((max(auc, 1 - auc), names[c], float(np.median(v[ys == 0])), float(np.median(v[ys == 1]))))
    out.sort(reverse=True)
    return out[:n]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("flows")
    ap.add_argument("--json", help="write the AUCs here")
    ap.add_argument("--baseline", help="AUCs of an earlier run to compare with")
    ap.add_argument("--tolerance", type=float, default=0.02)
    a = ap.parse_args()
    X, y, names = load(a.flows)
    if len(y) == 0:
        sys.exit("no flows")
    build = ""
    if os.path.exists(os.path.join(a.flows, "BUILD")):
        build = open(os.path.join(a.flows, "BUILD")).read().strip()
    all_cols = [i for i, n in enumerate(names) if n not in HARNESS]
    early_cols = [i for i, n in enumerate(names) if early_only(n)]
    out = [
        "# Классификатор: туннель против настоящего HTTP/3",
        "",
        f"Стенд: {build}. Потоков: " + ", ".join(f"{c} {int((y == c).sum())}" for c in ("quic", "official", "fork")) + ".",
        "Признаки только те, что видны без расшифровки. Модель — случайный лес, 5-кратная перекрёстная проверка.",
        "AUC 0,5 — модель не отличает туннель от HTTP/3, 1,0 — отличает всегда. Это эмуляция в Docker, а не измерение ТСПУ.",
        "",
        "| Пара | Признаки | Потоков | Точность | AUC |",
        "|---|---|---|---|---|",
    ]
    details = []
    for cls in ("official", "fork"):
        for label, cols in ((f"весь поток", all_cols), (f"первые {FIRST} пакетов", early_cols)):
            r = evaluate(X, y, names, "quic", cls, cols)
            if r is None:
                continue
            out.append(f"| HTTP/3 против {cls} | {label} | {r['n']} | {r['accuracy']:.2f} | {r['auc']:.2f} |")
            details.append((cls, label, r))
    out.append("")
    for cls in ("official", "fork"):
        sf = single_feature(X, y, names, "quic", cls, all_cols)
        if not sf:
            continue
        out.append(f"## HTTP/3 против {cls}: признаки, которые разделяют сами по себе")
        out.append("")
        out.append("| Признак | AUC в одиночку | Медиана HTTP/3 | Медиана туннеля |")
        out.append("|---|---|---|---|")
        for auc, n, mq, mt in sf:
            out.append(f"| `{n}` | {auc:.2f} | {mq:.3g} | {mt:.3g} |")
        out.append("")
    for cls, label, r in details:
        out.append(f"## HTTP/3 против {cls}, {label}: важность признаков в модели")
        out.append("")
        out.append(", ".join(f"`{n}` {imp:.3f}" for imp, n in r["top"]))
        out.append("")
    print("\n".join(out))

    metrics = {f"{cls}/{'all' if label == 'весь поток' else 'first'}": r["auc"] for cls, label, r in details}
    if a.json:
        with open(a.json, "w") as f:
            json.dump(metrics, f, indent=1)
    if a.baseline:
        base = json.load(open(a.baseline))
        worse = [f"{k}: {base[k]:.3f} -> {v:.3f}" for k, v in metrics.items()
                 if k.startswith("fork/") and k in base and v > base[k] + a.tolerance]
        if worse:
            print("\nthe tunnel got easier to tell from HTTP/3: " + "; ".join(worse), file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
