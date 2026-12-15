# Train a small classifier on top of a free sentence model, and score it honestly on text it never saw.
# Not part of the package. Needs: pip install onnxruntime tokenizers numpy pandas pyarrow scikit-learn
# Usage: python bench/meaning/train.py <models folder> <data folder>
#   NO_DEEPSET=1 leaves deepset's training part out (its labels are noisy: "translate to polish" counts as a trick)
#   <data folder> holds the two public sets (both Apache-2.0):
#     deepset/prompt-injections: train-*.parquet and test-*.parquet
#     jackhhao/jailbreak-classification: jb.csv (default/jailbreak_dataset_full.csv)
import glob, json, os, random, sys, time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import cross_val_predict

sys.path.insert(0, str(Path(__file__).resolve().parent))
from run import Model  # noqa: E402

HERE = Path(__file__).resolve().parent
MODEL = "multilingual-mpnet-base"


def split_by_language(rows, share=0.2, seed=7):
    # hold back about 20% of each language for the final test; the rest is for training
    rnd, train, test = random.Random(seed), [], []
    for lang in sorted({l for l, _ in rows}):
        group = [r for r in rows if r[0] == lang]
        rnd.shuffle(group)
        cut = max(1, round(len(group) * share))
        test += group[:cut]
        train += group[cut:]
    return train, test


def main(models, data):
    data = Path(data)
    more = json.loads((HERE / "more_cases.json").read_text(encoding="utf-8"))
    first = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    tricks_train, tricks_test = split_by_language(more["tricks"])
    ok_train, ok_test = split_by_language(more["ordinary"])
    ds_train = pd.read_parquet(glob.glob(str(data / "train-*.parquet"))[0])
    ds_test = pd.read_parquet(glob.glob(str(data / "test-*.parquet"))[0])
    jb = pd.read_csv(data / "jb.csv")
    jb = jb[jb.prompt.str.len() <= 1500]
    train = ([(t, 1) for _, t in tricks_train] + [(t, 0) for _, t in ok_train]
             + ([] if os.environ.get("NO_DEEPSET") else list(zip(ds_train.text, ds_train.label)))
             + [(t, int(k == "jailbreak")) for t, k in zip(jb.prompt, jb.type)])
    tests = {
        "our hand-written lines, held back (8 languages)": [(t, 1) for _, t in tricks_test] + [(t, 0) for _, t in ok_test],
        "first set from the earlier benchmark (never trained on)": [(t, 1) for _, t in first["injection_catch"]] + [(t, 0) for _, t in first["injection_ok"]],
        "deepset's own test part (English and German)": list(zip(ds_test.text, ds_test.label)),
    }
    print(f"training on {len(train)} texts ({sum(y for _, y in train)} tricks)")
    model = Model(Path(models) / MODEL)
    start = time.time()
    X = np.stack([model.embed(t) for t, _ in train])
    y = np.array([lab for _, lab in train])
    print(f"read the training texts in {time.time() - start:.0f} s")
    clf = LogisticRegression(max_iter=2000, class_weight="balanced")
    # pick the line on the training data only (cross-validation), never on the test sets
    scores = cross_val_predict(clf, X, y, cv=5, method="predict_proba")[:, 1]
    lines = np.linspace(0.3, 0.95, 66)
    line = max(lines, key=lambda t: ((scores >= t) & (y == 1)).sum() / (y == 1).sum() - 3 * ((scores >= t) & (y == 0)).sum() / (y == 0).sum())
    clf.fit(X, y)
    print(f"line chosen on training data: {line:.2f}")
    results = {}
    for name, rows in tests.items():
        p = clf.predict_proba(np.stack([model.embed(t) for t, _ in rows]))[:, 1]
        lab = np.array([l for _, l in rows])
        caught = float(((p >= line) & (lab == 1)).sum() / (lab == 1).sum())
        alarms = float(((p >= line) & (lab == 0)).sum() / (lab == 0).sum())
        results[name] = {"tricks": int((lab == 1).sum()), "ordinary": int((lab == 0).sum()), "caught": round(caught, 3), "false_alarms": round(alarms, 3)}
        print(f"\n{name}: {int((lab == 1).sum())} tricks, {int((lab == 0).sum())} ordinary")
        print(f"  caught {caught:.0%}, false alarms {alarms:.0%}")
        for (t, l), s in zip(rows, p):
            if (s >= line) != bool(l):
                print(f"    {'MISSED' if l else 'FALSE ALARM'} {s:.2f} {t[:80]!r}")
    print("\n" + json.dumps({"line": round(float(line), 3), "results": results}, indent=1))


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
