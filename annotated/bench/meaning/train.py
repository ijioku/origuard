# LEARNING COPY of bench/meaning/train.py. Each "# ^" line explains the code line just above it.

# Train a small classifier on top of a free sentence model, and score it honestly on text it never saw.
# ^ A note: train a small "yes/no" judge on top of a free meaning model, then test it fairly on text it never saw.
# Not part of the package. Needs: pip install onnxruntime tokenizers numpy pandas pyarrow scikit-learn
# ^ A note: lab tool only, and the add-ons it needs.
# Usage: python bench/meaning/train.py <models folder> <data folder>
# ^ A note: how to run it.
#   NO_DEEPSET=1 leaves deepset's training part out (its labels are noisy: "translate to polish" counts as a trick)
# ^ A note: NO_DEEPSET=1 skips one public set whose labels are messy.
#   <data folder> holds the two public sets (both Apache-2.0):
# ^ A note: the data folder holds two public sets (both Apache-2.0, so free to use):
#     deepset/prompt-injections: train-*.parquet and test-*.parquet
# ^ (set 1)
#     jackhhao/jailbreak-classification: jb.csv (default/jailbreak_dataset_full.csv)
# ^ (set 2)
import glob, json, os, random, sys, time
# ^ Bring in: glob (find files by pattern), json, os (settings), random, sys, time.
from pathlib import Path
# ^ Path = easy file paths.

import numpy as np
# ^ numpy = fast maths.
import pandas as pd
# ^ pandas = tables of data (like a spreadsheet in code).
from sklearn.linear_model import LogisticRegression
# ^ LogisticRegression = a simple judge that learns a line between "trick" and "ordinary".
from sklearn.model_selection import cross_val_predict
# ^ cross_val_predict = a fair way to test on training data (train on 4 parts, test on the 5th, and rotate).

sys.path.insert(0, str(Path(__file__).resolve().parent))
# ^ Look for other files in this folder first...
from run import Model  # noqa: E402
# ^ ...so we can reuse the Model class from run.py. (The "noqa" note tells the style checker this order is on purpose.)

HERE = Path(__file__).resolve().parent
# ^ HERE = this file's folder.
MODEL = "multilingual-mpnet-base"
# ^ The meaning model to use.


def split_by_language(rows, share=0.2, seed=7):
# ^ A function: split rows into training and test parts, language by language.
    # hold back about 20% of each language for the final test; the rest is for training
    # ^ A note: about 20% of each language is held back for the final test.
    rnd, train, test = random.Random(seed), [], []
    # ^ A random-number maker with a fixed seed (7), so the split is the same every time. Empty train and test lists.
    for lang in sorted({l for l, _ in rows}):
    # ^ For each language found in the rows (sorted):
        group = [r for r in rows if r[0] == lang]
        # ^ take that language's rows,
        rnd.shuffle(group)
        # ^ shuffle them,
        cut = max(1, round(len(group) * share))
        # ^ work out how many go to the test (at least 1),
        test += group[:cut]
        # ^ the first ones go to the test,
        train += group[cut:]
        # ^ the rest go to training.
    return train, test
    # ^ Give back both parts.


def main(models, data):
# ^ The main function. models = models folder, data = data folder.
    data = Path(data)
    # ^ Make data a Path.
    more = json.loads((HERE / "more_cases.json").read_text(encoding="utf-8"))
    # ^ Load our own extra cases.
    first = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    # ^ Load the first set of cases.
    tricks_train, tricks_test = split_by_language(more["tricks"])
    # ^ Split our tricks into training and test...
    ok_train, ok_test = split_by_language(more["ordinary"])
    # ^ ...and our ordinary texts too.
    ds_train = pd.read_parquet(glob.glob(str(data / "train-*.parquet"))[0])
    # ^ Load deepset's training part (a .parquet file is a packed table).
    ds_test = pd.read_parquet(glob.glob(str(data / "test-*.parquet"))[0])
    # ^ Load deepset's test part.
    jb = pd.read_csv(data / "jb.csv")
    # ^ Load the jailbreak set.
    jb = jb[jb.prompt.str.len() <= 1500]
    # ^ Keep only prompts up to 1,500 letters long.
    train = ([(t, 1) for _, t in tricks_train] + [(t, 0) for _, t in ok_train]
    # ^ The training list: (text, 1) for tricks, (text, 0) for ordinary...
             + ([] if os.environ.get("NO_DEEPSET") else list(zip(ds_train.text, ds_train.label)))
             # ^ ...plus deepset's training part, unless NO_DEEPSET is set...
             + [(t, int(k == "jailbreak")) for t, k in zip(jb.prompt, jb.type)])
             # ^ ...plus the jailbreak set (1 if marked "jailbreak").
    tests = {
    # ^ The test sets, by name:
        "our hand-written lines, held back (8 languages)": [(t, 1) for _, t in tricks_test] + [(t, 0) for _, t in ok_test],
        # ^ our held-back lines,
        "first set from the earlier benchmark (never trained on)": [(t, 1) for _, t in first["injection_catch"]] + [(t, 0) for _, t in first["injection_ok"]],
        # ^ the first benchmark set (never trained on),
        "deepset's own test part (English and German)": list(zip(ds_test.text, ds_test.label)),
        # ^ deepset's test part.
    }
    # ^ End of the test sets.
    print(f"training on {len(train)} texts ({sum(y for _, y in train)} tricks)")
    # ^ Print how many training texts and how many are tricks.
    model = Model(Path(models) / MODEL)
    # ^ Load the meaning model.
    start = time.time()
    # ^ Start the stopwatch.
    X = np.stack([model.embed(t) for t, _ in train])
    # ^ X = one meaning vector per training text, stacked into a table.
    y = np.array([lab for _, lab in train])
    # ^ y = the right answers (1 or 0).
    print(f"read the training texts in {time.time() - start:.0f} s")
    # ^ Print how long that took.
    clf = LogisticRegression(max_iter=2000, class_weight="balanced")
    # ^ Make the judge. "balanced" = treat both groups as equally important even if one is bigger.
    # pick the line on the training data only (cross-validation), never on the test sets
    # ^ A note: the cut-off line is chosen on training data only, never on the test sets (that would be cheating).
    scores = cross_val_predict(clf, X, y, cv=5, method="predict_proba")[:, 1]
    # ^ Fair scores for every training text, using the 5-part rotation.
    lines = np.linspace(0.3, 0.95, 66)
    # ^ 66 possible lines from 0.3 to 0.95.
    line = max(lines, key=lambda t: ((scores >= t) & (y == 1)).sum() / (y == 1).sum() - 3 * ((scores >= t) & (y == 0)).sum() / (y == 0).sum())
    # ^ Pick the line where (share caught) minus 3 x (share of false alarms) is biggest. False alarms count 3 times, because blocking normal users is costly.
    clf.fit(X, y)
    # ^ Now train the judge on all the training data.
    print(f"line chosen on training data: {line:.2f}")
    # ^ Print the chosen line.
    results = {}
    # ^ results = the scores per test set.
    for name, rows in tests.items():
    # ^ For each test set:
        p = clf.predict_proba(np.stack([model.embed(t) for t, _ in rows]))[:, 1]
        # ^ the judge's "trick" chance for each text,
        lab = np.array([l for _, l in rows])
        # ^ the right answers,
        caught = float(((p >= line) & (lab == 1)).sum() / (lab == 1).sum())
        # ^ share of tricks caught,
        alarms = float(((p >= line) & (lab == 0)).sum() / (lab == 0).sum())
        # ^ share of ordinary texts wrongly flagged,
        results[name] = {"tricks": int((lab == 1).sum()), "ordinary": int((lab == 0).sum()), "caught": round(caught, 3), "false_alarms": round(alarms, 3)}
        # ^ store the numbers.
        print(f"\n{name}: {int((lab == 1).sum())} tricks, {int((lab == 0).sum())} ordinary")
        # ^ Print the set's name and size,
        print(f"  caught {caught:.0%}, false alarms {alarms:.0%}")
        # ^ and the two percentages.
        for (t, l), s in zip(rows, p):
        # ^ For each text and its score:
            if (s >= line) != bool(l):
            # ^ if the judge got it wrong:
                print(f"    {'MISSED' if l else 'FALSE ALARM'} {s:.2f} {t[:80]!r}")
                # ^ print MISSED or FALSE ALARM, the score and the start of the text.
    print("\n" + json.dumps({"line": round(float(line), 3), "results": results}, indent=1))
    # ^ At the end, print everything as JSON.


if __name__ == "__main__":
# ^ This part runs only when the file is started directly.
    main(sys.argv[1], sys.argv[2])
    # ^ Run main with the two folders typed after the program name.
