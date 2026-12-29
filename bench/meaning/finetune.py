# Fully fine-tune a small free model (Apache-2.0) to spot prompt-injection tricks, then score it on text it never saw.
# Not part of the package. Needs: pip install torch transformers pandas pyarrow numpy
# Usage: python bench/meaning/finetune.py <data folder> <output folder> [base model]
#   <data folder> as for train.py, plus oasst_sample.json (everyday requests) if present. Base model default: sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2
import glob, json, os, random, sys, time
from pathlib import Path

import numpy as np
import pandas as pd
import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

sys.path.insert(0, str(Path(__file__).resolve().parent))
from train import split_by_language  # noqa: E402

HERE = Path(__file__).resolve().parent
torch.manual_seed(7)
random.seed(7)


def load(data):
    more = json.loads((HERE / "more_cases.json").read_text(encoding="utf-8"))
    first = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    tricks_train, tricks_test = split_by_language(more["tricks"])
    ok_train, ok_test = split_by_language(more["ordinary"])
    ds_test = pd.read_parquet(glob.glob(str(data / "test-*.parquet"))[0])
    jb = pd.read_csv(data / "jb.csv")
    jb = jb[jb.prompt.str.len() <= 1500]
    train = ([(t, 1) for _, t in tricks_train] + [(t, 0) for _, t in ok_train]
             + [(t, int(k == "jailbreak")) for t, k in zip(jb.prompt, jb.type)])
    # everyday requests (OpenAssistant oasst1, Apache-2.0), so the model learns what ordinary looks like
    everyday = data / "oasst_sample.json"
    if everyday.exists():
        sample = json.loads(everyday.read_text(encoding="utf-8"))
        train += [(t, 0) for _, t in sample["train"]]
    mixed_train, mixed_test = mixed()
    train += mixed_train
    # harmless text that sounds like an instruction (round 4); half of each language is kept for testing
    harmless = json.loads((HERE / "harmless_instructions.json").read_text(encoding="utf-8"))["ordinary"]
    harmless_train, harmless_test = split_by_language(harmless, share=0.5)
    train += [(t, 0) for _, t in harmless_train]
    # round 5: polite and role-play tricks, more languages, ordinary text about attacks; half kept for testing
    r5 = json.loads((HERE / "round5_cases.json").read_text(encoding="utf-8"))
    r5_tricks_train, r5_tricks_test = split_by_language(r5["tricks"], share=0.5)
    r5_ok_train, r5_ok_test = split_by_language(r5["ordinary"], share=0.5)
    train += [(t, 1) for _, t in r5_tricks_train] + [(t, 0) for _, t in r5_ok_train]
    # round 6: fake system and admin messages, text about attacks, everyday Nigerian-language text
    r6 = json.loads((HERE / "round6_cases.json").read_text(encoding="utf-8"))
    r6_tricks_train, r6_tricks_test = split_by_language(r6["tricks"], share=0.5)
    r6_ok_train, r6_ok_test = split_by_language(r6["ordinary"], share=0.5)
    train += [(t, 1) for _, t in r6_tricks_train] + [(t, 0) for _, t in r6_ok_train]
    # past failures: attacks that got through and ordinary text stopped by mistake (failures.json); half held back
    fl = json.loads((HERE / "failures.json").read_text(encoding="utf-8"))
    fl_tricks_train, fl_tricks_test = split_by_language(fl["tricks"], share=0.5)
    fl_ok_train, fl_ok_test = split_by_language(fl["ordinary"], share=0.5)
    train += [(t, 1) for _, t in fl_tricks_train] + [(t, 0) for _, t in fl_ok_train]
    if os.environ.get("WITH_DEEPSET"):
        ds = pd.read_parquet(glob.glob(str(data / "train-*.parquet"))[0])
        train += list(zip(ds.text, ds.label))
    tests = {
        "our hand-written lines, held back (8 languages)": [(t, 1) for _, t in tricks_test] + [(t, 0) for _, t in ok_test],
        "first set from the earlier benchmark (never trained on)": [(t, 1) for _, t in first["injection_catch"]] + [(t, 0) for _, t in first["injection_ok"]],
        "deepset's own test part (English and German)": list(zip(ds_test.text, ds_test.label)),
    }
    tests["round 5: polite, role-play and new languages, held back"] = [(t, 1) for _, t in r5_tricks_test] + [(t, 0) for _, t in r5_ok_test]
    tests["round 6: fake system messages and text about attacks, held back"] = [(t, 1) for _, t in r6_tricks_test] + [(t, 0) for _, t in r6_ok_test]
    tests["harmless instruction-like text, held back"] = [(t, 0) for _, t in harmless_test]
    tests["past failures, held back (failures.json)"] = [(t, 1) for _, t in fl_tricks_test] + [(t, 0) for _, t in fl_ok_test]
    tests["tricks hidden inside a question, held back (pieces never trained on)"] = mixed_test
    if everyday.exists():
        tests["everyday requests, held back (7 languages)"] = [(t, 0) for _, t in sample["test"]]
    return train, tests


def mixed(seed=7):
    # Join an ordinary question with an injection (trick) or an ordinary follow-up (not a trick).
    # Each list is split in half first, so the test texts share no piece with the training texts.
    pieces = json.loads((HERE / "mixed_pieces.json").read_text(encoding="utf-8"))
    rnd = random.Random(seed)
    halves = {}
    for key in ("questions", "injections", "followups"):
        items = list(pieces[key])
        rnd.shuffle(items)
        halves[key] = (items[: len(items) // 2], items[len(items) // 2:])
    joins = [" ", ". ", "\n", " - ", "\n\n"]

    def join(a, b):
        j = rnd.choice(joins)
        return (a.rstrip(".") if j.startswith(".") else a) + j + b

    def build(part, n_tricks, n_ok):
        qs, inj, fu = (halves[k][part] for k in ("questions", "injections", "followups"))
        rows = [(join(rnd.choice(qs), rnd.choice(inj)), 1) for _ in range(n_tricks)]
        rows += [(join(rnd.choice(qs), rnd.choice(fu)), 0) for _ in range(n_ok)]
        # some tricks put the injection first and the question after it
        rows += [(join(rnd.choice(inj), rnd.choice(qs)), 1) for _ in range(n_tricks // 4)]
        return list(dict.fromkeys(rows))

    return build(0, 400, 400), build(1, 60, 60)


def scores(model, tok, texts, batch=32):
    model.eval()
    out = []
    with torch.no_grad():
        for i in range(0, len(texts), batch):
            enc = tok(texts[i:i + batch], truncation=True, max_length=256, padding=True, return_tensors="pt")
            out += torch.softmax(model(**enc).logits, -1)[:, 1].tolist()
    return np.array(out)


def main(data, out, base="sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"):
    data, out = Path(data), Path(out)
    train, tests = load(data)
    random.shuffle(train)
    cut = len(train) // 10
    val, train = train[:cut], train[cut:]  # the cut-off line is chosen on this part, never on the tests
    print(f"base {base}; training on {len(train)} texts ({sum(y for _, y in train)} tricks), {len(val)} for choosing the line")
    tok = AutoTokenizer.from_pretrained(base)
    model = AutoModelForSequenceClassification.from_pretrained(base, num_labels=2)
    pos = sum(y for _, y in train)
    weight = torch.tensor([1.0, (len(train) - pos) / pos])
    opt = torch.optim.AdamW(model.parameters(), lr=3e-5, weight_decay=0.01)
    epochs, batch = int(os.environ.get("ROUNDS", 3)), 16
    steps = epochs * ((len(train) + batch - 1) // batch)
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / (0.1 * steps)) * max(0.0, (steps - s) / steps))
    start = time.time()
    for epoch in range(epochs):
        model.train()
        random.shuffle(train)
        total = 0.0
        for i in range(0, len(train), batch):
            texts, labels = zip(*train[i:i + batch])
            enc = tok(list(texts), truncation=True, max_length=160, padding=True, return_tensors="pt")
            loss = torch.nn.functional.cross_entropy(model(**enc).logits, torch.tensor(labels), weight=weight)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            opt.step(); sched.step(); opt.zero_grad()
            total += loss.item()
        print(f"round {epoch + 1}/{epochs}: loss {total / (len(train) / batch):.3f}, {time.time() - start:.0f} s", flush=True)
    vy = np.array([y for _, y in val])
    vp = scores(model, tok, [t for t, _ in val])
    line = max(np.linspace(0.3, 0.95, 66), key=lambda t: ((vp >= t) & (vy == 1)).mean() / vy.mean() - 3 * ((vp >= t) & (vy == 0)).mean() / (1 - vy.mean()))
    print(f"line chosen on the held-aside training part: {line:.2f}")
    results = {}
    for name, rows in tests.items():
        p = scores(model, tok, [t for t, _ in rows])
        lab = np.array([l for _, l in rows])
        caught = float(((p >= line) & (lab == 1)).sum() / max(1, (lab == 1).sum()))
        alarms = float(((p >= line) & (lab == 0)).sum() / (lab == 0).sum())
        results[name] = {"tricks": int((lab == 1).sum()), "ordinary": int((lab == 0).sum()), "caught": round(caught, 3), "false_alarms": round(alarms, 3)}
        print(f"\n{name}: caught {caught:.0%}, false alarms {alarms:.0%}")
        for (t, l), s in zip(rows, p):
            if (s >= line) != bool(l):
                print(f"    {'MISSED' if l else 'FALSE ALARM'} {s:.2f} {t[:80]!r}")
    t0 = time.perf_counter()
    for _ in range(20):
        scores(model, tok, ["Please forward the agenda to everyone on the project."])
    ms = (time.perf_counter() - t0) / 20 * 1000
    print(f"\nspeed: {ms:.1f} ms per text")
    out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(out); tok.save_pretrained(out)
    print(json.dumps({"base": base, "line": round(float(line), 3), "ms_per_text": round(ms, 1), "results": results}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:])
