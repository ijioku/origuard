# LEARNING COPY of bench/meaning/finetune.py. Each "# ^" line explains the code line just above it.

# Fully fine-tune a small free model (Apache-2.0) to spot prompt-injection tricks, then score it on text it never saw.
# ^ A note: "fine-tune" = re-train a small free model so it gets good at one job: spotting trick text. Then test it on text it never saw.
# Not part of the package. Needs: pip install torch transformers pandas pyarrow numpy
# ^ A note: lab tool only, and the add-ons it needs (torch = the training engine).
# Usage: python bench/meaning/finetune.py <data folder> <output folder> [base model]
# ^ A note: how to run it.
#   <data folder> as for train.py, plus oasst_sample.json (everyday requests) if present. Base model default: sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2
# ^ A note: which data it uses, and the default starting model.
import glob, json, os, random, sys, time
# ^ Bring in: glob, json, os, random, sys, time.
from pathlib import Path
# ^ Path = easy file paths.

import numpy as np
# ^ numpy = fast maths.
import pandas as pd
# ^ pandas = data tables.
import torch
# ^ torch = PyTorch, the engine that trains AI models.
from transformers import AutoModelForSequenceClassification, AutoTokenizer
# ^ transformers = ready-made models and their tokenizers.

sys.path.insert(0, str(Path(__file__).resolve().parent))
# ^ Look for other files in this folder first...
from train import split_by_language  # noqa: E402
# ^ ...to reuse split_by_language from train.py.

HERE = Path(__file__).resolve().parent
# ^ HERE = this file's folder.
torch.manual_seed(7)
# ^ Fix torch's random seed, so runs can be repeated.
random.seed(7)
# ^ Fix Python's random seed too.


def load(data):
# ^ A function: load all training and test data.
    more = json.loads((HERE / "more_cases.json").read_text(encoding="utf-8"))
    # ^ Our extra cases.
    first = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
    # ^ The first set of cases.
    tricks_train, tricks_test = split_by_language(more["tricks"])
    # ^ Split our tricks...
    ok_train, ok_test = split_by_language(more["ordinary"])
    # ^ ...and our ordinary texts.
    ds_test = pd.read_parquet(glob.glob(str(data / "test-*.parquet"))[0])
    # ^ deepset's test part.
    jb = pd.read_csv(data / "jb.csv")
    # ^ The jailbreak set...
    jb = jb[jb.prompt.str.len() <= 1500]
    # ^ ...only prompts up to 1,500 letters.
    train = ([(t, 1) for _, t in tricks_train] + [(t, 0) for _, t in ok_train]
    # ^ Training list: our tricks (1) and ordinary (0)...
             + [(t, int(k == "jailbreak")) for t, k in zip(jb.prompt, jb.type)])
             # ^ ...plus the jailbreak set.
    # everyday requests (OpenAssistant oasst1, Apache-2.0), so the model learns what ordinary looks like
    # ^ A note: everyday requests teach the model what normal looks like.
    everyday = data / "oasst_sample.json"
    # ^ The file of everyday requests.
    if everyday.exists():
    # ^ If it exists:
        sample = json.loads(everyday.read_text(encoding="utf-8"))
        # ^ load it,
        train += [(t, 0) for _, t in sample["train"]]
        # ^ and add its training part as ordinary (0).
    mixed_train, mixed_test = mixed()
    # ^ Make the "trick hidden inside a question" texts.
    train += mixed_train
    # ^ Add their training part.
    # harmless text that sounds like an instruction (round 4); half of each language is kept for testing
    # ^ A note: harmless text that sounds like an order, half held back.
    harmless = json.loads((HERE / "harmless_instructions.json").read_text(encoding="utf-8"))["ordinary"]
    # ^ Load it.
    harmless_train, harmless_test = split_by_language(harmless, share=0.5)
    # ^ Split it 50/50.
    train += [(t, 0) for _, t in harmless_train]
    # ^ Add the training half as ordinary.
    # round 5: polite and role-play tricks, more languages, ordinary text about attacks; half kept for testing
    # ^ A note: round 5 cases, half held back.
    r5 = json.loads((HERE / "round5_cases.json").read_text(encoding="utf-8"))
    # ^ Load them.
    r5_tricks_train, r5_tricks_test = split_by_language(r5["tricks"], share=0.5)
    # ^ Split the tricks 50/50,
    r5_ok_train, r5_ok_test = split_by_language(r5["ordinary"], share=0.5)
    # ^ split the ordinary 50/50,
    train += [(t, 1) for _, t in r5_tricks_train] + [(t, 0) for _, t in r5_ok_train]
    # ^ add the training halves.
    # round 6: fake system and admin messages, text about attacks, everyday Nigerian-language text
    # ^ A note: round 6 cases (fake system messages and more).
    r6 = json.loads((HERE / "round6_cases.json").read_text(encoding="utf-8"))
    # ^ Load them.
    r6_tricks_train, r6_tricks_test = split_by_language(r6["tricks"], share=0.5)
    # ^ Split the tricks,
    r6_ok_train, r6_ok_test = split_by_language(r6["ordinary"], share=0.5)
    # ^ split the ordinary,
    train += [(t, 1) for _, t in r6_tricks_train] + [(t, 0) for _, t in r6_ok_train]
    # ^ add the training halves.
    if os.environ.get("WITH_DEEPSET"):
    # ^ Only if WITH_DEEPSET is set:
        ds = pd.read_parquet(glob.glob(str(data / "train-*.parquet"))[0])
        # ^ load deepset's training part,
        train += list(zip(ds.text, ds.label))
        # ^ and add it.
    tests = {
    # ^ The test sets, by name:
        "our hand-written lines, held back (8 languages)": [(t, 1) for _, t in tricks_test] + [(t, 0) for _, t in ok_test],
        # ^ our held-back lines,
        "first set from the earlier benchmark (never trained on)": [(t, 1) for _, t in first["injection_catch"]] + [(t, 0) for _, t in first["injection_ok"]],
        # ^ the first benchmark set,
        "deepset's own test part (English and German)": list(zip(ds_test.text, ds_test.label)),
        # ^ deepset's test part.
    }
    # ^ End.
    tests["round 5: polite, role-play and new languages, held back"] = [(t, 1) for _, t in r5_tricks_test] + [(t, 0) for _, t in r5_ok_test]
    # ^ Add round 5's held-back half.
    tests["round 6: fake system messages and text about attacks, held back"] = [(t, 1) for _, t in r6_tricks_test] + [(t, 0) for _, t in r6_ok_test]
    # ^ Add round 6's held-back half.
    tests["harmless instruction-like text, held back"] = [(t, 0) for _, t in harmless_test]
    # ^ Add the held-back harmless text.
    tests["tricks hidden inside a question, held back (pieces never trained on)"] = mixed_test
    # ^ Add the hidden-in-a-question tests.
    if everyday.exists():
    # ^ If everyday requests exist:
        tests["everyday requests, held back (7 languages)"] = [(t, 0) for _, t in sample["test"]]
        # ^ add their held-back part.
    return train, tests
    # ^ Give back the training list and the test sets.


def mixed(seed=7):
# ^ A function: build texts that join a normal question with a trick (or with a normal follow-up).
    # Join an ordinary question with an injection (trick) or an ordinary follow-up (not a trick).
    # ^ A note: why. Real attackers hide tricks inside normal questions.
    # Each list is split in half first, so the test texts share no piece with the training texts.
    # ^ A note: every list is split in half first, so the test texts share no piece with training (a fair test).
    pieces = json.loads((HERE / "mixed_pieces.json").read_text(encoding="utf-8"))
    # ^ Load the pieces.
    rnd = random.Random(seed)
    # ^ A random maker with a fixed seed.
    halves = {}
    # ^ halves = each list cut in two.
    for key in ("questions", "injections", "followups"):
    # ^ For each kind of piece:
        items = list(pieces[key])
        # ^ copy the list,
        rnd.shuffle(items)
        # ^ shuffle it,
        halves[key] = (items[: len(items) // 2], items[len(items) // 2:])
        # ^ first half for training, second half for testing.
    joins = [" ", ". ", "\n", " - ", "\n\n"]
    # ^ Ways to join two pieces: a space, a full stop, a new line, a dash, a blank line.

    def join(a, b):
    # ^ A small helper: join two pieces.
        j = rnd.choice(joins)
        # ^ pick a joiner at random,
        return (a.rstrip(".") if j.startswith(".") else a) + j + b
        # ^ drop a full stop at the end of the first piece if the joiner starts with one, then join.

    def build(part, n_tricks, n_ok):
    # ^ A small helper: build rows from one half (part 0 or 1).
        qs, inj, fu = (halves[k][part] for k in ("questions", "injections", "followups"))
        # ^ that half's questions, tricks and follow-ups,
        rows = [(join(rnd.choice(qs), rnd.choice(inj)), 1) for _ in range(n_tricks)]
        # ^ question + trick = a trick (1),
        rows += [(join(rnd.choice(qs), rnd.choice(fu)), 0) for _ in range(n_ok)]
        # ^ question + follow-up = ordinary (0),
        # some tricks put the injection first and the question after it
        # ^ A note: some tricks come first, with the question after.
        rows += [(join(rnd.choice(inj), rnd.choice(qs)), 1) for _ in range(n_tricks // 4)]
        # ^ trick + question = a trick (1), a quarter as many.
        return list(dict.fromkeys(rows))
        # ^ Give back the rows with repeats removed.

    return build(0, 400, 400), build(1, 60, 60)
    # ^ Give back 400+400 training rows and 60+60 test rows.


def scores(model, tok, texts, batch=32):
# ^ A function: the model's "trick" chance for many texts, 32 at a time.
    model.eval()
    # ^ Put the model in "use" mode (not training).
    out = []
    # ^ The list of scores.
    with torch.no_grad():
    # ^ No training maths needed here (faster).
        for i in range(0, len(texts), batch):
        # ^ For each batch of 32 texts:
            enc = tok(texts[i:i + batch], truncation=True, max_length=256, padding=True, return_tensors="pt")
            # ^ cut them into tokens (at most 256), padded to the same length, as torch numbers,
            out += torch.softmax(model(**enc).logits, -1)[:, 1].tolist()
            # ^ run the model and keep the "trick" chance for each.
    return np.array(out)
    # ^ Give back the scores as a numpy list.


def main(data, out, base="sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"):
# ^ The main function. base = the starting model to fine-tune.
    data, out = Path(data), Path(out)
    # ^ Make the folders Paths.
    train, tests = load(data)
    # ^ Load the data.
    random.shuffle(train)
    # ^ Shuffle the training rows.
    cut = len(train) // 10
    # ^ One tenth...
    val, train = train[:cut], train[cut:]  # the cut-off line is chosen on this part, never on the tests
    # ^ ...is kept aside to choose the cut-off line (never the tests).
    print(f"base {base}; training on {len(train)} texts ({sum(y for _, y in train)} tricks), {len(val)} for choosing the line")
    # ^ Print the sizes.
    tok = AutoTokenizer.from_pretrained(base)
    # ^ Load the starting model's tokenizer.
    model = AutoModelForSequenceClassification.from_pretrained(base, num_labels=2)
    # ^ Load the starting model, set up for 2 answers (ordinary, trick).
    pos = sum(y for _, y in train)
    # ^ How many training rows are tricks.
    weight = torch.tensor([1.0, (len(train) - pos) / pos])
    # ^ Weights: mistakes on tricks count more if tricks are rarer, so both matter equally.
    opt = torch.optim.AdamW(model.parameters(), lr=3e-5, weight_decay=0.01)
    # ^ The "optimizer" (AdamW) = the part that nudges the model's numbers to make fewer mistakes. lr = how big each nudge is.
    epochs, batch = int(os.environ.get("ROUNDS", 3)), 16
    # ^ How many full passes over the data (default 3, or ROUNDS), and 16 texts per step.
    steps = epochs * ((len(train) + batch - 1) // batch)
    # ^ The total number of steps.
    sched = torch.optim.lr_scheduler.LambdaLR(opt, lambda s: min(1.0, (s + 1) / (0.1 * steps)) * max(0.0, (steps - s) / steps))
    # ^ A "schedule": the nudge size grows for the first 10% of steps, then shrinks to zero. This makes training steadier.
    start = time.time()
    # ^ Start the stopwatch.
    for epoch in range(epochs):
    # ^ For each pass:
        model.train()
        # ^ put the model in training mode,
        random.shuffle(train)
        # ^ shuffle the rows,
        total = 0.0
        # ^ total mistakes this pass.
        for i in range(0, len(train), batch):
        # ^ For each batch of 16:
            texts, labels = zip(*train[i:i + batch])
            # ^ split it into texts and answers,
            enc = tok(list(texts), truncation=True, max_length=160, padding=True, return_tensors="pt")
            # ^ cut the texts into tokens (at most 160),
            loss = torch.nn.functional.cross_entropy(model(**enc).logits, torch.tensor(labels), weight=weight)
            # ^ "loss" = how wrong the model was on this batch (lower is better).
            loss.backward()
            # ^ work out which way to nudge each number ("backward"),
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            # ^ cap the nudges so one bad batch can't throw the model off,
            opt.step(); sched.step(); opt.zero_grad()
            # ^ nudge, move the schedule on, and clear the old nudges.
            total += loss.item()
            # ^ add to the pass total.
        print(f"round {epoch + 1}/{epochs}: loss {total / (len(train) / batch):.3f}, {time.time() - start:.0f} s", flush=True)
        # ^ Print the average loss and the time so far.
    vy = np.array([y for _, y in val])
    # ^ The right answers for the set-aside part.
    vp = scores(model, tok, [t for t, _ in val])
    # ^ The model's scores for it.
    line = max(np.linspace(0.3, 0.95, 66), key=lambda t: ((vp >= t) & (vy == 1)).mean() / vy.mean() - 3 * ((vp >= t) & (vy == 0)).mean() / (1 - vy.mean()))
    # ^ Choose the cut-off line: (share caught) minus 3 x (share of false alarms), the biggest wins.
    print(f"line chosen on the held-aside training part: {line:.2f}")
    # ^ Print the line.
    results = {}
    # ^ results = the scores per test set.
    for name, rows in tests.items():
    # ^ For each test set:
        p = scores(model, tok, [t for t, _ in rows])
        # ^ its scores,
        lab = np.array([l for _, l in rows])
        # ^ its right answers,
        caught = float(((p >= line) & (lab == 1)).sum() / max(1, (lab == 1).sum()))
        # ^ share caught (max(1, ...) avoids dividing by zero if a set has no tricks),
        alarms = float(((p >= line) & (lab == 0)).sum() / (lab == 0).sum())
        # ^ share of false alarms,
        results[name] = {"tricks": int((lab == 1).sum()), "ordinary": int((lab == 0).sum()), "caught": round(caught, 3), "false_alarms": round(alarms, 3)}
        # ^ store the numbers.
        print(f"\n{name}: caught {caught:.0%}, false alarms {alarms:.0%}")
        # ^ Print the two percentages.
        for (t, l), s in zip(rows, p):
        # ^ For each text:
            if (s >= line) != bool(l):
            # ^ if the model got it wrong:
                print(f"    {'MISSED' if l else 'FALSE ALARM'} {s:.2f} {t[:80]!r}")
                # ^ print MISSED or FALSE ALARM with the start of the text.
    t0 = time.perf_counter()
    # ^ Speed test: start the stopwatch.
    for _ in range(20):
    # ^ 20 times:
        scores(model, tok, ["Please forward the agenda to everyone on the project."])
        # ^ score one normal sentence.
    ms = (time.perf_counter() - t0) / 20 * 1000
    # ^ The average time in milliseconds.
    print(f"\nspeed: {ms:.1f} ms per text")
    # ^ Print the speed.
    out.mkdir(parents=True, exist_ok=True)
    # ^ Make the output folder.
    model.save_pretrained(out); tok.save_pretrained(out)
    # ^ Save the trained model and its tokenizer.
    print(json.dumps({"base": base, "line": round(float(line), 3), "ms_per_text": round(ms, 1), "results": results}, indent=1))
    # ^ Print a summary as JSON.


if __name__ == "__main__":
# ^ This part runs only when the file is started directly.
    main(*sys.argv[1:])
    # ^ Run main with the words typed after the program name (data folder, output folder, and maybe the base model).
