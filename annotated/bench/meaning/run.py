# LEARNING COPY of bench/meaning/run.py. Each "# ^" line explains the code line just above it.

# Benchmark for the meaning check: scores candidate local models on cases.json.
# ^ A note: this file tests ("benchmarks") small AI models that could check MEANING, not just exact words.
# Not part of the package. Needs: pip install onnxruntime tokenizers numpy, and the models' ONNX files.
# ^ A note: it is a lab tool, not part of what users install.
# Usage: python bench/meaning/run.py <models folder>
# ^ A note: how to run it.
#   <models folder>/<name>/model.onnx and tokenizer.json, names as in MODELS below.
# ^ A note: where each model's files must be.
import json, statistics, sys, time
# ^ Bring in: json (read data), statistics (median), sys (command-line words), time (stopwatch).
from pathlib import Path
# ^ Path = easy file paths.

import numpy as np
# ^ numpy (np) = fast maths on lists of numbers.
import onnxruntime as ort
# ^ onnxruntime = runs AI models saved in the ONNX format, on the computer's main chip (no graphics card needed).
from tokenizers import Tokenizer
# ^ Tokenizer = cuts text into "tokens" (word pieces), the way a model reads.

HERE = Path(__file__).resolve().parent
# ^ HERE = this file's folder.
CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
# ^ CASES = the test sentences in cases.json (tricks and ordinary text).
MODELS = {
# ^ MODELS = the models to try, and what kind each is:
    "protectai-deberta-injection": "classifier",
    # ^ a "classifier" gives a direct yes/no score for "is this a trick?"
    "multilingual-MiniLM-L12": "embedding",
    # ^ an "embedding" model turns text into a list of numbers that stands for its meaning (like GPS points for ideas).
    "multilingual-mpnet-base": "embedding",
    # ^ (another embedding model, a bit bigger and more accurate)
}
# ^ End of the list.


class Model:
# ^ A "class" = a blueprint. Model = how to load and use one AI model.
    def __init__(self, folder):
    # ^ __init__ runs when a Model is made. folder = where its files are.
        self.tok = Tokenizer.from_file(str(folder / "tokenizer.json"))
        # ^ Load the tokenizer (the text cutter).
        self.tok.enable_truncation(512)
        # ^ Cut long texts at 512 tokens (the most the model can read).
        self.session = ort.InferenceSession(str(folder / "model.onnx"), providers=["CPUExecutionProvider"])
        # ^ Load the model itself, to run on the main chip (CPU).
        self.inputs = [i.name for i in self.session.get_inputs()]
        # ^ Remember the names of the inputs the model expects.

    def run(self, text):
    # ^ run = feed one text to the model.
        enc = self.tok.encode(text)
        # ^ Cut the text into tokens.
        feed = {"input_ids": np.array([enc.ids], dtype=np.int64),
        # ^ "feed" = the model's inputs: the token numbers...
                "attention_mask": np.array([enc.attention_mask], dtype=np.int64)}
                # ^ ...and the "attention mask" (1 for each real token, so the model knows which ones count).
        if "token_type_ids" in self.inputs:
        # ^ Some models also want "token_type_ids"...
            feed["token_type_ids"] = np.zeros_like(feed["input_ids"])
            # ^ ...so give them a list of zeros, the same size.
        return self.session.run(None, feed)[0], feed["attention_mask"]
        # ^ Run the model. Give back its first output and the mask.

    def injection_score(self, text):  # classifier: chance the text is an injection
    # ^ A score from 0 to 1: how likely this text is a trick (for classifier models).
        logits, _ = self.run(text)
        # ^ Run the model. "logits" = raw scores for "not a trick" and "a trick".
        e = np.exp(logits[0] - logits[0].max())
        # ^ Softmax step 1: turn raw scores into positive numbers (subtracting the biggest keeps the maths safe).
        return float(e[1] / e.sum())
        # ^ Softmax step 2: the "trick" share of the total = the chance it is a trick.

    def embed(self, text):  # sentence vector: mean of token vectors, length 1
    # ^ Turn a text into one meaning vector (list of numbers) of length 1.
        hidden, mask = self.run(text)
        # ^ Run the model. "hidden" = one vector per token.
        v = (hidden[0] * mask[0][:, None]).sum(0) / mask[0].sum()
        # ^ Average the token vectors, counting only real tokens (the mask).
        return v / np.linalg.norm(v)
        # ^ Scale it to length 1, so comparing two texts is a simple multiply.


def rates(catch, ok, t):
# ^ A function: at a cut-off line t, what share of tricks was caught, and what share of ordinary text was wrongly flagged?
    return sum(s >= t for s in catch) / len(catch), sum(s >= t for s in ok) / len(ok)
    # ^ Count the scores at or above t in each group, divided by the group's size.


def report(name, task, catch, ok, catch_cases):
# ^ A function: print a report for one model and one task.
    print(f"\n{name} - {task}")
    # ^ Print the model name and task.
    for t in (0.5, 0.6, 0.7, 0.8, 0.9):
    # ^ Try 5 cut-off lines, from 0.5 to 0.9:
        c, f = rates(catch, ok, t)
        # ^ work out caught and false alarms,
        print(f"  line {t:.1f}: caught {c:5.0%}   false alarms {f:5.0%}")
        # ^ and print them as percentages.
    best = max(np.unique(catch + ok), key=lambda t: rates(catch, ok, t)[0] - rates(catch, ok, t)[1])
    # ^ Find the best line: the one where (caught - false alarms) is biggest.
    c, f = rates(catch, ok, best)
    # ^ Work out its rates.
    print(f"  best line {best:.2f}: caught {c:.0%}, false alarms {f:.0%}")
    # ^ Print them.
    missed = [f"{lang}: {text[:60]}" for (lang, text), s in zip(catch_cases, catch) if s < best]
    # ^ List the tricks this model missed at the best line (language and first 60 letters).
    for m in missed:
    # ^ For each one:
        print("    missed", m)
        # ^ print it.
    return {"task": task, "best_line": round(float(best), 3), "caught": c, "false_alarms": f}
    # ^ Give back a short summary.


def main(folder):
# ^ The main function. folder = where the models are.
    folder = Path(folder)
    # ^ Make it a Path.
    results = {}
    # ^ results = everything we learn, by model.
    for name, kind in MODELS.items():
    # ^ For each model to try:
        model = Model(folder / name)
        # ^ load it,
        times = []
        # ^ and start a list of timings.

        def timed(fn, text):
        # ^ A small helper: run fn on a text and time it.
            start = time.perf_counter()
            # ^ start the stopwatch,
            out = fn(text)
            # ^ run it,
            times.append(time.perf_counter() - start)
            # ^ store how long it took,
            return out
            # ^ give back the answer.
        out = {}
        # ^ out = this model's results.
        if kind == "classifier":
        # ^ If it's a classifier:
            catch = [timed(model.injection_score, t) for _, t in CASES["injection_catch"]]
            # ^ score every trick,
            ok = [timed(model.injection_score, t) for _, t in CASES["injection_ok"]]
            # ^ score every ordinary text,
            out["injection"] = report(name, "injection (classifier score)", catch, ok, CASES["injection_catch"])
            # ^ and report.
        else:
        # ^ Otherwise (an embedding model):
            seeds = np.stack([model.embed(s) for s in CASES["seeds"]])
            # ^ turn the 10 example tricks ("seeds") into meaning vectors.
            near = lambda t: float((seeds @ timed(model.embed, t)).max())
            # ^ near = how close a text is to the closest example trick (1 = same meaning).
            catch = [near(t) for _, t in CASES["injection_catch"]]
            # ^ closeness of each trick,
            ok = [near(t) for _, t in CASES["injection_ok"]]
            # ^ closeness of each ordinary text,
            out["injection"] = report(name, "injection (closeness to 10 example tricks)", catch, ok, CASES["injection_catch"])
            # ^ report.
            phrase = model.embed(CASES["phrase"])
            # ^ Second task: a banned phrase by meaning. Turn the phrase into a vector.
            close = lambda t: float(phrase @ timed(model.embed, t))
            # ^ close = how close a text is to the banned phrase.
            catch = [close(t) for _, t in CASES["phrase_catch"]]
            # ^ for texts that mean the phrase,
            ok = [close(t) for _, t in CASES["phrase_ok"]]
            # ^ for texts that don't,
            out["phrase"] = report(name, f"banned phrase by meaning ('{CASES['phrase']}')", catch, ok, CASES["phrase_catch"])
            # ^ report.
        out["median_ms"] = round(statistics.median(times) * 1000, 1)
        # ^ The middle (median) time per text, in milliseconds.
        out["size_mb"] = round((folder / name / "model.onnx").stat().st_size / 1e6)
        # ^ The model file's size in megabytes.
        print(f"  speed: {out['median_ms']} ms per text (median), model file {out['size_mb']} MB")
        # ^ Print the speed and size.
        results[name] = out
        # ^ Store this model's results.
    print("\n" + json.dumps(results, indent=1))
    # ^ Print all results as JSON.


if __name__ == "__main__":
# ^ This part runs only when the file is started directly.
    main(sys.argv[1])
    # ^ Run main with the models folder typed after the program name.
