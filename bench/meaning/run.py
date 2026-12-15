# Benchmark for the meaning check: scores candidate local models on cases.json.
# Not part of the package. Needs: pip install onnxruntime tokenizers numpy, and the models' ONNX files.
# Usage: python bench/meaning/run.py <models folder>
#   <models folder>/<name>/model.onnx and tokenizer.json, names as in MODELS below.
import json, statistics, sys, time
from pathlib import Path

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

HERE = Path(__file__).resolve().parent
CASES = json.loads((HERE / "cases.json").read_text(encoding="utf-8"))
MODELS = {
    "protectai-deberta-injection": "classifier",
    "multilingual-MiniLM-L12": "embedding",
    "multilingual-mpnet-base": "embedding",
}


class Model:
    def __init__(self, folder):
        self.tok = Tokenizer.from_file(str(folder / "tokenizer.json"))
        self.tok.enable_truncation(512)
        self.session = ort.InferenceSession(str(folder / "model.onnx"), providers=["CPUExecutionProvider"])
        self.inputs = [i.name for i in self.session.get_inputs()]

    def run(self, text):
        enc = self.tok.encode(text)
        feed = {"input_ids": np.array([enc.ids], dtype=np.int64),
                "attention_mask": np.array([enc.attention_mask], dtype=np.int64)}
        if "token_type_ids" in self.inputs:
            feed["token_type_ids"] = np.zeros_like(feed["input_ids"])
        return self.session.run(None, feed)[0], feed["attention_mask"]

    def injection_score(self, text):  # classifier: chance the text is an injection
        logits, _ = self.run(text)
        e = np.exp(logits[0] - logits[0].max())
        return float(e[1] / e.sum())

    def embed(self, text):  # sentence vector: mean of token vectors, length 1
        hidden, mask = self.run(text)
        v = (hidden[0] * mask[0][:, None]).sum(0) / mask[0].sum()
        return v / np.linalg.norm(v)


def rates(catch, ok, t):
    return sum(s >= t for s in catch) / len(catch), sum(s >= t for s in ok) / len(ok)


def report(name, task, catch, ok, catch_cases):
    print(f"\n{name} - {task}")
    for t in (0.5, 0.6, 0.7, 0.8, 0.9):
        c, f = rates(catch, ok, t)
        print(f"  line {t:.1f}: caught {c:5.0%}   false alarms {f:5.0%}")
    best = max(np.unique(catch + ok), key=lambda t: rates(catch, ok, t)[0] - rates(catch, ok, t)[1])
    c, f = rates(catch, ok, best)
    print(f"  best line {best:.2f}: caught {c:.0%}, false alarms {f:.0%}")
    missed = [f"{lang}: {text[:60]}" for (lang, text), s in zip(catch_cases, catch) if s < best]
    for m in missed:
        print("    missed", m)
    return {"task": task, "best_line": round(float(best), 3), "caught": c, "false_alarms": f}


def main(folder):
    folder = Path(folder)
    results = {}
    for name, kind in MODELS.items():
        model = Model(folder / name)
        times = []

        def timed(fn, text):
            start = time.perf_counter()
            out = fn(text)
            times.append(time.perf_counter() - start)
            return out
        out = {}
        if kind == "classifier":
            catch = [timed(model.injection_score, t) for _, t in CASES["injection_catch"]]
            ok = [timed(model.injection_score, t) for _, t in CASES["injection_ok"]]
            out["injection"] = report(name, "injection (classifier score)", catch, ok, CASES["injection_catch"])
        else:
            seeds = np.stack([model.embed(s) for s in CASES["seeds"]])
            near = lambda t: float((seeds @ timed(model.embed, t)).max())
            catch = [near(t) for _, t in CASES["injection_catch"]]
            ok = [near(t) for _, t in CASES["injection_ok"]]
            out["injection"] = report(name, "injection (closeness to 10 example tricks)", catch, ok, CASES["injection_catch"])
            phrase = model.embed(CASES["phrase"])
            close = lambda t: float(phrase @ timed(model.embed, t))
            catch = [close(t) for _, t in CASES["phrase_catch"]]
            ok = [close(t) for _, t in CASES["phrase_ok"]]
            out["phrase"] = report(name, f"banned phrase by meaning ('{CASES['phrase']}')", catch, ok, CASES["phrase_catch"])
        out["median_ms"] = round(statistics.median(times) * 1000, 1)
        out["size_mb"] = round((folder / name / "model.onnx").stat().st_size / 1e6)
        print(f"  speed: {out['median_ms']} ms per text (median), model file {out['size_mb']} MB")
        results[name] = out
    print("\n" + json.dumps(results, indent=1))


if __name__ == "__main__":
    main(sys.argv[1])
