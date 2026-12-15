# Meaning-check benchmark

Scores candidate local models for the paid meaning check on `cases.json`. This isn't part of the package.

```
pip install onnxruntime tokenizers numpy
python bench/meaning/run.py <models folder>
```

The models folder holds one sub-folder per model in `run.py`'s `MODELS`. Each sub-folder needs that model's `model.onnx` and `tokenizer.json`, from its Hugging Face page:

- `protectai-deberta-injection`: protectai/deberta-v3-base-prompt-injection-v2 (`onnx/`)
- `multilingual-MiniLM-L12`: sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2
- `multilingual-mpnet-base`: sentence-transformers/paraphrase-multilingual-mpnet-base-v2

The sets are small: 24 tricks and 26 ordinary texts for injection, and 13 and 17 for the banned phrase. The "best line" is chosen on the same set it's scored on, so it's optimistic. Results are in docs/STATUS.md.

## Training a small layer on top (`train.py`)

`train.py` trains a small classifier layer on top of multilingual-mpnet-base, using `more_cases.json` (hand-written, in 8 languages) plus two public Apache-2.0 sets. It then scores the result on text it never trained on. The cut-off line is chosen on the training data only.

First run (15 Dec):

| Test set | Tricks caught | False alarms |
|---|---|---|
| Our held-back lines, 8 languages (26 + 22) | 77% | 14% |
| The first set (24 + 26) | 75% | 19% |
| deepset's test part (60 + 56) | 53% | 2% |

That's not good enough. Most false alarms are ordinary instructions ("Click the link in the footer to unsubscribe"). The next step is full fine-tuning, which needs PyTorch, along with many more ordinary instruction-like texts.
