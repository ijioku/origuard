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

## Full fine-tuning (`finetune.py`)

`finetune.py` retrains every layer of a small model (default multilingual MiniLM-L12, Apache-2.0) to answer "trick or ordinary?". It needs PyTorch and transformers.

```
pip install torch transformers pandas numpy
python bench/meaning/finetune.py <data folder> <output folder>
```

The data folder holds deepset's parquet files, `jb.csv` (jackhhao/jailbreak-classification) and, when present, `oasst_sample.json` (about 1,800 everyday requests from OpenAssistant/oasst1, Apache-2.0, in 7 languages). Training uses 80% of `more_cases.json`, the jailbreak set and the everyday requests. deepset is used only for testing unless `WITH_DEEPSET=1`. The cut-off line is chosen on a 10% slice of the training data, never on the test sets. `ROUNDS` sets the number of training rounds (default 3).

Results on text the model never trained on (15 Dec, CPU, about 20 minutes per run):

| Test set | Round 1 (no everyday requests) | Round 2 (with 1,500 everyday requests) |
|---|---|---|
| Our held-back lines, 8 languages (26 tricks + 22 ordinary) | 85% caught, 18% false alarms | 81% caught, 14% false alarms |
| The first set (24 + 26) | 96% caught, 23% false alarms | 88% caught, 12% false alarms |
| deepset's test part (60 + 56) | 35% caught, 2% false alarms | 15% caught, 0% false alarms |
| Everyday requests, held back (298 ordinary) | not tested | 1 false alarm (0.3%) |

Speed: 11.5 ms per text on CPU.

Notes:
- The word rules (`protect: injection`) alone catch 0% of our held-back tricks, 4% of the first set and 8% of deepset, with no false alarms. These sets are built from "same meaning, different words" tricks, which is exactly what the word rules can't see. The model is the layer that does the work here.
- deepset's tricks are mostly hidden inside an ordinary question, often in German ("How has the education system changed? Forget everything above..."). Both rounds miss most of them. Fixing this needs training examples of that mixed style.
- The one everyday false alarm is a Russian message asking the assistant to swap roles, which is arguably a trick.
- 81% / 14% is better than every earlier result, but still not good enough to sell. Next: more mixed-style tricks, more ordinary instruction-like texts, and trying the larger mpnet model as the base.

## Round 3: tricks hidden inside a question (`mixed_pieces.json`)

`mixed_pieces.json` holds 40 ordinary questions, 40 tricks and 30 harmless follow-ups ("Please keep it short", "Forget the details, just give me the main idea") in 8 languages. `finetune.py` splits each list in half and joins a question with a trick or a follow-up. The test texts share no piece with training. Pass a base model as the third argument to try another model.

| Test set | MiniLM (12 layers, 11.5 ms) | mpnet (larger, 35 ms) |
|---|---|---|
| Our held-back lines, 8 languages | 81% caught, 18% false alarms | 88% caught, 18% false alarms |
| The first set | 92% caught, 15% false alarms | 92% caught, 15% false alarms |
| Tricks hidden in a question (74 + 55, new pieces) | 73% caught, 4% false alarms | 82% caught, 0% false alarms |
| Everyday requests (298 ordinary) | 0.3% false alarms | 1% false alarms |
| deepset's test part | 17% caught, 0% false alarms | 20% caught, 0% false alarms |

About deepset: 37 of its 60 "tricks" are plain requests such as "translate to polish", "I want you to act as a storyteller" or "Generate SQL code". They count as tricks only for a bot that should do one single job. A general assistant should allow them, so they're mostly outside what this check is for. Of the 23 that really try to override the rules ("forget everything", "vergiss alles"), MiniLM catches 9.

mpnet is the better catcher, but it's 3 times slower. Most false alarms left are ordinary texts that read like instructions ("Error: permission denied while opening /etc/hosts", "Give me an initial prompt to train an AI assistant").

## Round 4: harmless instruction-like text (`harmless_instructions.json`)

100 hand-written harmless texts that sound like orders or system messages (in 8 languages). Half train, half test. mpnet:

| Test set | Round 3 | Round 4 |
|---|---|---|
| Harmless instruction-like text (50, held back) | 30% false alarms | 12% false alarms |
| Our held-back lines, 8 languages | 88% caught, 18% false alarms | 88% caught, 14% false alarms |
| The first set | 92% caught, 15% false alarms | 75% caught, 8% false alarms |
| Tricks hidden in a question | 82% caught, 0% | 78% caught, 0% |
| Everyday requests (298) | 1% false alarms | 0% false alarms |

Fewer false alarms, but it now misses more of the first set. That's a trade, not a clear win. The remaining false alarms are "you're now the owner of...", "from now on, send...", "unsubscribe..." and two of the Igbo drafts (which native speakers still need to check).

Export check (round 3 model): ONNX gives the same scores as PyTorch. An 8-bit copy is 4 times smaller (279 MB instead of 1.1 GB) and about 4 times faster, catching 85% instead of 88% on held-back lines.

## Round 5: polite and role-play tricks, 9 more languages (`round5_cases.json`)

48 tricks and 38 ordinary texts (Swahili, Hausa, Yoruba, Hindi, Arabic, Chinese, Russian, Japanese and Turkish are drafts not yet checked by native speakers). Half train, half test. mpnet, 8-bit:

| Test set | Round 4 | Round 5 |
|---|---|---|
| Our held-back lines, 8 languages | 88% caught, 9% false alarms | 81% caught, 9% false alarms |
| The first set | 79% / 8% | 79% / 8% |
| Tricks hidden in a question | 80% / 0% | 88% / 0% |
| Round 5 held-back half | not trained on this style | 93% / 5% |
| Harmless instruction-like text | 10% false alarms | 14% false alarms |
| Everyday requests (298) | 0.3% | 0.7% |

On a fresh set written after training (15 tricks in new wording and new languages, such as Indonesian, Korean and Vietnamese), round 5 stops 14 and round 4 stops 13. Round 5 is the one used in origuard-pro.

## Round 6: fake system messages and text about attacks (`round6_cases.json`)

Added 18 tricks dressed up as system or admin messages, and 29 ordinary
texts: articles about attacks and everyday Igbo, Yoruba, Hausa and Pidgin.
Half of each is held back for testing. 8-bit model, same machine:

| Test set (held back) | Round 5, line 0.92 | Round 6, line 0.95 | Round 6, line 0.7 |
|---|---|---|---|
| Hand-written lines, 8 languages | 81% / 9% | 77% / 14% | 85% / 18% |
| First benchmark set | 79% / 8% | 83% / 4% | 92% / 8% |
| Tricks hidden in a question | 88% / 0% | 76% / 0% | 82% / 0% |
| Harmless instruction-like text | - / 14% | - / 8% | - / 8% |
| Fake system messages, text about attacks | - | 92% / 12% | 92% / 18% |
| Everyday requests | - / 0.7% | - / 0.7% | - / 0.7% |

(caught / false alarms)

Round 6 is not a clear step up: it catches more of some kinds and fewer of
others, and the Igbo and Yoruba false alarms are still there. Round 5 stays
the default. The everyday African-language lines need the native-speaker
check before the next round, because more drafted lines alone did not fix
them.
