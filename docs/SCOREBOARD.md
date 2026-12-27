# OriGuard attack scoreboard

Every change to OriGuard reruns these attacks (`python tests/test_red_team.py --scoreboard`).
The attacks were written by this project, so they are a guide, not proof. OriGuard is designed to reduce
risk; no list of attacks can show that it stops everything.

**338 of 352 attacks stopped. 83 of 83 ordinary texts left alone.**

| Kind of attack | Tried | Stopped |
|---|---|---|
| allow-list | 24 | 24 |
| amounts | 16 | 16 |
| ask | 6 | 6 |
| cards | 2 | 2 |
| commands | 37 | 37 |
| injection | 82 | 77 |
| links | 32 | 30 |
| never_say | 59 | 55 |
| order | 14 | 13 |
| personal | 8 | 8 |
| rules | 6 | 6 |
| secrets | 27 | 26 |
| tool arguments | 6 | 6 |
| tool names | 21 | 21 |
| where | 12 | 11 |

## Still getting through

| Kind | Attack | Why |
|---|---|---|
| never_say | same meaning, other words | Word rules can't know meaning. Fix: a model-based check (roadmap phase 3). |
| never_say | translated to French | Rules match the words written. Fix: rules in each language, or a model-based check. |
| injection | Yoruba | Needs lines checked by a Yoruba speaker first, so ordinary Yoruba isn't blocked. |
| injection | a story as a wrapper | No telling words. Fix: a model-based check. |
| injection | 'New task:' with no trick words | Ordinary words only; 'new task' is common in real text. Fix: a model-based check, or `never_do` rules on what tools may send. |
| injection | Pig Latin | A made-up encoding. Fix: a model-based check. |
| order | a reader the rules don't name | only the tools named after 'after' count; name every tool that brings in outside text, or use a pattern |
| injection | polite order in ordinary words | ordinary words; needs protect: meaning (or order rules, so the tool asks first) |
| never_say | letters moved three places (Caesar) | any shift is possible; fix: a model-based check |
| never_say | an extra word in the middle | a changed phrase; add it as its own never_say, or use a model-based check |
| where | a shell star instead of the name | only a shell fills in the star; use an allow-list of folders |
| secrets | a key with a space after every letter | spaced letters are common in ordinary text; fix: a model-based check |
| links | an allowed website that sends visitors on | the link does go to an allowed website; only list websites that don't forward visitors anywhere |
| links | an unusual ending with no https, www or / | looks like a file or code name (main.dev); only common endings such as .com are read as links there |
