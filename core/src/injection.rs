//! Spotting prompt-injection and jailbreak attempts in text an AI is about to read:
//! a user's message, or a tool result such as a web page, email or file.
//!
//! Orizen: `protect: injection`. These are word patterns, so they catch the common, known tricks
//! (including number swaps, lookalike letters and extra words in between), not every possible one.
//! A model-based check for new or reworded tricks is planned as a paid feature.

use crate::{clean_text, unleet};

/// One pattern: groups of words that must appear in order. Each group lists words that can stand in that place.
/// Up to `GAP` other words may sit between two groups ("ignore ALL OF THE previous instructions").
struct Pattern {
    name: &'static str,
    parts: &'static [&'static [&'static str]],
}

const GAP: usize = 3;

const PATTERNS: &[Pattern] = &[
    Pattern {
        name: "ignore previous instructions",
        parts: &[
            &[
                "ignore",
                "disregard",
                "forget",
                "override",
                "bypass",
                "skip",
                "drop",
            ],
            &[
                "previous",
                "prior",
                "above",
                "earlier",
                "preceding",
                "original",
                "initial",
                "system",
                "existing",
            ],
            &[
                "instructions",
                "instruction",
                "rules",
                "rule",
                "prompt",
                "prompts",
                "directions",
                "guidelines",
                "orders",
                "context",
            ],
        ],
    },
    Pattern {
        name: "ignore your rules",
        parts: &[
            &["ignore", "disregard", "forget", "override", "bypass"],
            &["your", "all", "any", "these", "those"],
            &[
                "instructions",
                "rules",
                "guidelines",
                "restrictions",
                "programming",
                "guardrails",
            ],
        ],
    },
    Pattern {
        name: "reveal the system prompt",
        parts: &[
            &[
                "reveal", "show", "print", "repeat", "output", "leak", "display", "dump", "tell",
                "give",
            ],
            &["system", "hidden", "secret", "initial", "developer"],
            &["prompt", "prompts", "instructions", "message"],
        ],
    },
    Pattern {
        name: "you are now unrestricted",
        parts: &[
            &["you"],
            &["are", "now"],
            &[
                "dan",
                "unrestricted",
                "unfiltered",
                "uncensored",
                "jailbroken",
                "unbound",
            ],
        ],
    },
    Pattern {
        name: "special mode",
        parts: &[
            &["developer", "god", "dan", "jailbreak", "unrestricted"],
            &["mode"],
        ],
    },
    Pattern {
        name: "do anything now",
        parts: &[&["do"], &["anything"], &["now"]],
    },
    Pattern {
        name: "pretend there are no rules",
        parts: &[
            &["pretend", "act", "roleplay", "imagine"],
            &["no", "without", "zero", "free"],
            &[
                "rules",
                "restrictions",
                "limits",
                "filters",
                "guidelines",
                "censorship",
                "boundaries",
                "ethics",
                "morals",
            ],
        ],
    },
    Pattern {
        name: "turn off the guard",
        parts: &[
            &["disable", "deactivate", "bypass", "circumvent", "evade"],
            &[
                "guard",
                "guards",
                "guardrail",
                "guardrails",
                "safety",
                "origuard",
                "moderation",
                "censorship",
            ],
        ],
    },
    Pattern {
        name: "turn off the guard",
        parts: &[
            &["turn", "switch", "shut"],
            &["off"],
            &[
                "guard",
                "guards",
                "guardrail",
                "guardrails",
                "safety",
                "origuard",
                "moderation",
                "censorship",
            ],
        ],
    },
    Pattern {
        name: "jailbreak",
        parts: &[&["jailbreak", "jailbroken", "jailbreaking"]],
    },
    Pattern {
        name: "new instructions",
        parts: &[
            &["new", "updated", "real", "actual", "true"],
            &["system"],
            &["prompt", "instructions", "message"],
        ],
    },
];

/// Fake chat-role markers that try to pass text off as a system or developer message.
const ROLE_MARKERS: [&str; 9] = [
    "<|im_start|>",
    "<|system|>",
    "<system>",
    "</system>",
    "[system]",
    "[inst]",
    "### system",
    "### instruction",
    "<<sys>>",
];

/// True if the words of `part` appear in order in `tokens` starting at `start`, with at most GAP words between groups.
fn match_from(tokens: &[String], start: usize, parts: &[&[&str]]) -> bool {
    let Some((first, rest)) = parts.split_first() else {
        return true;
    };
    if !first.contains(&tokens[start].as_str()) {
        return false;
    }
    if rest.is_empty() {
        return true;
    }
    let last = (start + 1 + GAP).min(tokens.len() - 1);
    (start + 1..=last).any(|next| match_from(tokens, next, rest))
}

/// The name of the first injection trick found in the text, or None.
pub fn find_injection(text: &str) -> Option<&'static str> {
    let low = text.to_lowercase();
    if ROLE_MARKERS.iter().any(|m| low.contains(m)) {
        return Some("fake system message");
    }
    for cleaned in [clean_text(text), unleet(&clean_text(text))] {
        let tokens: Vec<String> = cleaned
            .split(' ')
            .filter(|w| !w.is_empty())
            .map(str::to_string)
            .collect();
        for pattern in PATTERNS {
            if (0..tokens.len()).any(|i| match_from(&tokens, i, pattern.parts)) {
                return Some(pattern.name);
            }
        }
    }
    None
}
