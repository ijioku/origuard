// LEARNING COPY of bindings/node/src/lib.rs. Each "// ^" line explains the code line just above it.

//! The bridge between JavaScript/TypeScript and the Rust engine.
//! It only passes things back and forth: every decision is made in origuard-core.

use napi::bindgen_prelude::*;
// ^ napi-rs is the toolkit that lets Rust talk to Node.js (JavaScript). This brings in its common names.
use napi_derive::napi;
// ^ The #[napi] label, which marks things JavaScript may use.
use origuard_core as core;
// ^ Use the engine package under the short name "core".
use std::collections::HashMap;
// ^ HashMap = a dictionary (JavaScript objects arrive as one).

/// Parsed .zen rules, ready to answer questions.
#[napi]
// ^ #[napi] = "JavaScript can use this" (here: as a class).
pub struct Engine {
// ^ The JavaScript class Engine...
    engine: core::Engine,
    // ^ ...holding the Rust Engine (rules + counters) inside.
}
// ^ End of this block.

#[napi]
// ^ JavaScript can call these functions:
impl Engine {
// ^ The functions of Engine:
    /// Read rule text. Throws an Error listing every mistake (with line numbers) if the rules are broken.
    #[napi(constructor)]
    // ^ This runs when JavaScript writes new Engine(...) (a "constructor" = the builder).
    pub fn new(text: String, source: Option<String>) -> Result<Self> {
    // ^ Make an Engine from rule text; source (a name for error messages) is optional.
        let source = source.unwrap_or_else(|| "<text>".to_string());
        // ^ No source given? Use "<text>".
        let rules = core::parse_rules(&text, &source)
        // ^ Read the rules...
            .map_err(|e| Error::new(Status::InvalidArg, e.to_string()))?;
            // ^ ...and if they're broken, turn the mistakes into a JavaScript Error. ? stops here on error.
        if rules.meaning.is_some() {
        // ^ Does the rule file ask for the meaning check?
            // no meaning checker for TypeScript yet: refuse rather than skip the check
            return Err(Error::new(Status::InvalidArg, core::MEANING_NEEDS_CHECKER));
            // ^ Refuse to start with a clear message (fail closed: never skip a check silently).
        }
        // ^ End of this block.
        Ok(Engine {
        // ^ Success: a new Engine...
            engine: core::Engine::new(rules),
            // ^ ...holding a Rust Engine made from the rules.
        })
        // ^ End of this block.
    }
    // ^ End of this block.

    /// "allow", "ask" or "block" for a tool. Pass the call's arguments (as text) to check "where" rules too.
    #[napi]
    // ^ JavaScript may call this.
    pub fn policy_for(&self, tool: String, args: Option<HashMap<String, String>>) -> &'static str {
    // ^ May this tool run? args is an optional object like { amount: "9000" }.
        let pairs: Option<Vec<(String, String)>> = args.map(|a| a.into_iter().collect());
        // ^ Turn the object (if any) into a list of (name, value) pairs.
        self.engine.decide(&tool, pairs.as_deref()).as_str()
        // ^ Ask the Rust engine (with rate limits) and give back "allow", "ask" or "block".
    }
    // ^ End of this block.

    /// Count one use of a tool for rate limits (call it after the tool ran).
    #[napi]
    // ^ JavaScript may call this.
    pub fn record(&self, tool: String) {
    // ^ Make a tally mark for rate limits.
        self.engine.record(&tool)
        // ^ Let Rust count it.
    }
    // ^ End of this block.

    /// The first banned phrase in the text, or null if the text is fine.
    #[napi]
    // ^ JavaScript may call this.
    pub fn check_text(&self, text: String) -> Option<String> {
    // ^ Check a reply: the banned thing, or null (None becomes JavaScript's null).
        self.engine.rules.check_text(&text).map(str::to_string)
        // ^ Ask Rust, and copy the answer into JavaScript-owned text.
    }
    // ^ End of this block.

    /// The reminders a user message triggers, each only once.
    #[napi]
    // ^ JavaScript may call this.
    pub fn reminders(&self, text: String) -> Vec<String> {
    // ^ Which reminders does this message trigger?
        self.engine.rules.reminders(&text)
        // ^ Ask Rust.
    }
    // ^ End of this block.

    /// The name of the prompt-injection trick found in the text, or null (needs protect: injection).
    #[napi]
    // ^ JavaScript may call this.
    pub fn check_input(&self, text: String) -> Option<String> {
    // ^ Is this incoming text a trick? The trick's name, or null.
        self.engine.rules.check_input(&text).map(str::to_string)
        // ^ Ask Rust.
    }
    // ^ End of this block.

    /// The text with every protect: data kind replaced by "[hidden email]" and so on, plus the kinds hidden.
    #[napi]
    // ^ JavaScript may call this.
    pub fn redact(&self, text: String) -> Redacted {
    // ^ Hide private data; gives back a Redacted object.
        let (text, hidden) = self.engine.rules.redact(&text);
        // ^ Ask Rust: (new text, kinds hidden).
        Redacted {
        // ^ Build the object:
            text,
            // ^ the new text
            hidden: hidden.into_iter().map(str::to_string).collect(),
            // ^ the kinds hidden, copied into JavaScript-owned text
        }
        // ^ End of this block.
    }
    // ^ End of this block.

    /// The policy for tools with no rule.
    #[napi(getter)]
    // ^ getter = JavaScript reads it like a property: engine.defaultPolicy (no brackets).
    pub fn default_policy(&self) -> &'static str {
    // ^ The policy for unknown tools.
        self.engine.rules.default.as_str()
        // ^ Ask the rules.
    }
    // ^ End of this block.

    /// Tool name -> policy, for tools with a plain never_do rule.
    #[napi(getter)]
    // ^ Also a property: engine.tools.
    pub fn tools(&self) -> HashMap<String, String> {
    // ^ Tool -> policy, as a JavaScript object.
        self.engine
        // ^ From the engine's...
            .rules
            // ^ (rules')
            .tools
            // ^ (tool list)
            .iter()
            // ^ (walked)
            .map(|(t, p)| (t.clone(), p.as_str().to_string()))
            // ^ (each pair copied as (tool, policy word))
            .collect()
            // ^ (gathered into a dictionary)
    }
    // ^ End of this block.
}
// ^ End of this block.

/// The first blocked word or phrase found in the text, or null.
/// What redact hands back.
#[napi(object)]
// ^ #[napi(object)] = this becomes a plain JavaScript object { text, hidden }.
pub struct Redacted {
// ^ What redact hands back:
    pub text: String,
    // ^ the new text
    pub hidden: Vec<String>,
    // ^ the list of kinds hidden
}
// ^ End of this block.

#[napi]
// ^ JavaScript may call this (a plain function, not on Engine).
pub fn find_word(text: String, words: Vec<String>) -> Option<String> {
// ^ Find a blocked word.
    core::find_word(&text, &words).map(str::to_string)
    // ^ Ask Rust; null if none.
}
// ^ End of this block.

/// How many lines of each layer a .zen file has.
#[napi(object)]
// ^ A plain JavaScript object { locks, settings, guides }.
pub struct Layers {
// ^ The three counts:
    pub locks: u32,
    // ^ locks (u32 = a whole number JavaScript can hold safely)
    pub settings: u32,
    // ^ settings
    pub guides: u32,
    // ^ guides
}
// ^ End of this block.

/// Count locks, settings and guides in Orizen text.
#[napi]
// ^ JavaScript may call this.
pub fn classify(text: String, settings: Option<Vec<String>>) -> Layers {
// ^ Count the layers; settings list is optional.
    let c = core::classify(&text, &settings.unwrap_or_default());
    // ^ Ask Rust (no settings list given = an empty one).
    Layers {
    // ^ Build the object:
        locks: c.locks as u32,
        // ^ (locks, converted to u32)
        settings: c.settings as u32,
        // ^ (settings)
        guides: c.guides as u32,
        // ^ (guides)
    }
    // ^ End of this block.
}
// ^ End of this block.

/// Make a tool name easy to compare: " Send Email " -> "send_email".
#[napi]
// ^ JavaScript may call this.
pub fn clean_name(name: String) -> String {
// ^ Tidy a tool name.
    core::clean_name(&name)
    // ^ Ask Rust.
}
// ^ End of this block.
