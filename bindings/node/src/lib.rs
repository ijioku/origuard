//! The bridge between JavaScript/TypeScript and the Rust engine.
//! It only passes things back and forth: every decision is made in origuard-core.

use napi::bindgen_prelude::*;
use napi_derive::napi;
use origuard_core as core;
use std::collections::HashMap;

/// Parsed .zen rules, ready to answer questions.
#[napi]
pub struct Engine {
    engine: core::Engine,
}

#[napi]
impl Engine {
    /// Read rule text. Throws an Error listing every mistake (with line numbers) if the rules are broken.
    #[napi(constructor)]
    pub fn new(text: String, source: Option<String>) -> Result<Self> {
        // signed scopes are checked with the owner's built-in public keys (the first call sets it; later ones do nothing)
        core::scope::set_signature_check(origuard_licence::check_scope);
        let source = source.unwrap_or_else(|| "<text>".to_string());
        let rules = core::parse_rules(&text, &source)
            .map_err(|e| Error::new(Status::InvalidArg, e.to_string()))?;
        if rules.meaning.is_some() {
            // no meaning checker for TypeScript yet: refuse rather than skip the check
            return Err(Error::new(Status::InvalidArg, core::MEANING_NEEDS_CHECKER));
        }
        Ok(Engine {
            engine: core::Engine::new(rules),
        })
    }

    /// "allow", "ask" or "block" for a tool. Pass the call's arguments (as text) to check "where" rules too.
    #[napi]
    pub fn policy_for(&self, tool: String, args: Option<HashMap<String, String>>) -> &'static str {
        let pairs: Option<Vec<(String, String)>> = args.map(|a| a.into_iter().collect());
        self.engine.decide(&tool, pairs.as_deref()).as_str()
    }

    /// Count one use of a tool, for rate limits and order rules (call it just before the tool runs).
    #[napi]
    pub fn record(&self, tool: String) {
        self.engine.record(&tool)
    }

    /// Order rules forget what was read so far (rate limits keep counting).
    #[napi]
    pub fn new_chat(&self) {
        self.engine.new_chat(None)
    }

    /// The first banned phrase in the text, or null if the text is fine.
    #[napi]
    pub fn check_text(&self, text: String) -> Option<String> {
        self.engine.rules.check_text(&text).map(str::to_string)
    }

    /// The reminders a user message triggers, each only once.
    #[napi]
    pub fn reminders(&self, text: String) -> Vec<String> {
        self.engine.rules.reminders(&text)
    }

    /// The name of the prompt-injection trick found in the text, or null (needs protect: injection).
    #[napi]
    pub fn check_input(&self, text: String) -> Option<String> {
        self.engine.rules.check_input(&text).map(str::to_string)
    }

    /// The text with every protect: data kind replaced by "[hidden email]" and so on, plus the kinds hidden.
    #[napi]
    pub fn redact(&self, text: String) -> Redacted {
        let (text, hidden) = self.engine.rules.redact(&text);
        Redacted {
            text,
            hidden: hidden.into_iter().map(str::to_string).collect(),
        }
    }

    /// The policy for tools with no rule.
    #[napi(getter)]
    pub fn default_policy(&self) -> &'static str {
        self.engine.rules.default.as_str()
    }

    /// Tool name -> policy, for tools with a plain never_do rule.
    #[napi(getter)]
    pub fn tools(&self) -> HashMap<String, String> {
        self.engine
            .rules
            .tools
            .iter()
            .map(|(t, p)| (t.clone(), p.as_str().to_string()))
            .collect()
    }
}

/// The first blocked word or phrase found in the text, or null.
/// What redact hands back.
#[napi(object)]
pub struct Redacted {
    pub text: String,
    pub hidden: Vec<String>,
}

#[napi]
pub fn find_word(text: String, words: Vec<String>) -> Option<String> {
    core::find_word(&text, &words).map(str::to_string)
}

/// How many lines of each layer a .zen file has.
#[napi(object)]
pub struct Layers {
    pub locks: u32,
    pub settings: u32,
    pub guides: u32,
}

/// Count locks, settings and guides in Orizen text.
#[napi]
pub fn classify(text: String, settings: Option<Vec<String>>) -> Layers {
    let c = core::classify(&text, &settings.unwrap_or_default());
    Layers {
        locks: c.locks as u32,
        settings: c.settings as u32,
        guides: c.guides as u32,
    }
}

/// Make a tool name easy to compare: " Send Email " -> "send_email".
#[napi]
pub fn clean_name(name: String) -> String {
    core::clean_name(&name)
}
