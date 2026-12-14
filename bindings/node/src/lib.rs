//! The bridge between JavaScript/TypeScript and the Rust engine.
//! It only passes things back and forth: every decision is made in origuard-core.

use napi::bindgen_prelude::*;
use napi_derive::napi;
use origuard_core as core;
use std::collections::HashMap;

/// Parsed .zen rules, ready to answer questions.
#[napi]
pub struct Engine {
    rules: core::Rules,
}

#[napi]
impl Engine {
    /// Read rule text. Throws an Error listing every mistake (with line numbers) if the rules are broken.
    #[napi(constructor)]
    pub fn new(text: String, source: Option<String>) -> Result<Self> {
        let source = source.unwrap_or_else(|| "<text>".to_string());
        core::parse_rules(&text, &source)
            .map(|rules| Engine { rules })
            .map_err(|e| Error::new(Status::InvalidArg, e.to_string()))
    }

    /// "allow", "ask" or "block" for a tool. Pass the call's arguments (as text) to check "where" rules too.
    #[napi]
    pub fn policy_for(&self, tool: String, args: Option<HashMap<String, String>>) -> &'static str {
        match args {
            None => self.rules.policy_for(&tool).as_str(),
            Some(args) => {
                let pairs: Vec<(String, String)> = args.into_iter().collect();
                self.rules.policy_for_call(&tool, &pairs).as_str()
            }
        }
    }

    /// The first banned phrase in the text, or null if the text is fine.
    #[napi]
    pub fn check_text(&self, text: String) -> Option<String> {
        self.rules.check_text(&text).map(str::to_string)
    }

    /// The reminders a user message triggers, each only once.
    #[napi]
    pub fn reminders(&self, text: String) -> Vec<String> {
        self.rules.reminders(&text)
    }

    /// The name of the prompt-injection trick found in the text, or null (needs protect: injection).
    #[napi]
    pub fn check_input(&self, text: String) -> Option<String> {
        self.rules.check_input(&text).map(str::to_string)
    }

    /// The text with every protect: data kind replaced by "[hidden email]" and so on, plus the kinds hidden.
    #[napi]
    pub fn redact(&self, text: String) -> Redacted {
        let (text, hidden) = self.rules.redact(&text);
        Redacted {
            text,
            hidden: hidden.into_iter().map(str::to_string).collect(),
        }
    }

    /// The policy for tools with no rule.
    #[napi(getter)]
    pub fn default_policy(&self) -> &'static str {
        self.rules.default.as_str()
    }

    /// Tool name -> policy, for tools with a plain never_do rule.
    #[napi(getter)]
    pub fn tools(&self) -> HashMap<String, String> {
        self.rules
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
