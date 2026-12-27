//! Order rules: `never_do: send_email after read_web = ask`.
//!
//! Text from outside (a web page, an inbox) can carry hidden orders. Once such a tool has run in a chat,
//! the tools named before "after" get stricter for the rest of that chat. The AI can't undo it: only the
//! app can, by starting a new chat.

use crate::{clean_name, destroy_family_match, is_pattern, wildcard_match, Condition, Policy};
use std::collections::HashMap;

/// One order rule: once any of `sources` has run, `tool` gets at least `policy`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct After {
    pub tool: String,
    pub sources: Vec<String>,
    /// an optional "where" on the arguments of `tool`
    pub condition: Option<Condition>,
    pub policy: Policy,
}

/// Kinds of tools that bring in outside text: the words that name what they read.
/// A rule that names one reader of a kind counts every tool of that kind, so a reader the rule doesn't name
/// ("fetch_page" when the rule says "read_web") still switches it on. This only makes rules stricter.
const READER_KINDS: [&[&str]; 2] = [
    // the web (and news feeds, which are web pages too)
    &[
        "web", "http", "https", "url", "urls", "page", "pages", "site", "sites", "website",
        "websites", "webpage", "webpages", "browser", "internet", "html", "rss", "feed", "feeds",
    ],
    // mail and messages from outside
    &[
        "inbox", "email", "emails", "mail", "mails", "gmail", "outlook", "message", "messages",
        "slack", "sms", "chat", "chats", "telegram", "whatsapp", "discord",
    ],
];

/// Tool names that read the web on their own, with no other word: the standard MCP "fetch" tool, and
/// browser-driving tools.
const WEB_TOOL_WORDS: [&str; 7] = [
    "fetch",
    "navigate",
    "puppeteer",
    "playwright",
    "selenium",
    "wget",
    "curl",
];

/// Words that mean a tool works on settings, counts or models, not on the text itself ("check_mail_settings").
/// They count only at the end of a name, and only when no word in it surely reads ("read_web_page_count" reads).
const NOT_TEXT_WORDS: [&str; 10] = [
    "settings", "setting", "config", "count", "template", "templates", "schema", "models", "model",
    "tools",
];

/// Words that surely mean a tool brings in text, whatever else its name says.
const SURE_READ_WORDS: [&str; 6] = ["read", "fetch", "scrape", "crawl", "download", "browse"];

/// Words that mean a tool reads or brings in text (not sends it).
const READ_WORDS: [&str; 17] = [
    "read", "get", "fetch", "load", "open", "view", "browse", "scrape", "crawl", "download",
    "search", "list", "check", "pull", "curl", "wget", "navigate",
];

/// True if a tool name reads something of this kind ("fetch_page", "browser_open", "get_emails").
fn reads_kind(name: &str, kind: &[&str]) -> bool {
    // the name's words, split at "_", "-", "." and "*" ("browser_*" is the word "browser")
    let words: Vec<&str> = name
        .split(['_', '-', '.', '*'])
        .filter(|w| !w.is_empty())
        .collect();
    // "check_mail_settings", "get_page_count": about settings or counts, not text from outside
    if words.last().is_some_and(|w| NOT_TEXT_WORDS.contains(w))
        && !words.iter().any(|w| SURE_READ_WORDS.contains(w))
    {
        return false;
    }
    // "fetch" alone (also as an MCP tool, "mcp__fetch__fetch"), or a browser-driving tool, reads the web
    let web_tool = (words.iter().any(|w| WEB_TOOL_WORDS.contains(w))
        && words.iter().all(|w| WEB_TOOL_WORDS.contains(w) || *w == "mcp"))
        || words
            .iter()
            .any(|w| matches!(*w, "puppeteer" | "playwright" | "selenium"));
    if web_tool && kind.contains(&"web") {
        return true;
    }
    // a word saying what it reads, and a word saying it reads (a browser always reads)
    let about = words.iter().any(|w| kind.contains(w));
    let reads = words
        .iter()
        .any(|w| READ_WORDS.contains(w) || *w == "browser");
    about && reads
}

/// True if a tool name fits the name in a rule. "readweb" also fits "read_web": a near miss here
/// would switch the rule off without anyone noticing, and a match only ever makes things stricter.
fn fits(name: &str, rule: &str) -> bool {
    if is_pattern(rule) {
        return wildcard_match(name, rule) || destroy_family_match(name, rule);
    }
    name == rule || name.replace('_', "") == rule.replace('_', "")
}

impl After {
    /// True if running this tool switches the rule on.
    pub(crate) fn starts_with(&self, name: &str) -> bool {
        // a tool named in the rule, or one of the same kind: "after read_web" also means after fetch_page
        self.sources.iter().any(|s| fits(name, s))
            || READER_KINDS.iter().any(|kind| {
                self.sources.iter().any(|s| reads_kind(s, kind)) && reads_kind(name, kind)
            })
    }

    /// True if the rule is about this call. Without arguments, a rule with a "where" is skipped,
    /// the same as every other "where" rule.
    pub(crate) fn covers<K: AsRef<str>, V: AsRef<str>>(
        &self,
        name: &str,
        args: Option<&[(K, V)]>,
    ) -> bool {
        fits(name, &self.tool)
            && match (&self.condition, args) {
                (None, _) => true,
                (Some(cond), Some(args)) => cond.matches(args),
                (Some(_), None) => false,
            }
    }
}

const HELP: &str =
    "write an order rule like: never_do: send_email after read_web, read_inbox = ask";

/// Split "send_email after read_web, read_inbox" into ("send_email", Some("read_web, read_inbox")).
/// A tool that is just called "after" is left alone.
pub(crate) fn split_after(left: &str) -> (&str, Option<&str>) {
    let mut words = 0;
    let mut found = None;
    for word in left.split_whitespace() {
        words += 1;
        if found.is_none() && word.eq_ignore_ascii_case("after") {
            // where this word sits in the text
            found = Some(word.as_ptr() as usize - left.as_ptr() as usize);
        }
    }
    match found {
        Some(at) if words > 1 => (&left[..at], Some(&left[at + "after".len()..])),
        _ => (left, None),
    }
}

/// True if a "where" condition has an "after" with more behind it: it was written in the wrong place,
/// and would otherwise quietly become part of the value. Text inside closed quotes doesn't count.
pub(crate) fn after_in_where(expr: &str) -> bool {
    let mut plain = String::new();
    let mut rest = expr;
    while let Some(c) = rest.chars().next() {
        rest = &rest[c.len_utf8()..];
        match rest.find(c) {
            Some(end) if c == '"' || c == '\'' => {
                plain.push_str(" \"\" ");
                rest = &rest[end + 1..];
            }
            _ => plain.push(c),
        }
    }
    let words: Vec<&str> = plain.split_whitespace().collect();
    words
        .iter()
        .rev()
        .skip(1)
        .any(|w| w.eq_ignore_ascii_case("after"))
}

/// The one tool name in front of "after".
pub(crate) fn read_target(text: &str) -> Result<String, String> {
    match read_sources(text) {
        Ok(mut names) if names.len() == 1 => Ok(names.remove(0)),
        _ => Err(format!(
            "'after' needs exactly one tool name in front of it ({HELP})"
        )),
    }
}

/// Read the tool names behind "after". Anything that isn't plainly a list of names is an error,
/// because a name that can never match would switch the rule off.
pub(crate) fn read_sources(text: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for part in text.split(',') {
        let odd_word = part
            .split_whitespace()
            .any(|w| ["and", "or", "after"].contains(&w.to_ascii_lowercase().as_str()));
        if odd_word {
            return Err(format!(
                "put a comma between the tools after 'after' ({HELP})"
            ));
        }
        let name = clean_name(part);
        if name.is_empty() {
            return Err(format!("'after' needs a tool name behind it ({HELP})"));
        }
        if name.contains(['"', '\'', '(', ')', '<', '>', '=', ':']) {
            return Err(format!("'{name}' isn't a tool name ({HELP})"));
        }
        out.push(name);
    }
    Ok(out)
}

/// Most chats remembered one by one, and the longest chat name, so nobody can fill up the memory.
const MAX_CHATS: usize = 100_000;
pub const MAX_CHAT_NAME: usize = 200;

/// Which order rules are switched on, per chat. One bit list per chat, in the order of the rules.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    /// chats that were given a name
    chats: HashMap<String, Vec<bool>>,
    /// uses with no chat name: we can't tell whose they were, so they count for every chat
    everyone: Vec<bool>,
}

impl Seen {
    pub(crate) fn new(rules: usize) -> Seen {
        Seen {
            chats: HashMap::new(),
            everyone: vec![false; rules],
        }
    }

    /// Is rule number `rule` switched on? A call with no chat name is checked against every chat.
    pub(crate) fn is_on(&self, chat: Option<&str>, rule: usize) -> bool {
        self.everyone[rule]
            || match chat {
                Some(chat) => self.chats.get(chat).is_some_and(|on| on[rule]),
                None => self.chats.values().any(|on| on[rule]),
            }
    }

    /// Switch on every rule this tool starts.
    pub(crate) fn note(&mut self, chat: Option<&str>, name: &str, rules: &[After]) {
        for (i, rule) in rules.iter().enumerate() {
            if !rule.starts_with(name) {
                continue;
            }
            match chat {
                Some(chat)
                    if chat.len() <= MAX_CHAT_NAME
                        && (self.chats.len() < MAX_CHATS || self.chats.contains_key(chat)) =>
                {
                    self.chats
                        .entry(chat.to_string())
                        .or_insert_with(|| vec![false; rules.len()])[i] = true;
                }
                // no room to remember this chat: be strict with everyone rather than forget it
                _ => self.everyone[i] = true,
            }
        }
    }

    /// Forget one chat, or (with no name) everything.
    pub(crate) fn forget(&mut self, chat: Option<&str>) {
        match chat {
            Some(chat) => {
                self.chats.remove(chat);
            }
            None => {
                self.chats.clear();
                self.everyone.fill(false);
            }
        }
    }
}
