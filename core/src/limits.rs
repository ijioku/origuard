//! Rate limits: `never_do: send_email more than 20 per hour = block`.
//!
//! Rules never change after loading, but counting calls and order rules (order.rs) need memory, so
//! `Engine` holds the rules plus that memory. Python, TypeScript and the gatekeeper each keep one `Engine`.

use crate::order::Seen;
use crate::{clean_name, is_pattern, wildcard_match, Policy, Rules};
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

/// One rate limit: at most `max` uses of `tool` (a name or pattern) in `window` seconds.
#[derive(Clone, Debug, PartialEq)]
pub struct Limit {
    pub tool: String,
    pub max: u32,
    pub window: f64,
    pub policy: Policy,
}

impl Eq for Limit {}

impl Limit {
    fn covers(&self, name: &str) -> bool {
        self.tool == name || (is_pattern(&self.tool) && wildcard_match(name, &self.tool))
    }
}

/// A tool name and its optional limit: (most uses, window in seconds).
type SplitLimit<'a> = (&'a str, Option<(u32, f64)>);

/// Split "send_email more than 20 per hour" into ("send_email", Some((20, 3600.0))).
/// Text without "more than" comes back unchanged with None. A broken limit is an error.
pub(crate) fn split_limit(left: &str) -> Result<SplitLimit<'_>, String> {
    let lower = left.to_ascii_lowercase();
    let Some(at) = lower.find(" more than ") else {
        return Ok((left, None));
    };
    let rest: Vec<&str> = lower[at + " more than ".len()..]
        .split_whitespace()
        .collect();
    let help = "write a rate limit like: never_do: send_email more than 20 per hour = block";
    let [count, "per", unit] = rest.as_slice() else {
        return Err(format!("can't read the rate limit ({help})"));
    };
    let Ok(max) = count.parse::<u32>() else {
        return Err(format!("'{count}' isn't a whole number ({help})"));
    };
    let window = match *unit {
        "second" => 1.0,
        "minute" => 60.0,
        "hour" => 3600.0,
        "day" => 86400.0,
        other => {
            return Err(format!(
                "unknown time '{other}' (use second, minute, hour or day)"
            ))
        }
    };
    Ok((&left[..at], Some((max, window))))
}

/// Parsed rules plus what they need to remember: call counters for rate limits, and which order rules
/// ("send_email after read_web") are switched on. Safe to share between threads.
#[derive(Debug)]
pub struct Engine {
    pub rules: Rules,
    memory: Mutex<Memory>,
}

#[derive(Debug)]
struct Memory {
    /// for each limit (same order as rules.limits), the times of recent uses
    used: Vec<VecDeque<f64>>,
    /// which order rules are switched on, per chat
    seen: Seen,
}

fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

impl Engine {
    pub fn new(rules: Rules) -> Engine {
        let memory = Mutex::new(Memory {
            used: vec![VecDeque::new(); rules.limits.len()],
            seen: Seen::new(rules.after.len()),
        });
        Engine { rules, memory }
    }

    /// The policy for a call (None = skip "where" rules), including rate limits and order rules, right now.
    pub fn decide<K: AsRef<str>, V: AsRef<str>>(
        &self,
        tool: &str,
        args: Option<&[(K, V)]>,
    ) -> Policy {
        self.decide_at(tool, args, now())
    }

    /// `decide` at a given time in seconds, for tests.
    pub fn decide_at<K: AsRef<str>, V: AsRef<str>>(
        &self,
        tool: &str,
        args: Option<&[(K, V)]>,
        at: f64,
    ) -> Policy {
        self.step(None, tool, args, at, |_| false)
    }

    /// Count one use of a tool (call it just before the tool really runs).
    pub fn record(&self, tool: &str) {
        self.record_at(tool, now());
    }

    /// Decide and, if `count` says so for the answer, count one use, all in one step: two calls arriving
    /// at the same moment can't both slip under a rate limit. Servers (gatekeeper, MCP guard) use this.
    pub fn take<K: AsRef<str>, V: AsRef<str>>(
        &self,
        tool: &str,
        args: Option<&[(K, V)]>,
        count: impl Fn(Policy) -> bool,
    ) -> Policy {
        self.take_at(tool, args, now(), count)
    }

    /// `take` for one named chat, so what one chat read doesn't make the others stricter.
    /// With no name, order rules look at every chat (rate limits are always shared by all chats).
    pub fn take_in<K: AsRef<str>, V: AsRef<str>>(
        &self,
        chat: Option<&str>,
        tool: &str,
        args: Option<&[(K, V)]>,
        count: impl Fn(Policy) -> bool,
    ) -> Policy {
        self.step(chat, tool, args, now(), count)
    }

    /// `take` at a given time in seconds, for tests.
    pub fn take_at<K: AsRef<str>, V: AsRef<str>>(
        &self,
        tool: &str,
        args: Option<&[(K, V)]>,
        at: f64,
        count: impl Fn(Policy) -> bool,
    ) -> Policy {
        self.step(None, tool, args, at, count)
    }

    /// Every decision goes through here: the plain rules, then rate limits, then order rules.
    fn step<K: AsRef<str>, V: AsRef<str>>(
        &self,
        chat: Option<&str>,
        tool: &str,
        args: Option<&[(K, V)]>,
        at: f64,
        count: impl Fn(Policy) -> bool,
    ) -> Policy {
        let mut policy = match args {
            Some(args) => self.rules.policy_for_call(tool, args),
            None => self.rules.policy_for(tool),
        };
        let name = clean_name(tool);
        // a broken memory (another thread crashed while holding it) counts as over the limit: fail closed
        let Ok(mut memory) = self.memory.lock() else {
            return Policy::Block;
        };
        for (limit, times) in self.rules.limits.iter().zip(memory.used.iter()) {
            if limit.covers(&name) {
                let recent = times.iter().filter(|&&t| t > at - limit.window).count();
                if recent >= limit.max as usize && limit.policy > policy {
                    policy = limit.policy;
                }
            }
        }
        for (i, rule) in self.rules.after.iter().enumerate() {
            if rule.policy > policy && rule.covers(&name, args) && memory.seen.is_on(chat, i) {
                policy = rule.policy;
            }
        }
        if count(policy) {
            self.push_use(chat, &name, &mut memory, at);
        }
        policy
    }

    /// `record` at a given time in seconds, for tests.
    pub fn record_at(&self, tool: &str, at: f64) {
        let name = clean_name(tool);
        let Ok(mut memory) = self.memory.lock() else {
            return;
        };
        self.push_use(None, &name, &mut memory, at);
    }

    /// Start a fresh chat: order rules forget what this chat (or, with no name, every chat) has read.
    /// Rate limits keep counting, so a new chat is no way around them.
    pub fn new_chat(&self, chat: Option<&str>) {
        if let Ok(mut memory) = self.memory.lock() {
            memory.seen.forget(chat);
        }
    }

    fn push_use(&self, chat: Option<&str>, name: &str, memory: &mut Memory, at: f64) {
        for (limit, times) in self.rules.limits.iter().zip(memory.used.iter_mut()) {
            if limit.covers(name) {
                times.push_back(at);
                // forget uses that are too old to matter, and keep no more than the limit needs
                while times.front().is_some_and(|&t| t <= at - limit.window)
                    || times.len() > limit.max as usize + 1
                {
                    times.pop_front();
                }
            }
        }
        memory.seen.note(chat, name, &self.rules.after);
    }
}
