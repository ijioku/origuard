// LEARNING COPY of core/src/limits.rs. Each "// ^" line explains the code line just above it.

//! Rate limits: `never_do: send_email more than 20 per hour = block`.
//!
//! Rules never change after loading, but counting calls needs memory, so `Engine` holds the rules
//! plus the counters. Python, TypeScript and the gatekeeper each keep one `Engine`.

use crate::{clean_name, is_pattern, wildcard_match, Policy, Rules};
// ^ Borrow these names from lib.rs.
use std::collections::VecDeque;
// ^ VecDeque = a queue you can add to at the back and remove from at the front, like a queue at a bank.
use std::sync::Mutex;
// ^ Mutex = "mutual exclusion": a lock so only one thread at a time can change something (like a bathroom key).
use std::time::{SystemTime, UNIX_EPOCH};
// ^ For reading the clock. UNIX_EPOCH = 1 January 1970, the usual "time zero" for computers.

/// One rate limit: at most `max` uses of `tool` (a name or pattern) in `window` seconds.
#[derive(Clone, Debug, PartialEq)]
// ^ Free abilities: copy, print, compare.
pub struct Limit {
// ^ One rate limit rule.
    pub tool: String,
    // ^ which tool (or pattern like "send_*")
    pub max: u32,
    // ^ how many uses are allowed (u32 = a whole number, never negative)
    pub window: f64,
    // ^ in how many seconds (3600 = one hour)
    pub policy: Policy,
    // ^ what happens once the limit is reached (ask or block)
}
// ^ End of Limit.

impl Eq for Limit {}
// ^ Promise full comparison is safe (the window is never NaN).

impl Limit {
// ^ Functions that belong to Limit:
    fn covers(&self, name: &str) -> bool {
    // ^ Does this limit apply to this tool name?
        self.tool == name || (is_pattern(&self.tool) && wildcard_match(name, &self.tool))
        // ^ Yes if the names are the same, or the limit is a pattern that fits the name.
    }
    // ^ End of covers.
}
// ^ End of Limit's functions.

/// A tool name and its optional limit: (most uses, window in seconds).
type SplitLimit<'a> = (&'a str, Option<(u32, f64)>);
// ^ "type" gives a long type a short nickname. This one is (tool name, maybe (max, window)).

/// Split "send_email more than 20 per hour" into ("send_email", Some((20, 3600.0))).
/// Text without "more than" comes back unchanged with None. A broken limit is an error.
pub(crate) fn split_limit(left: &str) -> Result<SplitLimit<'_>, String> {
// ^ Read the rate-limit part of a never_do line, if there is one.
    let lower = left.to_ascii_lowercase();
    // ^ A lowercase copy, so "More Than" works too.
    let Some(at) = lower.find(" more than ") else {
    // ^ Find " more than ", or else (not there):
        return Ok((left, None));
        // ^ it's not a rate limit: give the text back untouched.
    };
    // ^ End of let-else.
    let rest: Vec<&str> = lower[at + " more than ".len()..]
    // ^ Take everything after " more than "...
        .split_whitespace()
        // ^ ...cut it into words...
        .collect();
        // ^ ...as a list.
    let help = "write a rate limit like: never_do: send_email more than 20 per hour = block";
    // ^ A help message used in the errors below.
    let [count, "per", unit] = rest.as_slice() else {
    // ^ The words must be EXACTLY three: a count, the word "per", and a unit. Or else:
        return Err(format!("can't read the rate limit ({help})"));
        // ^ explain how to write it.
    };
    // ^ End of let-else.
    let Ok(max) = count.parse::<u32>() else {
    // ^ The count must be a whole number, or else:
        return Err(format!("'{count}' isn't a whole number ({help})"));
        // ^ explain.
    };
    // ^ End of let-else.
    let window = match *unit {
    // ^ Turn the unit into seconds:
        "second" => 1.0,
        // ^ 1 second
        "minute" => 60.0,
        // ^ 60 seconds
        "hour" => 3600.0,
        // ^ 3,600 seconds
        "day" => 86400.0,
        // ^ 86,400 seconds
        other => {
        // ^ anything else:
            return Err(format!(
            // ^ an error:
                "unknown time '{other}' (use second, minute, hour or day)"
            ))
            // ^ End of the error.
        }
        // ^ End of that branch.
    };
    // ^ End of the match.
    Ok((&left[..at], Some((max, window))))
    // ^ Success: the tool part (before " more than ") and the limit.
}
// ^ End of split_limit.

/// Parsed rules plus the call counters that rate limits need. Safe to share between threads.
#[derive(Debug)]
// ^ Free ability: print.
pub struct Engine {
// ^ The rule notebook PLUS a tally sheet of recent tool uses.
    pub rules: Rules,
    // ^ the rules (never change)
    /// for each limit (same order as rules.limits), the times of recent uses
    used: Mutex<Vec<VecDeque<f64>>>,
    // ^ the tally sheet: for each limit, a queue of times. Locked by a Mutex so two threads can't scribble at once.
}
// ^ End of Engine.

fn now() -> f64 {
// ^ The time right now, in seconds since 1970.
    SystemTime::now()
    // ^ Read the clock...
        .duration_since(UNIX_EPOCH)
        // ^ ...how long since 1970...
        .map_or(0.0, |d| d.as_secs_f64())
        // ^ ...in seconds with decimals (or 0 if the clock is set before 1970).
}
// ^ End of now.

impl Engine {
// ^ Functions that belong to Engine:
    pub fn new(rules: Rules) -> Engine {
    // ^ Make a new Engine from some rules.
        let used = Mutex::new(vec![VecDeque::new(); rules.limits.len()]);
        // ^ One empty queue per rate limit, inside a lock.
        Engine { rules, used }
        // ^ The new Engine.
    }
    // ^ End of new.

    /// The policy for a call (None = skip "where" rules), including rate limits, at the current time.
    pub fn decide<K: AsRef<str>, V: AsRef<str>>(
    // ^ May this tool run now? (also counts rate limits)
        &self,
        tool: &str,
        // ^ the tool name
        args: Option<&[(K, V)]>,
        // ^ maybe the arguments
    ) -> Policy {
    // ^ answers with a Policy
        self.decide_at(tool, args, now())
        // ^ Same as decide_at, using the real clock.
    }
    // ^ End of decide.

    /// `decide` at a given time in seconds, for tests.
    pub fn decide_at<K: AsRef<str>, V: AsRef<str>>(
    // ^ The real work, with the time passed in (so tests can pretend it's any time).
        &self,
        tool: &str,
        args: Option<&[(K, V)]>,
        at: f64,
        // ^ the time to pretend it is
    ) -> Policy {
        let mut policy = match args {
        // ^ First the normal rules:
            Some(args) => self.rules.policy_for_call(tool, args),
            // ^ with arguments
            None => self.rules.policy_for(tool),
            // ^ without
        };
        // ^ End of the match.
        let name = clean_name(tool);
        // ^ Tidy the name.
        // a broken counter (another thread crashed while holding it) counts as over the limit: fail closed
        let Ok(used) = self.used.lock() else {
        // ^ Take the lock (the bathroom key), or else (the lock is broken):
            return Policy::Block;
            // ^ block, to be safe.
        };
        // ^ End of let-else.
        for (limit, times) in self.rules.limits.iter().zip(used.iter()) {
        // ^ For each limit, together with its queue of times (zip pairs them up like a zip's teeth):
            if limit.covers(&name) {
            // ^ if the limit applies to this tool:
                let recent = times.iter().filter(|&&t| t > at - limit.window).count();
                // ^ count the uses inside the time window
                if recent >= limit.max as usize && limit.policy > policy {
                // ^ if the limit is reached and its policy is stricter...
                    policy = limit.policy;
                    // ^ ...use it.
                }
                // ^ End of the if.
            }
            // ^ End of the if.
        }
        // ^ End of the loop. (The lock is given back automatically here.)
        policy
        // ^ The answer.
    }
    // ^ End of decide_at.

    /// Count one use of a tool (call it after the tool really ran).
    pub fn record(&self, tool: &str) {
    // ^ Make a tally mark: this tool was used now.
        self.record_at(tool, now());
        // ^ Same as record_at with the real clock.
    }
    // ^ End of record.

    /// Decide and, if `count` says so for the answer, count one use, all in one step: two calls arriving
    /// at the same moment can't both slip under a rate limit. Servers (gatekeeper, MCP guard) use this.
    pub fn take<K: AsRef<str>, V: AsRef<str>>(
    // ^ Decide AND make a tally mark in one go, holding the lock the whole time.
        &self,
        tool: &str,
        args: Option<&[(K, V)]>,
        count: impl Fn(Policy) -> bool,
        // ^ a small function you pass in that says "for this answer, should we count a use?"
    ) -> Policy {
        self.take_at(tool, args, now(), count)
        // ^ Same as take_at with the real clock.
    }
    // ^ End of take.

    /// `take` at a given time in seconds, for tests.
    pub fn take_at<K: AsRef<str>, V: AsRef<str>>(
    // ^ The real work for take.
        &self,
        tool: &str,
        args: Option<&[(K, V)]>,
        at: f64,
        count: impl Fn(Policy) -> bool,
    ) -> Policy {
        let mut policy = match args {
        // ^ The normal rules first (as in decide_at):
            Some(args) => self.rules.policy_for_call(tool, args),
            None => self.rules.policy_for(tool),
        };
        // ^ End of the match.
        let name = clean_name(tool);
        // ^ Tidy the name.
        let Ok(mut used) = self.used.lock() else {
        // ^ Take the lock, or else:
            return Policy::Block;
            // ^ block.
        };
        // ^ End of let-else.
        for (limit, times) in self.rules.limits.iter().zip(used.iter()) {
        // ^ Check each limit (same as in decide_at):
            if limit.covers(&name) {
                let recent = times.iter().filter(|&&t| t > at - limit.window).count();
                if recent >= limit.max as usize && limit.policy > policy {
                    policy = limit.policy;
                }
            }
        }
        // ^ End of the loop.
        if count(policy) {
        // ^ If this answer should be counted...
            self.push_use(&name, &mut used, at);
            // ^ ...make the tally mark, while still holding the lock (so no one sneaks in between).
        }
        // ^ End of the if.
        policy
        // ^ The answer.
    }
    // ^ End of take_at.

    /// `record` at a given time in seconds, for tests.
    pub fn record_at(&self, tool: &str, at: f64) {
    // ^ Make a tally mark at a given time.
        let name = clean_name(tool);
        // ^ Tidy the name.
        let Ok(mut used) = self.used.lock() else {
        // ^ Take the lock, or else:
            return;
            // ^ give up quietly (decide will block anyway because the lock is broken).
        };
        // ^ End of let-else.
        self.push_use(&name, &mut used, at);
        // ^ Make the mark.
    }
    // ^ End of record_at.

    fn push_use(&self, name: &str, used: &mut [VecDeque<f64>], at: f64) {
    // ^ Add the time to every queue whose limit covers this tool.
        for (limit, times) in self.rules.limits.iter().zip(used.iter_mut()) {
        // ^ For each limit and its queue (iter_mut = we may change the queues):
            if limit.covers(name) {
            // ^ if it applies:
                times.push_back(at);
                // ^ add the time at the back of the queue
                // forget uses that are too old to matter, and keep no more than the limit needs
                while times.front().is_some_and(|&t| t <= at - limit.window)
                // ^ while the oldest time is outside the window...
                    || times.len() > limit.max as usize + 1
                    // ^ ...or the queue is longer than needed...
                {
                    times.pop_front();
                    // ^ ...drop the oldest (keeps memory small).
                }
                // ^ End of the loop.
            }
            // ^ End of the if.
        }
        // ^ End of the loop.
    }
    // ^ End of push_use.
}
// ^ End of Engine's functions.
