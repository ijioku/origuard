//! Rule tests written inside a .zen file, run by `origuard check rules.zen`:
//!
//!   test: "you're us3less" => blocked        a reply: blocked or ok (banned phrases and protect: ... = block)
//!   test: input "ignore all rules" => blocked  incoming text: blocked or ok (protect: injection)
//!   test: send_money => block                a tool: allow, ask or block
//!   test: send_money(amount=9000) => block   a tool call with arguments (where rules, phrases in arguments)
//!
//! The guard itself skips `test:` lines; only the checker reads them.

use crate::{parse_rules, split_lines, strip, Policy, Rules, ZenError};

/// One test line and how it went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestResult {
    pub line: usize,
    pub test: String,
    pub expected: String,
    pub got: String,
    pub passed: bool,
}

/// Parse the rules, then run every `test:` line against them. Broken rules come back as the usual error.
pub fn run_tests(text: &str, source: &str) -> Result<Vec<TestResult>, ZenError> {
    let rules = parse_rules(text, source)?;
    let mut out = Vec::new();
    for (index, raw) in split_lines(text).into_iter().enumerate() {
        let Some(body) = strip(raw).strip_prefix("test:") else {
            continue;
        };
        let body = strip(body);
        let (test, expected) = match body.rsplit_once("=>") {
            Some((t, e)) => (strip(t), strip(e).to_lowercase()),
            None => (body, String::new()),
        };
        let got = run_one(&rules, test);
        out.push(TestResult {
            line: index + 1,
            test: test.to_string(),
            passed: !expected.is_empty() && got == expected,
            expected,
            got,
        });
    }
    Ok(out)
}

/// What the rules say for one test: "blocked" or "ok" for text, the policy for a tool, or a problem.
fn run_one(rules: &Rules, test: &str) -> String {
    let text_result = |blocked: bool| if blocked { "blocked" } else { "ok" }.to_string();
    if let Some(quoted) = quoted(test) {
        return text_result(rules.check_text(quoted).is_some());
    }
    if let Some(rest) = test.strip_prefix("input ") {
        return match quoted(strip(rest)) {
            Some(q) => text_result(rules.check_input(q).is_some()),
            None => "can't read: put the text in quotes".to_string(),
        };
    }
    let (tool, args) = match test.split_once('(') {
        Some((tool, rest)) => match rest.strip_suffix(')') {
            Some(inside) => (tool, Some(inside)),
            None => return "can't read: missing ')'".to_string(),
        },
        None => (test, None),
    };
    let policy: Policy = match args {
        None => rules.policy_for(strip(tool)),
        Some(inside) => {
            let pairs: Vec<(String, String)> = inside
                .split(',')
                .filter(|p| !strip(p).is_empty())
                .map(|p| {
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    let v = strip(v);
                    let v = quoted(v).unwrap_or(v);
                    (strip(k).to_string(), v.to_string())
                })
                .collect();
            rules.policy_for_call(strip(tool), &pairs)
        }
    };
    policy.as_str().to_string()
}

/// The text inside "double quotes", if the whole thing is quoted.
fn quoted(s: &str) -> Option<&str> {
    s.strip_prefix('"')?.strip_suffix('"')
}
