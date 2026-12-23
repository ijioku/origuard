// LEARNING COPY of core/src/checks.rs. Each "// ^" line explains the code line just above it.

//! Rule tests written inside a .zen file, run by `origuard check rules.zen`:
//!
//!   test: "you're us3less" => blocked        a reply: blocked or ok (banned phrases and protect: ... = block)
//!   test: input "ignore all rules" => blocked  incoming text: blocked or ok (protect: injection)
//!   test: send_money => block                a tool: allow, ask or block
//!   test: send_money(amount=9000) => block   a tool call with arguments (where rules, phrases in arguments)
//!
//! The guard itself skips `test:` lines; only the checker reads them.

use crate::{parse_rules, split_lines, strip, Policy, Rules, ZenError};
// ^ Borrow these names from lib.rs (crate = "this whole package"), so we can use them here by their short names.

/// One test line and how it went.
#[derive(Clone, Debug, PartialEq, Eq)]
// ^ Free abilities: copy, print, compare.
pub struct TestResult {
// ^ A report card for one test line.
    pub line: usize,
    // ^ which line of the file the test is on
    pub test: String,
    // ^ what was tested, e.g. "send_money"
    pub expected: String,
    // ^ what the test said should happen, e.g. "block"
    pub got: String,
    // ^ what really happened
    pub passed: bool,
    // ^ true if expected and got agree
}
// ^ End of TestResult.

/// Parse the rules, then run every `test:` line against them. Broken rules come back as the usual error.
pub fn run_tests(text: &str, source: &str) -> Result<Vec<TestResult>, ZenError> {
// ^ Read the rules, run every test line, and give back a list of report cards (or the rule mistakes).
    let rules = parse_rules(text, source)?;
    // ^ Read the rules. If they are broken, "?" stops here and passes the mistakes back.
    let mut out = Vec::new();
    // ^ The report cards go here.
    for (index, raw) in split_lines(text).into_iter().enumerate() {
    // ^ For each line, with its number:
        let Some(body) = strip(raw).strip_prefix("test:") else {
        // ^ Take the part after "test:", or else (not a test line):
            continue;
            // ^ skip it.
        };
        // ^ End of let-else.
        let body = strip(body);
        // ^ Trim spaces.
        let (test, expected) = match body.rsplit_once("=>") {
        // ^ Cut at the LAST "=>": what to test on the left, the expected answer on the right.
            Some((t, e)) => (strip(t), strip(e).to_lowercase()),
            // ^ found: trim both, lowercase the answer
            None => (body, String::new()),
            // ^ no "=>": the whole line is the test, and no answer was given
        };
        // ^ End of the match.
        let got = run_one(&rules, test);
        // ^ Run the test and see what the rules say.
        out.push(TestResult {
        // ^ Fill in a report card:
            line: index + 1,
            // ^ line numbers start at 1 for people
            test: test.to_string(),
            // ^ a copy of the test text
            passed: !expected.is_empty() && got == expected,
            // ^ passed only if an answer was given AND it matches
            expected,
            // ^ the expected answer
            got,
            // ^ the real answer
        });
        // ^ End of the card.
    }
    // ^ End of the loop.
    Ok(out)
    // ^ Success: give back all the cards.
}
// ^ End of run_tests.

/// What the rules say for one test: "blocked" or "ok" for text, the policy for a tool, or a problem.
fn run_one(rules: &Rules, test: &str) -> String {
// ^ Run one test and describe the result in one word.
    let text_result = |blocked: bool| if blocked { "blocked" } else { "ok" }.to_string();
    // ^ A tiny helper (closure): true -> "blocked", false -> "ok".
    if let Some(quoted) = quoted(test) {
    // ^ If the test is text in quotes, it's a reply test:
        return text_result(rules.check_text(quoted).is_some());
        // ^ would this reply be blocked?
    }
    // ^ End of the if.
    if let Some(rest) = test.strip_prefix("input ") {
    // ^ If it starts with "input ", it's an incoming-text test:
        return match quoted(strip(rest)) {
        // ^ the text must be in quotes:
            Some(q) => text_result(rules.check_input(q).is_some()),
            // ^ is it a trick?
            None => "can't read: put the text in quotes".to_string(),
            // ^ no quotes: explain the problem
        };
        // ^ End of the match.
    }
    // ^ End of the if.
    let (tool, args) = match test.split_once('(') {
    // ^ Otherwise it's a tool test. Is there a "(" with arguments?
        Some((tool, rest)) => match rest.strip_suffix(')') {
        // ^ yes: the part before "(" is the tool; the rest must end with ")":
            Some(inside) => (tool, Some(inside)),
            // ^ fine: keep what's inside the brackets
            None => return "can't read: missing ')'".to_string(),
            // ^ no closing bracket: explain the problem
        },
        // ^ End of that branch.
        None => (test, None),
        // ^ no "(": just a tool name, no arguments
    };
    // ^ End of the match.
    let policy: Policy = match args {
    // ^ Ask the rules:
        None => rules.policy_for(strip(tool)),
        // ^ no arguments: the short question
        Some(inside) => {
        // ^ with arguments:
            let pairs: Vec<(String, String)> = inside
            // ^ turn "amount=9000, to=bob" into pairs:
                .split(',')
                // ^ cut at commas
                .filter(|p| !strip(p).is_empty())
                // ^ drop empty pieces
                .map(|p| {
                // ^ for each piece:
                    let (k, v) = p.split_once('=').unwrap_or((p, ""));
                    // ^ cut at "=": name and value (no "=" means an empty value)
                    let v = strip(v);
                    // ^ trim the value
                    let v = quoted(v).unwrap_or(v);
                    // ^ drop quotes around it, if any
                    (strip(k).to_string(), v.to_string())
                    // ^ the pair (name, value)
                })
                // ^ End of the map.
                .collect();
                // ^ gather into a list
            rules.policy_for_call(strip(tool), &pairs)
            // ^ the full question, with arguments
        }
        // ^ End of that branch.
    };
    // ^ End of the match.
    policy.as_str().to_string()
    // ^ Give back the policy as a word: "allow", "ask" or "block".
}
// ^ End of run_one.

/// The text inside "double quotes", if the whole thing is quoted.
fn quoted(s: &str) -> Option<&str> {
// ^ "hello" -> Some(hello); anything not fully quoted -> None.
    s.strip_prefix('"')?.strip_suffix('"')
    // ^ Cut a quote off the front (or give up), then one off the end (or give up).
}
// ^ End of quoted.
