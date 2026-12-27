//! The bridge between Python and the Rust engine.
//! It only passes things back and forth: every decision is made in origuard-core.
//! Python imports this as `origuard._native`.

use origuard_core as core;
use pyo3::prelude::*;
use pyo3::types::PyDict;

/// What parse_rules hands back to Python: (tools, conditions, default, never_say, when, hide).
type ParsedRules<'py> = (
    Bound<'py, PyDict>,
    Bound<'py, PyDict>,
    &'static str,
    Vec<String>,
    Vec<(Vec<String>, String)>,
    Vec<(&'static str, &'static str)>,
    Vec<(String, u32, f64, &'static str)>,
    bool,
    Vec<String>,
    &'static str,
    Vec<AfterRow<'py>>,
    Option<(Vec<String>, &'static str)>,
);

/// One order rule for Python: (tool, [tools that switch it on], None or (arg, op, value), policy).
type AfterRow<'py> = (
    String,
    Vec<String>,
    Option<(String, &'static str, Bound<'py, PyAny>)>,
    &'static str,
);

/// The rule value as Python sees it: a float for >, >=, <, <=, text otherwise.
fn expected_to_py<'py>(py: Python<'py>, expected: &core::Expected) -> PyResult<Bound<'py, PyAny>> {
    Ok(match expected {
        core::Expected::Number(n) => n.into_pyobject(py)?.into_any(),
        core::Expected::Text(t) => t.into_pyobject(py)?.into_any(),
        core::Expected::List(list) => list.clone().into_pyobject(py)?.into_any(),
    })
}

/// Parse rule text. Returns (tools, conditions, default, never_say, when) or raises ValueError listing every mistake.
/// tools is a dict of tool -> policy; conditions a dict of tool -> [(arg, op, value, policy)];
/// when is a list of (phrases, reminder).
#[pyfunction]
fn parse_rules<'py>(py: Python<'py>, text: &str, source: &str) -> PyResult<ParsedRules<'py>> {
    let rules = core::parse_rules(text, source)
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
    let tools = PyDict::new(py);
    for (name, policy) in &rules.tools {
        tools.set_item(name, policy.as_str())?;
    }
    let conditions = PyDict::new(py);
    for (name, list) in &rules.conditions {
        let mut items = Vec::new();
        for c in list {
            items.push((
                c.arg.clone(),
                c.op.as_str(),
                expected_to_py(py, &c.expected)?,
                c.policy.as_str(),
            ));
        }
        conditions.set_item(name, items)?;
    }
    let when = rules
        .when
        .into_iter()
        .map(|w| (w.phrases, w.remind))
        .collect();
    let hide = rules
        .hide
        .iter()
        .map(|(k, block)| (k.as_str(), if *block { "block" } else { "redact" }))
        .collect();
    let limits = rules
        .limits
        .iter()
        .map(|l| (l.tool.clone(), l.max, l.window, l.policy.as_str()))
        .collect();
    let mut after = Vec::new();
    for a in &rules.after {
        let cond = match &a.condition {
            Some(c) => Some((
                c.arg.clone(),
                c.op.as_str(),
                expected_to_py(py, &c.expected)?,
            )),
            None => None,
        };
        after.push((a.tool.clone(), a.sources.clone(), cond, a.policy.as_str()));
    }
    Ok((
        tools,
        conditions,
        rules.default.as_str(),
        rules.never_say,
        when,
        hide,
        limits,
        rules.check_injection,
        rules
            .formats
            .iter()
            .map(|f| match f {
                core::Format::Json => "json".to_string(),
                core::Format::Headings(h) => format!("headings {}", h.join(", ")),
            })
            .collect(),
        rules.meaning.map_or("", |p| p.as_str()),
        after,
        rules
            .links
            .map(|l| (l.allow, if l.block { "block" } else { "redact" })),
    ))
}

/// Parsed .zen rules kept inside Rust, so each check skips re-reading them. Guard uses one of these.
#[pyclass(frozen)]
struct Engine {
    engine: core::Engine,
}

#[pymethods]
impl Engine {
    /// Read rule text; raises ValueError listing every mistake.
    #[new]
    #[pyo3(signature = (text, source="<rules>"))]
    fn new(text: &str, source: &str) -> PyResult<Self> {
        core::parse_rules(text, source)
            .map(|rules| Engine {
                engine: core::Engine::new(rules),
            })
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
    }

    /// "allow", "ask" or "block" for a tool. `args` is None (skip where rules) or (name, str(value)) pairs.
    #[pyo3(signature = (tool, args=None))]
    fn policy_for(&self, tool: &str, args: Option<Vec<(String, String)>>) -> &'static str {
        self.engine.decide(tool, args.as_deref()).as_str()
    }

    /// The systems a `protect: scope` line lists, as written, or None when there is no scope.
    fn scope_list(&self) -> Option<Vec<String>> {
        // the scope from the parsed rules, if the rules have one
        let scope = self.engine.rules.scope.as_ref()?;
        // a copy of its entries, as the rule wrote them
        Some(scope.listed().to_vec())
    }

    /// True if a call's (name, str(value)) arguments name a system outside the scope (False with no scope).
    fn outside_scope(&self, args: Vec<(String, String)>) -> bool {
        // with no scope nothing is outside; otherwise every argument is read with its name
        match self.engine.rules.scope.as_ref() {
            Some(scope) => scope.outside_call(&args),
            None => false,
        }
    }

    /// The scope's end date as written ("2027-01-31"), or None with no scope or no end date.
    fn scope_ends(&self) -> Option<String> {
        // the scope, then its end date, copied out as text
        self.engine
            .rules
            .scope
            .as_ref()?
            .ends_on()
            .map(str::to_string)
    }

    /// True once the scope's end date has passed (False with no scope or no end date).
    fn scope_ended(&self) -> bool {
        // asked of the scope itself, which reads the clock
        self.engine.rules.scope.as_ref().is_some_and(|s| s.ended())
    }

    /// True if the scope alone is why this call is blocked (the other rules would let it through).
    fn scope_is_reason(&self, tool: &str, args: Vec<(String, String)>) -> bool {
        // asked of the parsed rules; it never changes a decision, only the message the agent sees
        self.engine.rules.scope_is_reason(tool, &args)
    }

    /// Count one use of a tool, for rate limits and order rules (call it just before the tool runs).
    fn record(&self, tool: &str) {
        self.engine.record(tool)
    }

    /// Order rules forget what was read so far (rate limits keep counting).
    fn new_chat(&self) {
        self.engine.new_chat(None)
    }

    /// The first banned phrase in the text, or "".
    fn check_text(&self, text: &str) -> String {
        self.engine.rules.check_text(text).unwrap_or("").to_string()
    }

    /// The reminders a message triggers, each only once.
    fn reminders(&self, text: &str) -> Vec<String> {
        self.engine.rules.reminders(text)
    }

    /// The name of the prompt-injection trick found in the text, or "" (needs protect: injection).
    fn check_input(&self, text: &str) -> &'static str {
        self.engine.rules.check_input(text).unwrap_or("")
    }

    /// The text with every protect: data kind replaced by "[hidden email]" and so on, plus the kinds hidden.
    fn redact(&self, text: &str) -> (String, Vec<&'static str>) {
        self.engine.rules.redact(text)
    }
}

/// One test result for Python: (line, test, expected, got, passed).
type TestRow = (usize, String, String, String, bool);

/// Run the test: lines in Orizen text. Returns [(line, test, expected, got, passed)] or raises ValueError for broken rules.
#[pyfunction]
fn run_tests(text: &str, source: &str) -> PyResult<Vec<TestRow>> {
    core::run_tests(text, source)
        .map(|results| {
            results
                .into_iter()
                .map(|r| (r.line, r.test, r.expected, r.got, r.passed))
                .collect()
        })
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
}

/// The first blocked word or phrase found in the text, or "".
#[pyfunction]
fn find_word(text: &str, words: Vec<String>) -> String {
    core::find_word(text, &words).unwrap_or("").to_string()
}

/// Count (locks, settings, guides) in Orizen text.
#[pyfunction]
fn classify(text: &str, settings: Vec<String>) -> (usize, usize, usize) {
    let c = core::classify(text, &settings);
    (c.locks, c.settings, c.guides)
}

#[pyfunction]
fn clean_name(name: &str) -> String {
    core::clean_name(name)
}

#[pyfunction]
fn clean_text(text: &str) -> String {
    core::clean_text(text)
}

/// Versions of the text a meaning model can read more easily (original first, at most 8).
#[pyfunction]
fn readable_variants(text: &str) -> Vec<String> {
    core::readable_variants(text)
}

#[pyfunction]
fn squash(text: &str) -> String {
    core::squash(text)
}

/// Check an OriGuard licence key offline. With `public_key`, check against that key instead of the built-in
/// ones (for testing). Returns (id, to, plan, features); raises ValueError for any key that isn't valid.
#[pyfunction]
#[pyo3(signature = (key, public_key=None))]
fn check_licence(
    key: &str,
    public_key: Option<&str>,
) -> PyResult<(String, String, String, Vec<String>)> {
    let today = origuard_licence::today();
    let result = match public_key {
        Some(pk) => origuard_licence::check_with(key, &[pk], today),
        None => origuard_licence::check(key, today),
    };
    result
        .map(|l| (l.id, l.to, l.plan, l.features))
        .map_err(pyo3::exceptions::PyValueError::new_err)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    // signed scopes are checked with the owner's built-in public keys (set once, before any rules are read)
    core::scope::set_signature_check(origuard_licence::check_scope);
    m.add_function(wrap_pyfunction!(parse_rules, m)?)?;
    m.add_function(wrap_pyfunction!(check_licence, m)?)?;
    m.add_class::<Engine>()?;
    m.add_function(wrap_pyfunction!(run_tests, m)?)?;
    m.add_function(wrap_pyfunction!(find_word, m)?)?;
    m.add_function(wrap_pyfunction!(classify, m)?)?;
    m.add_function(wrap_pyfunction!(clean_name, m)?)?;
    m.add_function(wrap_pyfunction!(clean_text, m)?)?;
    m.add_function(wrap_pyfunction!(squash, m)?)?;
    m.add_function(wrap_pyfunction!(readable_variants, m)?)?;
    Ok(())
}
