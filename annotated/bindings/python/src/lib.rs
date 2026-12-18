// LEARNING COPY of bindings/python/src/lib.rs. Each "// ^" line explains the code line just above it.

//! The bridge between Python and the Rust engine.
//! It only passes things back and forth: every decision is made in origuard-core.
//! Python imports this as `origuard._native`.

use origuard_core as core;
// ^ Use the engine package (origuard_core) under the short name "core".
use pyo3::prelude::*;
// ^ PyO3 is the toolkit that lets Rust talk to Python. "prelude::*" brings in its most-used names at once.
use pyo3::types::PyDict;
// ^ PyDict = a Python dictionary, made from Rust.

/// What parse_rules hands back to Python: (tools, conditions, default, never_say, when, hide).
type ParsedRules<'py> = (
// ^ A nickname for the big bundle parse_rules hands to Python. 'py = "lives as long as we hold Python's attention" (a lifetime).
    Bound<'py, PyDict>,
    // ^ 1. tools: a Python dict, tool -> policy (Bound = a Python object we are holding)
    Bound<'py, PyDict>,
    // ^ 2. conditions: a Python dict, tool -> where rules
    &'static str,
    // ^ 3. the default policy as a word
    Vec<String>,
    // ^ 4. the banned phrases
    Vec<(Vec<String>, String)>,
    // ^ 5. the when: rules as (phrases, reminder)
    Vec<(&'static str, &'static str)>,
    // ^ 6. the protect: kinds as (kind, "block" or "redact")
    Vec<(String, u32, f64, &'static str)>,
    // ^ 7. the rate limits as (tool, max, window, policy)
    bool,
    // ^ 8. is the injection check on?
    Vec<String>,
    // ^ 9. the format rules as words
    &'static str,
    // ^ 10. the meaning check policy ("" if off)
);
// ^ End of this block.

/// The rule value as Python sees it: a float for >, >=, <, <=, text otherwise.
fn expected_to_py<'py>(py: Python<'py>, expected: &core::Expected) -> PyResult<Bound<'py, PyAny>> {
// ^ Turn a where-rule value into a Python value. PyResult = Rust's Result, where the error is a Python error.
    Ok(match expected {
    // ^ The answer is Ok(...) of whichever branch matches:
        core::Expected::Number(n) => n.into_pyobject(py)?.into_any(),
        // ^ a number becomes a Python float (into_pyobject = "make a Python copy"; ? = stop if that fails)
        core::Expected::Text(t) => t.into_pyobject(py)?.into_any(),
        // ^ text becomes a Python str
        core::Expected::List(list) => list.clone().into_pyobject(py)?.into_any(),
        // ^ a list becomes a Python list
    })
    // ^ End of this block.
}
// ^ End of this block.

/// Parse rule text. Returns (tools, conditions, default, never_say, when) or raises ValueError listing every mistake.
/// tools is a dict of tool -> policy; conditions a dict of tool -> [(arg, op, value, policy)];
/// when is a list of (phrases, reminder).
#[pyfunction]
// ^ #[pyfunction] = "Python may call this function".
fn parse_rules<'py>(py: Python<'py>, text: &str, source: &str) -> PyResult<ParsedRules<'py>> {
// ^ Read rule text for Python. py = a pass that proves we may touch Python objects right now.
    let rules = core::parse_rules(text, source)
    // ^ Ask the engine to read the rules...
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))?;
        // ^ ...and if it fails, turn the mistakes into a Python ValueError (so Python sees a normal error). ? stops here on error.
    let tools = PyDict::new(py);
    // ^ A new, empty Python dict for the tools.
    for (name, policy) in &rules.tools {
    // ^ For each (tool, policy) in the rules:
        tools.set_item(name, policy.as_str())?;
        // ^ put tool -> "allow"/"ask"/"block" into the dict (? = stop if Python complains)
    }
    // ^ End of this block.
    let conditions = PyDict::new(py);
    // ^ A new, empty Python dict for the where rules.
    for (name, list) in &rules.conditions {
    // ^ For each tool and its list of conditions:
        let mut items = Vec::new();
        // ^ a list for this tool
        for c in list {
        // ^ for each condition:
            items.push((
            // ^ add a 4-part tuple:
                c.arg.clone(),
                // ^ the argument name
                c.op.as_str(),
                // ^ the operator as text (">", "matches"...)
                expected_to_py(py, &c.expected)?,
                // ^ the value, as a Python value
                c.policy.as_str(),
                // ^ the policy as a word
            ));
            // ^ End of this block.
        }
        // ^ End of this block.
        conditions.set_item(name, items)?;
        // ^ put tool -> list into the dict
    }
    // ^ End of this block.
    let when = rules
    // ^ The when: rules...
        .when
        // ^ (taken from the rules)
        .into_iter()
        // ^ (walked one by one, taking ownership: into_iter)
        .map(|w| (w.phrases, w.remind))
        // ^ (each turned into (phrases, reminder))
        .collect();
        // ^ (gathered)
    let hide = rules
    // ^ The protect: kinds...
        .hide
        // ^ (taken from the rules)
        .iter()
        // ^ (walked)
        .map(|(k, block)| (k.as_str(), if *block { "block" } else { "redact" }))
        // ^ (each as (kind name, "block" or "redact"))
        .collect();
        // ^ (gathered)
    let limits = rules
    // ^ The rate limits...
        .limits
        // ^ (taken from the rules)
        .iter()
        // ^ (walked)
        .map(|l| (l.tool.clone(), l.max, l.window, l.policy.as_str()))
        // ^ (each as (tool, max, window, policy word))
        .collect();
        // ^ (gathered)
    Ok((
    // ^ Hand everything back to Python as one tuple, in the order of ParsedRules:
        tools,
        // ^ 1. tools
        conditions,
        // ^ 2. conditions
        rules.default.as_str(),
        // ^ 3. default
        rules.never_say,
        // ^ 4. banned phrases
        when,
        // ^ 5. reminders
        hide,
        // ^ 6. protect kinds
        limits,
        // ^ 7. limits
        rules.check_injection,
        // ^ 8. injection on/off
        rules
        // ^ 9. formats:
            .formats
            // ^ (from the rules)
            .iter()
            // ^ (walked)
            .map(|f| match f {
            // ^ (each turned into a word:)
                core::Format::Json => "json".to_string(),
                // ^ json -> "json"
                core::Format::Headings(h) => format!("headings {}", h.join(", ")),
                // ^ headings -> "headings A, B"
            })
            // ^ End of this block.
            .collect(),
            // ^ (gathered)
        rules.meaning.map_or("", |p| p.as_str()),
        // ^ 10. meaning: its policy word, or "" if off (map_or = "use this if empty, else transform")
    ))
    // ^ End of this block.
}
// ^ End of this block.

/// Parsed .zen rules kept inside Rust, so each check skips re-reading them. Guard uses one of these.
#[pyclass(frozen)]
// ^ #[pyclass] = "Python can use this as a class". frozen = it never changes after it is made (safe to share between threads).
struct Engine {
// ^ The Python class Engine...
    engine: core::Engine,
    // ^ ...which simply holds the Rust Engine (rules + counters) inside.
}
// ^ End of this block.

#[pymethods]
// ^ #[pymethods] = "Python can call these functions on an Engine object".
impl Engine {
// ^ The functions of Engine:
    /// Read rule text; raises ValueError listing every mistake.
    #[new]
    // ^ #[new] = this is what runs when Python writes Engine(...).
    #[pyo3(signature = (text, source="<rules>"))]
    // ^ Tell Python the argument names, and that source defaults to "<rules>".
    fn new(text: &str, source: &str) -> PyResult<Self> {
    // ^ Make a new Engine from rule text.
        core::parse_rules(text, source)
        // ^ Read the rules...
            .map(|rules| Engine {
            // ^ ...if that worked, wrap them:
                engine: core::Engine::new(rules),
                // ^ ...in a new Rust Engine
            })
            // ^ End of this block.
            .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
            // ^ ...if not, turn the mistakes into a Python ValueError
    }
    // ^ End of this block.

    /// "allow", "ask" or "block" for a tool. `args` is None (skip where rules) or (name, str(value)) pairs.
    #[pyo3(signature = (tool, args=None))]
    // ^ Python names the arguments tool and args; args defaults to None.
    fn policy_for(&self, tool: &str, args: Option<Vec<(String, String)>>) -> &'static str {
    // ^ May this tool run? Gives back "allow", "ask" or "block".
        self.engine.decide(tool, args.as_deref()).as_str()
        // ^ Ask the Rust engine (as_deref turns Option<Vec<..>> into Option<&[..]>, a borrowed view) and turn the answer into a word.
    }
    // ^ End of this block.

    /// Count one use of a tool for rate limits (call it after the tool ran).
    fn record(&self, tool: &str) {
    // ^ Make a tally mark for rate limits.
        self.engine.record(tool)
        // ^ Let the Rust engine count it.
    }
    // ^ End of this block.

    /// The first banned phrase in the text, or "".
    fn check_text(&self, text: &str) -> String {
    // ^ Check a reply. Python gets the banned thing, or "" if fine.
        self.engine.rules.check_text(text).unwrap_or("").to_string()
        // ^ Ask Rust; None becomes "" (Python finds "" easier than None here).
    }
    // ^ End of this block.

    /// The reminders a message triggers, each only once.
    fn reminders(&self, text: &str) -> Vec<String> {
    // ^ Which reminders does this message trigger?
        self.engine.rules.reminders(text)
        // ^ Ask Rust.
    }
    // ^ End of this block.

    /// The name of the prompt-injection trick found in the text, or "" (needs protect: injection).
    fn check_input(&self, text: &str) -> &'static str {
    // ^ Is this incoming text a trick?
        self.engine.rules.check_input(text).unwrap_or("")
        // ^ Ask Rust; "" if none.
    }
    // ^ End of this block.

    /// The text with every protect: data kind replaced by "[hidden email]" and so on, plus the kinds hidden.
    fn redact(&self, text: &str) -> (String, Vec<&'static str>) {
    // ^ Hide private data.
        self.engine.rules.redact(text)
        // ^ Ask Rust; gives back (new text, kinds hidden).
    }
    // ^ End of this block.
}
// ^ End of this block.

/// One test result for Python: (line, test, expected, got, passed).
type TestRow = (usize, String, String, String, bool);
// ^ A nickname for one test result row.

/// Run the test: lines in Orizen text. Returns [(line, test, expected, got, passed)] or raises ValueError for broken rules.
#[pyfunction]
// ^ Python may call this.
fn run_tests(text: &str, source: &str) -> PyResult<Vec<TestRow>> {
// ^ Run the test: lines.
    core::run_tests(text, source)
    // ^ Ask the engine...
        .map(|results| {
        // ^ ...if it worked, turn its results...
            results
            // ^ (the list of results)
                .into_iter()
                // ^ (walked one by one)
                .map(|r| (r.line, r.test, r.expected, r.got, r.passed))
                // ^ (each into a simple tuple Python can read)
                .collect()
                // ^ (gathered)
        })
        // ^ End of this block.
        .map_err(|e| pyo3::exceptions::PyValueError::new_err(e.to_string()))
        // ^ ...if not, a Python ValueError
}
// ^ End of this block.

/// The first blocked word or phrase found in the text, or "".
#[pyfunction]
// ^ Python may call this.
fn find_word(text: &str, words: Vec<String>) -> String {
// ^ Find a blocked word.
    core::find_word(text, &words).unwrap_or("").to_string()
    // ^ Ask Rust; "" if none.
}
// ^ End of this block.

/// Count (locks, settings, guides) in Orizen text.
#[pyfunction]
// ^ Python may call this.
fn classify(text: &str, settings: Vec<String>) -> (usize, usize, usize) {
// ^ Count the three layers.
    let c = core::classify(text, &settings);
    // ^ Ask Rust.
    (c.locks, c.settings, c.guides)
    // ^ Give back the three counts as a tuple.
}
// ^ End of this block.

#[pyfunction]
// ^ Python may call this.
fn clean_name(name: &str) -> String {
// ^ Tidy a tool name.
    core::clean_name(name)
    // ^ Ask Rust.
}
// ^ End of this block.

#[pyfunction]
// ^ Python may call this.
fn clean_text(text: &str) -> String {
// ^ Clean text.
    core::clean_text(text)
    // ^ Ask Rust.
}
// ^ End of this block.

/// Versions of the text a meaning model can read more easily (original first, at most 8).
#[pyfunction]
// ^ Python may call this.
fn readable_variants(text: &str) -> Vec<String> {
// ^ Make readable versions for the meaning check.
    core::readable_variants(text)
    // ^ Ask Rust.
}
// ^ End of this block.

#[pyfunction]
// ^ Python may call this.
fn squash(text: &str) -> String {
// ^ Squash text to letters only.
    core::squash(text)
    // ^ Ask Rust.
}
// ^ End of this block.

/// Check an OriGuard licence key offline. With `public_key`, check against that key instead of the built-in
/// ones (for testing). Returns (id, to, plan, features); raises ValueError for any key that isn't valid.
#[pyfunction]
// ^ Python may call this.
#[pyo3(signature = (key, public_key=None))]
// ^ Python argument names; public_key defaults to None.
fn check_licence(
// ^ Check a licence key, without the internet.
    key: &str,
    // ^ the key text
    public_key: Option<&str>,
    // ^ maybe a test public key
) -> PyResult<(String, String, String, Vec<String>)> {
// ^ gives back (id, to, plan, features) or a Python error
    let today = origuard_licence::today();
    // ^ Today's date (licences expire).
    let result = match public_key {
    // ^ Which public key to check against?
        Some(pk) => origuard_licence::check_with(key, &[pk], today),
        // ^ a test key was given: use it
        None => origuard_licence::check(key, today),
        // ^ none: use the built-in keys
    };
    // ^ End of this block.
    result
    // ^ Then:
        .map(|l| (l.id, l.to, l.plan, l.features))
        // ^ if valid, give back its 4 parts
        .map_err(pyo3::exceptions::PyValueError::new_err)
        // ^ if not, a Python ValueError with the reason
}
// ^ End of this block.

#[pymodule]
// ^ #[pymodule] = "this is the Python module". Its name _native is how Python finds it: origuard._native.
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
// ^ Fill the module m with everything Python may use:
    m.add_function(wrap_pyfunction!(parse_rules, m)?)?;
    // ^ add parse_rules (wrap_pyfunction! wraps a Rust function for Python)
    m.add_function(wrap_pyfunction!(check_licence, m)?)?;
    // ^ add check_licence
    m.add_class::<Engine>()?;
    // ^ add the Engine class
    m.add_function(wrap_pyfunction!(run_tests, m)?)?;
    // ^ add run_tests
    m.add_function(wrap_pyfunction!(find_word, m)?)?;
    // ^ add find_word
    m.add_function(wrap_pyfunction!(classify, m)?)?;
    // ^ add classify
    m.add_function(wrap_pyfunction!(clean_name, m)?)?;
    // ^ add clean_name
    m.add_function(wrap_pyfunction!(clean_text, m)?)?;
    // ^ add clean_text
    m.add_function(wrap_pyfunction!(squash, m)?)?;
    // ^ add squash
    m.add_function(wrap_pyfunction!(readable_variants, m)?)?;
    // ^ add readable_variants
    Ok(())
    // ^ All done, no error.
}
// ^ End of this block.
