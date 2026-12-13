//! The bridge between Python and the Rust engine.
//! It only passes things back and forth: every decision is made in origuard-core.
//! Python imports this as `origuard._native`.

use origuard_core as core;
use pyo3::prelude::*;
use pyo3::types::PyDict;

/// What parse_rules hands back to Python: (tools, conditions, default, never_say, when).
type ParsedRules<'py> = (
    Bound<'py, PyDict>,
    Bound<'py, PyDict>,
    &'static str,
    Vec<String>,
    Vec<(Vec<String>, String)>,
);

/// The rule value as Python sees it: a float for >, >=, <, <=, text otherwise.
fn expected_to_py<'py>(py: Python<'py>, expected: &core::Expected) -> PyResult<Bound<'py, PyAny>> {
    Ok(match expected {
        core::Expected::Number(n) => n.into_pyobject(py)?.into_any(),
        core::Expected::Text(t) => t.into_pyobject(py)?.into_any(),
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
    Ok((
        tools,
        conditions,
        rules.default.as_str(),
        rules.never_say,
        when,
    ))
}

/// Read a policy word sent from Python; anything unknown is treated as block (fail closed).
fn policy(word: &str) -> core::Policy {
    core::Policy::parse(word).unwrap_or(core::Policy::Block)
}

/// The policy for a tool call, starting from its `base` policy. `args` is None (skip where rules) or (name, str(value)) pairs.
/// `conditions` holds (arg, op, value, policy) for this tool only; value is a float for number operators.
#[pyfunction]
#[pyo3(signature = (base, conditions, args=None))]
fn policy_for(
    base: &str,
    conditions: Vec<(String, String, Bound<'_, PyAny>, String)>,
    args: Option<Vec<(String, String)>>,
) -> PyResult<&'static str> {
    let mut result = policy(base);
    let Some(args) = args else {
        return Ok(result.as_str());
    };
    for (arg, op_text, value, pol) in conditions {
        let Some(op) = core::Op::parse(&op_text) else {
            continue;
        };
        let expected = if op.is_numeric() {
            core::Expected::Number(value.extract::<f64>()?)
        } else {
            core::Expected::Text(value.str()?.to_string())
        };
        let cond = core::Condition {
            arg,
            op,
            expected,
            policy: policy(&pol),
        };
        if cond.policy > result && cond.matches(&args) {
            result = cond.policy;
        }
    }
    Ok(result.as_str())
}

/// Check text against already-cleaned banned phrases; returns the phrase found, or "".
#[pyfunction]
fn check_text(text: &str, never_say: Vec<String>) -> String {
    let rules = core::Rules {
        never_say,
        ..Default::default()
    };
    rules.check_text(text).unwrap_or("").to_string()
}

/// The reminders a message triggers, from (phrases, reminder) pairs.
#[pyfunction]
fn reminders(text: &str, when: Vec<(Vec<String>, String)>) -> Vec<String> {
    let when = when
        .into_iter()
        .map(|(phrases, remind)| core::WhenRule { phrases, remind })
        .collect();
    core::Rules {
        when,
        ..Default::default()
    }
    .reminders(text)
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

#[pyfunction]
fn squash(text: &str) -> String {
    core::squash(text)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(parse_rules, m)?)?;
    m.add_function(wrap_pyfunction!(policy_for, m)?)?;
    m.add_function(wrap_pyfunction!(check_text, m)?)?;
    m.add_function(wrap_pyfunction!(reminders, m)?)?;
    m.add_function(wrap_pyfunction!(find_word, m)?)?;
    m.add_function(wrap_pyfunction!(classify, m)?)?;
    m.add_function(wrap_pyfunction!(clean_name, m)?)?;
    m.add_function(wrap_pyfunction!(clean_text, m)?)?;
    m.add_function(wrap_pyfunction!(squash, m)?)?;
    Ok(())
}
