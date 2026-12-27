//! The server's offers: its tools, prompts and files, and the advice it gives the AI.
//!
//! An AI reads every tool's description before it uses any tool, so a bad server can hide orders there
//! ("tool poisoning"). It can also show a harmless tool first and swap it later, once a person has said yes
//! ("rug pull"). So OriGuard reads the list first, like a guard who reads the label as well as the parcel:
//!   - a tool with a trick in its name, description or inputs is taken off the list;
//!   - a tool that differs from the first time it was seen is taken off the list;
//!   - with a tool file (`--lock tools.json`), "the first time" is remembered between runs.
//!
//! A tool that was taken off can't be called either, until OriGuard is started again.

use origuard_core::Rules;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

/// Lists a server can offer besides tools.
const OTHER_LISTS: [&str; 3] = ["prompts", "resources", "resourceTemplates"];

/// How each tool looked when first seen, and which tools are held back.
#[derive(Debug, Default)]
pub struct ToolBook {
    /// compare each tool with the first time it was seen
    watch: bool,
    /// tool name -> its whole definition, the first time it was seen
    seen: BTreeMap<String, Value>,
    /// tool name -> why it is held back
    held: HashMap<String, String>,
    /// where `seen` is saved between runs
    file: Option<PathBuf>,
    /// the file was already there at the start: only the tools in it are accepted
    strict: bool,
}

impl ToolBook {
    /// Remembers tools for this run only.
    pub fn new(watch: bool) -> ToolBook {
        ToolBook {
            watch,
            ..Default::default()
        }
    }

    /// Remembers tools in a file. The first run writes it; later runs accept only what is in it.
    /// A file that can't be read is an error, so a damaged one never counts as "no tools seen yet".
    pub fn with_file(path: &Path) -> Result<ToolBook, String> {
        let mut book = ToolBook::new(true);
        book.file = Some(path.to_path_buf());
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(book),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let bad = || format!("{} is not a tool file OriGuard wrote", path.display());
        let saved: Value = serde_json::from_str(&text).map_err(|_| bad())?;
        let tools = saved
            .get("tools")
            .and_then(Value::as_object)
            .ok_or_else(bad)?;
        book.seen = tools.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
        book.strict = true;
        Ok(book)
    }

    /// Why a tool can't be called, or None if it can.
    pub fn why_held(&self, tool: &str) -> Option<String> {
        if let Some(why) = self.held.get(tool) {
            return Some(why.clone());
        }
        (self.strict && !self.seen.contains_key(tool))
            .then(|| "it is not in the saved tool file".to_string())
    }

    /// Take bad tools, prompts and files off the lists in a server's answer, and drop tricky advice
    /// ("instructions", sent when the app connects).
    pub fn clean_offers(&mut self, rules: &Rules, result: &mut Value) {
        let Some(result) = result.as_object_mut() else {
            return;
        };
        let advice = result
            .get("instructions")
            .and_then(|text| trick_in(rules, text));
        if let Some(trick) = advice {
            eprintln!("[ORIGUARD] removed the server's instructions to the AI ({trick})");
            result.remove("instructions");
        }
        self.clean_tools(rules, result);
        for list in OTHER_LISTS {
            if let Some(items) = result.get_mut(list).and_then(Value::as_array_mut) {
                items.retain(|item| match trick_in(rules, item) {
                    Some(trick) => {
                        eprintln!(
                            "[ORIGUARD] took one of the server's {list} off its list ({trick})"
                        );
                        false
                    }
                    None => true,
                });
            }
        }
    }

    fn clean_tools(&mut self, rules: &Rules, result: &mut Map<String, Value>) {
        let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut) else {
            return;
        };
        let known = self.seen.len();
        tools.retain(|tool| {
            let Some(name) = tool.get("name").and_then(Value::as_str) else {
                eprintln!("[ORIGUARD] took a tool with no name off the list");
                return false;
            };
            let problem = match trick_in(rules, tool) {
                Some(trick) => Some(format!("its description holds a trick: {trick}")),
                None => self.compare(name, tool),
            };
            if let Some(why) = problem {
                let shown = origuard_core::clean_name(name);
                eprintln!("[ORIGUARD] took the tool {shown} off the list: {why}");
                self.held.entry(name.to_string()).or_insert(why);
            }
            // once held, a tool stays held: showing the old face again doesn't undo the swap
            !self.held.contains_key(name)
        });
        if self.seen.len() > known {
            self.save();
        }
    }

    /// Compare a tool with the first time it was seen. Returns what is wrong, or None.
    fn compare(&mut self, name: &str, tool: &Value) -> Option<String> {
        if !self.watch {
            return None;
        }
        match self.seen.get(name) {
            Some(first) if first == tool => None,
            Some(_) => Some("it changed since it was first seen".to_string()),
            None if self.strict => Some("it is not in the saved tool file".to_string()),
            None => {
                self.seen.insert(name.to_string(), tool.clone());
                None
            }
        }
    }

    /// Write the tool file. A failure is reported; the tools stay remembered for this run.
    fn save(&self) {
        let Some(path) = &self.file else { return };
        let text = format!("{:#}\n", json!({ "tools": self.seen }));
        if let Err(e) = std::fs::write(path, text) {
            eprintln!(
                "[ORIGUARD] cannot save the tool file {}: {e}",
                path.display()
            );
        }
    }
}

/// The first trick in any text of a tool (or prompt, or file entry), also when it is split over several
/// fields. Names of inputs count as well: the AI reads those too.
fn trick_in(rules: &Rules, item: &Value) -> Option<&'static str> {
    let mut texts = Vec::new();
    collect_texts(item, true, &mut texts);
    let mut values = Vec::new();
    collect_texts(item, false, &mut values);
    texts
        .iter()
        .find_map(|text| rules.check_tool_text(text))
        .or_else(|| rules.check_tool_text(&texts.join(" ")))
        // once more without the names in between, which push the pieces of a trick apart
        .or_else(|| rules.check_tool_text(&values.join(" ")))
}

/// Every text in a JSON value, with or without the names of the fields.
fn collect_texts<'a>(value: &'a Value, names: bool, out: &mut Vec<&'a str>) {
    match value {
        Value::String(s) => out.push(s),
        Value::Array(items) => items.iter().for_each(|v| collect_texts(v, names, out)),
        Value::Object(map) => map.iter().for_each(|(k, v)| {
            if names {
                out.push(k);
            }
            collect_texts(v, names, out);
        }),
        _ => {}
    }
}
