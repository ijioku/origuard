// LEARNING COPY of bindings/node/index.js. Each "// ^" line explains the code line just above it.

// OriGuard for JavaScript and TypeScript.
// The Rust engine (origuard.node) reads the .zen rules and makes every decision.
// This file only adds the parts that belong to the app: asking a human, running the tool and the audit log.
"use strict";
// ^ "Strict mode": JavaScript refuses some sloppy, error-prone habits. A safety switch.

const fs = require("node:fs");
// ^ Load Node's built-in file tools (fs = file system), to read rule files and write the audit log.
const native = loadEngine();
// ^ Load the Rust engine once, when this file starts.

// Find the Rust engine: a local build first (npm run build), then the ready-made package for this computer
function loadEngine() {
// ^ A function that finds and loads the Rust engine.
  try {
  // ^ try = "attempt this; if it throws an error, go to catch".
    return require("./origuard.node");
    // ^ First try a copy built on this computer (origuard.node).
  } catch (localError) {
  // ^ If that failed (localError = the error)...
    if (localError.code !== "MODULE_NOT_FOUND") throw localError;
    // ^ ...and the reason is NOT just "file not found", it's a real problem: pass it on (throw).
  }
  // ^ End of this block.
  const { currentPlatform } = require("./platforms.js");
  // ^ Load the helper that knows which ready-made engine fits this computer.
  const platform = currentPlatform();
  // ^ Ask it: which computer type is this (for example "linux-x64")?
  if (!platform) {
  // ^ No ready-made engine for this computer?
    throw new Error(
    // ^ Throw an error that explains what to do:
      `OriGuard has no ready-made engine for ${process.platform}-${process.arch}. ` +
      // ^ which computer type was found ` ${...} ` puts a value inside text),
        "Install Rust (https://rustup.rs) and run `npm run build` in the origuard package.",
        // ^ and how to build the engine yourself.
    );
    // ^ End of this block.
  }
  // ^ End of this block.
  try {
  // ^ Try again:
    return require(`origuard-${platform}`);
    // ^ load the ready-made engine package for this computer.
  } catch (error) {
  // ^ If that fails:
    throw new Error(
    // ^ throw an error...
      `OriGuard could not load its engine package origuard-${platform}. ` +
      // ^ ...saying which package failed...
        "Reinstall without --no-optional / --omit=optional, or build it with `npm run build`.\n" + error.message,
        // ^ ...how to fix it, plus the original error message.
    );
    // ^ End of this block.
  }
  // ^ End of this block.
}
// ^ End of this block.

// Default way to ask a human: type "yes" in the terminal; anything else (or closed input) means no
async function terminalAsk(tool, details) {
// ^ The default way to ask a human. async = it can wait (for typing) without freezing the program.
  const readline = require("node:readline/promises");
  // ^ Load Node's tool for reading typed answers.
  console.log(`\n[ORIGUARD] The AI wants to run: ${tool}`);
  // ^ Print what the AI wants to run.
  // show every detail, with hidden control characters made visible
  for (const [key, value] of Object.entries(details)) {
  // ^ For each detail of the call (key = name, value = its value):
    console.log(`  ${key}: ${JSON.stringify(String(value)).slice(1, -1)}`);
    // ^ print it; JSON.stringify shows hidden characters like \n so nothing is disguised (slice cuts off the quote marks).
  }
  // ^ End of this block.
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  // ^ Open a "question line" on the keyboard and screen.
  try {
  // ^ Try:
    const answer = await rl.question("Allow this action? Type 'yes' to confirm: ");
    // ^ ask, and wait (await) for the typed answer.
    return answer.trim().toLowerCase() === "yes";
    // ^ Only exactly "yes" (ignoring spaces and capitals) counts as yes.
  } catch {
  // ^ If anything goes wrong (for example the input is closed)...
    return false;
    // ^ ...it's a no (fail closed).
  } finally {
  // ^ finally = "do this whatever happened":
    rl.close();
    // ^ close the question line.
  }
  // ^ End of this block.
}
// ^ End of this block.

// The lock itself: checks every tool call against the rules before it runs
class Guard {
// ^ The Guard class: the lock around your tools. A class is a blueprint for making objects.
  // new Guard("rules.zen") or new Guard({ text: "never_do: ..." }), with optional onAsk and auditLog
  constructor(pathOrOptions, options = {}) {
  // ^ The builder: runs on new Guard(...).
    const opts = typeof pathOrOptions === "string" ? { ...options, path: pathOrOptions } : { ...(pathOrOptions || {}) };
    // ^ Accept either a file path (text) or an options object; make one options object either way ({ ...x } copies x).
    const text = opts.path != null ? fs.readFileSync(opts.path, "utf8") : opts.text || "";
    // ^ The rule text: read the file if a path was given, otherwise use the text option (or empty).
    const source = opts.path != null ? String(opts.path) : "<text>";
    // ^ A name for error messages: the path, or "<text>".
    // broken rules throw here, listing every mistake (fails closed)
    this.engine = new native.Engine(text, source);
    // ^ Hand the rules to the Rust engine (broken rules throw an error here).
    // the function that asks a human yes/no; apps can swap in a button or a chat message
    this.onAsk = opts.onAsk || terminalAsk;
    // ^ Who to ask when a rule says "ask": your function, or the terminal by default.
    // optional file where every decision is written down
    this.auditLog = opts.auditLog || null;
    // ^ Where to write the audit log, or null (no log).
  }
  // ^ End of this block.

  // "allow", "ask" or "block" for a tool; pass the call's arguments to check "where" rules too
  policyFor(tool, args) {
  // ^ May this tool run?
    return this.engine.policyFor(tool, args == null ? null : textArgs(args));
    // ^ Ask the engine; arguments (if any) are first turned into text.
  }
  // ^ End of this block.

  // Write one decision to the audit log (tool name and outcome only, never the values)
  _log(tool, outcome, args) {
  // ^ Write one line to the audit log. The _ in the name means "for inside use".
    if (!this.auditLog) return;
    // ^ No log file? Do nothing.
    const entry = { time: timestamp(), tool, outcome, arg_names: Object.keys(args).sort() };
    // ^ The log entry: time, tool, outcome, and only the argument NAMES (never their values, for privacy).
    fs.appendFileSync(this.auditLog, JSON.stringify(entry) + "\n", "utf8");
    // ^ Add it to the file as one JSON line.
  }
  // ^ End of this block.

  // Check the rules, ask if needed, and only then run the real tool. Always returns a promise.
  async call(tool, func, args = {}) {
  // ^ THE MAIN STEP: check, maybe ask, and only then run the tool.
    const name = native.cleanName(tool);
    // ^ The tool's tidied name, for messages.
    // the raw name goes to the engine, so "sendEmail" is still seen as a risky "send" tool
    const policy = this.policyFor(String(tool), args);
    // ^ Ask the engine for the policy (with the original name).
    // blocked tools never run, whatever anyone says
    if (policy === "block") {
    // ^ Blocked?
      this._log(name, "blocked", args);
      // ^ log it
      return `[BLOCKED] '${name}' is forbidden by the rules. Not run.`;
      // ^ and give back a message; the tool never runs
    }
    // ^ End of this block.
    if (policy === "ask") {
    // ^ Ask?
      // any error inside the ask step counts as no; only a real true counts as yes
      let approved = false;
      // ^ start with "no"
      try {
      // ^ try:
        approved = (await this.onAsk(name, args)) === true;
        // ^ ask the human and wait; only a real true counts as yes
      } catch {
      // ^ any error...
        approved = false;
        // ^ ...means no
      }
      // ^ End of this block.
      if (!approved) {
      // ^ Not approved?
        this._log(name, "denied", args);
        // ^ log it
        return `[DENIED] A human said no to '${name}'. Not run.`;
        // ^ give back a message; the tool doesn't run
      }
      // ^ End of this block.
      this._log(name, "approved", args);
      // ^ Approved: log it.
    } else {
    // ^ Otherwise (if the test above was false), do this instead:
      this._log(name, "allowed", args);
      // ^ Allowed: log it.
    }
    // ^ End of this block.
    // count the use for rate limits, then (only now) the real tool runs
    this.engine.record(String(tool));
    // ^ Count this use for rate limits.
    return func(args);
    // ^ Only now run the real tool, and give back what it returns.
  }
  // ^ End of this block.

  // Wrap tool functions so every call goes through the guard. Each tool takes one object of named arguments.
  wrap(funcs) {
  // ^ Wrap several tools at once, so every call goes through the guard.
    return funcs.map((func) => {
    // ^ For each tool function, make a new one:
      const guarded = (args = {}) => this.call(func.name, func, args);
      // ^ the guarded version: calling it calls the guard instead
      Object.defineProperty(guarded, "name", { value: func.name });
      // ^ give it the same name as the original (so logs and rules see the right name)
      return guarded;
      // ^ use it in place of the original
    });
    // ^ End of this block.
  }
  // ^ End of this block.

  // Check an AI reply (or user message) for banned phrases; returns [ok, phrase]
  checkText(text) {
  // ^ Check an AI reply.
    const phrase = this.engine.checkText(String(text));
    // ^ Ask the engine.
    return phrase == null ? [true, ""] : [false, phrase];
    // ^ null = fine -> [true, ""]; otherwise [false, the banned thing].
  }
  // ^ End of this block.

  // Check text the AI is about to read (user message, web page, email) for prompt-injection tricks; returns [ok, trick]
  checkInput(text) {
  // ^ Check incoming text for tricks.
    const trick = this.engine.checkInput(String(text));
    // ^ Ask the engine.
    return trick == null ? [true, ""] : [false, trick];
    // ^ null = fine -> [true, ""]; otherwise [false, the trick's name].
  }
  // ^ End of this block.

  // Hide secrets and personal data named in protect: rules; returns { text, hidden }
  redact(text) {
  // ^ Hide private data.
    return this.engine.redact(String(text));
    // ^ Ask the engine; gives back { text, hidden }.
  }
  // ^ End of this block.

  // The reminders a user message triggers, each only once
  reminders(userText) {
  // ^ Which reminders does this message trigger?
    return this.engine.reminders(String(userText));
    // ^ Ask the engine.
  }
  // ^ End of this block.
}
// ^ End of this block.

// Argument values go to the engine as text. Objects and lists become JSON, so rules can see inside them
// (String({to: "x"}) would only give "[object Object]").
function textArgs(args) {
// ^ Turn every argument value into text for the engine.
  const out = {};
  // ^ The result object.
  for (const [key, value] of Object.entries(args)) {
  // ^ For each argument:
    let text;
    // ^ its text form (not set yet)
    if (value !== null && typeof value === "object") {
    // ^ If it's an object or list...
      try {
      // ^ try:
        text = JSON.stringify(value);
        // ^ turn it into JSON text, so rules can see inside it
      } catch {
      // ^ if that fails (for example a loop inside the object)...
        text = String(value);
        // ^ ...use the plain text form
      }
      // ^ End of this block.
    }
    // ^ End of this block.
    out[key] = text === undefined ? String(value) : text;
    // ^ Use the JSON text, or the plain text form for everything else.
  }
  // ^ End of this block.
  return out;
  // ^ The result.
}
// ^ End of this block.

// "2026-12-13 15:04:05" in local time, like the Python audit log
function timestamp() {
// ^ The time now as "2026-12-13 15:04:05".
  const d = new Date();
  // ^ Read the clock.
  const pad = (n) => String(n).padStart(2, "0");
  // ^ A helper: add a leading 0 to one-digit numbers ("5" -> "05").
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  // ^ Build the text from the year, month (+1 because JavaScript counts months from 0), day, hours, minutes, seconds.
}
// ^ End of this block.

// First blocked word or phrase in the text, or "" if none is found
function findWord(text, words) {
// ^ Find a blocked word.
  return native.findWord(String(text), words.map(String)) || "";
  // ^ Ask the engine; "" if none (|| "" = "or empty text if nothing").
}
// ^ End of this block.

// Count locks, settings and guides in Orizen text
function classify(rulesText, settings = []) {
// ^ Count the layers.
  return native.classify(String(rulesText), settings.map(String));
  // ^ Ask the engine.
}
// ^ End of this block.

module.exports = { Guard, findWord, classify, cleanName: native.cleanName, terminalAsk, ENGINE: "rust" };
// ^ What this file offers to other code (what require("origuard") gives you).
