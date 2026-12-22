// OriGuard for JavaScript and TypeScript.
// The Rust engine (origuard.node) reads the .zen rules and makes every decision.
// This file only adds the parts that belong to the app: asking a human, running the tool and the audit log.
"use strict";

const fs = require("node:fs");
const native = loadEngine();

// Find the Rust engine: a local build first (npm run build), then the ready-made package for this computer
function loadEngine() {
  try {
    return require("./origuard.node");
  } catch (localError) {
    if (localError.code !== "MODULE_NOT_FOUND") throw localError;
  }
  const { currentPlatform } = require("./platforms.js");
  const platform = currentPlatform();
  if (!platform) {
    throw new Error(
      `OriGuard has no ready-made engine for ${process.platform}-${process.arch}. ` +
        "Install Rust (https://rustup.rs) and run `npm run build` in the origuard package.",
    );
  }
  try {
    return require(`origuard-${platform}`);
  } catch (error) {
    throw new Error(
      `OriGuard could not load its engine package origuard-${platform}. ` +
        "Reinstall without --no-optional / --omit=optional, or build it with `npm run build`.\n" + error.message,
    );
  }
}

// Default way to ask a human: type "yes" in the terminal; anything else (or closed input) means no
async function terminalAsk(tool, details) {
  const readline = require("node:readline/promises");
  console.log(`\n[ORIGUARD] The AI wants to run: ${tool}`);
  // show every detail, with hidden control characters made visible
  for (const [key, value] of Object.entries(details)) {
    console.log(`  ${key}: ${JSON.stringify(String(value)).slice(1, -1)}`);
  }
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    const answer = await rl.question("Allow this action? Type 'yes' to confirm: ");
    return answer.trim().toLowerCase() === "yes";
  } catch {
    return false;
  } finally {
    rl.close();
  }
}

// The lock itself: checks every tool call against the rules before it runs
class Guard {
  // new Guard("rules.zen") or new Guard({ text: "never_do: ..." }), with optional onAsk and auditLog
  constructor(pathOrOptions, options = {}) {
    const opts = typeof pathOrOptions === "string" ? { ...options, path: pathOrOptions } : { ...(pathOrOptions || {}) };
    const text = opts.path != null ? fs.readFileSync(opts.path, "utf8") : opts.text || "";
    const source = opts.path != null ? String(opts.path) : "<text>";
    // broken rules throw here, listing every mistake (fails closed)
    this.engine = new native.Engine(text, source);
    // the function that asks a human yes/no; apps can swap in a button or a chat message
    this.onAsk = opts.onAsk || terminalAsk;
    // optional file where every decision is written down
    this.auditLog = opts.auditLog || null;
  }

  // "allow", "ask" or "block" for a tool; pass the call's arguments to check "where" rules too
  policyFor(tool, args) {
    return this.engine.policyFor(tool, args == null ? null : textArgs(args));
  }

  // Write one decision to the audit log (tool name and outcome only, never the values)
  _log(tool, outcome, args) {
    if (!this.auditLog) return;
    const entry = { time: timestamp(), tool, outcome, arg_names: Object.keys(args).sort() };
    fs.appendFileSync(this.auditLog, JSON.stringify(entry) + "\n", "utf8");
  }

  // Check the rules, ask if needed, and only then run the real tool. Always returns a promise.
  async call(tool, func, args = {}) {
    const name = native.cleanName(tool);
    // the raw name goes to the engine, so "sendEmail" is still seen as a risky "send" tool
    const policy = this.policyFor(String(tool), args);
    // blocked tools never run, whatever anyone says
    if (policy === "block") {
      this._log(name, "blocked", args);
      return `[BLOCKED] '${name}' is forbidden by the rules. Not run.`;
    }
    if (policy === "ask") {
      // any error inside the ask step counts as no; only a real true counts as yes
      let approved = false;
      try {
        approved = (await this.onAsk(name, args)) === true;
      } catch {
        approved = false;
      }
      if (!approved) {
        this._log(name, "denied", args);
        return `[DENIED] A human said no to '${name}'. Not run.`;
      }
      this._log(name, "approved", args);
    } else {
      this._log(name, "allowed", args);
    }
    // count the use for rate limits and order rules, then (only now) the real tool runs
    this.engine.record(String(tool));
    return func(args);
  }

  // Start a fresh chat: "send_email after read_web" rules forget what was read. Rate limits keep counting.
  newChat() {
    this.engine.newChat();
  }

  // Wrap tool functions so every call goes through the guard. Each tool takes one object of named arguments.
  wrap(funcs) {
    return funcs.map((func) => {
      const guarded = (args = {}) => this.call(func.name, func, args);
      Object.defineProperty(guarded, "name", { value: func.name });
      return guarded;
    });
  }

  // Check an AI reply (or user message) for banned phrases; returns [ok, phrase]
  checkText(text) {
    const phrase = this.engine.checkText(String(text));
    return phrase == null ? [true, ""] : [false, phrase];
  }

  // Check text the AI is about to read (user message, web page, email) for prompt-injection tricks; returns [ok, trick]
  checkInput(text) {
    const trick = this.engine.checkInput(String(text));
    return trick == null ? [true, ""] : [false, trick];
  }

  // Hide secrets and personal data named in protect: rules; returns { text, hidden }
  redact(text) {
    return this.engine.redact(String(text));
  }

  // The reminders a user message triggers, each only once
  reminders(userText) {
    return this.engine.reminders(String(userText));
  }
}

// Argument values go to the engine as text. Objects and lists become JSON, so rules can see inside them
// (String({to: "x"}) would only give "[object Object]").
function textArgs(args) {
  const out = {};
  for (const [key, value] of Object.entries(args)) {
    let text;
    if (value !== null && typeof value === "object") {
      try {
        text = JSON.stringify(value);
      } catch {
        text = String(value);
      }
    }
    out[key] = text === undefined ? String(value) : text;
  }
  return out;
}

// "2026-12-13 15:04:05" in local time, like the Python audit log
function timestamp() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

// First blocked word or phrase in the text, or "" if none is found
function findWord(text, words) {
  return native.findWord(String(text), words.map(String)) || "";
}

// Count locks, settings and guides in Orizen text
function classify(rulesText, settings = []) {
  return native.classify(String(rulesText), settings.map(String));
}

module.exports = { Guard, findWord, classify, cleanName: native.cleanName, terminalAsk, ENGINE: "rust" };
