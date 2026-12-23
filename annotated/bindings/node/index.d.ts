// LEARNING COPY of bindings/node/index.d.ts. Each "// ^" line explains the code line just above it.

// Types for OriGuard in TypeScript.

/** "allow" runs the tool, "ask" needs a human yes, "block" never runs it. */
export type Policy = "allow" | "ask" | "block";
// ^ A "type" is a promise about what kind of value something is. A Policy is exactly one of these three words.

/** Asks a human about a tool call. Return true (or a promise of true) for yes; anything else is no. */
export type AskFunction = (tool: string, details: Record<string, unknown>) => boolean | Promise<boolean>;
// ^ AskFunction = any function that takes a tool name and its details, and answers true/false (now, or later as a Promise).

export interface GuardOptions {
// ^ An interface is a checklist of fields an options object may have:
  /** Path to a .zen file. */
  path?: string;
  // ^ path: maybe a text (the ? means "optional")
  /** Rule text, used when no path is given. */
  text?: string;
  // ^ text: maybe a text
  /** How to ask a human. Defaults to typing "yes" in the terminal. */
  onAsk?: AskFunction;
  // ^ onAsk: maybe an AskFunction
  /** File where every decision is written (tool name and outcome only, never values). */
  auditLog?: string;
  // ^ auditLog: maybe a file path
}
// ^ End of this block.

/** A tool: one object of named arguments in, any result out. */
export type Tool<A extends Record<string, unknown> = Record<string, any>, R = unknown> = (args: A) => R | Promise<R>;
// ^ A Tool takes one object of named arguments (type A) and gives back a result (type R), now or later. A and R are "generics": fill-in-the-blank types.

export declare class Guard {
// ^ "declare class" = "this class exists (it's written in index.js); here is its shape".
  /** Throws if the rules have mistakes, listing each one with its line number. */
  constructor(path: string, options?: Omit<GuardOptions, "path" | "text">);
  // ^ Way 1 to build it: a path, plus options without path/text (Omit removes those fields).
  constructor(options: GuardOptions);
  // ^ Way 2: one options object.
  policyFor(tool: string, args?: Record<string, unknown> | null): Policy;
  // ^ policyFor takes a tool name and optional arguments, and gives back a Policy.
  /** Checks the rules, asks if needed, and only then runs the tool. Returns a [BLOCKED] or [DENIED] message if it did not run. */
  call<A extends Record<string, unknown>, R>(tool: string, func: Tool<A, R>, args?: A): Promise<R | string>;
  // ^ call takes a tool name, the tool, and its arguments; later gives back the tool's result or a message (string).
  /** Wraps tools so every call goes through the guard. */
  wrap<T extends Array<(args: any) => any>>(
  // ^ wrap takes a list of tool functions...
    funcs: [...T],
    // ^ (funcs = that list, kept with each tool's exact type)
  ): { [K in keyof T]: (args?: Parameters<T[K]>[0]) => Promise<Awaited<ReturnType<T[K]>> | string> };
  // ^ ...and gives back a list of guarded tools, each keeping its own argument and result types (plus a possible message).
  /** [true, ""] if the text is fine, or [false, phrase] with the banned phrase found. */
  checkText(text: string): [boolean, string];
  // ^ checkText: text in, [ok?, phrase] out.
  /** Check text the AI is about to read for prompt-injection tricks (needs `protect: injection`). */
  checkInput(text: string): [boolean, string];
  // ^ checkInput: text in, [ok?, trick] out.
  /** Hide secrets and personal data named in `protect:` rules, as "[hidden email]" and so on. */
  redact(text: string): { text: string; hidden: string[] };
  // ^ redact: text in, { text, hidden } out.
  /** The reminders a user message triggers, each only once. */
  reminders(userText: string): string[];
  // ^ reminders: text in, a list of texts out.
}
// ^ End of this block.

/** First blocked word or phrase found in the text, or "". Catches k1ll, k i l l, kiiill and killing, but not "skill". */
export declare function findWord(text: string, words: string[]): string;
// ^ findWord: text and a word list in, the word found (or "") out.
/** Counts locks (enforced), settings (define: names the app reads) and guides (advice for the AI). */
export declare function classify(rulesText: string, settings?: string[]): { locks: number; settings: number; guides: number };
// ^ classify: rule text and optional settings in, three counts out.
export declare function cleanName(name: string): string;
// ^ cleanName: text in, tidied text out.
export declare const terminalAsk: AskFunction;
// ^ terminalAsk is an AskFunction.
export declare const ENGINE: "rust";
// ^ ENGINE is always exactly the text "rust".
