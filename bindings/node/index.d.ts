// Types for OriGuard in TypeScript.

/** "allow" runs the tool, "ask" needs a human yes, "block" never runs it. */
export type Policy = "allow" | "ask" | "block";

/** Asks a human about a tool call. Return true (or a promise of true) for yes; anything else is no. */
export type AskFunction = (tool: string, details: Record<string, unknown>) => boolean | Promise<boolean>;

export interface GuardOptions {
  /** Path to a .zen file. */
  path?: string;
  /** Rule text, used when no path is given. */
  text?: string;
  /** How to ask a human. Defaults to typing "yes" in the terminal. */
  onAsk?: AskFunction;
  /** File where every decision is written (tool name and outcome only, never values). */
  auditLog?: string;
}

/** A tool: one object of named arguments in, any result out. */
export type Tool<A extends Record<string, unknown> = Record<string, any>, R = unknown> = (args: A) => R | Promise<R>;

export declare class Guard {
  /** Throws if the rules have mistakes, listing each one with its line number. */
  constructor(path: string, options?: Omit<GuardOptions, "path" | "text">);
  constructor(options: GuardOptions);
  policyFor(tool: string, args?: Record<string, unknown> | null): Policy;
  /** Checks the rules, asks if needed, and only then runs the tool. Returns a [BLOCKED] or [DENIED] message if it did not run. */
  call<A extends Record<string, unknown>, R>(tool: string, func: Tool<A, R>, args?: A): Promise<R | string>;
  /** Start a fresh chat: `send_email after read_web` rules forget what was read. Rate limits keep counting. */
  newChat(): void;
  /** Wraps tools so every call goes through the guard. */
  wrap<T extends Array<(args: any) => any>>(
    funcs: [...T],
  ): { [K in keyof T]: (args?: Parameters<T[K]>[0]) => Promise<Awaited<ReturnType<T[K]>> | string> };
  /** [true, ""] if the text is fine, or [false, phrase] with the banned phrase found. */
  checkText(text: string): [boolean, string];
  /** Check text the AI is about to read for prompt-injection tricks (needs `protect: injection`). */
  checkInput(text: string): [boolean, string];
  /** Hide secrets and personal data named in `protect:` rules, as "[hidden email]" and so on. */
  redact(text: string): { text: string; hidden: string[] };
  /** The reminders a user message triggers, each only once. */
  reminders(userText: string): string[];
}

/** First blocked word or phrase found in the text, or "". Catches k1ll, k i l l, kiiill and killing, but not "skill". */
export declare function findWord(text: string, words: string[]): string;
/** Counts locks (enforced), settings (define: names the app reads) and guides (advice for the AI). */
export declare function classify(rulesText: string, settings?: string[]): { locks: number; settings: number; guides: number };
export declare function cleanName(name: string): string;
export declare const terminalAsk: AskFunction;
export declare const ENGINE: "rust";
