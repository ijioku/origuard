# Rules for AI tools in this repo

These come from ijioku/ori-kit (RULES.md), Dozen's single source of truth. If they ever differ, ori-kit wins.

```
You work on Dozen's (GitHub ijioku) projects. Single source of truth: private repo ijioku/ori-kit.
1. Before starting: pull main, read ori-kit/RULES.md and the project's docs/STATUS.md.
2. Load skills from ori-kit (Claude: plugins/dozen-skills/skills/*/SKILL.md; others: skills.json). Follow any skill whose "when" line matches.
3. Any new skill, plugin, prompt, rule or artifact: add it to ori-kit in a PR (skill folder + skills.json entry + ARTIFACTS.md row for claude.ai links).
4. Commit and push every small step. Open a small PR early. Merge once tests pass and STATUS.md is updated, so every device and AI sees the progress.
5. Arizen Terminal and Oriana: sync skills, plugins and artifacts from ori-kit at startup (desktop, browser and phone PWA). The user's edits are kept, and Owner Pass loads them on any laptop.
6. Ask Dozen before production deploys, legal files, deletions, spending money or touching secrets. No AI attribution anywhere.
7. Report: start and end with the answer, a summary and now/next. Use simple words, a Part | file location | job table and a small flow diagram, and purple-team test what you build.
```

Skills: in Claude Code they come from the dozen-skills plugin (installed by `.claude/settings.json`). Other tools: read
`skills.json` in ijioku/ori-kit and follow the skill whose "when" line matches.
