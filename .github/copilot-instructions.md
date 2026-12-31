# Copilot Instructions for secure-action-inputs

## Project overview

This is a GitHub Action (Node.js, zero runtime dependencies) that scans GitHub Actions event payloads for security threats: hidden Unicode, BIDI/Trojan-Source, shell injection, path traversal, script injection, template injection, homoglyphs, and AI prompt injection.

## Architecture

- **`src/scanner.js`** — pure detection logic; exports `scanString`, `scanValue`, and individual `check*` functions.
- **`src/main.js`** — action entry point; reads the event payload, calls the scanner, writes `$GITHUB_STEP_SUMMARY`, posts PR/issue comments, and sets the exit code.
- **`src/ignore.js`** — parses the `ignore` input and filters findings. The list must only come from the workflow input, never from the event payload.
- **`dist/index.js`** — bundled output (built with `@vercel/ncc`). **Always rebuild after editing `src/`.**
- **`__tests__/scanner.test.js`** — Jest unit tests for the scanner.
- **`__tests__/main.test.js`** — runs the action as a child process and checks outputs, summary and exit code.

## Conventions

- Zero runtime dependencies. Use only Node.js built-ins (`fs`, `https`, etc.).
- All user-controlled content rendered into Markdown/HTML must be HTML-escaped (`escapeHtml`) to prevent injection.
- Run `npm test` then `npm run build` after every source change.
- Commit `dist/index.js` alongside source changes.
- The action uses `node24` runtime.

## Key env vars (in GitHub Actions context)

| Variable | Purpose |
|---|---|
| `GITHUB_EVENT_PATH` | Path to the JSON event payload |
| `GITHUB_STEP_SUMMARY` | Path to write Job Summary Markdown |
| `GITHUB_OUTPUT` | Path to write the outputs; numbers and fixed words only, never event content |
| `GITHUB_REPOSITORY` | `owner/repo` for API calls |
| `INPUT_SHOW-CONTEXT` | Boolean: show context snippets |
| `INPUT_POST-COMMENT` | Boolean: post PR/issue comment |
| `INPUT_GITHUB-TOKEN` | Token for GitHub API calls |
| `INPUT_IGNORE` | Ignore list, one entry per line |
