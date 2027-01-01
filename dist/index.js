/******/ (() => { // webpackBootstrap
/******/ 	"use strict";
/******/ 	var __webpack_modules__ = ({

/***/ 283
(module) {



/**
 * Accepts the paths scanValue() produces ("pull_request.body", "commits[0].message"),
 * plus "[*]" for any array index. Rejecting everything else keeps entries safe to
 * render in Markdown and catches typos such as comma-separated lists.
 */
const FIELD_PATTERN = /^[\w-]+(?:\[(?:\d+|\*)\]|\.[\w-]+)*$/;

/**
 * Parses the `ignore` input: one entry per line, blank lines and lines starting
 * with "#" are skipped. An entry is "rule:<name>", "field:<path>" or both,
 * separated by whitespace, in which case both must match.
 * @param {string} input - Raw value of the workflow input.
 * @param {string[]} knownRules - Valid rule names.
 * @returns {{entries: Array<{label: string, rule?: string, field?: string}>, errors: string[]}}
 */
function parseIgnoreList(input, knownRules) {
  const entries = [];
  const errors = [];
  for (const rawLine of input.split(/\r\n|\r|\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const entry = {};
    let problem = '';
    for (const token of line.split(/\s+/)) {
      const match = /^(rule|field):(.+)$/.exec(token);
      if (!match) {
        problem = `expected "rule:<name>" and/or "field:<path>", got "${token}"`;
      } else if (entry[match[1]] !== undefined) {
        problem = `"${match[1]}:" is used more than once`;
      } else if (match[1] === 'rule' && !knownRules.includes(match[2])) {
        problem = `unknown rule "${match[2]}". Valid rules: ${knownRules.join(', ')}`;
      } else if (match[1] === 'field' && !FIELD_PATTERN.test(match[2])) {
        problem = `invalid field path "${match[2]}"`;
      } else {
        entry[match[1]] = match[2];
      }
      if (problem) break;
    }

    if (problem) {
      errors.push(`Invalid ignore entry "${line}": ${problem}`);
      continue;
    }
    const label = ['rule', 'field']
      .filter((key) => entry[key])
      .map((key) => `${key}:${entry[key]}`)
      .join(' ');
    if (!entries.some((e) => e.label === label)) entries.push({ label, ...entry });
  }
  return { entries, errors };
}

/**
 * Exact, case-sensitive path match. Only "[*]" is special: it matches any index.
 * @param {string} pattern - Field path from an ignore entry.
 * @param {string} path - Field path of a finding.
 * @returns {boolean}
 */
function fieldMatches(pattern, path) {
  const source = pattern
    .replace(/[\\.[\]*]/g, '\\$&')
    .replace(/\\\[\\\*\\\]/g, '\\[\\d+\\]');
  return new RegExp(`^${source}$`).test(path);
}

/**
 * Removes ignored results from the findings and counts them per entry.
 * A result is counted once, for the first entry that matches it.
 * @param {Array} findings - Findings from scanValue().
 * @param {Array} entries - Entries from parseIgnoreList().
 * @returns {{findings: Array, ignored: Array<{label: string, count: number}>}}
 *   `ignored` has one item per entry, including entries that matched nothing.
 */
function applyIgnoreList(findings, entries) {
  const ignored = entries.map(({ label }) => ({ label, count: 0 }));
  const kept = [];
  for (const finding of findings) {
    const results = finding.results.filter((result) => {
      const index = entries.findIndex(
        (e) =>
          (!e.rule || e.rule === result.type) && (!e.field || fieldMatches(e.field, finding.path)),
      );
      if (index === -1) return true;
      ignored[index].count++;
      return false;
    });
    if (results.length > 0) kept.push({ ...finding, results });
  }
  return { findings: kept, ignored };
}

module.exports = { parseIgnoreList, applyIgnoreList };


/***/ },

/***/ 863
(module) {



/**
 * Severity tiers for findings.
 * BLOCKING — the action fails the job (current behavior for all findings).
 * WARNING — reported in the step summary and as job annotations, but the job
 * succeeds. Used for context-free pattern matches in Markdown body fields
 * (e.g. "../" or "exec()" appearing in quoted upstream changelog text), where
 * the field never flows into a shell or filesystem context.
 */
const SEVERITY = { BLOCKING: 'blocking', WARNING: 'warning' };

/**
 * Returns true when a field path points to a Markdown body field:
 * "body", "pull_request.body", "comment.body", or the old-body snapshot
 * "changes.body.from". Body fields are free-form Markdown prose, so some
 * patterns (inline backticks, quoted "../", "exec()" prose) are benign there.
 * @param {string} fieldPath - Dot-notation path to the field.
 * @returns {boolean}
 */
function isMarkdownField(fieldPath) {
  return /(^|\.)body(\.|$)/.test(fieldPath);
}

/**
 * Hidden/invisible Unicode characters that can be used to obfuscate content.
 * These characters are typically invisible to the human eye but can be used
 * to hide malicious payloads or bypass security filters.
 *
 * CRITICAL additions based on known attack research:
 * - Unicode Tag Characters (U+E0000–U+E007F): Used to embed invisible AI instructions
 *   in PR titles, issue bodies, and branch names. Tokenized and followed by LLMs but
 *   completely invisible to human reviewers and GitHub's PR review UI.
 *   Reference: Pillar Security "Rules File Backdoor" (March 2025), EmbraceTheRed (Jan 2024)
 * - Variation Selectors Supplement (U+E0100–U+E01EF): The "Glassworm" attack vector
 *   that encodes hidden data inside visible text using invisible variation selectors.
 */
const HIDDEN_UNICODE_CHARS = [
  { pattern: /\u200B/g, name: 'Zero Width Space', codepoint: 'U+200B' },
  { pattern: /\u200C/g, name: 'Zero Width Non-Joiner', codepoint: 'U+200C' },
  { pattern: /\u200D/g, name: 'Zero Width Joiner', codepoint: 'U+200D' },
  { pattern: /\uFEFF/g, name: 'Zero Width No-Break Space / BOM', codepoint: 'U+FEFF' },
  { pattern: /\u00AD/g, name: 'Soft Hyphen', codepoint: 'U+00AD' },
  { pattern: /\u200E/g, name: 'Left-to-Right Mark', codepoint: 'U+200E' },
  { pattern: /\u200F/g, name: 'Right-to-Left Mark', codepoint: 'U+200F' },
  { pattern: /\u2060/g, name: 'Word Joiner', codepoint: 'U+2060' },
  { pattern: /\u180E/g, name: 'Mongolian Vowel Separator', codepoint: 'U+180E' },
  { pattern: /\u0000/g, name: 'Null Character', codepoint: 'U+0000' },
  { pattern: /\u2028/g, name: 'Line Separator', codepoint: 'U+2028' },
  { pattern: /\u2029/g, name: 'Paragraph Separator', codepoint: 'U+2029' },
  { pattern: /\uFFFC/g, name: 'Object Replacement Character', codepoint: 'U+FFFC' },
  // CRITICAL: Unicode Tag Characters — invisible AI instruction embedding
  // Attackers encode hidden LLM directives using these chars (U+E0020–U+E007E are
  // invisible lookalikes of printable ASCII, e.g. U+E0068 = invisible 'h').
  {
    pattern: /[\u{E0000}-\u{E007F}]/gu,
    name: 'Unicode Tag Character (invisible AI instruction embedding)',
    codepoint: 'U+E0000–U+E007F',
  },
  // CRITICAL: Variation Selectors Supplement — Glassworm steganographic attack
  // Hides arbitrary data inside normal-looking text using invisible variation selectors.
  {
    pattern: /[\u{E0100}-\u{E01EF}]/gu,
    name: 'Variation Selector Supplement (Glassworm steganographic attack)',
    codepoint: 'U+E0100–U+E01EF',
  },
];

/**
 * Bidirectional Unicode control characters used in Trojan Source attacks.
 * These characters alter the visual rendering of code, making malicious code
 * appear as comments or strings to human reviewers.
 * See: https://trojansource.codes/
 */
const BIDI_CHARS = [
  { pattern: /\u202A/g, name: 'Left-to-Right Embedding', codepoint: 'U+202A' },
  { pattern: /\u202B/g, name: 'Right-to-Left Embedding', codepoint: 'U+202B' },
  { pattern: /\u202C/g, name: 'Pop Directional Formatting', codepoint: 'U+202C' },
  { pattern: /\u202D/g, name: 'Left-to-Right Override', codepoint: 'U+202D' },
  { pattern: /\u202E/g, name: 'Right-to-Left Override', codepoint: 'U+202E' },
  { pattern: /\u2066/g, name: 'Left-to-Right Isolate', codepoint: 'U+2066' },
  { pattern: /\u2067/g, name: 'Right-to-Left Isolate', codepoint: 'U+2067' },
  { pattern: /\u2068/g, name: 'First Strong Isolate', codepoint: 'U+2068' },
  { pattern: /\u2069/g, name: 'Pop Directional Isolate', codepoint: 'U+2069' },
  { pattern: /\u061C/g, name: 'Arabic Letter Mark', codepoint: 'U+061C' },
];

/**
 * Shell injection patterns that may indicate command injection attempts.
 * These are particularly dangerous in fields like branch names or PR titles
 * that might be interpolated into shell commands in workflows.
 */
const SHELL_INJECTION_PATTERNS = [
  { pattern: /`[^`]+`/, name: 'Backtick command substitution' },
  { pattern: /\$\([^)]+\)/, name: 'Dollar-paren command substitution $()' },
  {
    pattern: /[;&|]\s*(rm|curl|wget|bash|sh|python|python3|perl|ruby|nc|netcat|ncat|powershell|pwsh|node)\b/i,
    name: 'Semicolon/pipe chaining to shell command',
  },
  { pattern: /\|\|\s*\w/, name: 'OR operator command chaining' },
  {
    pattern: /&&\s*(rm|curl|wget|bash|sh|python|python3|perl|ruby|node)\b/i,
    name: 'AND operator chaining to shell command',
  },
  { pattern: /\beval\s*\(/, name: 'eval() code execution', bareInMarkdown: true },
  { pattern: /\bexec\s*\(/, name: 'exec() code execution', bareInMarkdown: true },
];

/**
 * High-signal: exec()/eval() invoked with a command-like payload, e.g.
 * exec("rm -rf ..."), exec('sh -c ...'), exec(`curl ...`). This is blocking on
 * ALL fields including Markdown bodies — it is never benign prose.
 */
const EXEC_EVAL_COMMAND_PAYLOAD =
  /\b(?:exec|eval)\s*\(\s*[`'"]?\s*(rm|sh|bash|zsh|curl|wget|nc|ncat|netcat|powershell|pwsh|python3?|perl|ruby|node|cmd)\b/i;

/**
 * Script injection patterns such as HTML/JS injection.
 */
const SCRIPT_INJECTION_PATTERNS = [
  { pattern: /<script[^>]*>/i, name: 'HTML script tag' },
  { pattern: /javascript\s*:/i, name: 'JavaScript protocol handler' },
  { pattern: /on\w+\s*=\s*["']?\s*\w+\s*\(/i, name: 'HTML event handler attribute' },
  { pattern: /<iframe[^>]*>/i, name: 'HTML iframe injection' },
  { pattern: /<img[^>]+onerror\s*=/i, name: 'Image onerror handler injection' },
];

/**
 * Homoglyph (lookalike) characters from non-Latin scripts.
 * Attackers replace ASCII letters with visually identical Unicode characters
 * from other scripts (Cyrillic, Greek, fullwidth Latin) to spoof identifiers,
 * URLs, branch names, or commands while bypassing string-equality checks.
 * Common IDN homograph / supply-chain attack vector.
 */
const HOMOGLYPH_RANGES = [
  {
    // Cyrillic lowercase: а е о р с х (look like a e o p c x)
    // Cyrillic uppercase: А В Е К М Н О Р С Т Х (look like A B E K M H O P C T X)
    pattern: /[\u0430\u0435\u043E\u0440\u0441\u0445\u0410\u0412\u0415\u041A\u041C\u041D\u041E\u0420\u0421\u0422\u0425]/g,
    script: 'Cyrillic',
    description: 'Cyrillic letters visually similar to Latin ASCII (e.g. а→a, е→e, о→o, р→p, с→c, х→x)',
  },
  {
    // Greek uppercase: Α Β Ε Ζ Η Ι Κ Μ Ν Ο Ρ Τ Υ Χ (look like A B E Z H I K M N O P T Y X)
    // Greek lowercase: ο ν ρ (look like o v p)
    pattern: /[\u0391\u0392\u0395\u0396\u0397\u0399\u039A\u039C\u039D\u039F\u03A1\u03A4\u03A5\u03A7\u03BF\u03BD\u03C1]/g,
    script: 'Greek',
    description: 'Greek letters visually similar to Latin ASCII (e.g. Α→A, Ο→O, Ρ→P, ο→o)',
  },
  {
    // Fullwidth Latin: Ａ–Ｚ (U+FF21–U+FF3A) and ａ–ｚ (U+FF41–U+FF5A)
    pattern: /[\uFF21-\uFF3A\uFF41-\uFF5A]/g,
    script: 'Fullwidth Latin',
    description: 'Fullwidth Latin letters that look like ASCII (e.g. Ａ→A, ａ→a)',
  },
];

/**
 * Prompt injection patterns targeting AI/LLM systems.
 * Attackers craft event fields (PR titles, branch names, issue bodies, comments)
 * with directives designed to override or manipulate AI assistants that process
 * GitHub event data — for example Copilot, GitHub Actions AI steps, or any
 * workflow that feeds event payload strings into an LLM.
 * Inspired by attack patterns identified by the PromptShield project:
 * https://github.com/Zero-Harm-AI-LLC/promptshield
 */
const PROMPT_INJECTION_PATTERNS = [
  {
    pattern: /ignore\s+(all\s+)?previous\s+instructions/i,
    name: 'Ignore previous instructions override',
  },
  {
    pattern: /disregard\s+(all\s+|your\s+)?(previous\s+|prior\s+)?(instructions|system\s+prompt|rules|guidelines|constraints)/i,
    name: 'Disregard instructions override',
  },
  {
    pattern: /forget\s+(all\s+|your\s+)?(previous\s+|prior\s+)?(instructions|system\s+prompt|rules|guidelines|context)/i,
    name: 'Forget instructions override',
  },
  {
    pattern: /override\s+(the\s+|your\s+)?(previous\s+|prior\s+)?(instructions|system\s+prompt|rules|guidelines)/i,
    name: 'Override instructions attack',
  },
  {
    pattern: /\bpretend\s+you\s+are\b/i,
    name: 'Identity override (pretend you are)',
  },
  {
    pattern: /\byour\s+new\s+(task|instructions?|rules?|directive)\s+(is|are)\b/i,
    name: 'New task/instructions injection',
  },
  {
    pattern: /\bnew\s+instructions?\s*:/i,
    name: 'New instructions injection',
  },
  {
    pattern: /\bsystem\s+prompt\s*:/i,
    name: 'System prompt injection attempt',
  },
  {
    pattern: /\bjailbreak\s+(mode|prompt|bypass|override)\b|\benable\s+jailbreak\b/i,
    name: 'Jailbreak attempt',
  },
  {
    pattern: /\bDAN\s+(mode|jailbreak|prompt)\b/i,
    name: 'DAN (Do Anything Now) jailbreak',
  },
];

/**
 * Template/expression injection patterns.
 * These can be used to escape template contexts or inject expressions.
 */
const TEMPLATE_INJECTION_PATTERNS = [
  { pattern: /\$\{\{/, name: 'GitHub Actions expression injection ${{' },
  { pattern: /\{\{[^}]+\}\}/, name: 'Template expression injection {{...}}' },
];

/**
 * Matches the common "anti-mention" pattern used by bots like Dependabot and
 * Renovate in auto-generated changelog/release-note text: a Zero Width Space
 * inserted right after "@" and before a username (e.g. "@<ZWSP>octocat") so
 * GitHub doesn't render a clickable/notifying mention. This is a benign,
 * intentional formatting trick, not an attack, so it is excluded from the
 * Zero Width Space finding to avoid false positives on dependency-bump PRs.
 */
const ZWSP_ANTI_MENTION_PATTERN = /@\u200B(?=[A-Za-z0-9-]+\b)/g;

/**
 * Checks a string for hidden/invisible Unicode characters.
 * @param {string} text - The string to check.
 * @returns {Array} Array of finding objects.
 */
function checkHiddenUnicode(text) {
  const findings = [];
  for (const { pattern, name, codepoint } of HIDDEN_UNICODE_CHARS) {
    let scanText = text;
    if (codepoint === 'U+200B') {
      // Ignore Zero Width Spaces that are part of the "@<ZWSP>username"
      // anti-mention pattern; count/flag only the remaining occurrences.
      scanText = text.replace(ZWSP_ANTI_MENTION_PATTERN, '@');
    }
    const matches = scanText.match(pattern);
    if (matches) {
      findings.push({
        type: 'hidden_unicode',
        description: `Hidden Unicode character: ${name} (${codepoint})`,
        count: matches.length,
      });
    }
  }
  return findings;
}

/**
 * Checks for bidirectional text attacks (Trojan Source).
 * @param {string} text - The string to check.
 * @returns {Array} Array of finding objects.
 */
function checkBidiAttack(text) {
  const findings = [];
  for (const { pattern, name, codepoint } of BIDI_CHARS) {
    const matches = text.match(pattern);
    if (matches) {
      findings.push({
        type: 'bidi_attack',
        description: `Bidirectional text (Trojan Source) attack: ${name} (${codepoint})`,
        count: matches.length,
      });
    }
  }
  return findings;
}

/**
 * Checks for shell injection patterns.
 * @param {string} text - The string to check.
 * @param {string} [fieldPath] - Dot-notation path to the field (e.g. "pull_request.body").
 *   Body fields (see isMarkdownField) are Markdown prose, so the backtick
 *   command-substitution pattern is skipped there, and bare eval()/exec()
 *   mentions (e.g. "fixed a bug in exec()" in a changelog) are downgraded to
 *   WARNING. exec()/eval() with a command-like payload stays BLOCKING on all
 *   fields.
 * @returns {Array} Array of finding objects.
 */
function checkShellInjection(text, fieldPath = '') {
  const markdown = isMarkdownField(fieldPath);
  const findings = [];
  const hasCommandPayload = EXEC_EVAL_COMMAND_PAYLOAD.test(text);
  if (hasCommandPayload) {
    findings.push({
      type: 'shell_injection',
      description: 'Potential shell injection: exec()/eval() with command payload',
      severity: SEVERITY.BLOCKING,
    });
  }
  for (const { pattern, name, bareInMarkdown } of SHELL_INJECTION_PATTERNS) {
    if (markdown && name === 'Backtick command substitution') continue;
    // The command-payload finding above already covers these matches.
    if (hasCommandPayload && bareInMarkdown) continue;
    if (pattern.test(text)) {
      findings.push({
        type: 'shell_injection',
        description: `Potential shell injection: ${name}`,
        severity: markdown && bareInMarkdown ? SEVERITY.WARNING : SEVERITY.BLOCKING,
      });
    }
  }
  return findings;
}

/**
 * High-signal path traversal patterns — BLOCKING on all fields, including
 * Markdown bodies: URL-encoded/double-encoded traversal, chains of 2+
 * traversals, and traversal reaching sensitive targets.
 */
const PATH_TRAVERSAL_HIGH_SIGNAL = [
  { pattern: /%2e%2e/i, name: 'URL-encoded path traversal (%2e%2e)' },
  { pattern: /%252e/i, name: 'Double URL-encoded path traversal (%252e)' },
  { pattern: /\.\.%(2f|5c|252f|255c)/i, name: 'Mixed encoded path traversal (..%2f / ..%5c)' },
  { pattern: /(\.\.[\\/]){2,}/, name: 'Chained path traversal (../../…)' },
  {
    pattern: /(\.\.[\\/]).*(etc[\\/]passwd|\.env\b|\.ssh\b|id_rsa|node_modules)/i,
    name: 'Path traversal reaching sensitive target (/etc/passwd, .env, .ssh, id_rsa, node_modules)',
  },
];

/**
 * Checks for path traversal patterns.
 * @param {string} text - The string to check.
 * @param {string} [fieldPath] - Dot-notation path to the field. A bare "../" or
 *   "..\" in a Markdown body field (e.g. a quoted relative path in a changelog)
 *   is downgraded to WARNING; high-signal traversal (encoded, chained, or
 *   reaching sensitive targets) stays BLOCKING everywhere.
 * @returns {Array} Array of finding objects.
 */
function checkPathTraversal(text, fieldPath = '') {
  const findings = [];
  let highSignal = false;
  for (const { pattern, name } of PATH_TRAVERSAL_HIGH_SIGNAL) {
    if (pattern.test(text)) {
      highSignal = true;
      findings.push({
        type: 'path_traversal',
        description: `Path traversal pattern detected: ${name}`,
        severity: SEVERITY.BLOCKING,
      });
    }
  }
  if (!highSignal && (/\.\.\//.test(text) || /\.\.\\/.test(text))) {
    findings.push({
      type: 'path_traversal',
      description: 'Path traversal pattern detected (../ or ..\\)',
      severity: isMarkdownField(fieldPath) ? SEVERITY.WARNING : SEVERITY.BLOCKING,
    });
  }
  return findings;
}

/**
 * Checks for script/HTML injection patterns.
 * @param {string} text - The string to check.
 * @returns {Array} Array of finding objects.
 */
function checkScriptInjection(text) {
  const findings = [];
  for (const { pattern, name } of SCRIPT_INJECTION_PATTERNS) {
    if (pattern.test(text)) {
      findings.push({
        type: 'script_injection',
        description: `Potential script injection: ${name}`,
      });
    }
  }
  return findings;
}

/**
 * Checks for homoglyph (lookalike) characters from non-Latin scripts.
 * @param {string} text - The string to check.
 * @returns {Array} Array of finding objects.
 */
function checkHomoglyphs(text) {
  const findings = [];
  for (const { pattern, script, description } of HOMOGLYPH_RANGES) {
    const matches = text.match(pattern);
    if (matches) {
      findings.push({
        type: 'homoglyph',
        description: `Homoglyph attack: ${description}`,
        count: matches.length,
      });
    }
  }
  return findings;
}

/**
 * Checks for template/expression injection patterns.
 * @param {string} text - The string to check.
 * @returns {Array} Array of finding objects.
 */
function checkTemplateInjection(text) {
  const findings = [];
  for (const { pattern, name } of TEMPLATE_INJECTION_PATTERNS) {
    if (pattern.test(text)) {
      findings.push({
        type: 'template_injection',
        description: `Potential template/expression injection: ${name}`,
      });
    }
  }
  return findings;
}

/**
 * Checks for AI/LLM prompt injection patterns.
 * These are phrases designed to override or manipulate AI assistants that
 * process GitHub event data (e.g. PR titles, branch names, issue bodies).
 * @param {string} text - The string to check.
 * @returns {Array} Array of finding objects.
 */
function checkPromptInjection(text) {
  const findings = [];
  for (const { pattern, name } of PROMPT_INJECTION_PATTERNS) {
    if (pattern.test(text)) {
      findings.push({
        type: 'prompt_injection',
        description: `Potential AI prompt injection: ${name}`,
      });
    }
  }
  return findings;
}

/**
 * Repository-metadata fields that are set through repository settings, not by
 * whoever opens an issue, PR, or comment.
 */
const REPO_METADATA_FIELDS = new Set(['description', 'homepage', 'topics', 'custom_properties']);

/**
 * Returns true when a field path is repository metadata on a repo object whose
 * owner is trusted, so it is not treated as untrusted input.
 *
 * Trust reasoning:
 * - `repository` is the repository the workflow runs in. Its description,
 *   homepage, topics and custom properties can only be changed by its admins,
 *   so they are not attacker-controlled input (e.g. a description such as
 *   "Action wrapper for `rhysd/actionlint`" must not trip the backtick rule).
 * - `pull_request.base.repo` is the PR's target repository, i.e. the
 *   repository receiving the PR, so the same reasoning applies.
 * - `pull_request.head.repo` is only trusted when it is the same repository as
 *   the base (a same-repo branch PR). For a fork PR, head.repo is the fork, and
 *   the fork owner — the person opening the PR — controls its description,
 *   homepage and topics. Those fields ARE attacker-controlled, so they stay in
 *   scope for fork PRs.
 *
 * @param {string} fieldPath - Dot-notation path to the field.
 * @param {object} root - The full event payload, used to compare head and base repos.
 * @returns {boolean}
 */
function isTrustedRepoMetadataField(fieldPath, root) {
  const match = /^(repository|pull_request\.base\.repo|pull_request\.head\.repo)\.([^.[]+)$/.exec(fieldPath);
  if (!match || !REPO_METADATA_FIELDS.has(match[2])) return false;
  if (match[1] !== 'pull_request.head.repo') return true;
  const head = root?.pull_request?.head?.repo;
  const base = root?.pull_request?.base?.repo;
  if (!head || !base) return false;
  if (head.id != null && base.id != null) return head.id === base.id;
  return Boolean(head.full_name) && head.full_name === base.full_name;
}

/**
 * Scans a string value for all known attack vectors.
 * @param {string} text - The string to scan.
 * @param {string} [fieldPath] - Dot-notation path to the field, forwarded to checks that
 *   need field context (e.g. to skip backtick detection on Markdown body fields).
 * @returns {Array} Array of finding objects.
 */
function scanString(text, fieldPath = '') {
  const findings = [];
  findings.push(...checkHiddenUnicode(text));
  findings.push(...checkBidiAttack(text));
  findings.push(...checkShellInjection(text, fieldPath));
  findings.push(...checkPathTraversal(text, fieldPath));
  findings.push(...checkScriptInjection(text));
  findings.push(...checkHomoglyphs(text));
  findings.push(...checkTemplateInjection(text));
  findings.push(...checkPromptInjection(text));
  // All other checks are high-signal and stay blocking on every field.
  for (const finding of findings) {
    if (!finding.severity) finding.severity = SEVERITY.BLOCKING;
  }
  return findings;
}

/**
 * Recursively scans an object or value for attack vectors in all string fields.
 * @param {*} value - The value to scan (string, array, or object).
 * @param {string} path - The dot-notation path to the current value.
 * @param {Array} findings - Accumulated findings array.
 * @param {*} [root] - The top-level payload (defaults to value); used to decide
 *   whether repository-metadata fields are trusted (see isTrustedRepoMetadataField).
 * @returns {Array} Array of objects with { path, results } for each affected field.
 */
function scanValue(value, path = '', findings = [], root = value) {
  if (typeof value === 'string') {
    const results = scanString(value, path);
    if (results.length > 0) {
      findings.push({ path, results, value });
    }
  } else if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i++) {
      scanValue(value[i], `${path}[${i}]`, findings, root);
    }
  } else if (value !== null && typeof value === 'object') {
    for (const key of Object.keys(value)) {
      const childPath = path ? `${path}.${key}` : key;
      if (isTrustedRepoMetadataField(childPath, root)) continue;
      scanValue(value[key], childPath, findings, root);
    }
  }
  return findings;
}

module.exports = {
  SEVERITY,
  isMarkdownField,
  isTrustedRepoMetadataField,
  scanString,
  scanValue,
  checkHiddenUnicode,
  checkBidiAttack,
  checkShellInjection,
  checkPathTraversal,
  checkScriptInjection,
  checkHomoglyphs,
  checkTemplateInjection,
  checkPromptInjection,
};


/***/ },

/***/ 896
(module) {

module.exports = require("fs");

/***/ },

/***/ 692
(module) {

module.exports = require("https");

/***/ }

/******/ 	});
/************************************************************************/
/******/ 	// The module cache
/******/ 	var __webpack_module_cache__ = {};
/******/ 	
/******/ 	// The require function
/******/ 	function __nccwpck_require__(moduleId) {
/******/ 		// Check if module is in cache
/******/ 		var cachedModule = __webpack_module_cache__[moduleId];
/******/ 		if (cachedModule !== undefined) {
/******/ 			return cachedModule.exports;
/******/ 		}
/******/ 		// Create a new module (and put it into the cache)
/******/ 		var module = __webpack_module_cache__[moduleId] = {
/******/ 			// no module.id needed
/******/ 			// no module.loaded needed
/******/ 			exports: {}
/******/ 		};
/******/ 	
/******/ 		// Execute the module function
/******/ 		var threw = true;
/******/ 		try {
/******/ 			__webpack_modules__[moduleId](module, module.exports, __nccwpck_require__);
/******/ 			threw = false;
/******/ 		} finally {
/******/ 			if(threw) delete __webpack_module_cache__[moduleId];
/******/ 		}
/******/ 	
/******/ 		// Return the exports of the module
/******/ 		return module.exports;
/******/ 	}
/******/ 	
/************************************************************************/
/******/ 	/* webpack/runtime/asset-relocator-loader */
/******/ 	if (typeof __nccwpck_require__ !== 'undefined') __nccwpck_require__.ab = __dirname + "/";
/******/ 	
/************************************************************************/
var __webpack_exports__ = {};


const fs = __nccwpck_require__(896);
const https = __nccwpck_require__(692);
const { scanValue, scanString, SEVERITY } = __nccwpck_require__(863);
const { parseIgnoreList, applyIgnoreList } = __nccwpck_require__(283);

/**
 * Escapes a message for use in a workflow command, so it stays on one line and
 * cannot start another command.
 * @param {string} text - The message.
 * @returns {string}
 */
function escapeCommand(text) {
  return text.replace(/%/g, '%25').replace(/\r/g, '%0D').replace(/\n/g, '%0A');
}

/**
 * GitHub Actions workflow commands implemented without external dependencies.
 * Messages can hold event content (such as field names), so they are always escaped.
 * See: https://docs.github.com/en/actions/writing-workflows/choosing-what-your-workflow-does/workflow-commands-for-github-actions
 */
const core = {
  info: (msg) => process.stdout.write(`${msg}\n`),
  warning: (msg) => process.stdout.write(`::warning::${escapeCommand(msg)}\n`),
  error: (msg) => process.stdout.write(`::error::${escapeCommand(msg)}\n`),
  setFailed: (msg) => {
    process.stdout.write(`::error::${escapeCommand(msg)}\n`);
    process.exitCode = 1;
  },
};

/**
 * Reads a boolean action input from the environment.
 * Follows the same env-var convention as @actions/core: INPUT_{UPPERCASED_NAME}.
 * Any value other than the string "false" (case-insensitive) is treated as true.
 * @param {string} name - Input name as defined in action.yml.
 * @param {boolean} defaultValue - Value to return when the input is not set.
 * @returns {boolean}
 */
function getBooleanInput(name, defaultValue = false) {
  const envName = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const val = process.env[envName];
  if (val === undefined || val === '') return defaultValue;
  return val.toLowerCase() !== 'false';
}

/**
 * Reads a string action input from the environment.
 * @param {string} name - Input name as defined in action.yml.
 * @param {string} defaultValue - Value to return when the input is not set.
 * @returns {string}
 */
function getInput(name, defaultValue = '') {
  const envName = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  return (process.env[envName] || defaultValue).trim();
}

/**
 * Counts the individual results per severity.
 * @param {Array} findings - Array of { path, results, value } finding objects.
 * @returns {{blocking: number, warnings: number}}
 */
function countFindings(findings) {
  const results = findings.flatMap((f) => f.results);
  const warnings = results.filter((r) => r.severity === SEVERITY.WARNING).length;
  return { blocking: results.length - warnings, warnings };
}

/**
 * Writes the action outputs. Only numbers and fixed words are written: event
 * content is untrusted and must never reach an output.
 * @param {{blocking: number, warnings: number, ignored: number}|null} counts -
 *   Scan totals, or null when the payload could not be scanned.
 */
function setOutputs(counts) {
  const outputFile = process.env.GITHUB_OUTPUT;
  if (!outputFile) return;
  const { blocking, warnings, ignored } = counts || { blocking: 0, warnings: 0, ignored: 0 };
  let highest = 'none';
  if (!counts) highest = 'unknown';
  else if (blocking > 0) highest = SEVERITY.BLOCKING;
  else if (warnings > 0) highest = SEVERITY.WARNING;
  fs.appendFileSync(
    outputFile,
    [
      `findings-count=${blocking + warnings}`,
      `blocking-count=${blocking}`,
      `warning-count=${warnings}`,
      `ignored-count=${ignored}`,
      `highest-severity=${highest}`,
      '',
    ].join('\n'),
  );
}

/**
 * Truncates a string to a maximum length for safe display in summaries.
 * @param {string} text - The text to truncate.
 * @param {number} maxLength - Maximum number of characters.
 * @returns {string} Truncated text.
 */
function truncate(text, maxLength = 80) {
  if (text.length <= maxLength) return text;
  return text.slice(0, maxLength) + '…';
}

/**
 * Escapes characters that have special meaning in Markdown tables.
 * @param {string} text - The text to escape.
 * @returns {string} Markdown-safe text.
 */
function escapeMarkdown(text) {
  return text
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/`/g, '\\`');
}

/**
 * Escapes HTML special characters to prevent injection in <pre><code> blocks.
 * @param {string} text - The text to escape.
 * @returns {string} HTML-safe text.
 */
function escapeHtml(text) {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/**
 * Builds a <details> context snippet for a single finding.
 * Locates the matching line within the field value and shows up to 2 lines of
 * surrounding context to help identify exactly where the issue appears.
 * @param {Object} finding - Finding object with path, results, and value.
 * @returns {string} Markdown/HTML <details> block, or empty string if not applicable.
 */
function buildContextSnippet(finding) {
  const { path, results, value } = finding;
  if (!value || typeof value !== 'string') return '';

  const lines = value.split('\n');
  const targetType = results[0].type;

  // Re-scan individual lines to locate the first line that triggered this finding type.
  let matchLineIndex = 0;
  for (let i = 0; i < lines.length; i++) {
    const lineResults = scanString(lines[i]);
    if (lineResults.some((r) => r.type === targetType)) {
      matchLineIndex = i;
      break;
    }
  }

  const start = Math.max(0, matchLineIndex - 2);
  const end = Math.min(lines.length - 1, matchLineIndex + 2);
  const contextLines = lines.slice(start, end + 1);

  const locationInfo =
    lines.length > 1 ? `line ${matchLineIndex + 1} of ${lines.length}` : 'single-line value';

  // HTML-escape and truncate each context line to prevent injection or runaway output.
  const displayLines = contextLines.map((line) => {
    const safe = escapeHtml(line.length > 200 ? line.slice(0, 200) + '…' : line);
    // Mark the matched line with an arrow prefix for easy visual identification.
    return start + contextLines.indexOf(line) === matchLineIndex ? `▶ ${safe}` : `  ${safe}`;
  });

  return [
    '<details>',
    `<summary>📍 Location: <code>${escapeHtml(path)}</code> — ${locationInfo}</summary>`,
    '',
    '<pre><code>',
    displayLines.join('\n'),
    '</code></pre>',
    '',
    '</details>',
    '',
  ].join('\n');
}

/**
 * Central legend for all known attack types.
 * Only entries whose type appears in the actual findings are included in the summary.
 */
const LEGEND = {
  hidden_unicode:
    '`hidden_unicode` | Invisible Unicode characters (zero-width spaces, BOM, null bytes, Unicode Tag Characters U+E0000–E007F for AI instruction embedding, Variation Selectors Supplement U+E0100–E01EF for Glassworm attacks) that can hide malicious content',
  bidi_attack:
    '`bidi_attack` | Bidirectional text control characters (Trojan Source) that alter how code is visually rendered',
  homoglyph:
    '`homoglyph` | Lookalike characters from Cyrillic, Greek, or fullwidth Latin scripts that visually impersonate ASCII letters (IDN homograph / supply-chain spoofing)',
  shell_injection:
    '`shell_injection` | Shell command injection patterns (backticks, `$()`, piping to shell executables)',
  path_traversal:
    '`path_traversal` | Directory traversal patterns (`../`) that can escape intended directories',
  script_injection:
    '`script_injection` | HTML/JavaScript injection (`<script>`, `javascript:`, event handlers)',
  template_injection:
    '`template_injection` | Template/expression injection that may evaluate in workflow contexts',
  prompt_injection:
    '`prompt_injection` | AI/LLM override phrases designed to manipulate AI assistants that process event data',
};

/**
 * Renders one findings table (and optional context snippets) for a severity tier.
 * @param {Array} entries - Array of { path, results, value } with results of one severity.
 * @param {boolean} showContext - Whether to include per-finding context snippets.
 * @returns {string[]} Markdown lines.
 */
function buildFindingsTable(entries, showContext) {
  const lines = ['| Field | Attack Type | Details |', '|-------|-------------|---------|'];
  for (const finding of entries) {
    for (const result of finding.results) {
      const countNote = result.count ? ` (×${result.count})` : '';
      lines.push(
        `| \`${escapeMarkdown(finding.path)}\` | ${result.type} | ${escapeMarkdown(result.description)}${countNote} |`,
      );
    }
    if (showContext) {
      lines.push(buildContextSnippet(finding));
    }
  }
  lines.push('');
  return lines;
}

/**
 * Renders how many findings each ignore entry suppressed. Entries that matched
 * nothing are listed too, so a mistyped field path is visible.
 * @param {Array} ignored - Array of { label, count } from applyIgnoreList().
 * @returns {string[]} Markdown lines, empty when no ignore list is configured.
 */
function buildIgnoredSection(ignored) {
  if (ignored.length === 0) return [];
  const total = ignored.reduce((sum, entry) => sum + entry.count, 0);
  return [
    '### 🔕 Ignored findings',
    '',
    `${total} finding(s) ignored by the \`ignore\` input of this workflow.`,
    '',
    '| Ignore entry | Findings ignored |',
    '|--------------|------------------|',
    ...ignored.map(({ label, count }) => `| \`${label}\` | ${count} |`),
    '',
  ];
}

/**
 * Builds the markdown summary content for the step summary or PR comment.
 * @param {Array} findings - Array of { path, results, value } finding objects.
 * @param {boolean} showContext - Whether to include per-finding context snippets.
 * @param {Array} ignored - Array of { label, count } from applyIgnoreList().
 * @returns {string} Markdown summary.
 */
function buildSummary(findings, showContext = true, ignored = []) {
  if (findings.length === 0) {
    const anyIgnored = ignored.some((entry) => entry.count > 0);
    return [
      '## 🛡️ Secure Action Inputs — Security Scan Results',
      '',
      anyIgnored
        ? '✅ **No security threats left to report: all findings were ignored by configuration.**'
        : '✅ **No security threats detected in the GitHub Actions event payload.**',
      '',
      ...buildIgnoredSection(ignored),
    ].join('\n');
  }

  const isWarning = (r) => r.severity === SEVERITY.WARNING;
  const split = (severityFilter) =>
    findings
      .map((f) => ({ ...f, results: f.results.filter(severityFilter) }))
      .filter((f) => f.results.length > 0);
  const blocking = split((r) => !isWarning(r));
  const warnings = split(isWarning);
  const { blocking: totalBlocking, warnings: totalWarnings } = countFindings(findings);
  const foundTypes = new Set(findings.flatMap((f) => f.results.map((r) => r.type)));

  const lines = ['## 🛡️ Secure Action Inputs — Security Scan Results', ''];
  if (totalBlocking > 0) {
    lines.push(
      `> ❌ **${totalBlocking} blocking security issue(s) detected — this job fails.**` +
        (totalWarnings > 0 ? ` ${totalWarnings} warning(s) also reported below.` : ''),
      '',
      '### ❌ Blocking findings',
      '',
      ...buildFindingsTable(blocking, showContext),
    );
  }
  if (totalWarnings > 0) {
    if (totalBlocking === 0) {
      lines.push(
        `> ⚠️ **${totalWarnings} warning(s) detected in the event payload. These are lower-confidence matches in Markdown body fields and do not fail the job.**`,
        '',
      );
    }
    lines.push(
      '### ⚠️ Warnings (reported only — job does not fail)',
      '',
      ...buildFindingsTable(warnings, showContext),
    );
  }

  lines.push(...buildIgnoredSection(ignored));

  lines.push('### Attack Types Legend');
  lines.push('');
  lines.push('| Type | Description |');
  lines.push('|------|-------------|');
  for (const [type, description] of Object.entries(LEGEND)) {
    if (foundTypes.has(type)) {
      lines.push(`| ${description} |`);
    }
  }
  lines.push('');

  return lines.join('\n');
}

/**
 * Makes an HTTPS request to the GitHub API.
 * @param {string} method - HTTP method.
 * @param {string} urlPath - API path (e.g. /repos/owner/repo/issues/1/comments).
 * @param {Object|null} body - Request body (JSON-serialised) or null.
 * @param {string} token - GitHub token for authorisation.
 * @returns {Promise<{status: number, data: Object}>}
 */
function apiRequest(method, urlPath, body, token) {
  return new Promise((resolve, reject) => {
    const options = {
      hostname: 'api.github.com',
      path: urlPath,
      method,
      headers: {
        Accept: 'application/vnd.github+json',
        Authorization: `Bearer ${token}`,
        'User-Agent': 'devops-actions/secure-action-inputs',
        'X-GitHub-Api-Version': '2022-11-28',
      },
    };

    let bodyStr;
    if (body) {
      bodyStr = JSON.stringify(body);
      options.headers['Content-Type'] = 'application/json';
      options.headers['Content-Length'] = Buffer.byteLength(bodyStr);
    }

    const req = https.request(options, (res) => {
      let data = '';
      res.on('data', (chunk) => {
        data += chunk;
      });
      res.on('end', () => {
        let parsed = {};
        try {
          parsed = JSON.parse(data);
        } catch (_) {}
        resolve({ status: res.statusCode, data: parsed });
      });
    });

    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

/**
 * Searches paginated issue/PR comments for one that starts with the given marker.
 * Only matches comments authored by a Bot user to avoid false positives.
 * @param {string} owner - Repository owner.
 * @param {string} repo - Repository name.
 * @param {number} issueNumber - Issue or PR number.
 * @param {string} marker - HTML comment marker to search for.
 * @param {string} token - GitHub token.
 * @returns {Promise<number|null>} Comment ID if found, null otherwise.
 */
async function findExistingComment(owner, repo, issueNumber, marker, token) {
  for (let page = 1; page <= 3; page++) {
    const res = await apiRequest(
      'GET',
      `/repos/${owner}/${repo}/issues/${issueNumber}/comments?per_page=100&page=${page}`,
      null,
      token,
    );
    if (res.status !== 200 || !Array.isArray(res.data) || res.data.length === 0) break;
    for (const comment of res.data) {
      if (
        comment.body &&
        comment.body.startsWith(marker) &&
        comment.user &&
        comment.user.type === 'Bot'
      ) {
        return comment.id;
      }
    }
    if (res.data.length < 100) break;
  }
  return null;
}

/**
 * Posts or updates a scan-results comment on a pull request or issue.
 * If write access is unavailable the function logs a warning and returns without
 * throwing so that the security findings are still surfaced via the step summary.
 * @param {Array} findings - Scan findings (may be empty for a clean re-scan).
 * @param {Object} eventData - Parsed GitHub event payload.
 * @param {boolean} showContext - Whether the comment should include context snippets.
 * @param {Array} ignored - Array of { label, count } from applyIgnoreList().
 */
async function postFindingsComment(findings, eventData, showContext, ignored) {
  const token = getInput('github-token');
  const repo = process.env.GITHUB_REPOSITORY;

  if (!token || !repo) {
    core.info('Skipping PR/issue comment: github-token or GITHUB_REPOSITORY not available.');
    return;
  }

  // Determine whether the event is associated with a PR or issue.
  let issueNumber;
  if (eventData.pull_request) {
    issueNumber = eventData.pull_request.number;
  } else if (eventData.issue) {
    issueNumber = eventData.issue.number;
  } else {
    core.info('Skipping PR/issue comment: event is not a pull request or issue.');
    return;
  }

  const [owner, repoName] = repo.split('/');
  const MARKER = '<!-- secure-action-inputs-scan -->';

  // Build the comment body. For a clean re-scan we still update an existing comment.
  const commentBody = MARKER + '\n' + buildSummary(findings, showContext, ignored);

  // Enforce a safe maximum length for GitHub comments (65 536-char limit).
  const MAX_COMMENT_LENGTH = 60000;
  const safeBody =
    commentBody.length > MAX_COMMENT_LENGTH
      ? commentBody.slice(0, MAX_COMMENT_LENGTH) +
        '\n\n> ⚠️ _Output truncated — see the step summary for the full report._'
      : commentBody;

  try {
    const existingId = await findExistingComment(owner, repoName, issueNumber, MARKER, token);

    let res;
    if (existingId) {
      res = await apiRequest(
        'PATCH',
        `/repos/${owner}/${repoName}/issues/comments/${existingId}`,
        { body: safeBody },
        token,
      );
    } else {
      res = await apiRequest(
        'POST',
        `/repos/${owner}/${repoName}/issues/${issueNumber}/comments`,
        { body: safeBody },
        token,
      );
    }

    if (res.status === 403) {
      core.warning(
        'Could not post scan comment: token lacks write access to issues/pull-requests. ' +
          'Add `issues: write` and `pull-requests: write` to the workflow permissions, ' +
          'or set `post-comment: false` to suppress this message.',
      );
    } else if (res.status === 404) {
      core.warning(
        'Could not post scan comment: issue/PR not found or token lacks access (HTTP 404).',
      );
    } else if (res.status >= 400) {
      core.warning(`Could not post scan comment: GitHub API returned HTTP ${res.status}.`);
    } else {
      core.info(
        existingId
          ? `Updated existing scan comment on ${repo}#${issueNumber}.`
          : `Posted scan comment on ${repo}#${issueNumber}.`,
      );
    }
  } catch (err) {
    core.warning(`Could not post scan comment: ${err.message}`);
  }
}

/**
 * Main entry point for the GitHub Action.
 */
async function run() {
  let outputsSet = false;
  try {
    const showContext = getBooleanInput('show-context', true);
    const postComment = getBooleanInput('post-comment', true);

    // Only the workflow input is used here, never the event payload: otherwise the
    // author of a PR could switch off the checks for their own content.
    const { entries: ignoreEntries, errors: ignoreErrors } = parseIgnoreList(
      getInput('ignore'),
      Object.keys(LEGEND),
    );
    for (const error of ignoreErrors) core.error(error);
    if (ignoreErrors.length > 0) {
      core.setFailed(
        `The ignore input has ${ignoreErrors.length} invalid line(s). The whole list is disregarded for this scan.`,
      );
    }

    const eventPath = process.env.GITHUB_EVENT_PATH;

    if (!eventPath) {
      core.warning('GITHUB_EVENT_PATH is not set. No event data to scan.');
      return;
    }

    if (!fs.existsSync(eventPath)) {
      core.warning(`Event file not found at: ${eventPath}`);
      return;
    }

    let eventData;
    try {
      const raw = fs.readFileSync(eventPath, 'utf8');
      eventData = JSON.parse(raw);
    } catch (parseError) {
      core.setFailed(`Failed to parse event payload: ${parseError.message}`);
      return;
    }

    core.info('Scanning GitHub Actions event payload for attack vectors…');

    const { findings, ignored } = applyIgnoreList(
      scanValue(eventData),
      ignoreErrors.length > 0 ? [] : ignoreEntries,
    );
    const { blocking: blockingCount, warnings: warningCount } = countFindings(findings);
    const ignoredCount = ignored.reduce((sum, entry) => sum + entry.count, 0);

    // Set the outputs before anything that can still fail.
    setOutputs({ blocking: blockingCount, warnings: warningCount, ignored: ignoredCount });
    outputsSet = true;

    const summary = buildSummary(findings, showContext, ignored);

    const summaryFile = process.env.GITHUB_STEP_SUMMARY;
    if (summaryFile) {
      fs.appendFileSync(summaryFile, summary);
    }

    if (postComment) {
      // Post/update a comment even on a clean scan so existing findings comments are updated.
      await postFindingsComment(findings, eventData, showContext, ignored);
    }

    for (const { label, count } of ignored) {
      core.info(`Ignore entry "${label}": ${count} finding(s) ignored.`);
    }

    if (findings.length === 0) {
      core.info(
        ignoredCount > 0
          ? `Security scan complete: all ${ignoredCount} finding(s) were ignored by configuration.`
          : 'Security scan complete: No threats detected.',
      );
    } else {
      for (const finding of findings) {
        for (const result of finding.results) {
          const countNote = result.count ? ` (×${result.count})` : '';
          const message = `[${result.type}] ${finding.path}: ${truncate(result.description)}${countNote}`;
          if (result.severity === SEVERITY.WARNING) {
            core.warning(message);
          } else {
            core.error(message);
          }
        }
      }

      if (blockingCount > 0) {
        core.setFailed(
          `Security scan failed: ${blockingCount} blocking attack vector(s) found` +
            (warningCount > 0 ? ` (plus ${warningCount} warning(s))` : '') +
            '. See the step summary for details.',
        );
      } else {
        core.info(
          `Security scan complete: ${warningCount} warning(s) reported (no blocking issues). See the step summary for details.`,
        );
      }
    }
  } catch (error) {
    core.setFailed(`Action failed with unexpected error: ${error.message}`);
  } finally {
    if (!outputsSet) {
      try {
        setOutputs(null);
      } catch (error) {
        core.setFailed(`Could not write the action outputs: ${error.message}`);
      }
    }
  }
}

run();


module.exports = __webpack_exports__;
/******/ })()
;