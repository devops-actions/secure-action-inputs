'use strict';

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
