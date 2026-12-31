'use strict';

const { parseIgnoreList, applyIgnoreList } = require('../src/ignore');

const RULES = ['shell_injection', 'path_traversal'];
const parse = (input) => parseIgnoreList(input, RULES);

const ignoredCount = (entry, path, type = 'shell_injection') => {
  const { entries, errors } = parse(entry);
  expect(errors).toEqual([]);
  return applyIgnoreList([{ path, results: [{ type }] }], entries).ignored[0].count;
};

describe('parseIgnoreList', () => {
  test('skips blank lines, comments and duplicates, and accepts either order', () => {
    const { entries, errors } = parse(
      '\r\n# note\r\n  field:a.b   rule:shell_injection \r\nrule:shell_injection field:a.b\n',
    );
    expect(errors).toEqual([]);
    expect(entries).toEqual([
      { label: 'rule:shell_injection field:a.b', rule: 'shell_injection', field: 'a.b' },
    ]);
  });

  test.each([
    'rule:unknown',
    'rule:Shell_Injection',
    'rule:constructor',
    'rule:',
    'rule: shell_injection',
    'rule:shell_injection,path_traversal',
    'shell_injection',
    '*',
    'field:*',
    'field:a.*',
    'field:a.b,field:c',
    'field:a|b',
    'field:a`b',
    'field:a..b',
    'field:a field:b',
  ])('rejects %s', (line) => {
    const { entries, errors } = parse(line);
    expect(entries).toEqual([]);
    expect(errors).toHaveLength(1);
  });
});

describe('applyIgnoreList', () => {
  test.each([
    ['field:pull_request.body', 'pull_request.body', 1],
    ['field:pull_request.body', 'pull_request.body.from', 0],
    ['field:pull_request.body', 'x.pull_request.body', 0],
    ['field:pull_request.body', 'pull_requestXbody', 0],
    ['field:commits[*].message', 'commits[12].message', 1],
    ['field:commits[*].message', 'commits[x].message', 0],
    ['field:commits[1].message', 'commits[1].message', 1],
    ['field:commits[1].message', 'commits[2].message', 0],
    ['rule:shell_injection field:a', 'a', 1],
    ['rule:shell_injection field:a', 'b', 0],
    ['rule:path_traversal field:a', 'a', 0],
  ])('%s against %s ignores %i', (entry, path, expected) => {
    expect(ignoredCount(entry, path)).toBe(expected);
  });

  test('counts a finding once, for the first matching entry', () => {
    const { entries } = parse('field:a\nrule:shell_injection');
    const { findings, ignored } = applyIgnoreList(
      [{ path: 'a', results: [{ type: 'shell_injection' }, { type: 'path_traversal' }] }],
      entries,
    );
    expect(findings).toEqual([]);
    expect(ignored.map((i) => i.count)).toEqual([2, 0]);
  });
});
