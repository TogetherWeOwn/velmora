// The open PR limit in pr-limits.cjs, without GitHub (node --test, no dependencies).
const assert = require("node:assert/strict");
const { test } = require("node:test");
const { decideOpenLimit, parseExemptions, parseVouchList } = require("./pr-limits.cjs");

const HOUR = 60 * 60 * 1000;
const NOW = Date.parse("2026-12-06T12:00:00Z");
const ago = (hours) => new Date(NOW - hours * HOUR).toISOString();

function pr(number, login, { hoursAgo = 1, labels = [], reopenedBy, bot = false } = {}) {
  return {
    number,
    createdAt: ago(reopenedBy ? 200 : hoursAgo),
    author: { __typename: bot ? "Bot" : "User", login },
    labels: { nodes: labels.map((name) => ({ name })) },
    timelineItems: {
      nodes: reopenedBy ? [{ createdAt: ago(hoursAgo), actor: { login: reopenedBy } }] : [],
    },
  };
}

const subject = (...logins) => new Map(logins.map((login) => [login.toLowerCase(), "subject"]));
const numbers = (closes) => closes.map((close) => close.number);

test("a fourth open PR closes and the first three stay", () => {
  const prs = [1, 2, 3, 4].map((n) => pr(n, "Alice"));
  const closes = decideOpenLimit(prs, subject("alice"), NOW);
  assert.deepEqual(numbers(closes), [4]);
  assert.equal(closes[0].others, 3);
  assert.equal(closes[0].reason, "limit");
});

test("only older PRs count, so two opened together cannot close each other", () => {
  const prs = [10, 11, 12, 13, 14].map((n) => pr(n, "alice"));
  assert.deepEqual(numbers(decideOpenLimit(prs, subject("alice"), NOW)), [13, 14]);
});

test("a PR that was under the limit when it opened is left alone later", () => {
  const prs = [
    pr(1, "alice", { hoursAgo: 100 }),
    pr(2, "alice"),
    pr(3, "alice"),
    pr(4, "alice", { hoursAgo: 100 }),
  ];
  assert.deepEqual(numbers(decideOpenLimit(prs, subject("alice"), NOW)), []);
});

test("a PR the author reopens counts every other open PR", () => {
  const prs = [
    pr(5, "alice", { reopenedBy: "alice" }),
    pr(6, "alice"),
    pr(7, "alice"),
    pr(8, "alice", { hoursAgo: 100 }),
  ];
  assert.deepEqual(numbers(decideOpenLimit(prs, subject("alice"), NOW)), [5]);
});

test("a maintainer reopening a PR overrides the limit", () => {
  const prs = [
    pr(5, "alice", { reopenedBy: "maintainer" }),
    pr(6, "alice", { hoursAgo: 100 }),
    pr(7, "alice", { hoursAgo: 100 }),
    pr(8, "alice", { hoursAgo: 100 }),
  ];
  assert.deepEqual(numbers(decideOpenLimit(prs, subject("alice"), NOW)), []);
});

test("keep-open, trusted authors and bots are never closed", () => {
  const prs = [
    ...[1, 2, 3].map((n) => pr(n, "alice", { hoursAgo: 100 })),
    pr(4, "alice", { labels: ["triage:keep-open"] }),
    ...[5, 6, 7, 8].map((n) => pr(n, "trusted")),
    ...[9, 10, 11, 12].map((n) => pr(n, "renovate", { bot: true })),
  ];
  const status = new Map([
    ["alice", "subject"],
    ["trusted", "trusted"],
  ]);
  assert.deepEqual(numbers(decideOpenLimit(prs, status, NOW)), []);
});

test("a denounced author's new PR closes whatever the count", () => {
  const closes = decideOpenLimit([pr(3, "mallory")], new Map([["mallory", "denounced"]]), NOW);
  assert.deepEqual(closes, [{ number: 3, author: "mallory", reason: "denounced" }]);
});

test("an author with no known status is left alone", () => {
  const prs = [1, 2, 3, 4].map((n) => pr(n, "alice"));
  assert.deepEqual(decideOpenLimit(prs, new Map(), NOW), []);
});

test("header-only trust lists are valid and list nobody", () => {
  const header = "# Trust list for this repository.\n#\n# Syntax:\n#   github:username\n";
  assert.equal(parseExemptions(header).size, 0);
  const { vouched, denounced } = parseVouchList(header);
  assert.equal(vouched.size + denounced.size, 0);
});

test("a blank or malformed trust list still fails closed", () => {
  assert.throws(() => parseExemptions(""), /blank/);
  assert.throws(() => parseVouchList("  \n"), /blank/);
  assert.throws(() => parseExemptions("# header\nnot a login line\n"), /malformed/);
  assert.throws(
    () => parseVouchList("github:alice\n-github:alice spam\n"),
    /both vouched and denounced/,
  );
});
