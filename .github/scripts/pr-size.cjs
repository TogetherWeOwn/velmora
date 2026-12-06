// PR size labels and the test suite growth comment (pr-size.yml).
//
// Two callers, one rule set:
// - a pull_request run labels a PR from this repository with that PR's own copy of this file;
// - the scheduled sweep labels fork PRs with the copy on the default branch. A fork's commits are
//   fetched as plain git data and only diffed: nothing from a fork is installed or run.
const { execFileSync } = require("node:child_process");
const { MARKER, countTestDelta, render } = require("./test-delta.cjs");

const MANAGED_LABELS = [
  {
    name: "size:XS",
    color: "0e8a16",
    description: "0-9 effective changed lines (test files excluded in mixed PRs).",
  },
  {
    name: "size:S",
    color: "5ebd3e",
    description: "10-29 effective changed lines (test files excluded in mixed PRs).",
  },
  {
    name: "size:M",
    color: "fbca04",
    description: "30-99 effective changed lines (test files excluded in mixed PRs).",
  },
  {
    name: "size:L",
    color: "fe7d37",
    description: "100-499 effective changed lines (test files excluded in mixed PRs).",
  },
  {
    name: "size:XL",
    color: "d93f0b",
    description: "500-999 effective changed lines (test files excluded in mixed PRs).",
  },
  {
    name: "size:XXL",
    color: "b60205",
    description: "1,000+ effective changed lines (test files excluded in mixed PRs).",
  },
];
const MANAGED_LABEL_NAMES = new Set(MANAGED_LABELS.map((label) => label.name));

// Keep this aligned with the repo's test entrypoints and test-only support files.
const TEST_EXCLUDE_PATHSPECS = [
  ":(glob,exclude)**/__tests__/**",
  ":(glob,exclude)**/test/**",
  ":(glob,exclude)**/tests/**",
  ":(glob,exclude)crates/velmora/testdata/**",
  ":(glob,exclude)crates/velmora-bridge/tests/golden/**",
  ":(glob,exclude)crates/velmora-s3-proto/tests/fixtures/**",
  ":(glob,exclude)bench/testdata/**",
  ":(glob,exclude)**/*.test.*",
  ":(glob,exclude)**/*.spec.*",
  ":(glob,exclude)**/*.browser.*",
  ":(glob,exclude)**/*.integration.*",
];

function sumNumstat(text) {
  return text
    .split("\n")
    .filter(Boolean)
    .reduce((total, line) => {
      const [insertionsRaw = "0", deletionsRaw = "0"] = line.split("\t");
      const additions = insertionsRaw === "-" ? 0 : Number.parseInt(insertionsRaw, 10) || 0;
      const deletions = deletionsRaw === "-" ? 0 : Number.parseInt(deletionsRaw, 10) || 0;
      return total + additions + deletions;
    }, 0);
}

function resolveSizeLabel(totalChangedLines) {
  if (totalChangedLines < 10) return "size:XS";
  if (totalChangedLines < 30) return "size:S";
  if (totalChangedLines < 100) return "size:M";
  if (totalChangedLines < 500) return "size:L";
  if (totalChangedLines < 1000) return "size:XL";
  return "size:XXL";
}

// Test lines count only when a PR changes nothing else.
function classify(nonTestChangedLines, totalChangedLines) {
  const testChangedLines = Math.max(0, totalChangedLines - nonTestChangedLines);
  const changedLines = nonTestChangedLines === 0 ? testChangedLines : nonTestChangedLines;
  const classification =
    nonTestChangedLines === 0
      ? testChangedLines > 0
        ? "test-only PR"
        : "no line changes"
      : testChangedLines > 0
        ? "test lines excluded"
        : "all non-test changes";
  return { testChangedLines, changedLines, label: resolveSizeLabel(changedLines), classification };
}

const git = (args, options = {}) =>
  execFileSync("git", args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, ...options });

// The checkout keeps no credentials, so a fetch gets the token for that one command only,
// through git's environment config rather than the command line or .git/config.
function fetchEnv(token) {
  if (!token) return process.env;
  const basic = Buffer.from(`x-access-token:${token}`).toString("base64");
  return {
    ...process.env,
    GIT_CONFIG_COUNT: "1",
    GIT_CONFIG_KEY_0: "http.https://github.com/.extraheader",
    GIT_CONFIG_VALUE_0: `AUTHORIZATION: basic ${basic}`,
  };
}

function fetchPullHead(number, token) {
  const ref = `refs/remotes/pr-size/${number}`;
  git(["fetch", "--no-tags", "origin", `+refs/pull/${number}/head:${ref}`], {
    env: fetchEnv(token),
    stdio: "inherit",
  });
  return git(["rev-parse", ref]).trim();
}

async function syncLabelDefinitions({ github, context }) {
  for (const label of MANAGED_LABELS) {
    try {
      const { data: existing } = await github.rest.issues.getLabel({
        ...context.repo,
        name: label.name,
      });
      if (existing.color !== label.color || (existing.description ?? "") !== label.description) {
        await github.rest.issues.updateLabel({ ...context.repo, ...label });
      }
    } catch (error) {
      if (error.status !== 404) throw error;
      try {
        await github.rest.issues.createLabel({ ...context.repo, ...label });
      } catch (createError) {
        if (createError.status !== 422) throw createError;
      }
    }
  }
}

async function syncSizeLabel({ github, context, number, nextLabelName }) {
  const { data: currentLabels } = await github.rest.issues.listLabelsOnIssue({
    ...context.repo,
    issue_number: number,
    per_page: 100,
  });
  for (const label of currentLabels) {
    if (!MANAGED_LABEL_NAMES.has(label.name) || label.name === nextLabelName) continue;
    try {
      await github.rest.issues.removeLabel({
        ...context.repo,
        issue_number: number,
        name: label.name,
      });
    } catch (removeError) {
      if (removeError.status !== 404) throw removeError;
    }
  }
  if (!currentLabels.some((label) => label.name === nextLabelName)) {
    await github.rest.issues.addLabels({
      ...context.repo,
      issue_number: number,
      labels: [nextLabelName],
    });
  }
}

async function syncTestDeltaComment({ github, context, number, body }) {
  const comments = await github.paginate(github.rest.issues.listComments, {
    ...context.repo,
    issue_number: number,
    per_page: 100,
  });
  const existing = comments.find(
    (comment) => comment.user?.type === "Bot" && comment.body?.startsWith(MARKER),
  );
  if (body && existing) {
    if (existing.body !== body) {
      await github.rest.issues.updateComment({ ...context.repo, comment_id: existing.id, body });
    }
  } else if (body) {
    await github.rest.issues.createComment({ ...context.repo, issue_number: number, body });
  } else if (existing) {
    await github.rest.issues.deleteComment({ ...context.repo, comment_id: existing.id });
  }
}

// `pr` is a pull request object from the REST API or the pull_request event.
async function sizePullRequest({ github, context, core, pr, token }) {
  const number = pr.number;
  const baseSha = pr.base.sha;
  const headSha = fetchPullHead(number, token);
  if (headSha !== pr.head.sha) {
    core.warning(
      `PR #${number}: fetched head ${headSha} does not match ${pr.head.sha}; using the fetched head for sizing.`,
    );
  }
  try {
    git(["cat-file", "-e", `${baseSha}^{commit}`]);
  } catch {
    git(["fetch", "--no-tags", "origin", baseSha], { env: fetchEnv(token), stdio: "inherit" });
  }

  const diffArgs = [
    "diff",
    "--numstat",
    "--ignore-all-space",
    "--ignore-blank-lines",
    `${baseSha}...${headSha}`,
  ];
  const totalChangedLines = sumNumstat(git(diffArgs));
  const nonTestChangedLines = sumNumstat(git([...diffArgs, "--", ".", ...TEST_EXCLUDE_PATHSPECS]));
  const size = classify(nonTestChangedLines, totalChangedLines);
  await syncSizeLabel({ github, context, number, nextLabelName: size.label });
  core.info(
    `PR #${number}: ${nonTestChangedLines} non-test lines, ${size.testChangedLines} test lines, ${size.changedLines} effective lines -> ${size.label} (${size.classification})`,
  );

  const delta = countTestDelta(git(["diff", "-U0", `${baseSha}...${headSha}`]));
  core.info(`PR #${number}: test cases ${JSON.stringify(delta.kinds)}, net ${delta.net}`);
  await syncTestDeltaComment({ github, context, number, body: render(delta) });
}

// Fork PRs only: a PR from this repository is labeled by its own pull_request run.
async function sweepForks({ github, context, core, token }) {
  const repository = `${context.repo.owner}/${context.repo.repo}`;
  const pulls = await github.paginate(github.rest.pulls.list, {
    ...context.repo,
    state: "open",
    per_page: 100,
  });
  const forks = pulls.filter((pull) => pull.head.repo?.full_name !== repository);
  let failed = 0;
  for (const pull of forks) {
    try {
      await sizePullRequest({ github, context, core, pr: pull, token });
    } catch (error) {
      // One unreadable fork must not hold up the rest; the run still fails at the end.
      failed += 1;
      core.error(`PR #${pull.number}: ${error.message}`);
    }
  }
  core.info(`${forks.length} fork PRs of ${pulls.length} open PRs sized, ${failed} failed.`);
  if (failed > 0) throw new Error(`${failed} fork PRs could not be sized.`);
}

module.exports = {
  MANAGED_LABELS,
  classify,
  resolveSizeLabel,
  sizePullRequest,
  sumNumstat,
  sweepForks,
  syncLabelDefinitions,
};
