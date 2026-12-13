#!/usr/bin/env node
// check-dco.mjs — Developer Certificate of Origin gate (node builtins only).
//
// Every non-merge commit message in the pushed range must carry a
// "Signed-off-by: Name <email>" line whose email matches the author.
// Obvious placeholder identities are rejected (see placeholderReason).
// Passing does not prove who signed off. Used as a blocking CI job; also
// usable locally.
//
// Exit codes: 0 = all commits signed off, 1 = violation, 2 = usage error.

import { execFileSync } from "node:child_process";
import process from "node:process";

// GitHub App bots (Dependabot, autofix apps) commit as
// "<id>+<name>[bot]@users.noreply.github.com" and cannot add a sign-off;
// the DCO certifies a human contribution, so bot commits are exempt.
const GITHUB_BOT_EMAIL = /^\d+\+[a-z0-9-]+\[bot\]@users\.noreply\.github\.com$/i;

// Identities nobody can hold. The gate cannot prove who signed off; a sign-off
// that passes says only that name and email look like a real identity and match
// the author. It rejects template text and reserved or single-label domains
// (RFC 2606 / RFC 6761), e.g. "DEIN NAME <deine@mail>" or "x@localhost".
const PLACEHOLDER_NAMES = new Set(["dein name", "your name", "name", "vorname nachname", "first last"]);
const PLACEHOLDER_EMAILS = new Set(["deine@mail", "your.email@example.com", "you@example.com"]);
const RESERVED_TLDS = new Set(["test", "example", "invalid", "localhost"]);

export function placeholderReason(signoff) {
  const at = signoff.lastIndexOf("<");
  const name = signoff.slice(0, at).trim().toLowerCase();
  const email = signoff.slice(at + 1, -1).trim().toLowerCase();
  if (PLACEHOLDER_NAMES.has(name)) {
    return `placeholder name "${signoff.slice(0, at).trim()}"`;
  }
  if (PLACEHOLDER_EMAILS.has(email)) {
    return `placeholder email ${email}`;
  }
  const domain = email.slice(email.lastIndexOf("@") + 1);
  if (!domain.includes(".")) {
    return `placeholder email ${email} (domain without a dot)`;
  }
  if (RESERVED_TLDS.has(domain.slice(domain.lastIndexOf(".") + 1))) {
    return `placeholder email ${email} (reserved top-level domain)`;
  }
  return null;
}

export function checkCommit(subject, body, authorEmail) {
  if (GITHUB_BOT_EMAIL.test(authorEmail.trim())) {
    return { ok: true };
  }
  const text = `${subject}\n${body}`;
  const lines = text.split(/\r?\n/);
  const signoffs = lines
    .filter((l) => /^Signed-off-by:\s*/.test(l))
    .map((l) => l.replace(/^Signed-off-by:\s*/, "").trim());
  if (signoffs.length === 0) {
    return { ok: false, reason: "missing Signed-off-by line" };
  }
  const normalized = authorEmail.trim().toLowerCase();
  const match = signoffs.find((s) => {
    const at = s.lastIndexOf("<");
    return at > 0 && s.slice(at + 1, -1).trim().toLowerCase() === normalized;
  });
  if (!match) {
    return {
      ok: false,
      reason: `Signed-off-by does not match author email ${authorEmail}: ${signoffs.join(" | ")}`,
    };
  }
  const placeholder = placeholderReason(match);
  if (placeholder) {
    return { ok: false, reason: `Signed-off-by is a ${placeholder}, not a real identity` };
  }
  return { ok: true };
}

function git(args) {
  return execFileSync("git", args, { encoding: "utf8" });
}

function main(argv) {
  const base = argv[0];
  if (!base || argv.includes("--help")) {
    process.stderr.write(
      "usage: node ci/check-dco.mjs <base-ref>     checks <base-ref>..HEAD\n" +
        "       node ci/check-dco.mjs --root         checks every commit reachable from HEAD\n" +
        "exit 0 = signed off, 1 = violation, 2 = usage error\n",
    );
    return argv.includes("--help") ? 0 : 2;
  }
  let log;
  try {
    const range = base === "--root" ? "HEAD" : `${base}..HEAD`;
    // --no-merges: a pull_request checkout sits on GitHub's synthetic merge
    // commit, which never carries a sign-off; only authored commits count.
    log = git(["log", "--no-merges", "--format=%H%x00%ae%x00%s%x00%b%x1e", range]);
  } catch (err) {
    process.stderr.write(`check-dco: git log failed: ${err.message}\n`);
    return 2;
  }
  const commits = log.split("\x1e").filter((c) => c.trim() !== "");
  if (commits.length === 0) {
    process.stdout.write("check-dco: no commits in range\n");
    return 0;
  }
  let bad = 0;
  for (const entry of commits) {
    const [hash, email, subject, body] = entry.replace(/^\n+/, "").split("\x00");
    const res = checkCommit(subject ?? "", body ?? "", email ?? "");
    if (!res.ok) {
      bad++;
      process.stdout.write(`check-dco: ${hash?.slice(0, 8)} ${res.reason}\n`);
    }
  }
  if (bad > 0) {
    process.stdout.write(`check-dco: ${bad}/${commits.length} commit(s) not signed off\n`);
    return 1;
  }
  process.stdout.write(`check-dco: ${commits.length} commit(s) signed off\n`);
  return 0;
}

const invoked = process.argv[1] ?? "";
if (invoked.endsWith("check-dco.mjs")) {
  process.exit(main(process.argv.slice(2)));
}
