# PR draft: block cross-origin HTTP redirects; cap redirect chains

**Branch:** `agent/modelgate-cross-origin-redirect`
**Status:** committed locally; **not pushed** (policy: `git push` blocked; no merge; **not** merged with `origin/main`, which is ahead)

## Summary
Go's `http.Client` follows up to 10 redirects (including cross-origin).
`internal/hf`'s read-only client (`GET` only) documents that the only
egress is outbound GET to `--api-url`, and SECURITY.md counts any other
network request as a vulnerability. This restores that guarantee.

## Changes (`internal/hf`, +`CHANGELOG`/`SECURITY`)
- `NewClient` sets `http.Client.CheckRedirect`.
- `checkRedirect`: ≤ **5** redirects; only **same-origin** targets
  (identical **scheme + host + effective port** vs. `--api-url` base;
  default-port aware; host case-insensitive); reject targets carrying
  **userinfo**; fail closed. `GET`-only unchanged; no other host contacted.
- `sameOrigin`, `effectivePort`, `maxRedirects`.
- Tests: cross-origin 302 → blocked + target **never called**; same-origin
  302 → followed. (`httptest`, offline.)
- `CHANGELOG` Unreleased/Changed; `SECURITY.md` note.

## Verification
`gofmt -l` clean; `go vet ./...` clean; `go test ./... -count=1` green;
`gitleaks protect --staged` clean; `safegit preflight --strict` ALLOW; `git diff --check` clean.

## Non-goals
No scan-rule change; no output-shape change for non-redirect inputs; no
`MG-*` additions; no `go.mod`/`go.sum` change; no push; no merge; no network in tests.

## How to open the PR (when push is approved)
```sh
git -C <repo> push -u origin agent/modelgate-cross-origin-redirect
gh -R <owner>/modelgate pr create --draft --title "modelgate/hf: block cross-origin HTTP redirects" --body-file PR.md
# Consider rebasing onto origin/main first; origin/main is ahead of this base.
```
