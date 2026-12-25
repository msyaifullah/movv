# How changes and releases work

movv is built by a person working with AI agents. Agents write code; **a person reviews and
merges every change and approves every final release**. Security checks run on everything,
whoever wrote it. This page is the whole process. Agents also follow [AGENTS.md](AGENTS.md).

## Roles

| | Can | Can't |
|---|---|---|
| **AI agent** | Make `agent/…` branches, commit, run checks, open pull requests | Merge, approve, tag, publish, change settings, CI or its own rules (unless asked) |
| **Maintainer** (`@msyaifullah`) | Review and merge pull requests, start a release branch, test release candidates, approve final releases | Push straight to protected branches: the branch rules apply to everyone |
| **GitHub Actions** | Run checks; build and publish test builds and approved releases | Publish a final release before a person approves it |

## Branches

| Branch | What it holds | Lives |
|---|---|---|
| `main` | Released code only, plus docs and CI changes | Forever, protected |
| `release/vX.Y.Z` | The next version, collecting changes until it's tested | One at a time, until released |
| `agent/…`, `feat/…`, `fix/…` | One change each | Until merged (deleted automatically) |
| `hotfix/…` | An urgent fix to the released version | Until merged |
| `docs/…`, `ci/…`, `chore/…` | Changes that don't ship in the app | Until merged |

At any moment the repository has `main`, at most one `release/…`, and the branches of open pull
requests. Nothing else stays behind.

## The flow

```mermaid
flowchart LR
    A[agent/topic] -->|pull request, person reviews and merges| R[release/v0.2.0]
    R -->|each merge builds| RC[v0.2.0-rc.N test build]
    RC -->|people test it| R
    R -->|pull request, person merges| M[main]
    M -->|person approves 'production'| V[v0.2.0 release]
    H[hotfix/x] -->|pull request| M
```

### 1. Start a version (maintainer)

```sh
git checkout main && git pull
git checkout -b release/v0.2.0
# set the version to 0.2.0 in Cargo.toml, desktop/src-tauri/Cargo.toml,
# desktop/src-tauri/tauri.conf.json and desktop/package.json, commit, then:
git push -u origin release/v0.2.0
```

The first push builds `v0.2.0-rc.1`. The build refuses to start if the version numbers don't
match the branch name.

### 2. Make changes (agents and people)

1. Branch from the release branch: `agent/<topic>` (agents), `feat/<topic>` or `fix/<topic>`.
2. Open a pull request **into `release/v0.2.0`** and fill in the template.
3. The checks run: tests, lints, `cargo audit`, the macOS build, a secret scan, and the branch
   rule. Security-sensitive files are flagged at the top of the checks summary.
4. **The maintainer reviews every line and merges.** The branch is deleted automatically.
5. The merge builds the next test build, `v0.2.0-rc.2`, `rc.3` and so on, on the Releases page.

Docs, CI and process changes (`docs/…`, `ci/…`, `chore/…`) may go straight into `main`. Merging
them publishes nothing.

### 3. Test the release candidate

Install the newest `rc` on real devices: pairing, sharing, editing, deleting, resuming a big
transfer, unlocking an existing vault. Fix problems with more pull requests into the release
branch; each merge makes a new rc.

### 4. Release (maintainer)

1. Open a pull request from `release/v0.2.0` into `main`, and merge it once it's approved and tested.
2. The build pauses at **production**: GitHub asks you to approve. Check the plan summary (tag,
   commit), then approve.
3. `v0.2.0` is built from exactly the merged commit and published. The release branch is deleted.

### Hotfix (urgent fix to the released version)

1. `hotfix/<topic>` from `main`, with the patch version raised (e.g. `0.2.1`).
2. Pull request into `main`. Merging it, then approving **production**, publishes `v0.2.1`.
3. If a release branch is open, merge `main` into it with a pull request so the fix isn't lost.

## Security rules for everyone

- **Every change goes through a pull request**, with passing checks, including the maintainer's.
- **Signed commits** are required on protected branches. Agent commits made through GitHub are
  signed automatically. For your own, set up SSH signing once:
  `git config --global gpg.format ssh && git config --global user.signingkey ~/.ssh/id_ed25519.pub && git config --global commit.gpgsign true`,
  then add the same key on GitHub as a **Signing key**.
- **No secrets in the repository**; a scan blocks them.
- **Actions are pinned to exact commits**, and workflows get only the permissions they need.
  Dependabot proposes updates to dependencies and actions as pull requests, reviewed like any other.
- **Release tags can't be moved or deleted**, so a published version always means the same code.
- **No custom cryptography**, and **existing vaults must keep opening** (see AGENTS.md).

## Why approval sits on the release, not the pull request

Agents here open pull requests through the maintainer's own GitHub account, and GitHub never lets
anyone approve their own pull request. So the rules don't require an approving review (it could
never be given); instead **the merge button is the review**, only the maintainer can press it, and
**every final release needs an explicit approval** in the `production` environment. If agents later
get their own GitHub account (a machine user or GitHub App), turn on "require 1 approval" in
`.github/rulesets/main.json` too.

## Licensing of contributions

movv is under the [Apache License 2.0](LICENSE). By opening a pull request you agree that your
contribution is offered under the same license (section 5 of the license). Keep the copyright
lines and [NOTICE](NOTICE) intact, and don't add code you don't have the right to share.

## Repository settings (maintainer, once)

Agents can't change these, by design.

1. **Settings → General → Pull Requests:** turn on **Automatically delete head branches**.
2. **Settings → Rules → Rulesets → New ruleset → Import a ruleset**, three times:
   `.github/rulesets/main.json`, `.github/rulesets/release-branches.json`,
   `.github/rulesets/release-tags.json`.
3. **Settings → Environments → New environment** `production` → **Required reviewers**: yourself.
   Under **Deployment branches and tags**, choose **Protected branches only**.
4. **Settings → Advanced Security** (or Code security): turn on **Private vulnerability
   reporting**, **Dependabot alerts** and **Secret scanning**, with **Push protection**.
5. Delete branches left over from before this process (`release/v0.1.0-rc.5`).
