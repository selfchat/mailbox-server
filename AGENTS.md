# Working on selfchat as an AI agent

Rules for AI coding agents in **selfchat/client** and **selfchat/server**. They
add to [CONTRIBUTING.md](CONTRIBUTING.md), which applies to everyone; where
the two differ, this file wins for agents.

## Pull requests

- **One pull request per request.** When you're asked for several things at
  once, put them all on one branch and open one pull request, with one
  commit per change. Don't open a pull request per feature.
- Name the branch after the request as a whole, in lowercase with hyphens.
- **Label every pull request when you open it** (`gh pr create --label ...`):
  - one type: `enhancement` (new or changed behaviour), `bug` (a fix) or
    `documentation` (docs only);
  - every area it touches. selfchat/client: `area:core`, `area:ui`,
    `area:shell`, `area:ci`, `area:web`, `area:mobile`. selfchat/server:
    `area:proto`, `area:node`, `area:community`, `area:push`, `area:deploy`,
    `area:ci`;
  - selfchat/client only: `release:minor` or `release:major` when the change is
    bigger than a patch release, or `no-release` when users won't notice it.
  If a label you need doesn't exist, create it (`gh label create`) and say so
  in the pull request. Keep labels up to date as commits are added.
- Write each commit message for someone reading `git log` later: what
  changed and why.
- The pull request description lists every change, how it was tested, and
  what's left out. Close issues with `Closes #12`, one per line.
- **Don't merge pull requests.** A person merges them by hand (in selfchat/client,
  merging also publishes a release). Push your commits, make sure CI passes,
  fix failures on the branch, and say the pull request is ready.
- Exception: a `selfchat-proto` change needs its own selfchat/server pull
  request first, then a tag. The app's pull request then pins that tag (see
  CONTRIBUTING.md). Never merge a path dependency.

## Releases (selfchat/client)

- Merging a pull request into `main` publishes a release. Don't run
  `pnpm release` after merging, and don't open several pull requests for
  one request: each merge is its own release.
- Every pull request description needs a `## Release notes` section:
  short bullets for people who use the app, in plain words, no internal
  names. For example: "- You can set a profile picture in Settings".
- Label the pull request `release:minor` for a big step, or `no-release`
  for changes users won't notice (docs, CI).

## iroh

For anything touching iroh (endpoints, relays, address lookup, QUIC streams, ALPNs, gossip), read `.claude/skills/iroh/SKILL.md` first: the iroh docs, saved page by page, with notes on how this repo uses iroh.

## Safety

- Never install or uninstall selfchat builds on a machine where someone uses
  selfchat for real. Installs share one folder, so a test install replaces
  theirs. Test with `cargo test`, dev builds, or on CI.
- Never delete a real app's data folder or its OS key-store entry.
- Keep secrets out of the repositories, logs and pull requests. Signing keys
  and deploy keys live in GitHub secrets.

## Naming

Every idea in selfchat has one word, the same in both repositories and
everywhere in them: app screens, docs, code, command output, logs,
issues, pull requests and release notes. **Read
[`.claude/skills/naming/SKILL.md`](.claude/skills/naming/SKILL.md) before
naming or describing anything**, and use its words. For example, the app
and the server both say *mailbox server*, never *personal node*. A new
idea gets its word there first, in both repositories.

## Writing

- Plain words in the app, commits, pull requests, issues and release notes.
- Don't name other products. Describe the behaviour instead.
- Use generic names (Alice, Bob, Carol, Dave) in placeholders, examples,
  sample data, tests and docs. Never a real person's name, including the
  people working on selfchat.

## Checks before you push

- selfchat/client: `cargo test --workspace`, `cargo clippy --workspace
  --all-targets`, `pnpm typecheck`. After changing Tauri commands or shared
  types, run `pnpm bindings` and commit `src/app/core/bindings.ts`.
- selfchat/server: `cargo test --workspace`, `cargo clippy --workspace
  --all-targets`.
- On Windows, building OpenSSL needs Strawberry Perl:
  `OPENSSL_SRC_PERL=C:/Strawberry/perl/bin/perl.exe`.
