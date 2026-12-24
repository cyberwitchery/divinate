# sources

divinate reads from github, gitlab, and azure devops. this page lists what you
can point it at, what it reads on each platform, and the places where the
platforms behave differently enough that you should know about it.

## what you can collect

the argument to `divinate collect` is the platform, a colon, and a path:

| you write | divinate reads |
|---|---|
| `github:acme/shop` | the repository, its branches’ settings, and its issues, pull requests, releases, and alerts |
| `github:acme` | the organisation, its repositories, and the settings of each default branch |
| `gitlab:acme/shop` | the project, its branches’ settings, and its issues, merge requests, and releases |
| `gitlab:acme` | the group, the projects in it and in its subgroups, and the settings of each default branch |
| `azure:acme/shop` | the project, its repositories and their branch policies, its work items, and its pull requests |
| `azure:acme` | the organisation, its projects and repositories, and the policies of each default branch |

collecting a single repository gives you everything, including the tickets and
pull requests you need for most rules. collecting an organisation is the quick
way to see the branch settings of every repository at once.

on gitlab a path like `acme/shop` can be a group or a project. divinate tries
it as a group first.

divinate talks to `github.com`, `gitlab.com`, and `dev.azure.com`.

## every repository of an organisation

collecting an organisation reads the branch settings of its repositories, but
not their tickets, pull requests, releases, or findings. for those, collect
each repository on its own. on github, `gh repo list` gives you their names:

```sh
for repository in $(gh repo list acme --no-archived --limit 1000 \
    --json nameWithOwner --jq '.[].nameWithOwner'); do
  divinate collect "github:$repository"
done
divinate check change-governance.yaml --all
```

without `--limit`, `gh repo list` stops after 30 repositories. `--no-archived`
skips archived repositories, so leave the flag out if one was archived during
the period you collect. each repository gets a collection of its own, and
`check --all` prints a summary for the latest one of each. on gitlab and azure
devops the loop is the same, over the paths of the projects.

a repository that can’t be read doesn’t stop the loop. what divinate couldn’t
read becomes a gap in that repository’s collection, and `collect` succeeds as
usual. if the loop itself is stopped partway, the repository it was reading
gets no collection, because divinate writes one only at the end of a run. run
the loop again for that repository and the ones after it.

the loop makes many requests, about five per pull request on github. when the
platform says to wait a short while, as gitlab.com does, divinate waits, and
the loop takes longer. when the wait is long or not given, as when a github
token has used up its requests, divinate stops reading that repository and
marks the rest of its readings `not attempted`. the repositories after it will
likely get the same answer until the limit lifts, so the line `collect` prints
for each of them says `0 records`. collect that repository and the ones after
it again later. the new collections are the ones `check` uses, and the old
ones stay where they are.

to see which repositories were never collected, collect the organisation as well
(`divinate collect github:acme`). `check --all` then ends with its list of
repositories, and names each one that wasn’t collected:

```console
$ divinate check change-governance.yaml --all
...

repositories of github:acme · as of 2026-03-27T00:00:00Z
  8 listed: 2 collected, 4 with no collection, 2 that could not be read
  note: 8 listed, but the organisation reports 9
  github:acme/billing     could not be read (rate limited: HTTP 429: API rate limit exceeded)
  github:acme/tools       no collection
  github:acme/website     could not be read (rate limited: HTTP 429: API rate limit exceeded)
  github:acme/charts      no collection, fork
  github:acme/attic       no collection, archived
  github:acme/base-image  no collection, archived, fork
  github:acme/prototype   collected, not on the list, archived
```

- a repository is **collected** when a collection has a list of what happened in
  it, such as its tickets or pull requests. the collection of the organisation
  has none, so it doesn’t count. on azure devops, the collection of a project
  counts for each repository it read. an older collection counts, too, and so
  does one that was cut off after its first list. the summary of that collection,
  further up, has its date, and says `cannot tell` where a rule needed something
  that wasn’t read.
- one that **could not be read** has a collection without any such list, usually
  because of a rate limit. collect it again.
- one that is **not on the list** has a collection and belongs to the
  organisation. it was made after the list was read, was moved or deleted before
  that, or your token doesn’t see it in the list.
- a **note** says that the list may be incomplete, and **cannot tell** that it, or
  the list of one project, couldn’t be read. a repository that is missing from the
  list and has no collection isn’t named anywhere.

divinate goes by the platform’s id, so a renamed repository isn’t missing. only
one that couldn’t be read has no id, and is found by its name.

## what comes from where

divinate uses the same words on every platform. this is what they stand for:

| | github | gitlab | azure devops |
|---|---|---|---|
| tickets | issues | issues | work items |
| changes | pull requests | merge requests | pull requests |
| review policy | branch protection and rulesets | approval settings and approval rules | branch policies |
| required checks | branch protection and rulesets | the project’s merge settings | build and status policies |
| who may bypass a branch’s rules | branch protection and the bypass lists of rulesets | not read | not read |
| how a branch’s rules changed in the period | ruleset history | not read | not read |
| checks on a change | check runs and commit statuses | pipelines, and the jobs on the latest commit | policy evaluations |
| branch updates | the branch’s activity | push events | pushes |
| updates that bypassed a branch’s rules | rule suites | not read | the completion of each pull request |
| whether an account is a person’s or a bot’s | the account’s type | the account’s `bot` flag, where a response has it | not read |
| which change fixes a ticket | closing keyword in the description | the closing reference gitlab keeps | the pull request link on the work item |
| changed files | the pull request’s file list | the merge request’s diffs | |
| releases | releases and their assets | releases and their asset links | |
| attestations of attached files | artifact attestations | not read | not read |
| the commit a release was made from | the release’s tag, and a comparison with each branch read | not read | not read |
| the run that built an attached file | the workflow run the file’s provenance names | not read | not read |
| deployments | deployments, their statuses, and the reviews of the run that made each one | not read | not read |
| findings | code scanning, dependabot, and secret scanning alerts | | |

## github

divinate asks `gh auth token` for a token and falls back to `GITHUB_TOKEN`.

- **permissions.** read access to the repository covers almost everything.
  classic branch protection can only be read by an admin, and rulesets can be
  read by anyone with read access. if you aren’t an admin, the `branch
  protection` row is a gap and `review policy` shows what the rulesets
  require, with a note. github shows the bypass list of a ruleset only to a
  token that may edit the ruleset, usually an admin of the repository, or of
  the organisation for an organisation’s ruleset. otherwise that part of the
  `bypass list` row is a gap, never an empty list. the history of a ruleset
  needs a token that may administer the repository, or the organisation for
  an organisation’s ruleset (`administration: write` for a github app).
  otherwise that part of the `rules history` row is a gap. the three alert
  rows need a token that may read security events.
- **ruleset history.** when divinate reads one repository, it reads the
  history of each ruleset that governs a branch it reads, once per
  repository. that is one request per 100 versions of the ruleset, and one per
  version needed: the newest one made by the start of the period, and each one
  made in it. a ruleset that needs more than 20 versions is a gap, and none of
  them is read, so one ruleset takes at most 20 requests for its versions. the
  history of an enterprise ruleset isn’t read. classic branch protection has
  no history divinate can read.
- **scanners that are off.** a scanner that isn’t enabled shows up as `no
  findings` with a note saying so.
- **reviews.** a dismissed review is recorded as `approval withdrawn`.
- **people and bots.** github gives the type of each account, `User` or `Bot`,
  and divinate keeps it. the list of bypasses names accounts without one, so
  an account that shows up nowhere else is neither.
- **commit times.** github knows when a commit was made, and that can be long
  before it was pushed to the pull request. divinate uses the order of commits
  and the commit each review looked at, so a commit that came after a review
  is never dated before it. force pushes are recorded when they happened.
- **branch updates** go back one year at most.
- **bypasses** go back one month at most, so collect at least every four weeks
  to have all of them. github shows them only to a token that may read the
  repository’s administration settings (`administration: read` for a github
  app). otherwise the `bypasses` row is a gap.
- **changed files.** github lists at most 3000 files of a pull request. the
  description of a ticket or pull request is kept as github returns it.
- **releases.** drafts are left out. github reports a sha-256 checksum for
  each attached file, and divinate keeps it.
- **attestations.** divinate looks up the artifact attestations the
  repository keeps for each file attached to a release of the period, by its
  checksum. files with the same checksum share one reading. github answers
  “not found” for a file it keeps none for, and that’s recorded as none. a
  file without a checksum can’t be looked up. divinate keeps what each
  attestation says and doesn’t check its signature.
- **release commits.** divinate reads the tag of each release of the period
  and follows annotated tags, at most four, to the commit. it then compares
  each branch whose settings it read with that commit, once per commit:
  github’s `behind` or `identical` means the branch’s history holds it. that
  is as of the collection.
- **builds.** when a file’s slsa provenance v1 attestation names its run as
  `https://github.com/{owner}/{repository}/actions/runs/{id}`, with or without
  `/attempts/{attempt}`, divinate reads that run, or that attempt of it, once
  however many files name it. a run in another repository is read the same
  way. an invocation id of any other shape isn’t read.
- **deployments.** divinate reads every page of the repository’s
  deployments, and the statuses of each one created in the period. when a
  status’s log link is
  `https://github.com/{owner}/{repository}/actions/runs/{id}` of the same
  repository, with or without `/job/{job}` or `/attempts/{attempt}`, divinate
  reads the reviews of that run, once however many deployments name it, and
  keeps those for the deployment’s environment. a link of any other shape
  isn’t read. github drops the earlier statuses of a deployment a later one
  superseded and lists only `inactive`, so whether it succeeded isn’t known.
  github doesn’t say when a review was given. each branch whose settings
  divinate read is compared with the commit of each deployment, as for a
  release, after everything else was read.
- **how long it takes.** expect about five requests per pull request in the
  period, one per file attached to a release in it, and for each release one
  for its tag, one per annotated tag, one per branch read, and one per
  distinct run its files’ provenance names, usually one. deployments take one
  request per hundred the repository ever made, however short the period, one
  per deployment in the period, one per distinct run their statuses name, and
  for each distinct commit deployed one per branch read.
  on a repository that deploys often, this can be hundreds of requests.

## gitlab

divinate asks `glab config get token --host gitlab.com` for a token and falls
back to `GITLAB_TOKEN`.

- **permissions.** approval settings and approval rules are only shown to
  members of the project. for everyone else, `review policy` is a gap.
- **reviews.** gitlab only lists the approvals that stand right now. the ones
  that were given and taken back earlier, and the times commits were added,
  come from the system notes on the merge request (“approved this merge
  request”). divinate reads the english notes that gitlab.com writes.
- **people and bots.** gitlab says whether an account is a bot’s for whoever
  opened a merge request, but not in its list of approvals. an approver that no
  other response describes is neither, and a step with `by: another person`
  answers `cannot tell` for them.
- **checks.** every pipeline of a merge request is recorded as a check called
  `pipeline`. the jobs of the pipelines that ran on the latest commit are
  recorded as checks under their own names, so a rule can ask for `secret-scan` or `sast` specifically.
  a job that was skipped or is waiting for someone to start it is neither
  passed nor failed. pipelines started by a schedule are left out, since
  gitlab lists them with a merge request whenever they ran on one of its
  commits.
- **releases.** what’s attached to a gitlab release is a list of links, so
  divinate has their names and no checksums. a release dated in the future
  is left out.
- **merges.** gitlab’s push events don’t say whether a push was a merge.
  divinate counts a push as a merge when it ends on a commit of a merged merge
  request. force pushes look like ordinary pushes.
- **how long it takes.** gitlab.com slows down clients that ask a lot in a
  short time. divinate waits when it’s told to, and a project with a few
  hundred merge requests can take several minutes.

## azure devops

divinate asks `az account get-access-token` for a token and falls back to
`AZURE_DEVOPS_EXT_PAT`. with neither it reads anonymously, which works for the
visible parts of public projects.

- **projects and repositories.** a project has the work items, and its
  repositories have the pull requests. `azure:acme/shop` reads both.
- **policies.** a policy counts as a requirement when it’s enabled and
  blocking. the other policies are listed under `branch rules`.
- **tickets.** a work item is closed when its state belongs to the completed
  or removed category of its type, so custom states work. comments are counted
  from the work item’s comment count, and their text isn’t read.
- **reviews.** a vote that was reset to zero is recorded as `approval
  withdrawn`, and a push to a pull request as a `commit`.
- **people and bots.** azure devops doesn’t say whether an account is a
  person’s, so a step with `by: another person` never finds one there.
- **merges.** a push counts as a merge when it takes the branch to the merge
  commit of a pull request completed into it, from the commit that pull request
  was merged onto. force pushes look like ordinary pushes.
- **bypasses.** the completion of a pull request says whether it bypassed the
  branch’s policies, and divinate records each one that did. a push doesn’t
  say. so when the branch was updated without a pull request in the period, or
  what a completion says couldn’t be read, the `bypasses` row has a note, and
  `without: bypass` is `cannot tell` unless a bypass was found.
- **account names** are email addresses on azure devops, and they end up in
  `evidence/`.
