# sources

divinate reads from github, gitlab, and azure devops. this page lists what you
can point it at, what it reads on each platform, and the places where the
platforms behave differently enough that you should know about it.

## what you can collect

the argument to `divinate collect` is the platform, a colon, and a path. a
[pack](packs.md#a-pack-as-a-source) can add other systems to read, under its
own name:

| you write | divinate reads |
|---|---|
| `github:acme/shop` | the repository, its branches’ settings, and its issues, pull requests, releases, deployments, and alerts |
| `github:acme` | the organisation, its repositories, and the settings of each default branch |
| `gitlab:acme/shop` | the project, its branches’ settings, and its issues, merge requests, and releases |
| `gitlab:acme` | the group, the projects in it and in its subgroups, and the settings of each default branch |
| `azure:acme/shop` | the project, its repositories and their branch policies, its work items, its pull requests, and the deployments of its classic releases |
| `azure:acme` | the organisation, its projects and repositories, and the policies of each default branch |

collecting a single repository gives you everything, including the tickets and
pull requests you need for most rules. collecting an organisation is the quick
way to see the branch settings of every repository at once.

on gitlab a path like `acme/shop` can be a group or a project. divinate tries
it as a group first.

`github:acme` has to be an organisation, and `gitlab:acme` a group. for the
account of a single person, collect each repository on its own.

divinate talks to `api.github.com`, `gitlab.com`, `dev.azure.com`, and
`vsrm.dev.azure.com`, where azure devops keeps classic releases, and to no server
you run yourself.

## every repository of an organisation

collecting an organisation reads the branch settings of its repositories, but
not their tickets, pull requests, releases, deployments, or findings, and not
what happened to their branches. for those, collect each repository on its own.
on github, `gh repo list` gives you their names:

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
platform says to wait two minutes or less, as gitlab.com does, divinate waits,
and the loop takes longer. when the wait is long or not given, as when a github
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
  counts for each repository it read. the latest collection counts however old it
  is, and even when it was cut off after its first list. its summary, further up,
  has the date, and says `cannot tell` where a rule needed something that wasn’t
  read.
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
| how a branch’s rules changed in the period | ruleset history | not read | policy revisions |
| checks on a change | check runs and commit statuses | pipelines and their jobs | policy evaluations |
| branch updates | the branch’s activity | push events | pushes |
| updates that bypassed a branch’s rules | rule suites | not read | the completion of each pull request |
| whether an account is a person’s or a bot’s | the account’s type | the account’s `bot` flag, where a response has it | not read |
| which change fixes a ticket | closing keyword in the description | the closing reference gitlab keeps | the pull request link on the work item |
| changed files | the pull request’s file list | the merge request’s diffs | the comparison of the pull request’s newest commit with its target |
| releases | releases and their assets | releases and their asset links | not read |
| attestations of attached files | artifact attestations | not read | not read |
| the commit a release was made from | the release’s tag, a comparison with each branch read, and for some the list of protected branches and a comparison with those | the list of releases, the merge base with each branch read, and for some the list of branches that hold it | not read |
| the run that built an attached file | the workflow run the file’s provenance names | the pipeline that uploaded it to a package | not read |
| deployments | deployments, their statuses, and the reviews of the run that made each one | not read | the deployments of classic releases and their approvals, but not those of yaml pipelines |
| findings | code scanning, dependabot, and secret scanning alerts | not read | not read |

divinate reads the settings and the updates of the default branch, and of every
other branch that a pull request opened or merged in the period goes into. on
gitlab, only the branches a merge request was merged into count.

## github

divinate asks `gh auth token` for a token and falls back to `GITHUB_TOKEN`.

read access to the repository covers most rows. these need more:

| row | what the token needs | without it |
|---|---|---|
| `branch protection` | an admin of the repository | a gap. `review policy` and `required checks` show what the rulesets require, with a note |
| `bypass list` | to be allowed to edit each ruleset, usually as an admin of the repository, or of the organisation for an organisation’s ruleset | the part of that ruleset is a gap, never an empty list |
| `rules history` | to administer the repository, or the organisation for an organisation’s ruleset (`administration: write` for a github app) | the part of that ruleset is a gap |
| `bypasses` | to read the repository’s administration settings (`administration: read` for a github app) | a gap |
| the `findings` and `backlog` rows | to read security events | a gap |

- **ruleset history.** when divinate reads one repository, it reads the
  history of each ruleset that governs a branch it reads, once per
  repository. that is one request per 100 versions of the ruleset, and one per
  version needed: the newest one made by the start of the period, and each one
  made in it. a ruleset that needs more than 20 versions is a gap, and none of
  them is read, so one ruleset takes at most 20 requests for its versions. a
  ruleset is also a gap when its history doesn’t reach back to the start of the
  period, or when it’s an enterprise ruleset. classic branch protection has no
  history divinate can read.
- **findings.** the `findings` rows count the alerts opened in the period, and
  the `backlog` rows the ones that were open at some time in it, however old.
  the list of secret scanning alerts holds the secrets themselves, so they end
  up in `evidence/`, see [security](security.md#whats-in-evidence). a scanner
  that isn’t enabled shows up as `no findings` with a note saying so.
- **reviews.** when an approval is dismissed, that’s recorded as `approval
  withdrawn`, under the name of the reviewer, whoever dismissed it. a review
  that only comments isn’t recorded, and neither is the dismissal of a request
  for changes.
- **checks.** divinate reads the check runs and commit statuses on the last
  commit of a pull request. one that was skipped or is neutral has neither
  passed nor failed.
- **closing keywords.** `fixes #27` in the description of a pull request makes it
  the fix of a ticket in the same repository. a ticket that is named with its
  repository or its url is only mentioned, and one that was linked by hand on
  github isn’t found.
- **people and bots.** github gives the type of each account, `User` or `Bot`,
  and divinate keeps it. the list of bypasses names accounts without one, so
  an account that shows up nowhere else is neither.
- **commit times.** github knows when a commit was made, and that can be long
  before it was pushed to the pull request. divinate uses the order of commits
  and the commit each review looked at, so a commit that came after a review
  is never dated before it. force pushes are recorded when they happened.
- **branch updates** go back one year at most.
- **bypasses** go back one month at most, so collect at least every four weeks
  to have all of them. when the period starts more than 28 days before the
  collection, as it does by default, the row has a note, and `without: bypass` is
  `cannot tell` unless a bypass was found. to get a `kept`, pass a later
  `--from`.
- **changed files.** github lists at most 3000 files of a pull request and
  doesn’t say when there are more. so the files of a pull request with 3000 or
  more aren’t recorded, and a rule with `paths` answers `cannot tell` for it. a
  renamed file counts under both of its names.
- **releases.** drafts are left out. divinate keeps the sha-256 checksum github
  reports for an attached file.
- **attestations.** divinate looks up the artifact attestations the
  repository keeps for each file attached to a release of the period, by its
  checksum. files with the same checksum share one reading. github answers
  “not found” for a file it keeps none for, and that’s recorded as none. a
  file without a checksum can’t be looked up, so its attestations and its build
  are gaps. divinate keeps what each attestation says and doesn’t check its
  signature.
- **release commits.** divinate reads the tag of each release of the period
  and follows annotated tags, at most four, to the commit. it then compares
  each branch whose settings it read with that commit, once per commit:
  github’s `behind` or `identical` means the branch’s history holds it. that
  is as of the collection. when the branch doesn’t hold the commit, github’s
  answer includes the diff between the two, and it’s stored even with
  `--no-files`. when no protected branch is known to hold the commit, divinate
  asks github for the repository’s protected branches, by classic protection or
  a ruleset, and compares the ones it hasn’t yet, in the order of their names,
  until one holds the commit. it does so after everything else was read, and
  doesn’t read the settings of these branches. when the list or a comparison
  can’t be read and none is found, the statement says so. it also does when the
  list of pull requests, or the branch one of them goes into, can’t be read.
- **builds.** when a file’s slsa provenance v1 attestation names its run as
  `https://github.com/{owner}/{repository}/actions/runs/{id}`, with or without
  `/attempts/{attempt}`, divinate reads that run, or that attempt of it, once
  however many files name it. a run in another repository is read the same
  way. an invocation id of any other shape isn’t read.
- **deployments.** divinate reads every page of the repository’s
  deployments, and the statuses of each one created in the period. when a
  status’s log link, or its target link if it has none, is
  `https://github.com/{owner}/{repository}/actions/runs/{id}` of the same
  repository, with or without `/job/{job}` or `/attempts/{attempt}`, divinate
  reads the reviews of that run, once however many deployments name it, and
  keeps those for the deployment’s environment. a link of any other shape
  isn’t read, and when the statuses name more than one run, which one made the
  deployment isn’t known. github drops the earlier statuses of a deployment a
  later one superseded and lists only `inactive`, so whether it succeeded isn’t
  known. github doesn’t say when a review was given. each branch whose settings
  divinate read is compared with the commit of each deployment, as for a
  release, after everything else was read.
- **how long it takes.** expect one request per issue opened in the period and
  about five per pull request in it, or four with `--no-files`. the lists of
  alerts are read whole, one request per hundred, however short the period.

  releases take one request per attached file, and for each release one for its
  tag, one per annotated tag, one per branch read, and one per distinct run its
  files’ provenance names, usually one. deployments take one request per hundred
  the repository ever made, however short the period, one per deployment in the
  period, one per distinct run their statuses name, and for each distinct commit
  deployed one per branch read. on a repository that deploys often, this can be
  hundreds of requests.

  when no protected branch read is known to hold one of these commits, the list
  of protected branches takes one request per hundred, once per collection, and
  each such commit at most one per protected branch that wasn’t read.

## gitlab

divinate asks `glab config get token --host gitlab.com` for a token and falls
back to `GITLAB_TOKEN`.

- **permissions.** approval settings and approval rules are only shown to
  members of the project. for everyone else, `review policy` is a gap.
- **branch protection** comes from the project’s protected branches, including
  the ones with a wildcard, and shows who may merge and who may push.
- **required checks.** a project can require its pipeline to succeed, and its
  external status checks. divinate doesn’t read the results of the external ones,
  so a step with `of: required checks` is `broken` in a project that requires
  them.
- **reviews.** gitlab only lists the approvals that stand right now, which for a
  merged merge request are the ones that stood at the merge. the ones that were
  given and taken back earlier, the requests for changes, and the times commits
  were added come from the system notes on the merge request (“approved this
  merge request”, “reset approvals from @alice by pushing to the branch”).
  divinate reads the english notes that gitlab.com writes. gitlab doesn’t write
  one every time an approval goes away, so an approval that’s missing from the
  list doesn’t count either. the record then has an `approval withdrawn` without a
  time. when the reviewer approved again after that, the record doesn’t show that
  the first approval was gone for a while, and a step with `within` may still
  count it.

  until december 2023, approvals could also be given and taken back after the
  merge. gitlab wrote a note each time, so divinate knows which ones stood at the
  merge.
- **deleted accounts.** when an account is deleted, gitlab takes its approvals off
  the list, and its notes go to one account that all deleted ones share. a step
  that only such an approval could keep is `cannot tell`.
- **people and bots.** gitlab says whether an account is a bot’s for whoever
  opened a merge request, but not in its list of approvals. an approver that no
  other response describes is neither, and a step with `by: another person`
  answers `cannot tell` for them.
- **checks.** every finished pipeline on the newest commit of a merge request is
  recorded as a check called `pipeline`. the jobs of the newest of them are
  recorded as checks under their own names, so a rule can ask for `secret-scan`
  or `sast` specifically. a pipeline or job that was canceled counts as failed. a
  job that was skipped or is waiting for someone to start it is neither passed
  nor failed. pipelines started by a schedule are left out, since gitlab lists
  them with a merge request whenever they ran on one of its commits.
- **merged results and merge trains.** these pipelines run on a commit that
  gitlab makes by merging the merge request into its target. divinate reads each
  of these commits, one request per commit, to see which commit of the merge
  request it was made from. for a merge train that squashes, gitlab doesn’t say.
  its pipeline counts when an earlier one ran on the newest commit, since a train
  always takes that one. when there is none, the checks of the merge request are
  `cannot tell`.
- **changed files.** gitlab.com keeps at most 3000 files and 100,000 changed
  lines of a merge request, and its list doesn’t say when it was cut off.
  divinate doesn’t notice either, so a rule with `paths` can miss a very large
  merge request.
- **releases.** what’s attached to a gitlab release is a list of links, so
  divinate has their names and no sizes or checksums. a release dated in the
  future is left out.
- **release commits.** the list of releases has the commit of each. a release
  created on gitlab keeps the commit it was created from, even when its tag moves
  later. gitlab leaves the commit out for someone who may not read the project’s
  code, and then it’s a gap. divinate asks for the merge base of that commit and
  each branch whose settings it read, once per commit. when that is the commit
  itself, the branch’s history holds it. that is as of the collection. a branch
  with a comma in its name isn’t compared, since gitlab would split the name and
  answer for its parts. when no protected branch is known to hold the commit and
  the project protects one that wasn’t compared, by its name or a wildcard,
  divinate also asks gitlab for all branches that hold the commit, and records
  the protected ones among them. when that list or the one of merged merge
  requests can’t be read to its end, a branch may be missing, and the statement
  says so.
- **builds.** a link of a release can be to a file in a generic package, with or
  without directories before its name:
  `https://gitlab.com/api/v4/projects/{project}/packages/generic/{package}/{version}/{file}`.
  when the project is the one you collect, by its id or its path, divinate reads
  the package, its files, and the pipeline gitlab lists for each file, once for
  all the links to it. when several files have the same name, the newest counts,
  since that’s the one the link gives you. a file has a gap when its link is to
  anything else, such as a job’s artifacts, another project, or another host,
  and when gitlab doesn’t list its package, for example because it’s hidden. it
  also has one when gitlab lists no pipeline for it: it was uploaded without
  one, the pipeline has been deleted since, or you may not read the project’s
  pipelines. gitlab doesn’t say which.
- **merges.** gitlab’s push events don’t say whether a push was a merge.
  divinate counts a push as a merge when gitlab itself merged a merge request
  into the branch and the push left the commit of that merge there. one merge
  request accounts for one push. when somebody pushes the commits of a merge
  request to the branch by hand, gitlab marks it as merged too, and divinate
  counts a `push`. force pushes look like ordinary pushes. gitlab lists a push to
  more than three branches at once without their names, so divinate doesn’t see it.

  for two kinds of merge, the list of merge requests isn’t enough. a merge
  commit can be gitlab’s or somebody’s own, and the merge request’s state events
  say which, since april 2024. and when gitlab rebases a merge request before a
  fast-forward, as it can on a merge train, the list doesn’t have the commit
  that was left, so divinate asks gitlab which merge requests it belongs to.
  when one of these answers is missing, the `updates` row has a note, and
  `without: push` is `cannot tell` unless there was another push. that includes
  the state events of a merge request that was merged just after the period.
- **how long it takes.** expect three requests per issue opened in the period
  and about six per merge request in it, more when it has several pipelines. a
  push that ends on no commit from the list of merge requests takes one more
  when gitlab merged a rebased one within an hour of it. over 12 public projects
  with 2,236 pushes to their default branches, that was 283 requests, all in four
  of them.

  releases take one request for each distinct commit and each branch read. a
  commit whose branches are asked for takes one more per hundred of them. each
  distinct package they link to takes one, and one more per hundred files in it.

  gitlab.com allows an account on the free plan 100 requests a minute and 5,000
  an hour, see [its limits](https://docs.gitlab.com/user/gitlab_com/rate_limits/).
  so a project with 300 merge requests can take 20 minutes. divinate waits when
  it’s told to wait two minutes or less.

## azure devops

divinate asks `az` for a token and falls back to `AZURE_DEVOPS_EXT_PAT`. with
neither it says so and reads anonymously, which works for the visible parts of
public projects. this is the command, in case you want to try it yourself:

```sh
az account get-access-token --resource 499b84ac-1321-427f-aa17-267ca6975798 \
  --query accessToken --output tsv
```

- **permissions.** the token has to be able to read the project, its code, its
  work items, and its releases. for the releases, a personal access token needs
  the scope `Release (read)`. without that scope the deployments are a gap, and
  everything else is read. what a token can’t read is always a gap. without a
  token that can be a lot, such as the policies and the work items of a public
  project.
- **projects and repositories.** a project has the work items and the
  deployments, and its repositories have the pull requests. `azure:acme/shop`
  reads all of them.
- **policies.** `branch rules` lists every policy on the branch, also the ones
  that are optional or switched off. of those that are enabled and blocking, the
  minimum number of reviewers counts for `review policy`, and build and status
  policies count for `required checks`. any other policy, such as required
  reviewers, only shows up under `branch rules`.
- **policy history.** when divinate reads one project, it reads the revisions
  of each policy that was changed after the start of the period. that is one
  request per 100 revisions, once per project however many branches the policy
  is on. for every other policy, the list of policies already says what it was.
  a policy is a gap when its revisions can’t be read or don’t reach back to the
  start of the period. one that was deleted isn’t in the list, so it has no
  history.
- **checks.** divinate reads how the build and status policies judged a pull
  request. a pipeline that no policy asks for isn’t read. a build policy without
  a display name, and a status policy whose status has a genre, are required
  under one name and recorded under another, so a step with `of: required
  checks` is `broken` on a branch that has one.
- **tickets.** every type of work item is a ticket. its labels are its tags, so
  `label: bug` finds the items tagged `bug`, not the ones of type bug. a work
  item is closed when its state belongs to the completed or removed category of
  its type, so custom states work. comments are counted from the work item’s
  comment count, and their text isn’t read. neither is the item’s description.
- **reviews.** “approved” and “approved with suggestions” are an `approval`, and
  “waiting for author” and “rejected” are `changes requested`. a vote that was
  reset to zero is recorded as `approval withdrawn`, and a push to a pull request
  as a `commit`.
- **changed files.** divinate has azure devops compare the newest commit of a pull
  request with the commit of its target branch that it goes onto, from where the
  two parted. that takes one request per thousand files and folders, so usually
  one per pull request. the answer has their names and no contents. a renamed
  file counts under both of its names. an open pull request has the files it
  changed when azure devops last tried to merge it, which can leave out a recent
  push. when azure devops doesn’t name both commits, or the list isn’t complete,
  a rule with `paths` answers `cannot tell`. divinate reads the opened pull
  requests first and the completed ones after that. when one is in both lists
  with different commits, it changed in between, and is `cannot tell`, too.
- **changed modes.** azure devops’ comparison leaves out a file when only its mode
  changed, such as a script that was made executable. it does list the folders
  above that file, with git’s id of each before and after. so divinate also reads
  what is in the top folder and in each listed folder that was there before. those
  lists don’t have modes either, but git makes a folder’s id from the names, ids,
  and modes of what’s in it, so divinate tries which files have to be executable
  to get that id. when a folder has too many executable files for that, it asks
  for the modes, which azure devops only shows with a token. when a folder can’t
  be read or its modes stay unknown, a rule with `paths` answers `cannot tell`.
  what one pull request showed of a folder isn’t read again for the next. on nine
  public projects with 293 pull requests, this took two more requests for half of
  the pull requests, 4.7 on average, and 268 for the largest one.
- **people and bots.** azure devops doesn’t say whether an account is a
  person’s, so a step with `by: another person` is never `kept` there. it’s
  `cannot tell` when someone other than the author approved, and otherwise the
  same as with `someone else`.
- **merges.** a push counts as a merge when it takes the branch to the merge
  commit of a pull request completed into it, from the commit that pull request
  was merged onto. force pushes look like ordinary pushes.
- **bypasses.** the completion of a pull request says whether it bypassed the
  branch’s policies, and divinate records each one that did. a push doesn’t
  say. so when the branch was updated without a pull request in the period, or
  the pushes or what a completion says couldn’t be read, the `bypasses` row has a
  note, and `without: bypass` is `cannot tell` unless a bypass was found.
- **deployments.** divinate reads the deployments of a project’s classic
  releases that were queued in the period, and the approvals each one needed
  before it could run. a release that goes to the same environment again makes
  another deployment, with approvals of its own. azure devops starts most
  deployments itself, one environment after the other, so a deployment counts as
  made by the person it was requested for. that can also be a service, such as
  `GitHub`, an application, or a group, and a service can give an approval, too.
  azure devops doesn’t say which person is behind one, so the record has its name
  but nobody as the one who acted. where nobody has to approve, azure devops
  writes an approval of its own, and divinate leaves that out. it also leaves out
  the approvals after a deployment, which only let the release go on to the next
  environment. it doesn’t read gates, only that one held a deployment back. this
  takes one request per hundred deployments changed since the start of the
  period, so usually one.

  the deployments of yaml pipelines aren’t read, and a note on the `deployments`
  row says so. when no classic release was deployed in the period, the row is a
  gap, since the project may deploy with yaml pipelines. azure devops deletes old
  releases and their deployments with them, often after 30 days, and keeps only
  the last few of each environment. to have them all, collect more often than
  that.
- **account names** are email addresses on azure devops, and they end up in
  `evidence/`. without a token, azure devops only gives display names.
