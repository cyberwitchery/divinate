# changelog

## unreleased

divinate was rebuilt before its first release. it now keeps a record and holds
no verdicts.

- read github, gitlab, and azure devops: organisations, groups, and projects
  with their repositories and default branch settings, and single repositories
  or projects with their tickets, changes, checks, and branch updates
- read github code, dependency, and secret scanning findings
- on github, read who may bypass the rules of each branch, from branch
  protection and the bypass lists of rulesets. `admins included` can be kept
  for a branch that rulesets govern, and a branch rule can ask for `nobody may
  bypass`
- on github, read the history of each ruleset that governs a branch of a
  repository: what it was before the period, and each change to it in the
  period with who made it. without a token that may administer the ruleset,
  or when github's history doesn't reach back to the start of the period, it
  is a gap with the reason
- on github, hold a merged change to each ruleset as it was at the merge, where
  its history could be read, instead of as it was when it was next collected
- on azure devops, read how each branch policy of a project changed in the
  period, and hold a merged pull request to the policies as they were at its
  merge
- `show` says a ruleset was made after the start of the period, with how many
  of its versions github still lists, not that it is unchanged or changed
- record every statement as a value or as a gap with its reason, and keep every
  source response as a transcript addressed by its digest
- `collect`, `show`, and `ledger` to add to the record and read it
- `verify` to check the record offline: digests, and every statement derived
  again from the transcripts. a pack is asked again only when its configuration
  is given with `--config`
- `check`, `show`, and `ledger` refuse a record with a collection that doesn't
  match its digest, as `verify` does
- `check` to read a collection against a process definition: steps on work
  items, rules on branches, summaries across collections and scopes, and json
  output
- read releases with their attached files, and the files each change touches,
  on github and gitlab
- on azure devops, read which files each pull request changes, so `paths` works
  there too. every pull request was `cannot tell`. a file counts even when only
  its mode changed, which azure devops' own list leaves out
- on gitlab, record each job of a merge request's latest pipelines as a check
  under its own name
- process definitions: select changes by `paths`, select releases, ask for
  checks by name with `named`, for approval by named accounts, for a label
  or an attached file, and for numbers with `measures`
- rules can map to the requirements of a framework with a strength and a
  limitation, and `check` lists what each requirement is covered by
- `check` takes several definitions, and `<pack>:` for all a pack ships
- packs: external programs declared in `divinate.yaml` that judge items in a
  `check`, ship process definitions, or read a system as a source, with
  `divinate pack` to list what one offers
- an osv pack that reads the sboms attached to a repository's releases and
  records known vulnerabilities as findings
- `collect` trusts the certificates in the file `SSL_CERT_FILE` names instead
  of the bundled ones, so it works behind a proxy that re-signs tls
- a branch rule can ask for a setting with `setting`: `stale approvals
  dismissed`, `admins included`, `force pushes blocked`, or `nobody may
  bypass`
- on github, read the attestations of each file attached to a release, and
  let a step ask for one with `attestation: provenance`. their signatures are
  not checked
- on github, read the commit each release was made from and which of the
  branches read hold it, and let a step ask for it with `commit: on a
  protected branch`
- on gitlab, read the commit each release was made from and which of the
  branches read hold it, for `commit: on a protected branch`. where no protected
  one of them is known to, find the others that do. for `build: succeeded`, read
  the pipeline that uploaded each file a release links to in a generic package
  of the project
- on github, read the workflow run that built each file attached to a
  release, as its provenance attestation names it, and let a step ask whether
  those runs succeeded with `build: succeeded`
- refuse a branch rule whose `without` names no event, or one that never happens
  to a branch, since such a rule was always kept
- on github, read each update of a branch that bypassed its rules, with who
  made it and when, and let a branch rule ask for none with `without: bypass`.
  github keeps them for one month
- on azure devops, read each pull request completed around the policies of its
  branch, with who completed it and when, for `without: bypass`. azure devops
  lists pushes without saying whether one was a bypass, so for a branch updated
  without a pull request the rule is `cannot tell` when none is found
- on azure devops, count a push to a branch as a merge only when it completed a
  pull request into it. a push to the merge commit of any completed pull request
  was counted as one, so `without: push` could be kept after a direct push
- on github, read each deployment created in the period with its statuses,
  the run that made it, and that run's reviews for its environment, and let a
  process pick deployments with `kind: deployment` and ask for an approval of
  one with `event: approval`
- on azure devops, read each deployment of a classic release queued in the
  period, with who it was requested for, who approved it and when, and the commit
  it was made from, so `kind: deployment` works there too. the deployments of
  yaml pipelines aren't read, and the `deployments` row says so
- when a process picks items with more than one of `label`, `into`, and
  `paths`, `check` gives one number for what is left after all of them, instead
  of repeating it as if it were the count of each
- a step can ask for a person with `by: another person`, which leaves out
  accounts the platform says are bots. where the platform doesn't say, the
  step is `cannot tell`
- record an account as a `user` only when the platform says it is one, and
  keep what it said when another response leaves it out. a github bot that
  bypassed a branch's rules was recorded as a `user`
- on github, read the check runs and commit statuses of a pull request in a
  repository whose object format is sha-256
- on github, record the alerts that were open at some time in the period,
  whenever they were opened, as the backlog of each scanner, and let a process
  pick them with `when: open`. an alert that was opened before the period and
  never fixed didn't show up in any check
- let a process pick the findings that were dismissed in the period with
  `when: dismissed`
- record a dependabot alert that a rule dismissed as dismissed, a secret alert
  resolved for any reason but `revoked` as dismissed instead of closed, and
  keep the dismissal of an alert that was fixed later
- a step on a finding that was dismissed in a way the step doesn't count is
  `broken`, not `pending`
- `check` prints what the record notes about the lists its items come from,
  such as a scanner that isn't set up
- `check --all` ends with the repositories of each organisation that was
  collected as a whole: how many have a collection of their own, and the name of
  each one that has none, with whether it is archived or a fork
- on github, compare the branches read with the commit of each deployment of
  the period, and let a step ask for it with `commit: on a protected branch`,
  as for a release
- on github, look for the commit of a release or deployment on the protected
  branches no pull request of the period goes into, when no protected branch
  read is known to hold it. `commit: on a protected branch` was `broken` for a
  commit on such a branch and an unprotected one
- on github, `commit: on a protected branch` is `cannot tell`, not `broken`,
  when the list of pull requests or the branch one of them goes into couldn't be
  read and no protected branch is known to hold the commit
- a step with `named` or `of: required checks` looks at every event by an
  account, not only its first. the built-in sources name no account for a
  check, so this only showed in the collection of a pack
- a branch rule with `approvals` or `checks` is `cannot tell` when what could be
  read of the branch's settings asks for too little and the rest couldn't be
  read. it was `broken`, so a token that can't read github's branch protection
  could make a protected branch look unprotected
- refuse a pack's reading that repeats a credential the pack was given when json
  writes it with escapes, such as one with a quote or a line break, and refuse
  what a pack derives when it repeats one. both were stored
- on github, don't record the files of a pull request with 3000 or more. github
  lists no more than that and doesn't say so, and a rule with `paths` left out a
  pull request whose matching file wasn't listed. it is `cannot tell` now
- on gitlab, count a pipeline only when it ran on the newest commit of the merge
  request, or on a merge gitlab made from it. one that passed on an earlier
  commit kept a step that asks for `pipeline`. `collect` reads each commit gitlab
  made for a merged results pipeline or a merge train to tell which it was
- on gitlab, an approval no longer counts once it was reset by a push, its
  reviewer asked for changes or was asked to review again, or it's gone from
  gitlab's list of approvals. a step could be `kept` for a merge that nobody's
  approval stood behind. one that depends on the approval of a deleted account is
  `cannot tell`
- with `within`, an approval that came in time still counts when it's taken back
  after the deadline. the step was `broken`, say because the reviewer asked for
  changes a week later
- on gitlab, count a push to a branch as a merge only when gitlab itself merged a
  merge request into it. a merge that gitlab rebased first was counted as a push,
  so `without: push` was broken without one, and a merge request's commits pushed
  by hand were counted as a merge, so it could be kept after a direct push. where
  gitlab doesn't say which it was, the rule is `cannot tell`
- remove claims and their five results, the dossier, the earlier pack protocol, the
  manifest import, and the release workflow
