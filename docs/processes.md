# process definitions

a process definition is a yaml file in which you write down a rule your team
works by. `divinate check <file>` then goes through the latest collection and
tells you, item by item, whether the rule held.

the file is yours and lives wherever you like (next to the code it’s about is
a good place). it isn’t stored in `evidence/`, so you can write a new rule
tomorrow and check it against the collections you already have.

there are two kinds of rules. steps are about tickets, pull requests,
findings, releases, and deployments: “every bug is answered within a week”.
branch rules are about settings: “main requires a review”. one file can have
both. a file can also ask for [numbers](#numbers), such as the median time it
takes to close a bug.

## steps

this is the example from [getting started](getting-started.md):

```yaml
process: bug tickets
items:
  kind: ticket
  label: bug
steps:
  - name: answered
    event: comment
    by: someone else
    within: 7d
  - name: resolved
    event: closed
    within: 30d
  - name: fix reviewed
    linked: change
    event: approval
    by: someone else
    before: merge
```

`process` is the name that shows up in the output. `items` picks what the
rule is about, and every entry in `steps` is one thing that has to happen to
each of those items.

### picking items

| key | meaning |
|---|---|
| `kind` | `ticket`, `change` (a pull or merge request), `finding` (a scanner alert, on github), `release` (on github and gitlab), or `deployment` (on github, and of classic releases on azure devops) |
| `label` | only items with a label matching this pattern, or one of a list of patterns. for a finding, the label is its severity, such as `high`. for a deployment, it is its environment, such as `production`. a release has none |
| `when` | `opened` picks the items opened in the period, which is the default. for a release that’s when it was published, and for a deployment when it was created. `merged` picks the pull requests merged in it. `open` and `dismissed` pick [findings](#findings) |
| `into` | only pull requests into this branch. give a branch name, or `default branch` for the default branch of each repository |
| `paths` | only pull requests that touch a file matching one of these patterns, such as `src/auth/**` |

with more than one of `label`, `into`, and `paths`, an item has to match all of
them. the output then has one number for what is left after all of them, such
as `63 read, 6 into default branch and touching src/auth/**`.

### writing a step

a step names an event and says when it has to happen. the events are the ones
listed in [reading the
record](record.md#tickets-pull-requests-findings-releases-and-deployments):
`comment`, `closed`, `approval`, `merge`, `check passed`, and so on. divinate
doesn’t refuse a word it doesn’t know there, so a misspelt event is one that
never happened.

| key | meaning |
|---|---|
| `name` | what the step is called in the output |
| `event` | the event that has to happen. a list such as `[closed, dismissed]` means any one of them |
| `by` | `someone else` means anyone but the person who opened the item, bots included. `another person` leaves the [bots](#people-and-bots) out. a list of account names such as `[alice, bob]` means one of them (and still not the person who opened the item) |
| `named` | one such event for each of these names. this is how you ask for a ci check by its name |
| `within` | how long after the item was opened, in days or hours, such as `7d` or `12h`. releases and deployments aren’t opened, so it’s `cannot tell` for them |
| `before` | the event it has to come before, such as `merge` |
| `after` | the event it has to come after, such as `commit`. the last one counts, and an item without one passes this part |
| `at least` | how many times it has to happen, each time by a different person. the default is once |
| `linked` | look for the event on a linked item of this kind. `linked: change` on a ticket means the pull requests that close it. when there are several, the worst result counts. it doesn’t work the other way round, from a pull request to its ticket |
| `of` | `required checks` asks for the event once for every check the branch requires |
| `ref` | where the rule comes from, such as “ssdlc 4.2”. it’s printed below the results |

a step can have `within` or `before`, but not both. `named` can’t be combined
with `within`, `at least`, or `of`.

five kinds of step ask for something other than an event, and are written
without `event` and without the keys that say when, by whom, or how often:

| key | meaning |
|---|---|
| `label` | the item has a label matching one of these patterns |
| `asset` | the release has an attached file whose name matches one of these patterns |
| `attestation` | the release has an attached file with an attestation of this kind. with `asset`, only the files that match count |
| `commit` | the commit the release was made from, or the deployment deployed, is where these words say |
| `build` | the runs that built the release’s attached files ended as these words say. with `asset`, only the files that match count |

the last four are explained under [releases](#releases). a few of the others are
easier to understand in an example. this one is about pull requests: each one
merged into a default branch needs as many approvals as the branch requires, the
approvals have to be given after the last commit, and every required check has to
pass before the merge.

```yaml
process: merged changes
items:
  kind: change
  when: merged
  into: default branch
steps:
  - name: reviewed
    event: approval
    by: someone else
    at least: required
    after: commit
    before: merge
  - name: validated
    event: check passed
    of: required checks
    before: merge
```

`at least: required` takes the number from the review policy of the branch,
so the same file works for a repository that wants one approval and one that
wants two. when several rules apply to the branch, the highest number counts. if
the branch requires no approval at all, the step is `kept` without one, so add a
[branch rule](#branch-rules) with `approvals: 1` to catch that. you can also
write a number.

`after: commit` together with `before: merge` means the approval has to come
after the last commit before the merge, which catches the pull request that was
approved and then changed. an approval only counts while it stands: it’s gone
when the reviewer asks for changes later or takes it back, or when someone
dismisses it. on gitlab, it’s also gone when a push resets it or someone asks the
reviewer to review again.

with `within`, an approval counts when it came in time and still stood at the
deadline. the step stays `kept` when a push resets the approval later or the
reviewer asks for changes. on github, an approval that was dismissed never
counts, not even when that was after the deadline. with `after: commit`, the
approval also has to come after the last commit, even if that commit came after
the deadline.

`of: required checks` looks up which checks the branch requires and asks for
a `check passed` for each of them by name. if the branch requires none, the
step is `n/a`. it can’t be combined with `within` or `at least`. some required
checks on gitlab and azure devops can’t be matched yet and always make the step
`broken`. [sources](sources.md#gitlab) lists them.

the next one uses `paths` and `named`. pull requests that change the ci
workflows are the sensitive ones in many repositories, so this rule only looks
at those, and wants a review and a passing check called `success` on each:

```yaml
process: workflow changes
items:
  kind: change
  when: merged
  paths: .github/workflows/**
steps:
  - name: reviewed
    event: approval
    by: someone else
    before: merge
  - name: tests passed
    event: check passed
    named: [success]
    before: merge
```

```console
$ divinate check workflow-changes.yaml
workflow changes · github:cyberwitchery/sbom-diff · as of 2026-11-24T23:53:50Z
changes merged 2026-08-26T23:51:01Z to 2026-11-24T23:51:01Z: 58 read, 11 touching .github/workflows/**

item                                reviewed     tests passed
github:cyberwitchery/sbom-diff#141  kept         kept
github:cyberwitchery/sbom-diff#152  kept         kept
github:cyberwitchery/sbom-diff#159  kept         kept
github:cyberwitchery/sbom-diff#168  cannot tell  cannot tell
github:cyberwitchery/sbom-diff#170  kept         kept
github:cyberwitchery/sbom-diff#171  broken       kept
...
```

`#168` is `cannot tell` because github answered one request of that run with
an error, so divinate doesn’t know which files the pull request touched. it
keeps it in the list for that reason.

### people and bots

when a program can approve pull requests, such as a review bot or a coding
agent, `by: someone else` counts its approval like any other. `by: another
person` only counts an account that the platform says is a person’s, and not
the one that opened the item:

```yaml
steps:
  - name: reviewed by a person
    event: approval
    by: another person
    after: commit
    before: merge
```

an account the platform says is a bot’s never counts. when the platform
doesn’t say which of the two an account is, the step is `cannot tell`, unless
the answer is the same either way. on azure devops, that means the step is never
`kept`:

| | github | gitlab | azure devops |
|---|---|---|---|
| people and bots told apart | yes | only when another response of the collection says it, such as a merge request the approver opened | no |

a collection made by a version of divinate that didn’t keep this apart is
`cannot tell` as well. collect again to get an answer.

`another person` is about the account, not about who used it. an agent that
works through a person’s account looks like that person to the platform, and
to divinate. to rule that out, agents need accounts of their own.

### patterns

`paths`, `named`, `label`, and `asset` take patterns. `*` stands for any
number of characters and `?` for one. in `paths`, a `*` stops at a `/`, and
`**` goes across directories, so `src/*.rs` matches `src/main.rs` and
`src/**` matches everything below `src`. upper and lower case matter. a pattern
that starts with `*` has to be in quotes, because yaml gives a leading `*` a
meaning of its own.

### releases

releases have no reviews or comments, but they have attached files. this rule
wants a cyclonedx sbom and a signature on every release:

```yaml
process: releases
items:
  kind: release
steps:
  - name: sbom attached
    asset: '*.cdx.json'
  - name: signed
    asset: ['*.sig', '*.bundle']
```

```console
$ divinate check releases.yaml
releases · github:cyberwitchery/sbom-diff · as of 2026-11-24T23:53:50Z
releases published 2026-08-26T23:51:01Z to 2026-11-24T23:51:01Z: 5 read

item                                            sbom attached  signed
github:cyberwitchery/sbom-diff release v0.9.0   kept           broken
github:cyberwitchery/sbom-diff release v0.9.1   kept           broken
github:cyberwitchery/sbom-diff release v0.9.2   kept           broken
github:cyberwitchery/sbom-diff release v0.10.0  kept           broken
github:cyberwitchery/sbom-diff release v0.11.0  kept           broken
...
```

azure devops’ releases aren’t read, only [what they deployed](#deployments), so
there the whole check is `cannot tell`.

a release also has one event, `published`, so `event: published` with `by:
[alice, bob]` is `kept` when one of them cut the release. when someone else did,
the step is `pending` and not `broken`, so look at those as well.

#### attestations

a step can also ask whether an attached file has an attestation, which says
how the file was built. this rule wants build provenance for a tarball of
every release:

```yaml
process: releases
items:
  kind: release
steps:
  - name: built in ci
    asset: '*.tar.gz'
    attestation: provenance
```

`attestation` names the kind in words:

| attestation | github | gitlab | azure devops |
|---|---|---|---|
| `provenance` | an artifact attestation of the file with a slsa provenance predicate | not read | not read |

the step is kept when one of the files has such an attestation, and broken
when every file was read and none has one, or no file matches. it is
`cannot tell` when no file that was read has one but some couldn’t be read,
when the platform doesn’t read attestations, or when the collection was made
by a version of divinate that didn’t. divinate doesn’t check the signatures of
attestations: `kept` means the platform holds an attestation that claims
provenance for the file, not that the claim was verified.

#### the commit of a release

a step can ask where the commit a release was made from is. this rule wants
every release made from a commit that went through a protected branch:

```yaml
process: releases
items:
  kind: release
steps:
  - name: from a protected branch
    commit: on a protected branch
```

`commit` names the place in words:

| commit | github | gitlab | azure devops |
|---|---|---|---|
| `on a protected branch` | the commit the release’s tag points to, or the deployment deployed, is in the history of a branch the collection read whose classic protection says it is protected, or that has at least one rule from a ruleset, or of another branch github lists as protected | the commit gitlab lists for the release is in the history of a branch that one of the project’s protected branches matches, by its name or a wildcard | the commit of a deployment isn’t compared with any branch, so it’s `cannot tell`. releases aren’t read |

the branches read are the default branch and the branches the changes of the
period go into. on gitlab, only the ones something was merged into count. when
no protected one of them is known to hold the commit, divinate also looks for
it on the other protected branches. the step is

- **kept** when a protected branch holds the commit.
- **broken** when a branch read holds the commit, every branch read was
  compared with it, and none of those that hold it is protected. on github, the
  branches the pull requests of the period go into and the list of protected
  branches must have been read, and none of the protected ones holds the commit.
  on gitlab, the list of what was merged in the period must have been read, and
  when a protected branch wasn’t compared, the list of all branches that hold
  the commit too. a protected name that no branch has changes nothing.
- **cannot tell** when neither a branch read nor a protected one is known to
  hold the commit, since it may be on a branch the collection didn’t read; when
  the commit couldn’t be read; when no protected branch is known to hold it and
  a comparison, a branch’s protection, or one of these lists couldn’t be read;
  when the platform doesn’t read the commit; or when the collection was made by
  a version of divinate that didn’t.

whether a branch holds the commit is as of the collection: a branch that is
later reset no longer holds it, and one the commit is merged into later does.

#### the runs that built a release

a step can ask how the runs that built a release’s attached files ended. this
rule wants every tarball of a release built by a run that succeeded:

```yaml
process: releases
items:
  kind: release
steps:
  - name: built by a run that succeeded
    asset: '*.tar.gz'
    build: succeeded
```

`build` names the ending in words:

| build | github | gitlab | azure devops |
|---|---|---|---|
| `succeeded` | every workflow run that the provenance attestations of a counted file name concluded `success` | every pipeline gitlab lists for a counted file, in the package its link is to, ended with `success` | not read |

the files counted are those that match `asset`, or every attached file
without it. every counted file must show a run that succeeded, unlike
`attestation`, where one is enough. the step is broken when a counted file’s
provenance names a run that concluded anything else, such as `failure`,
`cancelled`, or `timed_out`, even when other files are not known; and when no
attached file matches. it is kept when every counted file’s provenance names
at least one run, and every run named was read and concluded `success`. it is
`cannot tell` otherwise: when a counted file has no provenance attestation,
when its provenance names no run or one that is not a github actions run,
when the run couldn’t be read, when the run hadn’t finished when it was read
(say it was `in_progress`), when the platform doesn’t read builds, or when the
collection was made by a version of divinate that didn’t.

so a release with an attested binary and an unattested checksums file or sbom
is `cannot tell` unless `asset` narrows the step to the binary. the step
judges the run as a whole, at the attempt the provenance names, not the job
inside it that built the file: a run whose build job succeeded but that a
later job failed or cancelled is broken. like `attestation`, it relies on
what the provenance claims; its signature isn’t checked.

on gitlab, a run is the pipeline that uploaded the file to a generic package of
the project. gitlab keeps which one that was, but not whether it also built the
file. the step is broken when that pipeline `failed`, or was `canceled` or
`skipped`, and `cannot tell` when it hasn’t finished, when gitlab lists none, or
when the link of a counted file isn’t to such a package.
[sources](sources.md#gitlab) has the details.

### deployments

every deployment to production was approved by someone other than whoever
deployed it:

```yaml
process: approved deployments
items:
  kind: deployment
  label: production
steps:
  - name: approved by someone else
    event: approval
    by: someone else
```

a deployment has two kinds of event: `deployed`, when it was created and by
whom, and `approval`, one per review that approved it, by the reviewer. on
github, those are the reviews of the run that made it for its environment. a
rejected or pending review is not an approval, and nor is a review for another
environment. `by` always leaves out whoever created the deployment, also with a
list of names. that’s right for an approval, but it means that a step can’t ask
who deployed: `event: deployed` with a `by` is always `broken`.

| platform | what it reads |
|---|---|
| github | each deployment created in the period, its statuses, and the reviews of the run its statuses name |
| gitlab | not read |
| azure devops | each deployment of a classic release queued in the period, and the approvals it needed before it could run. those of yaml pipelines aren’t read |

the outcomes:

- **kept** when there is such an approval.
- **broken** when there isn’t, and the deployment ran or never had to wait.
- **pending** when the deployment was still waiting to run when it was read.
- **n/a** when it waited and never ran, for example because a reviewer
  rejected it.
- **cannot tell** when, on github, no status names a run, the statuses name more
  than one or something that isn’t a github actions run of the repository, or the
  statuses or the run’s reviews couldn’t be read; when divinate doesn’t know the
  word azure devops has for what became of the deployment; when azure devops
  names a service and the answer depends on the person behind it; or when the
  platform doesn’t read deployments. the whole check is `cannot tell` when azure
  devops lists no deployment of a classic release in the period, since the
  project may deploy with yaml pipelines.

a review names the run and the environment, not the deployment. when one run
makes several deployments to the same environment, an approval counts for each
of them that ran. an approval can also come from an app, such as a custom
protection rule, and `by: someone else` counts it. `by: another person` leaves
out an app that github says is a bot, and `by: [alice, bob]` accepts only the
accounts it names.

on azure devops, an approval counts only for the deployment it was given for. a
deployment counts as created by the person it was requested for, because azure
devops itself starts most of them, one environment after the other. where nobody
has to approve, azure devops writes an approval of its own. that one doesn’t
count, and nor does an approval given after the deployment ran.

azure devops doesn’t always name a person. most deployments built from a github
repository are requested for a service, and when azure devops repeats an approval
from the stage before, a service gives it. the same person may be behind both the
deployment and its approval, or behind two approvals. so a step with `by` or
`at least` is `cannot tell` then, unless the answer is the same either way.
without any approval, for example, it’s still `broken`, and when two different
people approved, one of them is someone else.

the commit of a deployment can be asked for as for a [release](#releases):

```yaml
process: production commits
items:
  kind: deployment
  label: production
steps:
  - name: from a protected branch
    commit: on a protected branch
```

a deployment that never ran is `n/a` here too. one of a commit that no branch
read holds, such as a preview of a pull request or a commit that was never
merged, is `cannot tell`, since the commit may be on a branch the collection
didn’t read.

github doesn’t say when a review was given. so a step that puts an approval in
time, with `within`, `before`, or `after`, is `cannot tell` for a deployment
that has one, and an approval only counts when the step doesn’t ask when. azure
devops does say when. but there `deployed` is when the deployment was queued,
before anyone was asked to approve it, so an approval is never `before:
deployed`. to know how long the approvals took, use a [measure](#numbers) with
`from: deployed` and `to: approval`.

on cyberwitchery/alembic-sot-plugins, from 2026-09-01, one run per release
made one deployment to each of three environments, and none of the
environments asks for a review, so nothing approved them:

```console
$ cat deployments.yaml
process: approved deployments
items:
  kind: deployment
  label: pypi-netbox-alembic
steps:
  - name: approved by someone else
    event: approval
    by: someone else
$ divinate check deployments.yaml
...

item                                                                                   approved by someone else
github:cyberwitchery/alembic-sot-plugins deployment 6735549168 to pypi-netbox-alembic  broken
github:cyberwitchery/alembic-sot-plugins deployment 6744426877 to pypi-netbox-alembic  broken
github:cyberwitchery/alembic-sot-plugins deployment 7329790125 to pypi-netbox-alembic  broken
github:cyberwitchery/alembic-sot-plugins deployment 8311710300 to pypi-netbox-alembic  broken
...
```

### findings

every alert of high severity is closed or dismissed within 30 days:

```yaml
process: high findings
items:
  kind: finding
  label: high
steps:
  - name: dealt with
    event: [closed, dismissed]
    within: 30d
```

`label: high` leaves out `critical`, so write `[critical, high]` if you mean
both. a code scanning alert that has no security severity has the severity of its
rule, such as `error`. a secret has none, so any `label` leaves it out.

this looks at the alerts opened in the period. an alert that was opened
before it and never fixed isn’t among them, however long it has been open. add
`when: open` to pick every alert that was open at some time in the period,
whenever it was opened:

```yaml
process: no high finding stays open
items:
  kind: finding
  label: high
  when: open
steps:
  - name: dealt with
    event: [closed, dismissed]
    within: 30d
```

`within` still counts from when the alert was opened, so an alert that has been
open for more than 30 days is `broken`, and so is one that took longer than that
to fix.

`when: dismissed` picks the alerts that were dismissed in the period, to ask
who did it:

```yaml
process: dismissals
items:
  kind: finding
  when: dismissed
steps:
  - name: by the security team
    event: dismissed
    by: [alice, bob]
```

an alert that dependabot dismissed by a rule was dismissed by nobody, so it is
`broken` here. a secret that was resolved as a false positive, as “won’t fix”, or
as used in tests counts as dismissed.

when one of the scanners isn’t set up, a line that starts with `note:` below
the number of findings says so. the results are then about the other scanners.
but when the alerts of one of them couldn’t be read, the whole check is `cannot
tell`, so use a token that may read all three.

of the platforms divinate reads itself, only github has findings. a
[pack](packs.md) can record them too. `when: open` and `when: dismissed` answer
`cannot tell` for a collection that a pack made without recording a `backlog`,
and for one from before divinate recorded which alerts were open.

## branch rules

```yaml
process: change governance
branches:
  - name: review required
    approvals: 1
  - name: checks required
    checks: 1
  - name: no direct updates
    without: [push, force push]
  - name: history kept
    setting: force pushes blocked
  - name: no exceptions
    setting: nobody may bypass
```

every rule has a `name` and exactly one of these:

| key | meaning |
|---|---|
| `approvals` | the branch requires at least this many approvals before a merge |
| `checks` | the branch requires at least this many checks before a merge |
| `without` | none of these events happened on the branch in the period: `merge`, `push`, `force push`, or `bypass`. any other word is refused |
| `setting` | the branch has this setting, one of those below |

`setting` names one setting of the branch, read from what the platform
recorded about its protection:

| setting | github | gitlab | azure devops |
|---|---|---|---|
| `stale approvals dismissed` | a review requirement of branch protection or a ruleset dismisses stale reviews | a review is required and the project resets approvals on push | a minimum reviewers policy resets votes on push |
| `admins included` | branch protection, if there is any, includes administrators, and no ruleset that applies lets organisation admins or a repository role bypass it | not recorded | not recorded |
| `force pushes blocked` | branch protection does not allow force pushes, or a ruleset blocks them | every protected branch rule that matches does not allow force pushes | not recorded |
| `nobody may bypass` | branch protection, if there is any, includes administrators and lets nobody skip its pull requests, and every ruleset that applies has an empty bypass list | not recorded | not recorded |

on github, a branch with neither branch protection nor a ruleset has none of
them. github applies branch protection and rulesets together, so what one of
them requires holds even when the other could not be read, and anything less
is `cannot tell`. divinate reads the bypass list of each ruleset that applies,
but github shows it only to a credential that may edit the ruleset, and a list
it doesn’t show is `cannot tell`, never nobody. github names a repository role
on a bypass list only by a number, so a role on the list is `cannot tell` for
`admins included`. a team, an app, a deploy key, or a single account on a list
doesn’t break `admins included`, but it does break `nobody may bypass`. a
ruleset that blocks force pushes keeps `force pushes blocked` even if someone
may bypass it, so ask for `nobody may bypass` as well when that matters. a
branch that requires no review has no `stale approvals dismissed` on any
platform. a setting the platform does not record is `cannot tell`.

`approvals` and `checks` are `kept` when the part of the branch’s settings that
could be read asks for enough. when it doesn’t and another part couldn’t be read,
such as github’s branch protection without an admin’s token, they are `cannot
tell`.

`without: bypass` asks that nobody went around the branch’s rules in the
period, such as an admin who merged without the required review. it is about
what was done, and `setting: nobody may bypass` about what is allowed.
divinate reads bypasses on github and azure devops. github keeps them for a
month, so in a collection whose period starts more than 28 days before it was
made, the rule is broken when a bypass is found and `cannot tell` when none
is. the default period of 90 days is such a one, so collect with a later `--from`
to get a `kept`. azure devops says whether the completion of a pull request was a
bypass, but not whether a push was. so when the branch was updated without a pull
request in the period and no bypass is found, the rule is `cannot tell`.

only github tells a force push from any other. on gitlab and azure devops it is a
`push`, so `without: force push` alone is always kept there. write `without:
[push, force push]`.

the rules are checked for every branch in the collection, which means the
default branch of each repository and every other branch a pull request of the
period goes into. on gitlab, only the branches something was merged into count.

## numbers

some questions want a number as an answer. `measures` works them out over the
items the file picks:

```yaml
measures:
  - name: reviewed share
    share: reviewed
  - name: time to merge
    from: opened
    to: merge
```

`share` takes the name of a step and gives the percentage of items that kept
it, among those that kept or broke it. `from` and `to` take two events and
give the median time between them. added to the workflow example from above,
this prints:

```
reviewed share  80% (8 of 10 kept; 1 pending, unknown, or not applicable left out)
time to merge   9.3 hours (median from opened to merge over 11 of 11 items)
```

the part in parentheses says how many items the number rests on.

## frameworks

a rule usually exists because some standard, contract, or policy asks for
it. `maps` records that, and `frameworks` lists the requirements you care
about, so the output can tell you what your rules add up to:

```yaml
process: software change governance
frameworks:
  iso 27001:
    title: iso/iec 27001:2022
    targets:
      a.5.3: segregation of duties
      a.8.4: access to source code
      a.8.29: security testing in development and acceptance
      a.8.32: change management
items:
  kind: change
  when: merged
  into: default branch
steps:
  - name: reviewed
    event: approval
    by: someone else
    at least: required
    after: commit
    before: merge
    maps:
      - framework: iso 27001
        target: a.8.32
        strength: partial
        limitation: authorization of the change, its testing, and approval of its deployment
      - framework: iso 27001
        target: a.5.3
        strength: partial
        limitation: that the reviewer is independent of the author beyond being another account
```

(the full file has three more rules, mapped the same way.) a mapping names a
requirement, says whether the rule answers it in `full` or in `partial`, and
can say what the rule doesn’t establish even when it’s kept. that last part
is worth writing down: “every pull request was approved” is evidence for
change management, but it says nothing about whether the change was tested.

after the usual results, `check` prints every requirement with the rules that
speak to it and what they found:

```
iso/iec 27001:2022
  a.5.3 segregation of duties
    reviewed (partial): 50 kept, 7 broken, 1 cannot tell
      does not establish: that the reviewer is independent of the author beyond being another account
  a.8.4 access to source code
    no direct updates (partial): 1 broken
      does not establish: who has write access, which is not read
  a.8.29 security testing in development and acceptance: no rule
  a.8.32 change management
    reviewed (partial): 50 kept, 7 broken, 1 cannot tell
      does not establish: authorization of the change, its testing, and approval of its deployment
    validated (partial): 57 kept, 1 cannot tell
      does not establish: that the required checks test what matters
    review required (partial): 1 kept
    no direct updates (partial): 1 broken
```

a requirement with `no rule` is one you listed and have nothing for yet.
divinate doesn’t turn this into a verdict on the requirement. it shows what
you have, and whoever signs off decides whether that’s enough. the list isn’t
printed with `--all` or `--last`.

steps, branch rules, `overall`, and `measures` can all have `maps`. the framework
and the requirement have to be listed under `frameworks`, or divinate refuses the
file.

you can check several definitions in one run (`divinate check a.yaml
b.yaml`). when they name the same framework, the list at the end covers all
of them together.

## checks from packs

when a rule needs something divinate can’t express, such as “the checklist in
the description is filled in”, a pack can do the judging. a step then names
the pack’s check with `uses`:

```yaml
steps:
  - name: checklist completed
    uses: acme/checklist-completed
```

packs can also judge all items together under `overall`, and work out
numbers under `measures`. [packs](packs.md) explains how to use and write
them.

## results

every step and every rule gets one of five results:

| result | meaning |
|---|---|
| kept | it happened, and in time |
| broken | it didn’t happen, or it happened too late. the output says which |
| pending | it can still happen: the deadline hasn’t passed, or the item is still open |
| cannot tell | divinate is missing something it needed, and the output says what |
| n/a | the step doesn’t apply to this item, such as a review step on a ticket that has no pull request, or a step with `before: merge` on a pull request that was closed without one |

`cannot tell` is what you get when the collection has a
[gap](record.md#gaps) where the answer would be. a token without permission to
read the branch settings, for instance, makes every `at least: required` step
answer `cannot tell`. fix the gap, collect again, and the step gets a real
result. when the list of tickets or pull requests itself couldn’t be read,
the whole check answers `cannot tell`, since divinate doesn’t know which items
there are.

## many repositories, many collections

`check` looks at the latest collection. with `--all` it prints a summary for
every repository you collected:

```console
$ divinate check change-governance.yaml --all
change governance

github:cyberwitchery/divinate · as of 2026-11-24T17:23:42Z
  review required    1 kept, 1 broken
  checks required    1 kept, 1 broken
  no direct updates  1 kept, 1 broken
```

(this run was made with three of the five rules in the file.) the collection has
two branches, so each rule has two results.
[sources](sources.md#every-repository-of-an-organisation) has a loop that
collects every repository of an organisation.

when you collect the organisation itself as well, `--all` also names its
repositories that have no collection, and says which of them are archived or a
fork.

`--last 8` does the same for the last eight collections of one repository,
oldest first, so you can see whether things are getting better.

`--json` prints the results for a script. you get one report, or a list of
them with `--all` or `--last`. when you check several definitions at once, you
get a list with one of these for each definition. each report has the repository,
the time of the collection, what was picked, and a row per item and per branch. a
result looks like `{"outcome": "broken", "reason": "..."}`, and the outcomes are
`kept`, `broken`, `pending`, `cannot_tell`, and `not_applicable`.

with `--all`, the report of an organisation’s collection also has
`repositories`:

| field | what it has |
|---|---|
| `listed` | every repository on the list, with its `id`, `name`, `archived`, and `fork`. `collection` is `read`, `missing`, or `unread` with a `reason`. it’s `null` when the list couldn’t be read |
| `unlisted` | the ones that have a collection and aren’t on the list, with the same fields |
| `gaps` | each list that couldn’t be read, and why |
| `notes` | why the list may be incomplete |

## good to know

- `someone else` and `another person` compare accounts. a person with two
  accounts counts as two people.
- `within` counts from the moment the item was opened. a ticket that got its
  `security` label a week after it was opened has already used up that week.
- `check passed` looks at the checks on the last commit of the pull request.
- labels are the ones the item has at the time of the collection. divinate
  doesn’t know when a label was added. on azure devops, they are the tags.
- `by` takes a list, even for one account: `by: [alice]`. it uses the account
  names as the platform spells them, without the `github:` in front, and on azure
  devops they are email addresses. upper and lower case don’t matter.
- `by` leaves out whoever opened the item, also with a list of names. with
  `linked: change`, that’s whoever opened the pull request, not the ticket.
- without `into`, `when: merged` picks the pull requests merged into any
  branch.
- `required` uses the branch settings as they were at the merge, as far as the
  platform keeps their history. a collection of one github repository has the
  history of each ruleset that governs the branch now, and a collection of one
  azure devops project the history of each policy on it. the step uses the
  version that was in force at the merge. when a ruleset or policy is known to
  have changed since the merge and what it asked for then isn’t known, the step
  answers `cannot tell`.
- for everything without a history, such as github’s classic branch
  protection, a ruleset or policy whose history the token can’t read, and every
  setting on gitlab, `required` uses the settings from the first collection
  after the merge. if the collection before the merge had different ones,
  divinate doesn’t know which applied and the step answers `cannot tell`.
  collecting more often makes that rarer.
- a ruleset or policy that was deleted after the merge, or that no longer covers
  the branch, has no history either. only a collection from before that shows
  that it was there.
