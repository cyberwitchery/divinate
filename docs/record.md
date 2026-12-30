# reading the record

every `divinate collect` adds one collection to `evidence/`. `divinate show`
prints the latest one, and `divinate ledger` prints the last eight of one
repository side by side.
this page explains what the rows in that output mean, and what else divinate
keeps that the output doesn’t show.

## the three marks

every row starts with one of three marks:

| mark | meaning |
|---|---|
| `■` | divinate asked, and this is what the platform answered |
| `▣` | the same, and the collection before had a different answer |
| `⬚` | divinate has no answer. the row says why |

when the collection before had no answer, a new one is `■`, since there is
nothing to compare it with. an empty cell in `divinate ledger` means that the
collection says nothing about that row.

a row can have a second line that starts with `note:`. you get a note when the
answer is only part of the picture. the list of repositories in an
organisation, for instance, only holds the repositories your token can see, and
the note tells you so.

## rows about a repository

the output has one block per thing divinate looked at. for a repository (a
project on gitlab) the rows are:

| row | what it tells you |
|---|---|
| repository | visibility, default branch, and whether it’s archived or a fork |
| tickets | how many issues were opened in the period |
| changes | how many pull requests were opened in the period |
| merged changes | how many pull requests were merged in the period, whenever they were opened |
| releases | how many releases were published in the period, on github and gitlab |
| deployments | how many deployments were created in the period, on github, and of classic releases on azure devops |
| code scanning findings, dependency findings, secret findings | how many alerts each github scanner opened in the period |
| code scanning backlog, dependency backlog, secret backlog | how many alerts of each github scanner were open at some time in the period, whenever they were opened |

when you collect a whole organisation or group, you get a block for it with a
`repositories` row, and a block per repository below that, with its `repository`
row and its default branch. the other rows above are only there when you collect
a single repository.

on azure devops, an organisation has a `projects` row, and each project a
`project` row with its visibility and a `repositories` row. when you collect a
single project, its block also has the `tickets`, `changes`, and `merged changes`
of all its repositories, and the `deployments` of its classic releases.

## rows about a branch

a block whose name ends in `@main` is a branch. divinate looks at the default
branch. when you collect a single repository, it also looks at every other branch
that a pull request of the period goes into. on gitlab, only the ones that
something was merged into count.

| row | where | what it tells you |
|---|---|---|
| updates | everywhere | how many times the branch was updated in the period: merges, pushes, and force pushes |
| bypasses | github, azure devops | how many of those updates went around the branch’s rules. github only keeps the last month of them, and a note says so when the period is longer |
| branch protection | github, gitlab | whether the platform protects the branch |
| branch rules | github, azure devops | the names of the rules or policies that apply to it |
| review policy | everywhere | how many approvals a pull request needs before it can be merged, and where that requirement comes from |
| required checks | everywhere | which ci checks have to pass before a merge |
| bypass list | github | who may go around its rules, and which rule lets them |
| rules history | github, azure devops | what each ruleset or policy on the branch was before the period, each change to it in the period, and who made it |

`updates`, `bypasses`, and `rules history` are only there when you collect a
single repository, or one project on azure devops.

the branch rows are the ones to watch in `divinate ledger`. if someone turns
off required reviews on `main`, the next collection shows `review policy` with
a `▣`.

## tickets, pull requests, findings, releases, and deployments

`show` only prints how many there are. the record holds each one. for a
ticket or a pull request that’s its title, description, labels, author, and
whether it’s open. a pull request also has the list of files it touches. on
azure devops, the description of a ticket isn’t read. a finding has its title,
its severity as its label, and whether it’s open.

a release has its tag and the names, sizes, and checksums of the files attached
to it, though gitlab only gives the names. on github, it also has what the
attestations of each attached file say: what kind of attestation each is, and
for slsa provenance v1 the builder, the workflow, and the commit the file was
built from. divinate doesn’t check the signatures of attestations, so this is
what they claim, not proof that it’s true. a release also has the commit it was
made from, for each branch the collection read whether that branch held the
commit when it was read, and for each attached file the runs that built it and
how each ended: on github the ones its provenance names, on gitlab the pipeline
that uploaded it to a package.

a github deployment has its environment, the commit and ref it deployed, its
task, when and by whom it was created, each of its statuses oldest first, the
workflow run its statuses name, and that run’s reviews for its environment:
approved, rejected, or pending, by whom, and with what comment. it also has, for
each branch the collection read, whether that branch held the deployed commit
when it was read. a part that couldn’t be read is a gap with the reason.

an azure devops deployment has its environment, the release it deployed and the
commit that names, when it was queued, who it was requested for, when it started
and ended, and each approval someone was asked for before it could run: who gave
it, when, and with what comment. the commit isn’t compared with any branch.

the record also holds everything that happened to each of them:

| event | on | meaning |
|---|---|---|
| opened | tickets, changes, findings | when it was opened, and by whom. for a finding, nobody is named |
| comment | tickets, changes | someone commented. messages the platform writes itself are left out |
| closed | tickets, changes, findings | it was closed |
| reopened | tickets, changes | it was opened again. the findings of a pack can have it too |
| dismissed | findings | someone set the alert aside without a fix, or a dependabot rule did, and then nobody is named. a secret that was resolved as a false positive, as “won’t fix”, or as used in tests counts |
| approval | changes, deployments | a review that approved it, and who gave it. for a deployment, github doesn’t say when |
| changes requested | changes | a review that asked for changes, and who gave it |
| approval withdrawn | changes | a reviewer took their approval back, or it was dismissed or reset. one without a time, on gitlab, was before the merge if there was one |
| commit | changes | a commit was added to the pull request |
| check passed, check failed | changes | a ci check finished. the event has the name of the check. one that was skipped is neither |
| merge | changes, branches | the pull request was merged |
| published | releases | the release was published, and by whom |
| deployed | deployments | the deployment was created, and by whom. on azure devops, that’s when it was queued, and who it was requested for |
| push | branches | someone updated the branch without a pull request |
| force push | branches | someone rewrote the branch’s history. gitlab and azure devops don’t tell it from a `push` |
| bypass | branches | someone updated the branch, by a merge or a push, although its rules said no |

divinate also keeps the links between them. a pull request knows which branch
it goes into, and which tickets it closes. a ticket link comes from a closing
keyword in the description (“fixes #27”) or from the link the platform keeps
itself. a pull request that only mentions a ticket is recorded as a mention and
doesn’t count as its fix.

these events are what you write rules about. [process definitions](processes.md)
shows how, and [state and formats](state.md) describes the file if you’d rather
read it with your own tools.

## the period

tickets, pull requests, findings, releases, and deployments are read for a
period, which is the last 90 days unless you pass `--from` and `--until`. a
ticket is part of a collection when it was opened in the period, a pull request
when it was opened or merged in it, a release when it was published in it, and a
deployment when it was created in it. an old ticket that’s still open is left
out, so pick a period that starts early enough for the rule you want to check. a
finding is part of it when it was open at some time in the period, however old it
is. the `findings` rows count only the ones opened in it, and the `backlog` rows
all. what happened to a branch is read for the same period.

branch settings work differently. for most of them, the platform only tells
divinate what they are right now, so each collection holds them as of the moment
it ran. that’s the reason to collect on a schedule: the more often you
collect, the better you know what the settings were when a given pull request
was merged. when the settings changed between the two collections around a
merge, a rule about that merge answers `cannot tell`.

github’s rulesets and azure devops’ policies are the exception, since the
platform keeps their history. when you collect a single repository or project
with a token that may read it, `rules history` holds every version from the
period, and a rule about a merge uses the one from then.

## gaps

a row with `⬚` says `gap:` where the answer would be, followed by the reason
and what the platform said. the reasons you’ll see are:

| reason | what happened |
|---|---|
| not authenticated | there was no token, or the platform rejected it |
| permission denied | the token works but isn’t allowed to read this |
| not found, or not visible to this credential | the thing doesn’t exist, or the token can’t see it (platforms often don’t say which) |
| rate limited | the platform told divinate to slow down and the reading could not be finished |
| reading stopped before the last page | the list has more than the 500 pages divinate reads |
| refused a redirect | the platform answered with another address, which divinate never follows. it can do that for a repository that was renamed or moved |
| failed | the network or the server had a problem |
| not attempted | divinate didn’t ask, because the platform had rate limited an earlier request |

a row that rests on several answers names each one that is missing.

a gap only affects the rows that needed the missing answer. the rest of the
collection is as good as any other, and rules that depend on a gap answer
`cannot tell`. most gaps go away with a token that has more permissions.
[sources](sources.md) lists what each platform asks for, and
[troubleshooting](troubleshooting.md) covers the common cases.

two cases look like a gap and aren’t. a github scanner that’s switched off is
recorded as `no findings`, with a note that says the scanner isn’t set up. and a
branch without github’s classic protection is recorded as `not protected`.
