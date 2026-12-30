# state and formats

everything divinate knows is in one directory, `evidence/` by default. this
page describes the files in it, for when you want to read them with your own
tools or just want to know what you’re handing to someone.

```text
evidence/
  collections/
    col_<id>.json     one run of `divinate collect`
  transcripts/
    acq_<id>.json     one thing divinate asked the platform, and the answer
```

files are only ever added. a collection points to the transcripts it was built
from, so always copy the directory as a whole. nothing in it says how many
collections there should be.

everything is json. the formats can still change between versions.

## a collection

```json
{
  "id": "col_6005c5db32e5a3a13363",
  "contents": {
    "tool": "divinate/0.0.1",
    "derivation": "21",
    "scope": "github:cyberwitchery/divinate",
    "started_at": "2026-11-24T17:21:38Z",
    "completed_at": "2026-11-24T17:23:42Z",
    "transcripts": ["acq_331acd61b8e91d794a93"],
    "entities": ["..."],
    "statements": ["..."],
    "relations": ["..."]
  }
}
```

(the example leaves out what is in the lists, and all but one transcript.)

the id is `col_` and the first 20 characters of a sha-256 checksum of
`contents`, written as json without spaces. a transcript’s id is made the same
way, with `acq_`.

`derivation` is the version of the code that turned the responses into the
three lists below. `divinate verify` can rebuild a collection when its own
version is the same. a collection that a [pack](packs.md) read also has
`"pack": {"name": "osv", "version": "0.2.0"}`, and for that one `verify` needs
the same version of the pack instead. `relations` is left out when there are
none.

### entities

an entity is a thing divinate knows about: a repository, a branch, an account,
a ticket, a pull request, a finding, a release, a deployment, or something that
happened. a ticket or pull request that was only mentioned somewhere is an
entity too, with no statements about it.

```json
{
  "uid": "github.com/event/check-run/111808187362",
  "class": "event",
  "kind": "check passed",
  "native_kind": "check passed",
  "name": "Analyze (actions)",
  "parent": "github.com/change/5706323831",
  "occurred_at": "2026-10-05T14:18:51Z"
}
```

| field | meaning |
|---|---|
| `uid` | the host, the kind, and the platform’s own id. it stays the same when the thing is renamed, so use it to join. a branch has no id of its own, so its `uid` is made of the repository’s id and its name |
| `class` | `scope`, `actor`, `work_item`, `event`, `product`, or `rule`. none of the built-in platforms has a `rule` |
| `kind` | divinate’s word, the same on every platform: `ticket`, `change`, `approval`, ... |
| `native_kind` | the platform’s word, such as `code scanning alert`. for an actor, `user` is a person’s account, `bot` is a program’s, and `account` is one the platform didn’t say either of. azure devops also has `group`, and gitlab has `ghost`, which stands for every deleted account. for an event, it repeats `kind` |
| `name` | what `show` prints. a check event has the name of the check, and any other event its `uid` |
| `parent` | the entity it belongs to. for an event, what it happened to: a ticket, a pull request, a finding, a release, a deployment, or a branch |
| `occurred_at` | for events, when it happened. it’s left out when the platform doesn’t say |

a merge is two events, one on the pull request and one on the branch.

### statements

a statement is one fact about one entity. every row of `divinate show` is a
statement.

```json
{
  "about": "github.com/repository/1373627563",
  "aspect": "repository",
  "reading": "recorded",
  "value": {"archived": false, "default_branch": "main", "fork": false, "visibility": "public"},
  "digest": "3653a87eae5542572d8b108847d755770893fee44f26589722be4575741948b9",
  "transcripts": ["acq_331acd61b8e91d794a93"]
}
```

`aspect` is the name of the row, `value` is what the platform said, and
`transcripts` lists the responses the value was taken from. `digest` is a
sha-256 checksum of the value, and `show` and `ledger` compare it to find out
what changed. a [gap](record.md#gaps) has `"reading": "gap"` and a `reason`
instead of the value and its digest. a `note` appears when the value is only part
of the picture.

lists are statements too. they have a `population` that says what is listed
and for which period, from `from` up to but not including `until`. a list of
things that simply exist, such as the repositories of an organisation, has no
`interval`. the value holds the `uid` of each member. (this example leaves out
`digest` and `transcripts`.)

```json
{
  "about": "github.com/repository/1373627563",
  "aspect": "tickets",
  "population": {
    "of": "ticket",
    "interval": {"from": "2026-08-26T17:21:38Z", "until": "2026-11-24T17:21:38Z"}
  },
  "reading": "recorded",
  "value": {"members": ["github.com/ticket/5479864619"]}
}
```

#### tickets, pull requests, and findings

each of them has two statements of its own. one has the aspect `ticket`,
`change`, or `finding`, and holds its state. for a pull request:

```json
{
  "closed_at": "2026-10-13T07:26:57Z",
  "labels": [],
  "merged_at": "2026-10-13T07:26:57Z",
  "number": 10,
  "opened_at": "2026-10-13T06:55:06Z",
  "state": "merged",
  "target_branch": "main",
  "targets_default_branch": true,
  "title": "replace serde_yaml_ng with serde-saphyr to drop unmaintained unsafe-libyaml",
  "description": "...",
  "paths": ["Cargo.lock", "Cargo.toml", "src/error.rs", "src/project.rs"]
}
```

`paths` are the files a pull request touches (the example leaves some out).
it is `null` when divinate couldn’t read them or was told not to. on azure
devops, `transcripts` also has the lists of the folders the files are in. some of
them can be from an earlier pull request that showed the same folder. a ticket has
the same fields except `paths` and the two about the target branch, and a
`description` is left out when there is none. a finding’s label is its severity.

the other statement has the aspect `events` and lists the events that happened
to it. when a part of them couldn’t be read (say the ci results, while the
reviews could), its value has an `unread` entry with the kinds of event that
are missing and the reason:

```json
{
  "members": ["github.com/event/reviewed/6488350997"],
  "unread": {
    "check passed": "permission denied: HTTP 403: Resource not accessible by integration",
    "check failed": "permission denied: HTTP 403: Resource not accessible by integration"
  }
}
```

releases and deployments have an `events` statement as well.

#### releases

the statement with the aspect `release` looks like this:

```json
{
  "tag": "v0.10.0",
  "title": "v0.10.0",
  "prerelease": false,
  "published_at": "2026-11-04T20:39:05Z",
  "assets": [
    {
      "name": "sbom-v0.10.0-sbom-diff.cdx.json",
      "size": 147812,
      "digest": "sha256:6a233713fdc1c4ccc87ed3db481e6b4c625732ce80664bb29015a9f7cfa6249a"
    }
  ]
}
```

on gitlab, a file only has its `name` and the `kind` of its link, and
`prerelease` is `null`.

a github release also has a statement with the aspect `attestations`. it holds
what github’s artifact attestations say about each attached file:

```json
{
  "signatures_checked": false,
  "files": [
    {
      "name": "unsafe-budget-v0.6.1-x86_64-unknown-linux-gnu.tar.gz",
      "digest": "sha256:ffaa8ec6abb740226f0c6cb714bb2773ec66fcc32b4278318bbf7ebc7ae29903",
      "attestations": [
        {
          "predicate_type": "https://slsa.dev/provenance/v1",
          "subjects": ["unsafe-budget-v0.6.1-x86_64-unknown-linux-gnu.tar.gz"],
          "builder": "https://github.com/cyberwitchery/unsafe-budget/.github/workflows/release.yml@refs/tags/v0.6.1",
          "workflow": {
            "repository": "https://github.com/cyberwitchery/unsafe-budget",
            "ref": "refs/tags/v0.6.1",
            "path": ".github/workflows/release.yml"
          },
          "source": {
            "uri": "git+https://github.com/cyberwitchery/unsafe-budget@refs/tags/v0.6.1",
            "commit": "76075fa4d8d975ddbab7234feb00a9a751e07f29"
          }
        }
      ]
    },
    {
      "name": "sbom-v0.6.1-unsafe-budget.cdx.json",
      "digest": "sha256:a1ef15e6867f86d998d708f6b3e90767dfbabb8a388cd19e50f1a2e517c2d10b",
      "attestations": []
    }
  ]
}
```

an empty list means github keeps no attestation for the file. a file whose
attestations couldn’t be read has a `gap` with the reason instead, and the
statement a note that names it. `builder`, `workflow`, and `source` are only
there for slsa provenance v1; any other attestation has only its
`predicate_type` and `subjects`. the signatures of the attestations are not
checked: the record says what they claim, not that the claim is genuine.

a release has another statement with the aspect `commit`. it holds the commit
the release’s tag points to, through any annotated tags, or on gitlab the one
listed for the release, and for each branch the collection read whether its
history holds that commit:

```json
{
  "tag": "v0.6.1",
  "commit": "76075fa4d8d975ddbab7234feb00a9a751e07f29",
  "branches": [
    { "branch": "github.com/branch/1143700109/main", "name": "main", "contains": true }
  ]
}
```

`contains` is as of the collection. a branch that couldn’t be compared has a
`gap` with the reason instead, and the statement a note that names it. when
the commit itself couldn’t be read (the tag is gone, the answer was a 403 or a
5xx, the tag points to something other than a commit, or through more than
four annotated tags, or gitlab listed none), the whole statement is a gap with
the reason. to see whether a branch is protected, look at the statements about
the `uid` in `branch`.

on github, `protected_branches` has the names of the branches github lists as
protected that are known to hold the commit. it’s only there when no protected
one in `branches` is known to, and divinate stops at the first it finds, so
there can be more. when the list of protected branches or a comparison with one
couldn’t be read and none was found, the value has a `gap` with the reason
instead, and the note repeats it. it also has a `gap` when the list of pull
requests, or the branch one of them goes into, couldn’t be read.

on gitlab, `protected_branches` has the names of the protected branches among
all those that hold the commit. it’s only there when divinate asked for them,
because no protected one in `branches` is known to hold the commit and another
might. when a branch may be missing, since that list or the one of merged merge
requests couldn’t be read, the value has a `gap` with the reason beside
`branches`, and the note repeats it.

the last statement of a release has the aspect `build`. it holds, for each
attached file, the runs that built it and how each ended when it was read. on
github, those are the runs its provenance attestations name:

```json
{
  "signatures_checked": false,
  "files": [
    {
      "name": "unsafe-budget-v0.6.1-x86_64-unknown-linux-gnu.tar.gz",
      "digest": "sha256:ffaa8ec6abb740226f0c6cb714bb2773ec66fcc32b4278318bbf7ebc7ae29903",
      "runs": [
        {
          "repository": "cyberwitchery/unsafe-budget",
          "id": 47525035223,
          "attempt": 1,
          "workflow": ".github/workflows/release.yml",
          "event": "push",
          "head_sha": "76075fa4d8d975ddbab7234feb00a9a751e07f29",
          "status": "completed",
          "conclusion": "success"
        }
      ]
    },
    {
      "name": "sbom-v0.6.1-unsafe-budget.cdx.json",
      "digest": "sha256:a1ef15e6867f86d998d708f6b3e90767dfbabb8a388cd19e50f1a2e517c2d10b",
      "gap": "it has no provenance attestation"
    }
  ]
}
```

`attempt` is null when the provenance names the run without one. a file has a
`gap` with the reason instead of `runs` when its attestations couldn’t be read
or it has no provenance attestation. a run has a `gap` with the reason instead
of what github said when it couldn’t be read, and a provenance that names no
run, or one that is not a github actions run, gives an entry with only a
`gap` (and the `invocation` it named, if any). two provenances that name
different runs give two entries. the statement has a note naming every file
with a gap. `head_sha` is the commit the run built, which a rule can compare
with the `commit` statement’s.

on gitlab, a run is the pipeline that uploaded the file to a package. it has no
`attempt` and no `workflow`, `event` is what started it, and there is no
`signatures_checked`. a pipeline that ended has the `status` `completed`, and
gitlab’s word for how it ended as its `conclusion`: `success`, `failed`,
`canceled`, or `skipped`. any other word, such as `running` or `manual`, is the
`status`, and the `conclusion` is `null`. `digest` is the checksum gitlab lists
for the file, if any.

#### deployments

a github repository and an azure devops project have a `deployments` statement
listing the deployments created in the period. each one has a statement with the
aspect `deployment`. on github, that’s what github answered when it was read,
with its statuses oldest first:

```json
{
  "id": 7052302445,
  "environment": "pypi",
  "labels": ["pypi"],
  "sha": "fe844e0e8bcd0bd0f3b4bae52adedafdf6251005",
  "ref": "v0.6.2",
  "task": "deploy",
  "created_at": "2026-10-13T23:08:26Z",
  "creator": "hellerve",
  "statuses": [
    { "state": "in_progress", "created_at": "2026-10-13T23:08:30Z", "creator": "hellerve" },
    { "state": "success", "created_at": "2026-10-13T23:08:58Z", "creator": "hellerve" }
  ],
  "run": { "repository": "cyberwitchery/familiar", "id": 38482246325 },
  "reviews": [],
  "held_back": null
}
```

`labels` holds the environment, so a process can pick deployments by it.
`statuses`, `run`, and `reviews` are each an object with only a `gap` when
they aren’t known: the statuses couldn’t be read, no status names a run (or
the statuses name more than one, listed in `runs`, or a link that isn’t a
github actions run of the repository, kept as `link`), or the run’s reviews
couldn’t be read. a review is `{ "state", "user", "comment" }`, where `state`
is `approved`, `rejected`, or `pending`. `inactive` means a later deployment
to the same environment superseded this one, not that it failed.

`held_back` is `null` for a deployment that ran or never had to wait. for one
that was still waiting when it was read it’s `{ "waiting": true }`, and for one
that waited and never ran `{ "waiting": false, "ended": "…" }`, where `ended`
says what became of it. it’s an object with only a `gap` when the platform’s
answer doesn’t say.

on azure devops, it’s a deployment of a classic release:

```json
{
  "id": 412,
  "environment": "Production",
  "labels": ["Production"],
  "release": { "id": 97, "name": "Release-12", "definition": "deploy the shop" },
  "attempt": 1,
  "artifacts": [
    {
      "type": "Build",
      "alias": "_shop",
      "repository": "shop",
      "ref": "refs/heads/main",
      "sha": "5f2c0d9e7b1a48c36d5e90f1a2b3c4d5e6f70819",
      "build": "3104"
    }
  ],
  "created_at": "2026-11-03T09:15:02.050Z",
  "creator": "alice@acme.example",
  "requested_by": "Microsoft.VisualStudio.Services.ReleaseManagement",
  "reason": "automated",
  "started_at": "2026-11-03T13:40:28.183Z",
  "completed_at": "2026-11-03T13:41:02.560Z",
  "deployment_status": "succeeded",
  "operation_status": "Approved",
  "reviews": [
    {
      "state": "approved",
      "user": "bob@acme.example",
      "comment": "",
      "asked": "release team",
      "asked_at": "2026-11-03T09:15:02.633Z",
      "changed_at": "2026-11-03T13:40:19.257Z"
    }
  ],
  "held_back": null
}
```

`created_at` is when it was queued, and `creator` who it was requested for.
`requested_by` is usually azure devops itself, which starts one environment after
the other. `started_at` and `completed_at` are `null` for a deployment that never
started. `artifacts` is what the release deploys, and the `sha` of one that names
no commit is `null`. `reviews` has the approvals someone was asked for before the
deployment could run: `asked` is the person or group, and `user` who answered.
`reason`, both statuses, and the `state` of a review are azure devops’ words.

a deployment also has a statement with the aspect `commit`, as a release does,
without a `tag`. on azure devops its `branches` are empty, since the commit isn’t
compared with any. when the release names no commit, or more than one, `commit`
is `null` and `unknown` says why.

a deployment’s `events` statement has `deployed`, at `created_at` by its
creator, and one `approval` per approved review, by its reviewer. an approval has
a time on azure devops and none on github. when azure devops names a service, an
application, or a group as the `creator` or the `user` of a review, the event has
no `by` relation. when the reviews aren’t known, `unread` says why for
`approval`.

#### branches

each branch has a statement for each of these aspects that its platform has.
[reading the record](record.md#rows-about-a-branch) says which one has which.

| aspect | value |
|---|---|
| `review policy` | `branch`, and `requirements` with the `source` and the `required_approvals` of each. gitlab also has the project’s approval `settings` |
| `required checks` | `branch`, and `checks` with the `context` (the name of the check) and the `source` of each |
| `branch protection` | `branch`, and `protected`, which is true or false. github adds its `settings`, and gitlab who may `merge` and `push`, and the `rules` that say so |
| `branch rules` | `branch`, and `rules` as the platform returned them |
| `updates`, `bypasses` | a list of events |

on github, each branch also has a statement with the aspect `bypass list`. it
holds who may go around the rules of the branch, by the rule that lets them:

```json
{
  "branch": "main",
  "lists": [
    {
      "source": "branch protection",
      "admins": false,
      "pull_requests": [{"actor_type": "User", "actor_id": 11, "name": "alice"}]
    },
    {
      "source": "ruleset 25620041",
      "actors": [{"actor_id": 234, "actor_type": "Team", "bypass_mode": "always"}]
    },
    {
      "source": "organisation ruleset 7",
      "gap": "github shows it only to a credential that may edit the ruleset"
    }
  ]
}
```

`admins` says whether admins may go around branch protection (`null` when github
didn’t say), and `pull_requests` who may skip the pull requests it requires. a
ruleset’s `actors` are its bypass list as github returns it, and an empty list
means nobody. a list that couldn’t be read has a `gap` with the reason instead,
and the statement a note that names it. when no list could be read, the whole
statement is a gap.

in a collection of one github repository or azure devops project, each branch
also has a statement with the aspect `rules history`. it holds what each ruleset
that governs the branch was during the period, from the ruleset’s own history:

```json
{
  "branch": "main",
  "rulesets": [
    {
      "source": "ruleset 25620041",
      "ruleset": 25620041,
      "history": {
        "from": "2026-01-01T00:00:00Z",
        "until": "2026-03-27T00:00:00Z",
        "created_at": "2025-09-01T10:00:00.000+02:00",
        "updated_at": "2026-03-26T10:00:00.000+01:00",
        "before": {
          "governs": true,
          "required_approvals": 2,
          "required_checks": [],
          "version": 2,
          "updated_at": "2025-12-01T09:00:00Z",
          "actor": {"id": 5, "type": "User"},
          "target": "branch",
          "enforcement": "active",
          "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
          "rules": [{"type": "pull_request", "parameters": {"required_approving_review_count": 2}}]
        },
        "changes": [
          {
            "governs": null,
            "required_approvals": null,
            "required_checks": [],
            "version": 3,
            "updated_at": "2026-02-10T09:00:00Z",
            "actor": {"id": 5, "type": "User"},
            "target": "branch",
            "enforcement": "active",
            "conditions": {},
            "rules": []
          }
        ]
      }
    },
    {
      "source": "organisation ruleset 7",
      "ruleset": 7,
      "gap": "permission denied: HTTP 403: Resource not accessible by integration"
    }
  ]
}
```

`before` is the newest version made by the start of the period, and `null`
only when the ruleset was made after the start. `changes` are the versions
made in the period that github still lists, oldest first. each version keeps
who made it and the ruleset’s `target`, `enforcement`, `conditions`, and
`rules` as github returns them. a history that couldn’t be read has a `gap`
with the reason instead, and the statement a note that names it. github keeps
a limited history, so a ruleset with no version listed by the start has a
`gap` too, unless its `created_at` is after the start. for a ruleset made in
the period, github may no longer list its first versions: from its
`created_at` to its first change, what it was is not known. when no history
could be read, the whole statement is a gap.

`governs` says whether the version governed the branch: `true` when it was
active with the conditions the ruleset has now, `false` when it wasn’t active,
and `null` when its conditions were others, since divinate doesn’t work out
which branches they matched. `required_approvals` and `required_checks` are
what its rules asked for. steps with `at least: required` and `of: required
checks` use them for the changes merged from `from` to `until`.

on azure devops, `rulesets` holds every policy listed for the branch, also one
that is optional or switched off, with `policy 7` as its `source` and 7 as its
`ruleset`. its revisions are the versions. each one has an `actor` with an `id`
and a `name`, and the policy’s `enabled`, `blocking`, `deleted`, and `settings`
instead of `target`, `enforcement`, `conditions`, and `rules`. `governs` is
`false` when it wasn’t enabled and blocking or was deleted. otherwise it’s
`null` when the `scope` in its settings was another than the policy has now, and
`true` when it was the same. `created_at` is `null` when the policy’s first
revision wasn’t read.

### relations

a relation connects two entities.

```json
{
  "from": "github.com/change/5822381209",
  "kind": "refers to",
  "to": "github.com/change/5789551915",
  "basis": "mention",
  "transcripts": ["acq_a2946f468470297bd499"]
}
```

| kind | meaning |
|---|---|
| `by` | who did it: the author of a ticket, the account behind an approval |
| `into` | the branch a pull request goes into |
| `refers to` | one item names another |

`basis` says how divinate knows. for `by` and `into` it is always `recorded by
the source`. for `refers to` it is one of these:

| basis | meaning |
|---|---|
| `closing keyword in the description` | the pull request says that it closes the ticket, on github |
| `closing reference reported by the source` | gitlab lists the merge request as closing the ticket |
| `link reported by the source` | the work item is linked to the pull request, on azure devops |
| `mention` | one names the other, and nothing says that it’s the fix |

## a transcript

a transcript is one question to the platform with everything that came back.

```json
{
  "id": "acq_331acd61b8e91d794a93",
  "contents": {
    "resource": "github/repository/v1",
    "subject": "github:cyberwitchery/divinate",
    "captured_at": "2026-11-24T17:21:39Z",
    "exchanges": [
      {
        "request": {"method": "GET", "url": "https://api.github.com/repos/cyberwitchery/divinate"},
        "response": {"status": 200, "headers": {}, "body": "...", "body_sha256": "..."}
      }
    ],
    "termination": {"kind": "exhausted"}
  }
}
```

`resource` names what was asked for, and `parameters` (when there are any)
narrow it down to a branch, a pull request, or a period. there is one exchange
per request, so a long list that came in ten pages has ten of them. a request
that was repeated after a server error or a rate limit has one for each try. the
body is stored exactly as it arrived, together with its checksum. a request that
was sent with a body, which some packs do, has it as `body` next to the url.

`termination` says how it ended. `exhausted` means divinate got everything. the
others say what happened in a field of their own:

| kind | field |
|---|---|
| `unauthenticated`, `permission_denied`, `not_found`, `failed` | `diagnostic`, the status and the platform’s message |
| `rate_limited` | `diagnostic`, and `reset_at` when the platform said when it lifts |
| `truncated` | `next_url`, the page that wasn’t read |
| `unsafe_redirect` | `location`, the address that wasn’t followed |
| `not_attempted` | `reason` |

most of them turn into a gap. a few are an answer: when github says that a
branch isn’t protected, that it keeps no attestation for a file, or that a
scanner is off, the collection says so.

of the response headers, divinate keeps a fixed selection, such as the date, the
rate limit counters, and on github the scopes of your token. it never stores
request headers, which is where your token is. of a response that a pack read, it
keeps the headers the pack handed over.
