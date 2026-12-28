# commands

divinate has six commands. `collect` is the only one that talks to a
platform. `show`, `ledger`, `check`, and `verify` work on what `collect`
stored, so they run offline. `pack` tells you about an installed
[pack](packs.md).

all of them but `pack` use the directory `evidence/` in the current directory.
pass `--state <path>` to use another one. packs are declared in `divinate.yaml`
in the current directory, or in the file you pass with `--config <file>`.

a command exits with 0 when it worked, with 1 on an error, and with 2 when
divinate doesn’t understand the command line.

## `divinate collect`

```text
divinate collect <scope> [--from <time>] [--until <time>] [--no-files]
```

reads a repository or an organisation and stores the result as a new
collection. `<scope>` is something like `github:acme/shop`, and
[sources](sources.md) lists what else you can write there. a scope can also
start with the name of a [pack](packs.md) that reads another system, such as
`osv:acme/shop`.

`--from` and `--until` set the period for tickets, pull requests, releases,
deployments, findings, and what happened to a branch. times look like
`2026-01-01T00:00:00Z`. without them you get the last 90 days, and with only
`--until` the 90 days before it. when you collect an organisation, only
settings are read and the period doesn’t matter. to read the tickets and pull
requests of its repositories, collect each of them, as
[sources](sources.md#every-repository-of-an-organisation) shows.

`--no-files` leaves out the list of files each pull request touches. that saves
a request per pull request, or a few on azure devops, and keeps their diffs (and
with them your source code) out of `evidence/`. rules that use `paths` then
answer `cannot tell`. one diff can still get in: on github, divinate compares
the commit of each release and deployment with the branches, and when the commit
isn’t on a branch, github’s answer includes the diff between the two.

the platform’s certificate has to come from one of the public certificate
authorities divinate ships with. when `SSL_CERT_FILE` names a pem file,
divinate trusts the certificates in that file instead. that’s what you need
behind a proxy that re-signs tls, and
[troubleshooting](troubleshooting.md#a-tls-error-such-as-unknownissuer) says
how.

when it’s done it prints how many facts it recorded, how many it couldn’t read,
and the id of the collection. that’s more than the rows `show` prints, because
every ticket and pull request has facts of its own:

```console
$ divinate collect github:cyberwitchery/divinate
collected github:cyberwitchery/divinate: 180 records, 0 gaps
col_b25ba381174bcdfec8ce
```

something divinate can’t read becomes a gap in the collection, and the command
still succeeds. it fails when it doesn’t understand the scope or a time, can’t
find a token for github or gitlab, can’t use `divinate.yaml` or the file
`SSL_CERT_FILE` names, or when a pack fails. without a token for azure devops it
says so and reads what is public.

## `divinate show`

```text
divinate show [<collection>]
```

prints one collection: a block for the repository and one for each branch,
with a row per thing divinate read. without an argument you get the latest
collection. rows that changed since the collection before are marked `▣`.
[reading the record](record.md) explains the rows.

## `divinate ledger`

```text
divinate ledger [--scope <scope>] [--last <n>]
```

prints several collections of the same repository next to each other, one
column per collection and oldest first, so you can see when a setting changed.
it shows the last eight collections of the repository you collected most
recently. `--last` changes how many, and `--scope` picks another repository.

divinate finds the earlier collections by the scope you typed. a repository that
was renamed starts a new row of collections under its new name, so pass the old
name with `--scope` to see the ones before. when you collect a whole
organisation, a renamed repository keeps its rows, since divinate tells the
repositories in a collection apart by the platform’s id.

## `divinate check`

```text
divinate check <definition>... [--collection <id>] [--json]
divinate check <definition>... --last <n> [--scope <scope>] [--json]
divinate check <definition>... --all [--json]
```

checks the rules in a [process definition](processes.md) against a collection.
`<definition>` is a yaml file, `<pack>:<name>` for a definition that a
configured [pack](packs.md) ships, or `<pack>:` for all of that pack’s
definitions. you can give several. each gets its own results, and the
[framework](processes.md#frameworks) list at the end covers them together.

| option | what you get |
|---|---|
| none | the latest collection in full: a result per item and step, a count per step, and the reason for everything that isn’t `kept` |
| `--collection` | the same for the collection with this id |
| `--last` | a summary for each of the last collections of one repository, oldest first |
| `--scope` | with `--last`, which repository. the one you collected most recently by default |
| `--all` | a summary for the latest collection of every repository in `evidence/` |
| `--json` | the same results as json |

the framework list is left out with `--last` and `--all`.

`check` doesn’t store anything, so you can run it as often as you like and
with as many definitions as you like.

`check` exits with 0 whenever it could check, also when a result is `broken`. to
make a ci job fail on one, look at the json. for a single definition and
collection, that’s:

```sh
divinate check rules.yaml --json |
  jq -e '[(.rows + .branches)[].outcomes[].outcome] | all(. != "broken")'
```

`check`, `show`, and `ledger` compare every collection in `evidence/` with its
checksum before they use any. if one was changed, they stop and name it. they
don’t read the stored responses, so whether a collection says what the
responses say is something only `verify` can tell.

when `evidence/` has a collection of a whole organisation, `--all` ends with its
list of repositories: how many were collected, and the name of each one that
wasn’t. [sources](sources.md#every-repository-of-an-organisation) explains it.

## `divinate pack`

```text
divinate pack <name>
```

prints what a configured pack offers: its version, what it collects, its
checks, and the process definitions it ships.

## `divinate verify`

```text
divinate verify
```

checks every collection in `evidence/` against the stored responses it was made
from. run it after you copied the directory somewhere, before you rely on an old
one, or when someone hands you theirs.

```console
$ divinate verify
verified 1 collections and 260 transcripts
```

divinate stores every response it got from the platform. `verify` checks each
of them against its checksum, then works out every collection again from the
stored responses and compares the result with what’s in the file. it stops at
the first difference and tells you which file it is. a missing response is a
difference too, but nothing in the directory says how many collections there
should be. when a whole collection is gone, `verify` only counts one less, so
compare the number it prints with the number you expect.

a collection written by a different version of divinate may have been worked
out differently. `verify` still checks its files and lists it as `derived by
other rules`.

a collection that a pack read can only be worked out again by that pack. its name
comes from the directory you are checking, so `verify` only runs packs from a
configuration you name, as in `divinate --config divinate.yaml verify`. it
doesn’t use a `divinate.yaml` it finds in the current directory. without the
pack, it checks the files and says which pack and version it would need.
