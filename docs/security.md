# security

divinate runs with your token and stores what it reads on your disk. this page
describes how it treats the token, what ends up in `evidence/`, and how much
weight a verified directory can carry.

## your token

divinate gets a token from `gh`, `glab`, or `az`, or from an environment
variable, and sends it to that platform’s api and nowhere else. for azure devops
that’s `dev.azure.com` and, for classic releases, `vsrm.dev.azure.com`.

- it only ever reads. there is no command that changes anything on the
  platform, so a read-only token is all it needs.
- the token is never written to disk. request headers aren’t stored, and if a
  response happens to contain the token, divinate refuses to store that
  response. what it was asked for becomes a gap, and the rest is collected.
- it doesn’t follow redirects, and it only fetches the next page of a list
  from the host it’s already talking to.
- it checks the platform’s certificate against the public certificate
  authorities divinate ships with. if you set `SSL_CERT_FILE`, it checks
  against the certificates in that file instead, and whoever holds the key to
  one of them, such as a proxy that re-signs tls, can read the token on its
  way.

## what’s in `evidence/`

the body of every response is stored exactly as it arrived, with nothing removed,
and so is a fixed selection of the headers. depending on what you collected, the
directory holds:

- titles and descriptions of tickets and pull requests
- comments and review threads
- on github and gitlab, the diff of every pull request in the period, which means
  parts of your source code. on azure devops, only the names of the files it
  changes and of everything else in their folders and in the top folder.
  `divinate collect --no-files` leaves these out
- on github, the diff between a branch and the commit of a release or deployment
  that isn’t on that branch. `--no-files` doesn’t leave this one out
- on azure devops, for each deployment of a classic release, the names of the
  release and its environment, build, repository, and branch, who asked for it,
  who approved it, and what they wrote with the approval
- account names, which are email addresses on azure devops
- on github, the names and email addresses in the commits of pull requests, and
  on gitlab the ones in the commits it makes for merged results pipelines, in
  the commits of releases, and in the newest commit each of those has in common
  with a branch
- on github, the names of all protected branches, when no protected branch
  divinate read is known to hold the commit of a release or deployment
- on gitlab, the names of all branches that hold the commit of a release, when
  no protected branch divinate compared is known to
- repository and organisation settings as the platform returned them. these
  can include things like a billing email address
- scanner alerts, including where in the code a finding is
- on github, every secret that secret scanning detected, in plain text,
  since github’s list of secret scanning alerts includes the secrets
  themselves
- response headers that describe your token, such as the list of scopes
  github reports for it

so treat the directory like the repository it came from. the people who may
see the repository’s issues and security alerts are the people who should see
`evidence/`. have a look through it before you commit it somewhere or send it
to someone.
[collecting on a schedule](schedule.md#where-to-keep-evidence) suggests where
to keep it between runs.

## what a verified directory tells you

`divinate verify` answers one question: does every collection here still say
what the stored responses say? it finds a response that was changed, removed, or
left behind in a copy, and it finds a collection whose contents no longer match
its responses. that makes it the right thing to run after a backup is restored,
or when a colleague sends you their directory and you want to run your own rules
on it.

it can’t miss what it doesn’t know about. when a whole collection is gone, it
only counts one less, so compare the number it prints with the number you expect.
and it can’t check the scope and the times of a collection against anything,
because the responses don’t hold them.

`check`, `show`, and `ledger` do a part of this each time: they refuse a
collection that doesn’t match its own checksum. they don’t notice when the
checksum was worked out again after the change. `verify` does, since it goes
back to the stored responses, as long as you run the version of divinate, or of
the pack, that wrote the collection.

the directory isn’t signed, and the timestamps come from the clock of the
machine that collected. somebody who wants to fake a directory from scratch
can produce one that verifies. for an audit where that matters, the simple
answer is to give the auditor read access and let them run `divinate collect`
themselves. it takes a few minutes, and they get a directory they made with
their own hands.

## packs

a [pack](packs.md) is a program on your machine that divinate starts when a
command, a definition, or a scope names it. it runs with your user’s rights, like
any other program you install, so only configure packs from people you trust.

which program a pack is, and which of your variables it gets, is written in
`divinate.yaml`, and divinate reads that file from the directory you run it in.
a repository you cloned can bring its own. so if you run divinate in a directory
you don’t trust, read its `divinate.yaml` first, or pass your own with
`--config`. divinate prints the program and the variables under `inherit` on
stderr before it runs a pack from a file you didn’t name, though not the
arguments the program gets. `verify` never runs a pack from such a file, because
there the record decides which pack is asked, and the record may come from the
same place.

divinate limits what it hands to a pack, not what the pack can reach. a pack is
started with an almost empty environment, and gets a variable that holds a token
only when you list it under `inherit` in `divinate.yaml`. but it runs as you and
knows your home directory, so it could read the login that `gh` keeps there.

a pack that judges items is handed the items a definition picked and the pull
requests that belong to them (titles, descriptions, labels, events, account
names, and the names of changed files). it isn’t handed the stored responses.
nothing it answers is stored.

a pack that is a source makes its own requests, so it can talk to any host.
what it reads ends up in `evidence/` like everything else, with one check on
the way in: if a response, or what the pack works out from the responses,
contains the value of a variable the pack inherited, divinate stores nothing.
that check doesn’t find a value that was encoded, such as in base64. a source
pack may also send data to the system it reads. the osv pack, for instance, sends
the names and versions of your dependencies to osv.dev.

## reporting a vulnerability

please use the [security policy](https://github.com/cyberwitchery/divinate/security/policy).
