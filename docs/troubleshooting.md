# troubleshooting

## `no credential found`

divinate couldn’t get a token. log in with the platform’s command line tool
(`gh auth login` or `glab auth login`), or set `GITHUB_TOKEN` or
`GITLAB_TOKEN`.

for azure devops divinate doesn’t stop. it prints `no azure devops credential`
and reads without one, which only shows parts of public projects. run `az login`
or set `AZURE_DEVOPS_EXT_PAT`, and collect again.

## a row is a gap

a row that starts with `⬚` is something divinate couldn’t read. the reason is
printed next to it:

| reason | what to do |
|---|---|
| not authenticated | the token is missing or expired. log in again and collect again |
| permission denied | the token isn’t allowed to read this. use one that is. [sources](sources.md) says what each platform asks for |
| not found, or not visible to this credential | check the spelling of the repository. a private repository you have no access to looks exactly like one that doesn’t exist |
| rate limited | the platform wants you to wait. collect again later |
| not attempted | the platform rate limited an earlier request, so divinate stopped asking. collect again later |
| reading stopped before the last page | the list has more than the 500 pages divinate reads. collect a shorter period, with a later `--from` |
| refused a redirect | the platform answered with another address, which divinate never follows. the repository may have been renamed or moved, so check its name |
| failed | a network or server problem. collect again |

collecting again adds a new collection, and the old one with its gap stays
where it is. that’s fine, `show` and `check` use the latest one.

sometimes a gap is simply the right answer: you aren’t an admin, so you can’t
read classic branch protection. you can leave it. rules that need the missing
part answer `cannot tell`, and everything else works.

## a check says `cannot tell`

the output gives the reason for each one. the usual ones:

- the list of tickets or pull requests couldn’t be read, so divinate doesn’t
  know which items there are
- the events of one item couldn’t be read
- the ci results of a pull request couldn’t be read, though its reviews could
- the settings or updates of a branch couldn’t be read
- the branch settings changed between the collections before and after a
  merge, so divinate doesn’t know which ones applied
- an older version of divinate made the collection, and didn’t read what the
  rule asks for
- the period starts more than 28 days back, and the rule asks for `without:
  bypass`. github keeps bypasses for a month
- the platform doesn’t say, such as who is a bot, or whether a push went around
  the policies on azure devops

the first four come from a gap, and fixing the gap fixes the check. the fifth
gets rarer the more often you collect. for the next two, collect again, with a
later `--from` if the rule is about bypasses. the last one stays.

## a branch rule says `broken`, but the branch has the setting

look at the branch in `divinate show`. when `review policy` or `required checks`
has a note that more may be required, divinate could only read a part of the
settings. the rules `approvals` and `checks` count what was read and don’t
mention the note. collect with a token that can read the rest, which on github
is an admin’s.

## a check says `no item to check`

- the label doesn’t match. upper and lower case matter, so `Security` and
  `security` are different
- the items were opened before the period started. collect with an earlier
  `--from`
- with `when: merged`: nothing was merged in the period
- the latest collection is of another repository. pick the right one with
  `--collection`, or use `--all`

when the latest collection is of an organisation, the check says `this
collection did not read tickets` instead, since only the settings are read there.

## `evidence/collections: No such file or directory`

there is no `evidence/` where you ran the command. run it from the directory you
collected in, or pass `--state`.

## `the pack "…" is not configured`

a definition names a [pack](packs.md) that isn’t in `divinate.yaml`. divinate
reads that file from the directory you run it in, so either run it from the
directory that has the file or pass `--config`. `divinate pack <name>` tells you
whether divinate finds the pack and can start it.

when a scope names such a pack, `collect` says `cannot read "…"; a scope is one
of: …` instead.

## a pattern gives a yaml error

a pattern that starts with `*`, such as `*.cdx.json`, has to be in quotes:
`asset: '*.cdx.json'`. yaml reads a bare `*` at the start of a value as a
reference to something else in the file.

## a scanner shows `no findings`

look for a note under the row. `the scanner is not set up` means the scanner
is switched off for this repository. without a note the scanner is on and
found nothing new in the period. alerts that were opened before it are in the
`backlog` row of the scanner.

## collecting takes a long time

divinate asks the platform several questions per ticket and pull request, so
a busy repository takes a while. gitlab.com also makes clients wait when they
ask too much at once, and divinate prints `rate limited; waiting N seconds`
when that happens. you can just let it run. if you’re in a hurry, pass a later
`--from` to collect a shorter period, or `--no-files` to skip the files of
each pull request.

## `verify` fails, or a command says a collection `does not match its contents`

divinate names the file that doesn’t match. something in the directory was
changed, deleted, or lost in a copy. get the directory back from wherever you
keep a copy of it. editing the files by hand won’t help, since every file is
checked against its checksum.

`check`, `show`, and `ledger` stop as well when any collection in the directory
was changed, even if you asked about another one.

if nobody touched the directory, a newer version of divinate may have written
the collection, with something in it that yours doesn’t know. update divinate
and try again.

a line that says `derived by other rules` isn’t a failure. that collection was
written by another version of divinate, and its files are intact. the same goes
for `derived by the pack …, which is not in a configuration given with
--config`. to have such a collection worked out again, pass a configuration with
that version of the pack.

## a tls error such as `UnknownIssuer`

something on your network (often a company proxy) opens tls connections and
re-signs them with its own certificate, which isn’t from one of the public
certificate authorities divinate ships with.

if you trust the proxy, save its certificate in a pem file, point
`SSL_CERT_FILE` at it, and collect again:

```sh
SSL_CERT_FILE=/path/to/proxy.pem divinate collect github:acme/shop
```

the certificates in that file replace the ones divinate ships with. a file
with only the proxy’s certificate works behind the proxy and nowhere else. if
you also collect from other networks, use a bundle with the public authorities
and the proxy’s certificate, such as `/etc/ssl/certs/ca-certificates.crt` on
debian and ubuntu, which includes the certificates added with
`update-ca-certificates`.

when the file can’t be read, isn’t valid pem, or holds no certificate,
`collect` says so and stops before it sends a request. a [pack](packs.md)
that reads a system makes its own requests and isn’t affected. it only sees
`SSL_CERT_FILE` when its entry lists it under `inherit`. the same goes for
`HTTPS_PROXY`, which divinate itself uses when it’s set.

if you can’t get the proxy’s certificate, run `collect` from a network that
reaches the platform directly.
