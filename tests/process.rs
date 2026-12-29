//! a repository read with its tickets and changes, and a process checked against it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use divinate::error::Result;
use divinate::model::Reading;
use divinate::process::{self, Outcome};
use divinate::record::{self, Collection};
use divinate::source::github::{CHECK_RUNS, STATUSES};
use divinate::verify;

mod common;

const API: &str = "https://api.github.com/repos/example/service";
const NOW: &str = "2026-03-27T00:00:00Z";
const FROM: &str = "2026-01-01T00:00:00Z";

const DEFINITION: &str = r"
process: security tickets
items:
  kind: ticket
  label: security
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
";

fn user(id: u64) -> String {
    format!(r#"{{"id":{id},"login":"user{id}","type":"User"}}"#)
}

fn ticket(number: u64, opened: &str, label: &str) -> String {
    format!(
        r#"{{"id":{},"number":{number},"title":"t","state":"open","user":{},"created_at":"{opened}","closed_at":null,"labels":[{{"name":"{label}"}}]}}"#,
        100 + number,
        user(1)
    )
}

fn change(number: u64, opened: &str, merged: &str, body: &str) -> String {
    format!(
        r#"{{"id":{},"number":{number},"title":"c","state":"closed","user":{},"created_at":"{opened}","closed_at":"{merged}","labels":[],"body":"{body}","pull_request":{{"merged_at":"{merged}"}},"repository":{{"full_name":"example/service"}}}}"#,
        100 + number,
        user(2)
    )
}

const HEAD: &str = "3f467b9e7ed6241bf3052cdccd47f4c2aec6c924";

/// what github says of the commit a change proposes: one check run with a
/// conclusion that finished at a time, and no commit statuses.
fn checked(
    responses: &mut BTreeMap<String, (u16, String)>,
    number: u64,
    base: &str,
    run: (&str, &str),
) {
    let (conclusion, at) = run;
    let sha = format!("{}{number}", &HEAD[..39]);
    responses.insert(
        format!("{API}/pulls/{number}"),
        (
            200,
            format!(r#"{{"number":{number},"head":{{"sha":"{sha}"}},"base":{{"ref":"{base}"}}}}"#),
        ),
    );
    // change 2 touches the sign-in code, every other change the readme alone.
    let files = if number == 2 {
        r#"[{"filename":"src/auth/login.rs"},{"filename":"README.md","previous_filename":"readme.txt"}]"#
    } else {
        r#"[{"filename":"README.md"}]"#
    };
    responses.insert(
        format!("{API}/pulls/{number}/files?per_page=100"),
        (200, files.to_owned()),
    );
    responses.insert(
        format!("{API}/commits/{sha}/check-runs?filter=all&per_page=100"),
        (200, format!(
            r#"{{"total_count":2,"check_runs":[{{"id":{number}1,"name":"build","status":"completed","conclusion":"{conclusion}","completed_at":"{at}"}},{{"id":{number}2,"name":"docs","status":"completed","conclusion":"skipped","completed_at":"{at}"}}]}}"#
        )),
    );
    responses.insert(
        format!("{API}/commits/{sha}/status?per_page=100"),
        (
            200,
            r#"{"state":"pending","statuses":[],"total_count":0}"#.to_owned(),
        ),
    );
}

fn happened(id: u64, event: &str, by: u64, at: &str) -> String {
    let (who, when, state) = match event {
        "approved" => (
            "user",
            "submitted_at",
            r#""event":"reviewed","state":"approved""#.to_owned(),
        ),
        other => ("actor", "created_at", format!(r#""event":"{other}""#)),
    };
    let who = if event == "commented" { "user" } else { who };
    format!(
        r#"{{"id":{id},{state},"{who}":{},"{when}":"{at}"}}"#,
        user(by)
    )
}

/// a repository with security tickets in every state a step can find them in.
/// `approver` is who approved the change that closes ticket 1.
fn repository(approver: u64) -> BTreeMap<String, (u16, String)> {
    let fix = change(
        2,
        "2026-03-02T09:00:00Z",
        "2026-03-19T12:00:00Z",
        "Fixes #1",
    );
    let items = [
        ticket(1, "2026-03-01T09:00:00Z", "security"),
        fix.clone(),
        ticket(3, "2026-03-25T09:00:00Z", "security"),
        ticket(4, "2026-03-01T09:00:00Z", "security"),
        ticket(5, "2026-03-01T09:00:00Z", "security"),
        ticket(6, "2026-03-01T09:00:00Z", "question"),
        ticket(7, "2025-12-01T09:00:00Z", "security"),
        // opened before the period and merged in it, with no approval.
        change(8, "2025-12-20T09:00:00Z", "2026-02-01T12:00:00Z", ""),
    ];
    let timelines = [
        (
            1,
            200,
            vec![
                happened(11, "commented", 3, "2026-03-03T10:00:00Z"),
                format!(
                    r#"{{"event":"cross-referenced","actor":{},"created_at":"2026-03-02T09:00:00Z","source":{{"issue":{fix}}}}}"#,
                    user(2)
                ),
                happened(12, "closed", 2, "2026-03-20T16:00:00Z"),
            ],
        ),
        (
            2,
            200,
            vec![
                happened(21, "approved", approver, "2026-03-19T11:00:00Z"),
                happened(22, "merged", 2, "2026-03-19T12:00:00Z"),
            ],
        ),
        (3, 200, vec![]),
        (4, 404, vec![]),
        (
            5,
            200,
            vec![happened(51, "commented", 1, "2026-03-02T10:00:00Z")],
        ),
        (6, 200, vec![]),
        (
            8,
            200,
            vec![happened(81, "merged", 2, "2026-02-01T12:00:00Z")],
        ),
    ];
    let mut responses = BTreeMap::from([
        (API.to_owned(), (200, r#"{"id":7,"name":"service","owner":{"id":1,"login":"example","type":"Organization"},"visibility":"private","archived":false,"fork":false,"default_branch":"main"}"#.to_owned())),
        (format!("{API}/branches/main/protection"), (404, r#"{"message":"Branch not protected"}"#.to_owned())),
        (format!("{API}/rules/branches/main?per_page=100"), (200, "[]".to_owned())),
        // change 8 goes into another branch, whose settings are read as well.
        (format!("{API}/branches/release/protection"), (404, r#"{"message":"Branch not protected"}"#.to_owned())),
        (format!("{API}/rules/branches/release?per_page=100"), (200, "[]".to_owned())),
        (format!("{API}/activity?ref=refs%2Fheads%2Frelease&time_period=quarter&per_page=100"), (200, "[]".to_owned())),
        (bypasses_of("release"), (200, "[]".to_owned())),
        (bypasses_of("main"), (200, "[]".to_owned())),
        (
            format!("{API}/issues?state=all&sort=created&direction=asc&per_page=100&since=2026-01-01T00%3A00%3A00Z"),
            (200, format!("[{}]", items.join(","))),
        ),
    ]);
    for (number, status, events) in timelines {
        let body = if status == 200 {
            format!("[{}]", events.join(","))
        } else {
            r#"{"message":"Not Found"}"#.to_owned()
        };
        responses.insert(
            format!("{API}/issues/{number}/timeline?per_page=100"),
            (status, body),
        );
    }
    checked(
        &mut responses,
        2,
        "main",
        ("success", "2026-03-19T10:00:00Z"),
    );
    // the check on change 8 passed only after it was merged.
    checked(
        &mut responses,
        8,
        "release",
        ("success", "2026-02-01T12:05:00Z"),
    );
    updated_and_scanned(&mut responses);
    responses
}

/// the branches github lists as protected.
fn protect(responses: &mut BTreeMap<String, (u16, String)>, names: &[&str]) {
    let branches = names
        .iter()
        .map(|name| format!(r#"{{"name":"{name}","protected":true}}"#))
        .collect::<Vec<_>>();
    responses.insert(protected_branches(), page(&branches));
}

/// where github lists them.
fn protected_branches() -> String {
    format!("{API}/branches?protected=true&per_page=100")
}

/// what github says happened to the default branch, and what its scanners found.
fn updated_and_scanned(responses: &mut BTreeMap<String, (u16, String)>) {
    protect(responses, &[]);
    responses.insert(
        format!("{API}/deployments?per_page=100"),
        (200, "[]".to_owned()),
    );
    // one release in the period with a bill of materials, one draft, and one
    // published before the period.
    let release = |id: u64, tag: &str, draft: bool, at: &str, assets: &str| {
        format!(
            r#"{{"id":{id},"tag_name":"{tag}","name":"{tag}","draft":{draft},"prerelease":false,"published_at":"{at}","author":{},"assets":[{assets}]}}"#,
            user(2)
        )
    };
    responses.insert(
        format!("{API}/releases?per_page=100"),
        (
            200,
            format!(
                "[{},{},{}]",
                release(
                    93,
                    "v1.3.0",
                    true,
                    "2026-03-21T10:00:00Z",
                    ""
                ),
                release(
                    92,
                    "v1.2.0",
                    false,
                    "2026-03-20T10:00:00Z",
                    r#"{"name":"service.cdx.json","size":2048,"digest":"sha256:aa"},{"name":"service.tar.gz","size":4096,"digest":null}"#
                ),
                release(91, "v1.1.0", false, "2025-11-01T10:00:00Z", ""),
            ),
        ),
    );
    tagged(responses, "v1.2.0");
    let update = |id: u64, kind: &str, at: &str| {
        format!(
            r#"{{"id":{id},"ref":"refs/heads/main","timestamp":"{at}","activity_type":"{kind}","actor":{}}}"#,
            user(2)
        )
    };
    responses.insert(
        format!("{API}/activity?ref=refs%2Fheads%2Fmain&time_period=quarter&per_page=100"),
        (
            200,
            format!(
                "[{}]",
                [
                    update(1, "pr_merge", "2026-03-19T12:00:00Z"),
                    update(2, "push", "2026-03-10T08:00:00Z"),
                    update(3, "pr_merge", "2026-02-01T12:00:00Z"),
                    update(4, "push", "2025-12-24T08:00:00Z"),
                    update(5, "branch_creation", "2025-11-01T08:00:00Z"),
                ]
                .join(",")
            ),
        ),
    );
    let alert = |number: u64, opened: &str, rest: &str| {
        format!(
            r#"{{"number":{number},"created_at":"{opened}","rule":{{"severity":"warning","security_severity_level":"high","description":"d"}},{rest}}}"#
        )
    };
    responses.insert(
        format!("{API}/code-scanning/alerts?state=all&per_page=100"),
        (200, format!(
            "[{}]",
            [
                alert(1, "2026-02-01T09:00:00Z", r#""state":"fixed","fixed_at":"2026-02-10T09:00:00Z","dismissed_at":null"#),
                alert(2, "2026-02-01T09:00:00Z", &format!(r#""state":"dismissed","fixed_at":null,"dismissed_at":"2026-03-20T09:00:00Z","dismissed_by":{}"#, user(3))),
                alert(3, "2026-02-01T09:00:00Z", r#""state":"open","fixed_at":null,"dismissed_at":null"#),
                alert(4, "2025-06-01T09:00:00Z", r#""state":"open","fixed_at":null,"dismissed_at":null"#),
            ]
            .join(",")
        )),
    );
    responses.insert(
        format!("{API}/dependabot/alerts?per_page=100"),
        (
            403,
            r#"{"message":"Dependabot alerts are disabled for this repository."}"#.to_owned(),
        ),
    );
    responses.insert(
        format!("{API}/secret-scanning/alerts?per_page=100"),
        (
            403,
            r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
        ),
    );
}

/// the commit the release tagged `tag` was made from: main holds it, release does not.
const RELEASED: &str = "76075fa4d8d975ddbab7234feb00a9a751e07f29";

/// a lightweight tag pointing at `RELEASED`, and how main and release compare with it.
fn tagged(responses: &mut BTreeMap<String, (u16, String)>, tag: &str) {
    responses.insert(
        format!("{API}/git/ref/tags/{tag}"),
        (
            200,
            format!(
                r#"{{"ref":"refs/tags/{tag}","object":{{"sha":"{RELEASED}","type":"commit"}}}}"#
            ),
        ),
    );
    for (branch, status) in [("main", "behind"), ("release", "diverged")] {
        responses.insert(
            format!("{API}/compare/{branch}...{RELEASED}?per_page=100"),
            (200, format!(r#"{{"status":"{status}","commits":[]}}"#)),
        );
    }
}

fn collect(
    responses: &BTreeMap<String, (u16, String)>,
) -> (Collection, Vec<divinate::transcript::Transcript>) {
    common::collect("github:example/service", FROM, NOW, |url| {
        common::answer(responses.get(url), url)
    })
}

fn definition(text: &str) -> Result<process::Process> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("process.yaml");
    fs::write(&path, text).unwrap();
    process::load(&path)
}

/// the outcome labels of each selected ticket, by ticket number.
fn outcomes(collection: &Collection) -> BTreeMap<String, Vec<&'static str>> {
    let report = process::check(&definition(DEFINITION).unwrap(), collection, &[]).unwrap();
    report
        .rows
        .iter()
        .map(|row| {
            let number = row.item.rsplit('#').next().unwrap().to_owned();
            (number, row.outcomes.iter().map(Outcome::label).collect())
        })
        .collect()
}

#[test]
fn each_step_is_kept_broken_pending_unknown_or_not_applicable() {
    let (collection, transcripts) = collect(&repository(3));
    let found = outcomes(&collection);
    // ticket 6 has another label, and ticket 7 was opened before the period.
    assert_eq!(found.keys().collect::<Vec<_>>(), ["1", "3", "4", "5"]);
    // answered in two days, closed in nineteen, fixed by a reviewed change.
    assert_eq!(found["1"], ["kept", "kept", "kept"]);
    // opened two days before the reading: nothing is due yet.
    assert_eq!(found["3"], ["pending", "pending", "n/a"]);
    // its events could not be read, so nothing can be said about them.
    assert_eq!(found["4"], ["cannot tell", "cannot tell", "n/a"]);
    // only its own author commented, and a week has passed. thirty days have not.
    assert_eq!(found["5"], ["broken", "pending", "n/a"]);

    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    verify::verify(state.path()).unwrap();
}

#[test]
fn an_approval_by_the_author_of_the_change_does_not_count() {
    let (collection, _) = collect(&repository(2));
    assert_eq!(outcomes(&collection)["1"], ["kept", "kept", "broken"]);
    let report = process::check(&definition(DEFINITION).unwrap(), &collection, &[]).unwrap();
    let rendered = process::render(&report);
    assert!(rendered.contains("tickets opened 2026-01-01T00:00:00Z to 2026-03-27T00:00:00Z: 5 read, 4 labelled \"security\""));
    assert!(rendered.contains("fix reviewed  1 broken, 3 n/a"));
    assert!(rendered.contains(
        "github:example/service#1 · fix reviewed: broken, github:example/service#2: merge without approval by someone else before it"
    ));
}

#[test]
fn an_unreadable_listing_leaves_the_whole_process_unknown() {
    let mut responses = repository(3);
    let listing = responses
        .keys()
        .find(|url| url.contains("/issues?"))
        .unwrap()
        .clone();
    responses.insert(
        listing,
        (403, r#"{"message":"Resource not accessible"}"#.to_owned()),
    );
    let (collection, _) = collect(&responses);
    let report = process::check(&definition(DEFINITION).unwrap(), &collection, &[]).unwrap();
    assert!(report.rows.is_empty());
    assert!(report
        .selected
        .as_ref()
        .unwrap_err()
        .contains("permission denied"));
    assert!(process::render(&report).contains("cannot tell: the tickets could not be read"));
}

#[test]
fn a_definition_that_cannot_be_checked_is_refused() {
    assert!(definition(DEFINITION).is_ok());
    let both = DEFINITION.replace("    within: 30d", "    within: 30d\n    before: merge");
    assert!(definition(&both)
        .unwrap_err()
        .to_string()
        .contains("not both"));
    assert!(definition(&DEFINITION.replace("7d", "a week")).is_err());
    assert!(definition(&DEFINITION.replace("label:", "labels:")).is_err());
    assert!(definition(&DEFINITION.replace("someone else", "anyone")).is_err());
}

fn checked_with(text: &str, collection: &Collection) -> process::Report {
    process::check(&definition(text).unwrap(), collection, &[]).unwrap()
}

fn labels(row: &process::Row) -> Vec<&'static str> {
    row.outcomes.iter().map(Outcome::label).collect()
}

#[test]
fn merged_changes_are_checked_whenever_they_were_opened() {
    let (collection, _) = collect(&repository(3));
    let report = checked_with(
        r"
process: change governance
items:
  kind: change
  when: merged
steps:
  - name: reviewed
    event: approval
    by: someone else
    before: merge
  - name: validated
    event: check passed
    before: merge
",
        &collection,
    );
    let found = report
        .rows
        .iter()
        .map(|row| (row.item.as_str(), labels(row)))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        [
            // opened before the period: it is among the merged changes only.
            ("github:example/service#8", vec!["broken", "broken"]),
            ("github:example/service#2", vec!["kept", "kept"]),
        ]
    );
    // a skipped check run neither passed nor failed.
    let checks = collection
        .contents
        .derived
        .entities
        .iter()
        .filter(|entity| entity.kind.starts_with("check"))
        .map(|entity| entity.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(checks, ["build", "build"]);
}

#[test]
fn a_branch_is_checked_for_what_it_requires_and_what_happened_to_it() {
    let rules = r"
process: branch rules
branches:
  - name: review required
    approvals: 1
  - name: checks required
    checks: 1
  - name: no direct updates
    without: [push, force push]
";
    let mut responses = repository(3);
    let report = checked_with(rules, &collect(&responses).0);
    // the default branch, and the branch change 8 went into.
    assert_eq!(report.branches.len(), 2);
    assert_eq!(report.branches[0].item, "github:example/service@main");
    assert_eq!(report.branches[1].item, "github:example/service@release");
    assert_eq!(labels(&report.branches[1]), ["broken", "broken", "kept"]);
    // nothing is required, and one push in the period went around a change.
    // the push before the period and the creation of the branch do not count.
    assert_eq!(labels(&report.branches[0]), ["broken", "broken", "broken"]);
    assert_eq!(
        report.branches[0].outcomes[2],
        Outcome::Broken("1 of them, the first a push at 2026-03-10T08:00:00Z".into())
    );

    responses.insert(
        format!("{API}/branches/main/protection"),
        (200, r#"{"required_pull_request_reviews":{"required_approving_review_count":2},"required_status_checks":{"contexts":["build"]}}"#.to_owned()),
    );
    responses.insert(
        format!("{API}/activity?ref=refs%2Fheads%2Fmain&time_period=quarter&per_page=100"),
        (
            403,
            r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
        ),
    );
    let report = checked_with(rules, &collect(&responses).0);
    assert_eq!(labels(&report.branches[0]), ["kept", "kept", "cannot tell"]);
}

#[test]
fn a_branch_rule_does_not_hold_a_policy_read_in_part_against_the_branch() {
    let rules = r"
process: branch rules
branches:
  - name: one approval
    approvals: 1
  - name: two approvals
    approvals: 2
  - name: one check
    checks: 1
  - name: two checks
    checks: 2
";
    let denied = || {
        (
            403,
            r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
        )
    };
    let main = |responses: &BTreeMap<String, (u16, String)>| {
        let report = checked_with(rules, &collect(responses).0);
        assert_eq!(report.branches[0].item, "github:example/service@main");
        report.branches[0].outcomes.clone()
    };
    let unread = |what: &str| {
        Outcome::CannotTell(format!("{what} could not be read (permission denied: HTTP 403: Resource not accessible by integration), so more may be required"))
    };
    let protected = format!("{API}/branches/main/protection");
    let rulesets = format!("{API}/rules/branches/main?per_page=100");
    let mut responses = repository(3);
    responses.insert(
        protected.clone(),
        (200, r#"{"required_pull_request_reviews":{"required_approving_review_count":1},"required_status_checks":{"contexts":["build"]}}"#.to_owned()),
    );
    // with both read, too little is too little.
    assert_eq!(
        main(&responses),
        [
            Outcome::Kept,
            Outcome::Broken("1 approvals required, not 2".into()),
            Outcome::Kept,
            Outcome::Broken("1 checks required, not 2".into()),
        ]
    );
    // what protection requires holds without the rulesets, and what it does
    // not require they may.
    responses.insert(rulesets.clone(), denied());
    let more = unread("branch rules");
    assert_eq!(
        main(&responses),
        [Outcome::Kept, more.clone(), Outcome::Kept, more]
    );
    // nothing found in the rulesets alone is not a finding of nothing.
    responses.insert(rulesets, (200, "[]".to_owned()));
    responses.insert(protected, denied());
    assert_eq!(
        main(&responses),
        std::array::from_fn::<_, 4, _>(|_| unread("branch protection"))
    );
}

#[test]
fn findings_are_work_items_with_a_population_per_scanner() {
    let (collection, _) = collect(&repository(3));
    let state = |aspect: &str| {
        collection
            .statement_about("github:example/service", aspect)
            .unwrap()
    };
    // three opened in the period; the fourth is older.
    assert_eq!(
        divinate::facts::summary(state("code scanning findings")),
        "3 findings"
    );
    // a scanner that is switched off has no findings, and the record says why.
    let dependencies = state("dependency findings");
    assert_eq!(divinate::facts::summary(dependencies), "no findings");
    assert!(dependencies.note.as_deref().unwrap().contains("not set up"));
    // one that could not be read is a gap, and then nothing can be said of all findings.
    assert!(
        divinate::facts::summary(state("secret findings")).starts_with("gap: permission denied")
    );
    let text = r"
process: scanner findings
items:
  kind: finding
  label: high
steps:
  - name: dealt with
    event: [closed, dismissed]
    within: 30d
";
    assert!(checked_with(text, &collection).selected.is_err());

    let mut responses = repository(3);
    responses.insert(
        format!("{API}/secret-scanning/alerts?per_page=100"),
        (200, "[]".to_owned()),
    );
    let report = checked_with(text, &collect(&responses).0);
    let found = report.rows.iter().map(labels).collect::<Vec<_>>();
    // fixed after 9 days, dismissed after 47, and still open after 54.
    assert_eq!(found, [["kept"], ["broken"], ["broken"]]);
}

/// what a step says of the code scanning alerts of one repository, by number.
fn alerts(when: &str, step: &str, listing: &[String]) -> BTreeMap<u64, Outcome> {
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/code-scanning/alerts?state=all&per_page=100"),
        page(listing),
    );
    responses.insert(
        format!("{API}/secret-scanning/alerts?per_page=100"),
        page(&[]),
    );
    let text = format!(
        "process: p\nitems:\n  kind: finding\n  when: {when}\nsteps:\n  - name: s\n    {step}\n"
    );
    checked_with(&text, &collect(&responses).0)
        .rows
        .into_iter()
        .map(|mut row| {
            let number = row.item.rsplit_once('#').unwrap().1.parse().unwrap();
            (number, row.outcomes.remove(0))
        })
        .collect()
}

fn code_alert(number: u64, opened: &str, rest: &str) -> String {
    format!(r#"{{"number":{number},"created_at":"{opened}","rule":{{"severity":"note"}},{rest}}}"#)
}

fn set_aside(at: &str, by: u64) -> String {
    format!(
        r#""state":"dismissed","dismissed_at":"{at}","dismissed_by":{}"#,
        user(by)
    )
}

#[test]
fn a_check_of_findings_says_which_scanner_is_not_set_up() {
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/secret-scanning/alerts?per_page=100"),
        page(&[]),
    );
    let (collection, _) = collect(&responses);
    for (when, list) in [
        ("opened", "dependency findings"),
        ("open", "dependency backlog"),
    ] {
        let text = format!(
            "process: p\nitems:\n  kind: finding\n  when: {when}\nsteps:\n  - name: s\n    event: closed\n"
        );
        let report = checked_with(&text, &collection);
        // the scanner that is on and found nothing has no note.
        let notes = &report.selected.as_ref().unwrap().notes;
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].starts_with(&format!("{list}: the scanner is not set up")));
        assert!(process::render(&report).contains(&notes[0]));
    }
}

#[test]
fn findings_open_in_the_period_are_picked_whenever_they_were_opened() {
    let old = "2025-06-01T09:00:00Z";
    let listing = [
        code_alert(1, old, r#""state":"open""#),
        // fixed late, but in the period.
        code_alert(
            2,
            old,
            r#""state":"fixed","fixed_at":"2026-02-10T09:00:00Z""#,
        ),
        // fixed late, before the period.
        code_alert(
            3,
            old,
            r#""state":"fixed","fixed_at":"2025-12-31T09:00:00Z""#,
        ),
        code_alert(
            4,
            "2026-02-01T09:00:00Z",
            r#""state":"fixed","fixed_at":"2026-02-10T09:00:00Z""#,
        ),
        // opened a week before the collection.
        code_alert(5, "2026-03-20T09:00:00Z", r#""state":"open""#),
        // closed at a time github does not give.
        code_alert(6, old, r#""state":"fixed""#),
    ];
    let step = "event: [closed, dismissed]\n    within: 30d";
    let found = alerts("open", step, &listing);
    let labels = found
        .iter()
        .map(|(number, outcome)| (*number, outcome.label()))
        .collect::<Vec<_>>();
    assert_eq!(
        labels,
        [
            (1, "broken"),
            (2, "broken"),
            (4, "kept"),
            (5, "pending"),
            (6, "cannot tell")
        ]
    );
    // the default is still those opened in the period.
    let opened = alerts("opened", step, &listing);
    assert_eq!(opened.into_keys().collect::<Vec<_>>(), [4, 5]);
}

#[test]
fn findings_dismissed_in_the_period_are_picked_and_held_to_who_dismissed_them() {
    let old = "2025-06-01T09:00:00Z";
    let listing = [
        code_alert(1, old, &set_aside("2026-02-10T09:00:00Z", 3)),
        code_alert(2, old, &set_aside("2026-02-10T09:00:00Z", 4)),
        // dismissed before the period.
        code_alert(3, old, &set_aside("2025-12-31T09:00:00Z", 4)),
        // dismissed, and fixed later.
        code_alert(
            4,
            old,
            &format!(
                r#"{},"fixed_at":"2026-03-10T09:00:00Z""#,
                set_aside("2026-02-10T09:00:00Z", 4).replace("dismissed\",", "fixed\",")
            ),
        ),
        // never dismissed.
        code_alert(
            5,
            old,
            r#""state":"fixed","fixed_at":"2026-02-10T09:00:00Z""#,
        ),
        code_alert(6, old, r#""state":"open""#),
        // dismissed after the period.
        code_alert(8, old, &set_aside("2026-04-10T09:00:00Z", 4)),
        // dismissed by a rule of the repository, and so by nobody.
        code_alert(
            7,
            old,
            r#""state":"auto_dismissed","auto_dismissed_at":"2026-02-10T09:00:00Z""#,
        ),
    ];
    let found = alerts("dismissed", "event: dismissed\n    by: [user3]", &listing);
    let broken = || Outcome::Broken("no dismissed by user3".into());
    assert_eq!(
        found,
        BTreeMap::from([
            (1, Outcome::Kept),
            (2, broken()),
            (4, broken()),
            (7, broken())
        ])
    );
}

#[test]
fn a_secret_that_was_not_revoked_was_dismissed() {
    let secret = |number: u64, resolution: &str| {
        format!(
            r#"{{"number":{number},"created_at":"2026-02-01T09:00:00Z","state":"resolved","resolution":"{resolution}","resolved_at":"2026-02-10T09:00:00Z","resolved_by":{}}}"#,
            user(3)
        )
    };
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/secret-scanning/alerts?per_page=100"),
        page(&[
            secret(1, "revoked"),
            secret(2, "wont_fix"),
            secret(3, "false_positive"),
            secret(4, "used_in_tests"),
        ]),
    );
    let text = "process: p\nitems:\n  kind: finding\n  when: dismissed\nsteps:\n  - name: s\n    event: dismissed\n    by: [user3]\n";
    let report = checked_with(text, &collect(&responses).0);
    let found = report
        .rows
        .iter()
        .filter(|row| row.item.contains("secret-scanning"))
        .map(|row| (row.item.rsplit_once('#').unwrap().1, labels(row)))
        .collect::<Vec<_>>();
    assert_eq!(
        found,
        [
            ("2", vec!["kept"]),
            ("3", vec!["kept"]),
            ("4", vec!["kept"])
        ]
    );
}

#[test]
fn only_findings_are_picked_by_when_they_were_open_or_dismissed() {
    for when in ["open", "dismissed"] {
        let text = |kind: &str| {
            format!("process: p\nitems:\n  kind: {kind}\n  when: {when}\nsteps:\n  - name: s\n    event: closed\n")
        };
        assert!(definition(&text("finding")).is_ok());
        for kind in ["ticket", "change", "release"] {
            assert!(definition(&text(kind)).is_err(), "{kind} {when}");
        }
    }
    // a collection from before they were recorded has no such list, which is
    // not an empty one.
    let mut collection = collect(&repository(3)).0;
    collection
        .contents
        .derived
        .statements
        .retain(|statement| !statement.aspect.ends_with("backlog"));
    let text = "process: p\nitems:\n  kind: finding\n  when: open\nsteps:\n  - name: s\n    event: closed\n";
    assert_eq!(
        checked_with(text, &collection).selected.unwrap_err(),
        "this collection does not say which findings were open in its period"
    );
}

const MERGED: &str = r"
process: merged changes
items:
  kind: change
  when: merged
  into: BRANCH
steps:
  - name: reviewed
    event: approval
    by: someone else
    before: merge
";

fn merged_into(branch: &str, collection: &Collection) -> Vec<(String, Outcome)> {
    checked_with(&MERGED.replace("BRANCH", branch), collection)
        .rows
        .into_iter()
        .map(|mut row| (row.item, row.outcomes.remove(0)))
        .collect()
}

#[test]
fn changes_are_selected_by_the_branch_they_go_into() {
    let (collection, _) = collect(&repository(3));
    assert_eq!(
        merged_into("default branch", &collection),
        [("github:example/service#2".to_owned(), Outcome::Kept)]
    );
    let into_release = merged_into("release", &collection);
    assert_eq!(into_release.len(), 1);
    assert_eq!(into_release[0].0, "github:example/service#8");
    assert_eq!(merged_into("develop", &collection).len(), 0);

    // a change whose own reading failed has no known branch. it stays in, and
    // nothing can be said of it.
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/pulls/2"),
        (404, r#"{"message":"Not Found"}"#.to_owned()),
    );
    let unknown = merged_into("default branch", &collect(&responses).0);
    assert_eq!(unknown.len(), 1);
    assert_eq!(unknown[0].1.label(), "cannot tell");
}

#[test]
fn a_step_can_ask_for_several_actors() {
    let (collection, _) = collect(&repository(3));
    let two = MERGED
        .replace("BRANCH", "default branch")
        .replace("by: someone else", "by: someone else\n    at least: 2");
    let report = checked_with(&two, &collection);
    assert_eq!(
        report.rows[0].outcomes[0],
        Outcome::Broken("merge with 1 approval by someone else (2 needed) before it".into())
    );
    assert!(definition(&two.replace("at least: 2", "at least: 0")).is_err());
    // a word `by` does not know is refused, and the ones it knows are named.
    let refused = definition(&two.replace("someone else", "a person")).unwrap_err();
    assert!(refused.to_string().contains("`another person`"));
}

#[test]
fn a_report_is_json_with_an_outcome_and_a_reason_per_step() {
    let (collection, _) = collect(&repository(3));
    let report = checked_with(&MERGED.replace("BRANCH", "release"), &collection);
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["process"], "merged changes");
    assert_eq!(json["selected"]["into"], "release");
    assert_eq!(json["rows"][0]["item"], "github:example/service#8");
    assert_eq!(json["rows"][0]["outcomes"][0]["outcome"], "broken");
    assert_eq!(
        json["rows"][0]["outcomes"][0]["reason"],
        "merge without approval by someone else before it"
    );
}

/// the outcome of one step on change 2, which user 2 opened, user 3 approved
/// at 11:00 on 2026-03-19, and user 2 merged an hour later. `timeline` adds
/// entries to what happened to it, and `step` adds keys to the step.
fn reviewed(
    responses: &mut BTreeMap<String, (u16, String)>,
    timeline: &[String],
    step: &str,
) -> Outcome {
    let mut entries = vec![
        happened(21, "approved", 3, "2026-03-19T11:00:00Z"),
        happened(22, "merged", 2, "2026-03-19T12:00:00Z"),
    ];
    entries.extend_from_slice(timeline);
    responses.insert(
        format!("{API}/issues/2/timeline?per_page=100"),
        (200, format!("[{}]", entries.join(","))),
    );
    let text = MERGED
        .replace("BRANCH", "default branch")
        .replace("    before: merge", &format!("    before: merge\n{step}"));
    let mut report = checked_with(&text, &collect(responses).0);
    assert_eq!(report.rows[0].item, "github:example/service#2");
    report.rows[0].outcomes.remove(0)
}

#[test]
fn an_approval_that_was_taken_back_does_not_count() {
    let mut responses = repository(3);
    assert_eq!(reviewed(&mut responses, &[], ""), Outcome::Kept);
    // someone dismissed the review before the merge.
    let dismissed = format!(
        r#"{{"id":23,"event":"review_dismissed","actor":{},"created_at":"2026-03-19T11:30:00Z","dismissed_review":{{"review_id":21,"state":"approved"}}}}"#,
        user(2)
    );
    assert_eq!(
        reviewed(&mut responses, std::slice::from_ref(&dismissed), "").label(),
        "broken"
    );
    // a dismissal after the merge changes nothing about the merge.
    let late = dismissed.replace("11:30", "12:30");
    assert_eq!(reviewed(&mut responses, &[late], ""), Outcome::Kept);
    // the reviewer asked for changes after approving.
    let requested = r#"{"id":24,"event":"reviewed","state":"changes_requested","user":{"id":3,"login":"user3","type":"User"},"submitted_at":"2026-03-19T11:45:00Z"}"#;
    assert_eq!(
        reviewed(&mut responses, &[requested.to_owned()], "").label(),
        "broken"
    );
}

/// an approval of change 2 by an account of a kind github names in `kind`, or
/// does not name.
fn approved_by(id: u64, kind: Option<&str>) -> String {
    let kind = kind.map_or_else(String::new, |kind| format!(r#","type":"{kind}""#));
    format!(
        r#"{{"id":{id},"event":"reviewed","state":"approved","user":{{"id":{id},"login":"user{id}"{kind}}},"submitted_at":"2026-03-19T11:00:00Z"}}"#
    )
}

/// `repository`, with only these approvals of change 2.
fn approved(approvals: &[String]) -> Collection {
    let mut responses = repository(3);
    let mut entries = approvals.to_vec();
    entries.push(happened(22, "merged", 2, "2026-03-19T12:00:00Z"));
    responses.insert(
        format!("{API}/issues/2/timeline?per_page=100"),
        (200, format!("[{}]", entries.join(","))),
    );
    collect(&responses).0
}

/// the outcome of one step on change 2 that asks for an approval by `by`.
fn by(by: &str, collection: &Collection) -> Outcome {
    let text = MERGED
        .replace("BRANCH", "default branch")
        .replace("by: someone else", &format!("by: {by}"));
    let mut report = checked_with(&text, collection);
    assert_eq!(report.rows[0].item, "github:example/service#2");
    report.rows[0].outcomes.remove(0)
}

#[test]
fn another_person_is_not_a_bot() {
    let bot = approved(&[approved_by(9, Some("Bot"))]);
    assert_eq!(by("someone else", &bot), Outcome::Kept);
    assert_eq!(
        by("another person", &bot),
        Outcome::Broken("merge without approval by another person before it".into())
    );
    let person = approved(&[approved_by(9, Some("Bot")), approved_by(3, Some("User"))]);
    assert_eq!(by("another person", &person), Outcome::Kept);
    // the author is a person, and not another one.
    let author = approved(&[approved_by(2, Some("User"))]);
    assert_eq!(by("another person", &author).label(), "broken");
}

#[test]
fn an_account_of_an_unknown_kind_is_neither_a_person_nor_a_bot() {
    let unknown = Outcome::CannotTell(
        "the source does not say whether github:user9 is a person or a bot".into(),
    );
    // github left the kind out, or named one that is neither.
    for kind in [None, Some("Mannequin")] {
        let collection = approved(&[approved_by(9, kind)]);
        assert_eq!(by("someone else", &collection), Outcome::Kept);
        assert_eq!(by("another person", &collection), unknown);
    }
    // it only matters when it decides the step.
    let two = "another person\n    at least: 2";
    let with_a_person = approved(&[approved_by(9, None), approved_by(3, Some("User"))]);
    assert_eq!(by("another person", &with_a_person), Outcome::Kept);
    assert_eq!(by(two, &with_a_person), unknown);
    let alone = approved(&[approved_by(9, None)]);
    assert_eq!(
        by(two, &alone),
        Outcome::Broken("merge without approval by another person (2 needed) before it".into())
    );
}

#[test]
fn a_pending_step_is_unknown_when_an_unknown_account_would_keep_it() {
    let text = "process: p\nitems:\n  kind: ticket\nsteps:\n  - name: answered\n    event: comment\n    by: another person\n    within: 7d\n";
    let answered = |by: &str| {
        let mut responses = repository(3);
        responses.insert(
            format!("{API}/issues/3/timeline?per_page=100"),
            (200, format!(r#"[{{"id":31,"event":"commented","user":{{"id":9,"login":"user9"{by}}},"created_at":"2026-03-26T09:00:00Z"}}]"#)),
        );
        let report = checked_with(text, &collect(&responses).0);
        let row = report
            .rows
            .iter()
            .find(|row| row.item == "github:example/service#3")
            .unwrap();
        row.outcomes[0].label()
    };
    assert_eq!(answered(r#","type":"User""#), "kept");
    assert_eq!(answered(r#","type":"Bot""#), "pending");
    assert_eq!(answered(""), "cannot tell");
}

#[test]
fn a_collection_from_before_kinds_were_recorded_as_said_cannot_tell() {
    // derivation 16 recorded an account as a `user` when github said nothing.
    let before = |approvals: &[String]| {
        let mut collection = approved(approvals);
        collection.contents.derivation = "16".into();
        collection
    };
    assert_eq!(
        by("another person", &before(&[approved_by(9, Some("User"))])),
        Outcome::CannotTell(
            "the version of divinate that made this collection did not record whether github:user9 is a person or a bot"
                .into()
        )
    );
    // it only recorded a bot when github said so.
    assert_eq!(
        by("another person", &before(&[approved_by(9, Some("Bot"))])).label(),
        "broken"
    );
}

#[test]
fn an_approval_can_be_required_after_the_last_commit() {
    let committed = |at: &str| {
        format!(r#"{{"event":"committed","sha":"{HEAD}","committer":{{"date":"{at}"}}}}"#)
    };
    let mut responses = repository(3);
    let fresh = reviewed(
        &mut responses,
        &[committed("2026-03-19T10:00:00Z")],
        "    after: commit",
    );
    assert_eq!(fresh, Outcome::Kept);
    let stale = reviewed(
        &mut responses,
        &[committed("2026-03-19T11:30:00Z")],
        "    after: commit",
    );
    assert_eq!(
        stale,
        Outcome::Broken(
            "merge without approval by someone else after the last commit before it".into()
        )
    );
}

#[test]
fn approvals_are_counted_against_what_the_branch_requires() {
    let protection = |approvals: u64| {
        (
            200,
            format!(
                r#"{{"required_pull_request_reviews":{{"required_approving_review_count":{approvals}}},"required_status_checks":{{"contexts":["build"]}}}}"#
            ),
        )
    };
    let step = "    at least: required";
    let mut responses = repository(3);
    responses.insert(format!("{API}/branches/main/protection"), protection(1));
    assert_eq!(reviewed(&mut responses, &[], step), Outcome::Kept);
    responses.insert(format!("{API}/branches/main/protection"), protection(2));
    assert_eq!(
        reviewed(&mut responses, &[], step),
        Outcome::Broken("merge with 1 approval by someone else (2 needed) before it".into())
    );
    // when the rulesets could not be read, more may be required than was
    // read, so a count that meets what was read is not known to be enough.
    responses.insert(format!("{API}/branches/main/protection"), protection(1));
    responses.insert(
        format!("{API}/rules/branches/main?per_page=100"),
        (
            403,
            r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
        ),
    );
    assert_eq!(reviewed(&mut responses, &[], step).label(), "cannot tell");
}

#[test]
fn each_required_check_must_have_passed() {
    let validated = |responses: &BTreeMap<String, (u16, String)>| {
        let text = r"
process: validated changes
items:
  kind: change
  when: merged
steps:
  - name: validated
    event: check passed
    of: required checks
    before: merge
";
        checked_with(text, &collect(responses).0)
            .rows
            .into_iter()
            .map(|mut row| (row.item, row.outcomes.remove(0)))
            .collect::<BTreeMap<_, _>>()
    };
    let requiring = |contexts: &str| {
        (
            200,
            format!(r#"{{"required_status_checks":{{"contexts":[{contexts}]}}}}"#),
        )
    };
    let mut responses = repository(3);
    // the branch requires nothing, so there is nothing to have passed.
    let found = validated(&responses);
    assert_eq!(found["github:example/service#2"].label(), "n/a");
    assert_eq!(found["github:example/service#8"].label(), "n/a");

    responses.insert(
        format!("{API}/branches/main/protection"),
        requiring(r#""build""#),
    );
    assert_eq!(
        validated(&responses)["github:example/service#2"],
        Outcome::Kept
    );
    // a passing check with another name does not stand in for a required one.
    responses.insert(
        format!("{API}/branches/main/protection"),
        requiring(r#""build","deploy""#),
    );
    assert_eq!(
        validated(&responses)["github:example/service#2"],
        Outcome::Broken("no check passed for deploy before the merge".into())
    );
    // a change into another branch is held to that branch's requirements.
    // change 8's check passed only after it was merged.
    responses.insert(
        format!("{API}/branches/release/protection"),
        requiring(r#""build""#),
    );
    assert_eq!(
        validated(&responses)["github:example/service#8"],
        Outcome::Broken("no check passed for build before the merge".into())
    );
}

#[test]
fn the_checks_of_a_change_are_read_by_a_sha_1_or_a_sha_256_commit_id() {
    let text = "process: p\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: validated\n    event: check passed\n    before: merge\n";
    let head = format!("{}2", &HEAD[..39]);
    // what a step says of change 2 when github names this commit as its head,
    // and how many readings of that commit were made.
    let validated = |proposed: &str| {
        let responses = repository(3)
            .into_iter()
            .map(|(url, (status, body))| {
                let body = body.replace(&head, proposed);
                (url.replace(&head, proposed), (status, body))
            })
            .collect();
        let (collection, transcripts) = collect(&responses);
        let report = checked_with(text, &collection);
        let row = report
            .rows
            .iter()
            .find(|row| row.item == "github:example/service#2")
            .unwrap();
        let read = transcripts
            .iter()
            .filter(|transcript| transcript.contents.subject == row.item)
            .filter(|transcript| {
                [CHECK_RUNS, STATUSES].contains(&transcript.contents.resource.as_str())
            })
            .count();
        (labels(row), read)
    };
    let long = format!("{head}{}", &HEAD[..24]);
    assert_eq!(long.len(), 64);
    for id in [&head, &long] {
        assert_eq!(validated(id), (vec!["kept"], 2), "{id}");
    }
    // anything else is not a commit id, and no url is built from it.
    for refused in [
        long[..63].to_owned(),
        format!("{long}0"),
        format!("{}/../x", &long[..59]),
    ] {
        assert_eq!(validated(&refused), (vec!["cannot tell"], 0), "{refused}");
    }
}

#[test]
fn a_step_that_cannot_be_checked_is_refused_when_it_is_read() {
    let step = |extra: &str| {
        definition(&format!(
            "process: p\nitems:\n  kind: change\nsteps:\n  - name: s\n    event: approval\n{extra}"
        ))
    };
    assert!(step("    at least: required\n").is_ok());
    assert!(step("    at least: some\n").is_err());
    assert!(step("    of: required checks\n    before: merge\n").is_ok());
    assert!(step("    of: required checks\n    within: 7d\n").is_err());
    assert!(step("    of: optional checks\n").is_err());
}

#[test]
fn a_branch_rule_is_refused_when_it_names_an_event_branches_do_not_have() {
    let without = |kinds: &str| {
        definition(&format!(
            "process: p\nbranches:\n  - name: r\n    without: {kinds}\n"
        ))
    };
    for kinds in ["push", "[merge, push, force push, bypass]"] {
        assert!(without(kinds).is_ok(), "{kinds}");
    }
    for (kinds, named) in [
        ("pussh", "\"pussh\""),
        ("[push, approval]", "\"approval\""),
        ("[]", "nothing"),
    ] {
        let refused = without(kinds).map(|_| ()).unwrap_err().to_string();
        assert!(
            refused.contains(&format!(
                "branch rule \"r\": `without` takes `merge`, `push`, `force push`, or `bypass`, not {named}"
            )),
            "{refused}"
        );
    }
}

#[test]
fn a_change_is_held_to_the_policy_read_closest_after_its_merge() {
    let protection = |approvals: u64| {
        (
            200,
            format!(
                r#"{{"required_pull_request_reviews":{{"required_approving_review_count":{approvals}}}}}"#
            ),
        )
    };
    let text = MERGED.replace("BRANCH", "default branch").replace(
        "    before: merge",
        "    at least: required\n    before: merge",
    );
    let reviewed = |collection: &Collection, earlier: &[Collection]| {
        let report = process::check(&definition(&text).unwrap(), collection, earlier).unwrap();
        report.rows[0].outcomes[0].clone()
    };
    let read_at = |at: &str, approvals: u64| {
        let mut responses = repository(3);
        responses.insert(
            format!("{API}/branches/main/protection"),
            protection(approvals),
        );
        let (mut collection, _) = collect(&responses);
        collection.contents.completed_at = at.into();
        collection
    };
    // change 2 was merged on 19 march with one approval. today the branch
    // requires two.
    let today = read_at(NOW, 2);
    assert_eq!(reviewed(&today, &[]).label(), "broken");
    // a reading on 20 march found that one was required then. it is closer to
    // the merge, and the one before the merge agrees with it.
    let after = read_at("2026-03-20T00:00:00Z", 1);
    let before = read_at("2026-03-18T00:00:00Z", 1);
    assert_eq!(reviewed(&today, &[before, after.clone()]), Outcome::Kept);
    // when the readings on both sides of the merge differ, the policy at the
    // merge is not known.
    let stricter = read_at("2026-03-18T00:00:00Z", 2);
    assert_eq!(reviewed(&today, &[stricter, after]).label(), "cannot tell");
}

#[test]
fn a_commit_listed_after_a_reviewed_one_was_added_after_that_review() {
    // the second commit was made before the approval and pushed after it:
    // the approval names the first commit, and the timeline lists the second
    // after it.
    let committed = |sha: &str, at: &str| {
        format!(r#"{{"event":"committed","sha":"{sha}","committer":{{"date":"{at}"}}}}"#)
    };
    let approval = r#"{"id":21,"event":"reviewed","state":"approved","commit_id":"aaa","user":{"id":3,"login":"user3","type":"User"},"submitted_at":"2026-03-19T11:00:00Z"}"#;
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/issues/2/timeline?per_page=100"),
        (
            200,
            format!(
                "[{}]",
                [
                    committed("aaa", "2026-03-19T09:00:00Z"),
                    approval.to_owned(),
                    committed("bbb", "2026-03-19T10:00:00Z"),
                    happened(22, "merged", 2, "2026-03-19T12:00:00Z"),
                ]
                .join(",")
            ),
        ),
    );
    let text = MERGED
        .replace("BRANCH", "default branch")
        .replace("    before: merge", "    after: commit\n    before: merge");
    let report = checked_with(&text, &collect(&responses).0);
    assert_eq!(report.rows[0].outcomes[0].label(), "broken");
}

const ALL_MERGED: &str = r"
process: merged changes
items:
  kind: change
  when: merged
";

#[test]
fn changes_are_selected_by_the_files_they_touch() {
    let definition = format!("{ALL_MERGED}  paths: src/auth/**\nsteps:\n  - name: reviewed\n    event: approval\n    by: someone else\n    before: merge\n");
    let mut responses = repository(3);
    let (collection, _) = collect(&responses);
    let report = checked_with(&definition, &collection);
    // change 8 touches the readme alone.
    assert_eq!(report.rows.len(), 1);
    assert_eq!(report.rows[0].item, "github:example/service#2");
    assert_eq!(labels(&report.rows[0]), ["kept"]);
    assert!(process::render(&report).contains("1 touching src/auth/**"));
    // a renamed file counts under the name it had.
    let renamed = definition.replace("src/auth/**", "'*.txt'");
    assert_eq!(checked_with(&renamed, &collection).rows.len(), 1);

    // a change whose files could not be read stays in, and nothing is said of it.
    responses.insert(
        format!("{API}/pulls/2/files?per_page=100"),
        (403, r#"{"message":"Resource not accessible"}"#.to_owned()),
    );
    let (collection, _) = collect(&responses);
    let report = checked_with(&definition, &collection);
    assert_eq!(report.rows.len(), 1);
    assert_eq!(labels(&report.rows[0]), ["cannot tell"]);
}

#[test]
fn a_change_with_more_files_than_github_lists_is_not_left_out() {
    let definition = format!("{ALL_MERGED}  paths: src/auth/**\nsteps:\n  - name: reviewed\n    event: approval\n    by: someone else\n    before: merge\n");
    // change 2 touches many files, and none that was listed is what the rule
    // is about.
    let touching = |files: usize| {
        let listed = (0..files)
            .map(|file| format!(r#"{{"filename":"generated/{file}.rs"}}"#))
            .collect::<Vec<_>>();
        let mut responses = repository(3);
        responses.insert(
            format!("{API}/pulls/2/files?per_page=100"),
            (200, format!("[{}]", listed.join(","))),
        );
        collect(&responses).0
    };
    let paths = |collection: &Collection| {
        let change = collection
            .statement_about("github:example/service#2", "change")
            .unwrap();
        change.reading.value().unwrap()["paths"].clone()
    };
    let all = touching(2999);
    assert_eq!(paths(&all).as_array().unwrap().len(), 2999);
    assert!(checked_with(&definition, &all).rows.is_empty());
    // github stops at 3000 files and doesn't say so.
    let cut = touching(3000);
    assert!(paths(&cut).is_null());
    let report = checked_with(&definition, &cut);
    assert_eq!(report.rows.len(), 1);
    assert_eq!(
        report.rows[0].outcomes,
        [Outcome::CannotTell(
            "not all files github:example/service#2 touches were read".into()
        )]
    );
}

#[test]
fn a_selection_with_several_filters_counts_what_is_left_after_all_of_them() {
    let mut responses = repository(3);
    // both changes go into the default branch, and only change 2 touches the
    // sign-in code and carries a label.
    checked(
        &mut responses,
        8,
        "main",
        ("success", "2026-02-01T12:05:00Z"),
    );
    let listing = responses
        .iter_mut()
        .find(|(url, _)| url.contains("/issues?"))
        .unwrap()
        .1;
    listing.1 = listing.1.replace(
        r#""labels":[],"body":"Fixes #1""#,
        r#""labels":[{"name":"security"}],"body":"Fixes #1""#,
    );
    let (collection, _) = collect(&responses);
    let counted = |filters: &str, collection: &Collection| {
        let report = checked_with(
            &format!("{ALL_MERGED}{filters}steps:\n  - name: reviewed\n    event: approval\n"),
            collection,
        );
        let rendered = process::render(&report);
        let line = rendered.lines().nth(1).unwrap();
        let (_, counts) = line.split_once("Z: ").unwrap();
        (report.rows.len(), counts.to_owned())
    };
    let into = "  into: default branch\n";
    let paths = "  paths: src/auth/**\n";
    let label = "  label: security\n";
    for (filters, left, counts) in [
        (String::new(), 2, "2 read"),
        (into.to_owned(), 2, "2 read, 2 into default branch"),
        (paths.to_owned(), 1, "2 read, 1 touching src/auth/**"),
        (label.to_owned(), 1, "2 read, 1 labelled \"security\""),
        (
            format!("{into}{paths}"),
            1,
            "2 read, 1 into default branch and touching src/auth/**",
        ),
        (
            format!("{label}{into}{paths}"),
            1,
            "2 read, 1 labelled \"security\" and into default branch and touching src/auth/**",
        ),
    ] {
        assert_eq!(counted(&filters, &collection), (left, counts.to_owned()));
    }

    // a change whose files could not be read stays in, and is counted.
    responses.insert(
        format!("{API}/pulls/8/files?per_page=100"),
        (403, r#"{"message":"Resource not accessible"}"#.to_owned()),
    );
    assert_eq!(
        counted(&format!("{into}{paths}"), &collect(&responses).0),
        (
            2,
            "2 read, 2 into default branch and touching src/auth/**".to_owned()
        )
    );
}

#[test]
fn a_step_can_ask_for_checks_by_name() {
    let (collection, _) = collect(&repository(3));
    let step = |names: &str| {
        format!("{ALL_MERGED}steps:\n  - name: scanned\n    event: check passed\n    named: {names}\n    before: merge\n")
    };
    let report = checked_with(&step("build"), &collection);
    let found = report
        .rows
        .iter()
        .map(|row| {
            (
                row.item.rsplit('#').next().unwrap(),
                row.outcomes[0].clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(found["2"], Outcome::Kept);
    // the check on change 8 passed only after the merge.
    assert_eq!(
        found["8"],
        Outcome::Broken("merge without check passed named build before it".into())
    );
    // every name must have its own check. `docs` was skipped.
    let report = checked_with(&step("[build, docs]"), &collection);
    assert!(report
        .rows
        .iter()
        .all(|row| row.outcomes[0].label() == "broken"));
    assert_eq!(
        labels(&checked_with(&step("'b*'"), &collection).rows[0]),
        ["broken"]
    );
}

#[test]
fn checks_by_one_account_are_each_found_by_their_name() {
    let run = |id: u64, name: &str| {
        format!(
            r#"{{"id":{id},"name":"{name}","status":"completed","conclusion":"success","completed_at":"2026-03-19T10:00:00Z"}}"#
        )
    };
    let mut responses = repository(3);
    let sha = format!("{}2", &HEAD[..39]);
    responses.insert(
        format!("{API}/commits/{sha}/check-runs?filter=all&per_page=100"),
        (
            200,
            format!(
                r#"{{"total_count":2,"check_runs":[{},{}]}}"#,
                run(1, "build"),
                run(2, "docs")
            ),
        ),
    );
    responses.insert(
        format!("{API}/branches/main/protection"),
        (
            200,
            r#"{"required_status_checks":{"contexts":["build","docs"]}}"#.to_owned(),
        ),
    );
    let mut collection = collect(&responses).0;
    // a pack can name the account behind a check. the built-in sources don't.
    let derived = &mut collection.contents.derived;
    let who = derived
        .entities
        .iter()
        .find(|entity| entity.name == "github:user3")
        .unwrap()
        .uid
        .clone();
    let by = derived
        .entities
        .iter()
        .filter(|entity| entity.kind == "check passed")
        .map(|check| divinate::model::Relation {
            from: check.uid.clone(),
            kind: "by".into(),
            to: who.clone(),
            basis: "recorded by the source".into(),
            transcripts: Vec::new(),
        })
        .collect::<Vec<_>>();
    assert!(by.len() >= 2);
    derived.relations.extend(by);
    for asked in ["named: [build, docs]", "of: required checks"] {
        let text = format!(
            "{ALL_MERGED}  into: main\nsteps:\n  - name: s\n    event: check passed\n    {asked}\n    before: merge\n"
        );
        let report = checked_with(&text, &collection);
        assert_eq!(report.rows[0].outcomes, [Outcome::Kept], "{asked}");
    }
    // one account is still one, however many events it is behind.
    let text = format!(
        "{ALL_MERGED}  into: main\nsteps:\n  - name: s\n    event: check passed\n    at least: 2\n    before: merge\n"
    );
    assert_eq!(
        labels(&checked_with(&text, &collection).rows[0]),
        ["broken"]
    );
}

#[test]
fn a_step_can_ask_for_named_accounts() {
    let (collection, _) = collect(&repository(3));
    let step = |accounts: &str| {
        format!("{ALL_MERGED}  paths: src/**\nsteps:\n  - name: signed off\n    event: approval\n    by: [{accounts}]\n    before: merge\n")
    };
    assert_eq!(
        labels(&checked_with(&step("user9, User3"), &collection).rows[0]),
        ["kept"]
    );
    let report = checked_with(&step("user9"), &collection);
    assert_eq!(
        report.rows[0].outcomes[0],
        Outcome::Broken("merge without approval by user9 before it".into())
    );
    // the author's own approval does not count, even when the author is named.
    let (collection, _) = collect(&repository(2));
    assert_eq!(
        labels(&checked_with(&step("user2"), &collection).rows[0]),
        ["broken"]
    );
}

#[test]
fn a_step_can_ask_for_a_label() {
    let (collection, _) = collect(&repository(3));
    let definition = "process: classified\nitems:\n  kind: ticket\nsteps:\n  - name: classified\n    label: ['sec*', bug]\n";
    let report = checked_with(definition, &collection);
    let found = report
        .rows
        .iter()
        .map(|row| {
            (
                row.item.rsplit('#').next().unwrap(),
                row.outcomes[0].clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(found["1"], Outcome::Kept);
    // the labels that select items are patterns as well.
    let selected = checked_with(
        "process: p\nitems:\n  kind: ticket\n  label: ['sec*', question]\nsteps:\n  - name: closed\n    event: closed\n",
        &collection,
    );
    assert_eq!(selected.rows.len(), 5);
    assert!(process::render(&selected).contains("5 labelled \"sec*\" or \"question\""));
    // ticket 6 is labelled `question` and still open.
    assert_eq!(
        found["6"],
        Outcome::Pending("no label sec* or bug yet".into())
    );
}

#[test]
fn releases_are_read_with_what_is_attached_to_them() {
    let (collection, _) = collect(&repository(3));
    let releases = collection
        .statement_about("github:example/service", "releases")
        .unwrap();
    // the draft and the release published before the period are left out.
    assert_eq!(
        releases.reading.value().unwrap()["members"],
        serde_json::json!(["github.com/release/92"])
    );
    let step = |pattern: &str| {
        format!("process: releases\nitems:\n  kind: release\nsteps:\n  - name: has a bill of materials\n    asset: '{pattern}'\n  - name: published by a maintainer\n    event: published\n    by: [user2]\n")
    };
    let report = checked_with(&step("*.cdx.json"), &collection);
    assert_eq!(report.rows[0].item, "github:example/service release v1.2.0");
    assert_eq!(labels(&report.rows[0]), ["kept", "kept"]);
    assert!(process::render(&report).contains("releases published 2026-01-01T00:00:00Z"));
    let report = checked_with(&step("*.sig"), &collection);
    assert_eq!(
        report.rows[0].outcomes[0],
        Outcome::Broken("no attached file *.sig".into())
    );
}

/// a release with the files of cyberwitchery/unsafe-budget v0.6.1, whose
/// attestations github answered as the files in `tests/attestations` hold.
fn attested() -> BTreeMap<String, (u16, String)> {
    let mut responses = repository(3);
    let tarball = "sha256:ffaa8ec6abb740226f0c6cb714bb2773ec66fcc32b4278318bbf7ebc7ae29903";
    let sbom = "sha256:a1ef15e6867f86d998d708f6b3e90767dfbabb8a388cd19e50f1a2e517c2d10b";
    let denied = format!("sha256:{}", "0".repeat(64));
    let asset =
        |name: &str, digest: &str| format!(r#"{{"name":"{name}","size":1,"digest":{digest}}}"#);
    let assets = [
        asset(
            "unsafe-budget-v0.6.1-x86_64-unknown-linux-gnu.tar.gz",
            &format!("\"{tarball}\""),
        ),
        asset("sbom-v0.6.1-unsafe-budget.cdx.json", &format!("\"{sbom}\"")),
        asset(
            "unsafe-budget-v0.6.1-aarch64-apple-darwin.tar.gz",
            &format!("\"{denied}\""),
        ),
        asset("unsafe-budget-v0.6.0.zip", "null"),
    ];
    responses.insert(
        format!("{API}/releases?per_page=100"),
        (
            200,
            format!(
                r#"[{{"id":92,"tag_name":"v0.6.1","name":"v0.6.1","draft":false,"prerelease":false,"published_at":"2026-03-20T10:00:00Z","author":{},"assets":[{}]}}]"#,
                user(2),
                assets.join(",")
            ),
        ),
    );
    tagged(&mut responses, "v0.6.1");
    let fixture = |name: &str| {
        fs::read_to_string(format!(
            "{}/tests/attestations/unsafe-budget-v0.6.1-{name}.json",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    };
    responses.insert(
        "https://api.github.com/repos/cyberwitchery/unsafe-budget/actions/runs/47525035223/attempts/1".into(),
        (200, workflow_run(47_525_035_223, 1, "completed", "success")),
    );
    for (digest, answer) in [
        (tarball.to_owned(), (200, fixture("tarball"))),
        (sbom.to_owned(), (404, fixture("sbom"))),
        (
            denied,
            (
                403,
                r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
            ),
        ),
    ] {
        responses.insert(format!("{API}/attestations/{digest}?per_page=100"), answer);
    }
    responses
}

/// a workflow run as github answers it, trimmed to what divinate reads.
fn workflow_run(id: u64, attempt: u64, status: &str, conclusion: &str) -> String {
    let conclusion = if conclusion.is_empty() {
        "null".to_owned()
    } else {
        format!("\"{conclusion}\"")
    };
    format!(
        r#"{{"id":{id},"name":"release","run_attempt":{attempt},"path":".github/workflows/release.yml","event":"push","head_sha":"{RELEASED}","status":"{status}","conclusion":{conclusion}}}"#
    )
}

#[test]
fn each_attached_file_is_read_with_what_its_attestations_say() {
    let (collection, transcripts) = collect(&attested());
    let statement = collection
        .statement_about("github:example/service release v0.6.1", "attestations")
        .unwrap();
    let files = &statement.reading.value().unwrap()["files"];
    assert_eq!(
        statement.reading.value().unwrap()["signatures_checked"],
        false
    );
    assert_eq!(
        files[0]["attestations"],
        serde_json::json!([{
            "predicate_type": "https://slsa.dev/provenance/v1",
            "subjects": ["unsafe-budget-v0.6.1-x86_64-unknown-linux-gnu.tar.gz"],
            "builder": "https://github.com/cyberwitchery/unsafe-budget/.github/workflows/release.yml@refs/tags/v0.6.1",
            "workflow": {
                "repository": "https://github.com/cyberwitchery/unsafe-budget",
                "ref": "refs/tags/v0.6.1",
                "path": ".github/workflows/release.yml",
            },
            "source": {
                "uri": "git+https://github.com/cyberwitchery/unsafe-budget@refs/tags/v0.6.1",
                "commit": "76075fa4d8d975ddbab7234feb00a9a751e07f29",
            },
        }])
    );
    assert_eq!(files[1]["attestations"], serde_json::json!([]));
    assert_eq!(
        files[2]["gap"],
        "permission denied: HTTP 403: Resource not accessible by integration"
    );
    assert_eq!(
        files[3]["gap"],
        "github gave no sha-256 checksum to look its attestations up by"
    );
    assert_eq!(
        statement.note.as_deref(),
        Some("the attestations of unsafe-budget-v0.6.1-aarch64-apple-darwin.tar.gz, unsafe-budget-v0.6.0.zip could not be read")
    );
    assert_eq!(statement.transcripts.len(), 4);
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);

    let outcome = |asset: &str| {
        let step = format!("process: releases\nitems:\n  kind: release\nsteps:\n  - name: built in ci\n    attestation: provenance\n    asset: '{asset}'\n");
        checked_with(&step, &collection).rows[0].outcomes[0].clone()
    };
    assert_eq!(outcome("*x86_64*"), Outcome::Kept);
    assert_eq!(outcome("*.tar.gz"), Outcome::Kept);
    assert_eq!(
        outcome("*.cdx.json"),
        Outcome::Broken("no attached file *.cdx.json has a provenance attestation".into())
    );
    assert_eq!(
        outcome("*darwin*"),
        Outcome::CannotTell("no attached file *darwin* that was read has a provenance attestation, and the attestations of unsafe-budget-v0.6.1-aarch64-apple-darwin.tar.gz (permission denied: HTTP 403: Resource not accessible by integration) could not be read".into())
    );
    assert_eq!(
        outcome("*.sig"),
        Outcome::Broken("no attached file *.sig".into())
    );
}

#[test]
fn a_404_after_a_page_is_a_gap_not_none() {
    let mut responses = attested();
    let first = format!("{API}/attestations/sha256:ffaa8ec6abb740226f0c6cb714bb2773ec66fcc32b4278318bbf7ebc7ae29903?per_page=100");
    let second = format!("{first}&after=Y3Vyc29y");
    let (status, body) = responses.remove(&first).unwrap();
    let (collection, _) = common::collect("github:example/service", FROM, NOW, |url| {
        if url == first {
            let next = format!("<{second}>; rel=\"next\"");
            (
                status,
                BTreeMap::from([("link".to_owned(), next)]),
                body.clone(),
            )
        } else if url == second {
            (
                404,
                BTreeMap::new(),
                r#"{"message":"Not Found"}"#.to_owned(),
            )
        } else {
            common::answer(responses.get(url), url)
        }
    });
    let statement = collection
        .statement_about("github:example/service release v0.6.1", "attestations")
        .unwrap();
    assert_eq!(
        statement.reading.value().unwrap()["files"][0]["gap"],
        "not found, or not visible to this credential: HTTP 404: Not Found"
    );
}

/// releases whose tags reach a commit in every way github allows, or fail to.
fn released() -> BTreeMap<String, (u16, String)> {
    let mut responses = repository(3);
    let release = |id: u64, tag: &str, draft: bool| {
        format!(
            r#"{{"id":{id},"tag_name":"{tag}","name":"{tag}","draft":{draft},"prerelease":false,"published_at":"2026-03-20T10:00:00Z","author":{},"assets":[]}}"#,
            user(2)
        )
    };
    let listing = [
        release(1, "v1", false),
        release(2, "v2", false),
        release(3, "v3", false),
        release(4, "v4", false),
        release(5, "v5", false),
        release(6, "v6", false),
        release(7, "v7", true),
        release(8, "v8", false),
        release(9, "v9", false),
        release(10, "v10", false),
    ];
    responses.insert(
        format!("{API}/releases?per_page=100"),
        (200, format!("[{}]", listing.join(","))),
    );
    let object = |kind: &str, sha: &str| {
        (
            200,
            format!(r#"{{"sha":"x","object":{{"sha":"{sha}","type":"{kind}"}}}}"#),
        )
    };
    let tag = |n: u32| n.to_string().repeat(40);
    let (other, third, elsewhere) = ("a".repeat(40), "b".repeat(40), "c".repeat(40));
    let denied = (
        403,
        r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
    );
    for (url, answer) in [
        ("git/ref/tags/v1".to_owned(), object("commit", RELEASED)),
        ("git/ref/tags/v2".to_owned(), object("tag", &tag(1))),
        (format!("git/tags/{}", tag(1)), object("tag", &tag(2))),
        (format!("git/tags/{}", tag(2)), object("commit", &other)),
        (
            "git/ref/tags/v3".to_owned(),
            (404, r#"{"message":"Not Found"}"#.to_owned()),
        ),
        ("git/ref/tags/v4".to_owned(), denied.clone()),
        ("git/ref/tags/v5".to_owned(), object("tree", &other)),
        ("git/ref/tags/v6".to_owned(), object("tag", &tag(3))),
        (format!("git/tags/{}", tag(3)), object("tag", &tag(4))),
        (format!("git/tags/{}", tag(4)), object("tag", &tag(5))),
        (format!("git/tags/{}", tag(5)), object("tag", &tag(6))),
        (format!("git/tags/{}", tag(6)), object("tag", &tag(7))),
        ("git/ref/tags/v8".to_owned(), object("commit", &third)),
        ("git/ref/tags/v9".to_owned(), object("commit", RELEASED)),
        ("git/ref/tags/v10".to_owned(), object("commit", &elsewhere)),
        (
            format!("compare/main...{elsewhere}?per_page=100"),
            (200, r#"{"status":"diverged"}"#.to_owned()),
        ),
        (
            format!("compare/release...{elsewhere}?per_page=100"),
            (200, r#"{"status":"ahead"}"#.to_owned()),
        ),
        (
            format!("compare/main...{other}?per_page=100"),
            (502, r#"{"message":"Server Error"}"#.to_owned()),
        ),
        (
            format!("compare/release...{other}?per_page=100"),
            (200, r#"{"status":"identical"}"#.to_owned()),
        ),
        (format!("compare/main...{third}?per_page=100"), denied),
        (
            format!("compare/release...{third}?per_page=100"),
            (200, r#"{"status":"ahead"}"#.to_owned()),
        ),
    ] {
        responses.insert(format!("{API}/{url}"), answer);
    }
    responses.insert(
        format!("{API}/branches/release/protection"),
        protection(true, true, false),
    );
    protect(&mut responses, &["release"]);
    responses
}

/// the outcome of asking for a release commit on a protected branch, by tag.
fn made_from(collection: &Collection) -> BTreeMap<String, Outcome> {
    let step = "process: releases\nitems:\n  kind: release\nsteps:\n  - name: from a protected branch\n    commit: on a protected branch\n";
    checked_with(step, collection)
        .rows
        .into_iter()
        .map(|row| {
            let tag = row.item.rsplit(' ').next().unwrap().to_owned();
            (tag, row.outcomes[0].clone())
        })
        .collect()
}

#[test]
fn the_commit_of_each_release_is_read_with_the_branches_that_hold_it() {
    let (collection, transcripts) = collect(&released());
    let commit = |tag: &str| {
        collection
            .statement_about(&format!("github:example/service release {tag}"), "commit")
            .unwrap()
    };
    let other = "a".repeat(40);
    let branches = |tag: &str| {
        commit(tag).reading.value().unwrap()["branches"]
            .as_array()
            .unwrap()
            .iter()
            .map(|branch| {
                let mut branch = branch.clone();
                branch.as_object_mut().unwrap().remove("branch");
                branch
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(commit("v1").reading.value().unwrap()["commit"], RELEASED);
    assert_eq!(
        branches("v1"),
        [
            serde_json::json!({ "name": "main", "contains": true }),
            serde_json::json!({ "name": "release", "contains": false }),
        ]
    );
    assert_eq!(commit("v2").reading.value().unwrap()["commit"], other);
    assert_eq!(
        branches("v2"),
        [
            serde_json::json!({ "name": "main", "gap": "failed: HTTP 502: Server Error" }),
            serde_json::json!({ "name": "release", "contains": true }),
        ]
    );
    assert_eq!(
        commit("v2").note.as_deref(),
        Some("whether main holds the commit could not be read")
    );
    assert_eq!(commit("v2").transcripts.len(), 6);
    for (tag, gap) in [
        (
            "v3",
            "not found, or not visible to this credential: HTTP 404: Not Found",
        ),
        (
            "v4",
            "permission denied: HTTP 403: Resource not accessible by integration",
        ),
        ("v5", "the tag points to a tree, not a commit"),
        ("v6", "the tag points through more than 4 annotated tags"),
    ] {
        assert_eq!(commit(tag).reading.gap_reason(), Some(gap), "{tag}");
    }
    assert!(collection
        .statement_about("github:example/service release v7", "commit")
        .is_none());
    let compared = transcripts
        .iter()
        .filter(|transcript| transcript.contents.resource == "github/comparison/v1")
        .count();
    assert_eq!(compared, 8);
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);

    let found = made_from(&collection);
    let held = format!("no branch read that holds commit {RELEASED} is protected");
    assert_eq!(found["v1"], Outcome::Broken(held.clone()));
    assert_eq!(found["v9"], Outcome::Broken(held));
    assert_eq!(found["v2"], Outcome::Kept);
    assert_eq!(
        found["v3"],
        Outcome::CannotTell("its commit could not be read (not found, or not visible to this credential: HTTP 404: Not Found)".into())
    );
    assert_eq!(
        found["v8"],
        Outcome::CannotTell(format!("no protected branch read is known to hold commit {}, and main (whether it holds the commit could not be read: permission denied: HTTP 403: Resource not accessible by integration) could not be told", "b".repeat(40)))
    );
    assert_eq!(
        found["v10"],
        Outcome::CannotTell(format!(
            "no branch read holds commit {}, and it may be on a branch the collection did not read",
            "c".repeat(40)
        ))
    );
    assert!(!found.contains_key("v7"));
}

#[test]
fn a_branch_with_rules_is_protected_and_one_whose_protection_is_unread_cannot_tell() {
    let mut responses = released();
    let denied = (
        403,
        r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
    );
    let untold = |what: &str| {
        Outcome::CannotTell(format!("no protected branch read is known to hold commit {RELEASED}, and main (its branch {what} could not be read (permission denied: HTTP 403: Resource not accessible by integration)) could not be told"))
    };
    let rules = format!("{API}/rules/branches/main?per_page=100");
    let mut unread = released();
    unread.insert(rules.clone(), denied.clone());
    assert_eq!(made_from(&collect(&unread).0)["v1"], untold("rules"));
    responses.insert(format!("{API}/branches/main/protection"), denied);
    let (collection, _) = collect(&responses);
    assert_eq!(made_from(&collection)["v1"], untold("protection"));

    responses.insert(rules, (200, RULESETS.to_owned()));
    responses.insert(
        format!("{API}/rulesets/25620041"),
        ruleset(25_620_041, None),
    );
    responses.insert(
        format!("{API}/rulesets/26609762"),
        ruleset(26_609_762, None),
    );
    history_denied(&mut responses);
    let (collection, _) = collect(&responses);
    assert_eq!(made_from(&collection)["v1"], Outcome::Kept);
}

/// how a branch compares with the commit of releases v1 and v9, which main
/// holds and release does not.
fn compared(branch: &str, answer: (u16, &str)) -> (String, (u16, String)) {
    let branch = branch.replace('/', "%2F");
    (
        format!("{API}/compare/{branch}...{RELEASED}?per_page=100"),
        (answer.0, answer.1.to_owned()),
    )
}

/// what the record says of the commit of release v1.
fn commit_of_v1(collection: &Collection) -> &divinate::model::Statement {
    collection
        .statement_about("github:example/service release v1", "commit")
        .unwrap()
}

const HOLDS: (u16, &str) = (200, r#"{"status":"behind"}"#);
const LACKS: (u16, &str) = (200, r#"{"status":"diverged"}"#);
const FAILED: (u16, &str) = (500, r#"{"message":"Server Error"}"#);
const FORBIDDEN: (u16, &str) = (
    403,
    r#"{"message":"Resource not accessible by integration"}"#,
);

/// the releases of `released`, with these protected branches no pull request of
/// the period goes into, and how each compares with the commit of v1. none of
/// them holds another commit.
fn also_protected(others: &[(&str, (u16, &str))]) -> BTreeMap<String, (u16, String)> {
    let mut responses = released();
    let names = others.iter().map(|(name, _)| *name);
    protect(
        &mut responses,
        &names.chain(["release"]).collect::<Vec<_>>(),
    );
    for (name, answer) in others {
        for sha in ["b", "c"] {
            let (url, lacks) = compared(name, LACKS);
            responses.insert(url.replace(RELEASED, &sha.repeat(40)), lacks);
        }
        let (url, answer) = compared(name, *answer);
        responses.insert(url, answer);
    }
    responses
}

#[test]
fn a_protected_branch_no_pull_request_goes_into_counts() {
    let orphan = (
        404,
        r#"{"message":"No common ancestor between gh-pages and x."}"#,
    );
    for (others, listed, answer) in [
        (
            &[("release/8", LACKS), ("release/9", HOLDS)][..],
            &["release/9"][..],
            "kept",
        ),
        // one that holds the commit is enough.
        (
            &[("a", FAILED), ("release/9", HOLDS)],
            &["release/9"],
            "kept",
        ),
        (&[("release/9", LACKS)], &[], "broken"),
        (&[("gh-pages", orphan)], &[], "broken"),
        (&[], &[], "broken"),
    ] {
        let (collection, transcripts) = collect(&also_protected(others));
        let commit = commit_of_v1(&collection);
        let value = commit.reading.value().unwrap();
        assert_eq!(value["protected_branches"], serde_json::json!(listed));
        assert_eq!(commit.note, None);
        assert_eq!(made_from(&collection)["v1"].label(), answer, "{others:?}");
        // they are no branches the collection has settings of.
        assert!(!transcripts.iter().any(|transcript| {
            transcript.contents.resource == "github/branch-rules/v1"
                && transcript.parameter("branch").unwrap().contains('/')
        }));
        let state = tempfile::tempdir().unwrap();
        record::store(state.path(), &collection, &transcripts).unwrap();
        assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
    }
    // the list can go on.
    let mut responses = also_protected(&[("release/9", HOLDS)]);
    protect(&mut responses, &["release"]);
    let next = format!("{}&page=2", protected_branches());
    responses.insert(
        next.clone(),
        page(&[r#"{"name":"release/9","protected":true}"#.to_owned()]),
    );
    let (collection, _) = common::collect("github:example/service", FROM, NOW, |url| {
        let (status, mut headers, body) = common::answer(responses.get(url), url);
        if url == protected_branches() {
            headers.insert("link".into(), format!("<{next}>; rel=\"next\""));
        }
        (status, headers, body)
    });
    assert_eq!(made_from(&collection)["v1"], Outcome::Kept);
}

#[test]
fn a_release_is_not_broken_while_a_protected_branch_may_be_missing() {
    let whole = also_protected(&[("release/9", LACKS)]);
    let odd = (200, r#"{"message":"OK"}"#);
    let listing = protected_branches();
    let (comparison, _) = compared("release/9", LACKS);
    let unlisted = "the list of protected branches is not known";
    let uncompared = "whether the protected release/9 holds the commit is not known";
    for (url, answer, missing) in [
        (&listing, FAILED, unlisted),
        (&listing, FORBIDDEN, unlisted),
        (&listing, odd, unlisted),
        (&comparison, FAILED, uncompared),
        (&comparison, FORBIDDEN, uncompared),
    ] {
        let mut responses = whole.clone();
        responses.insert(url.clone(), (answer.0, answer.1.to_owned()));
        let (collection, _) = collect(&responses);
        let commit = commit_of_v1(&collection);
        assert!(commit.note.as_ref().unwrap().contains(missing));
        let found = made_from(&collection);
        assert!(matches!(&found["v1"], Outcome::CannotTell(why) if why.contains(missing)));
        // release is protected and holds the commit of v2.
        assert_eq!(found["v2"], Outcome::Kept);
    }
}

#[test]
fn a_release_is_not_broken_while_the_branches_of_pull_requests_are_unread() {
    let listing = format!("{API}/issues?state=all&sort=created&direction=asc&per_page=100&since=2026-01-01T00%3A00%3A00Z");
    let later = format!("{listing}&page=2");
    // change 8 is the only one that goes into release.
    let pull = format!("{API}/pulls/8");
    let unlisted = "the branches the pull requests go into could not be read";
    let unnamed = "the branch pull request #8 goes into could not be read";
    for (url, answer, missing) in [
        (&listing, FAILED, unlisted),
        (&listing, FORBIDDEN, unlisted),
        (&later, FORBIDDEN, unlisted),
        (&pull, FAILED, unnamed),
        (&pull, (200, r#"{"number":8}"#), unnamed),
    ] {
        let read = |mut responses: BTreeMap<String, (u16, String)>| {
            responses.insert(url.clone(), (answer.0, answer.1.to_owned()));
            let answered = |asked: &str| {
                let (status, mut headers, body) = common::answer(responses.get(asked), asked);
                if url == &later && asked == listing {
                    headers.insert("link".into(), format!("<{later}>; rel=\"next\""));
                }
                (status, headers, body)
            };
            common::collect("github:example/service", FROM, NOW, answered).0
        };
        let collection = read(also_protected(&[("release/9", LACKS)]));
        let commit = commit_of_v1(&collection);
        let gap = commit.reading.value().unwrap()["gap"].as_str().unwrap();
        assert!(gap.contains(missing), "{gap}");
        assert_eq!(commit.note.as_deref(), Some(gap));
        let found = made_from(&collection);
        assert!(matches!(&found["v1"], Outcome::CannotTell(why) if why.contains(missing)));
        // release holds the commit of v2, and github lists it as protected.
        assert_eq!(found["v2"], Outcome::Kept);
        let held = read(also_protected(&[("release/9", HOLDS)]));
        assert_eq!(made_from(&held)["v1"], Outcome::Kept);
    }
}

#[test]
fn a_deployment_from_a_protected_branch_no_pull_request_goes_into_is_kept() {
    let deployed = "d".repeat(40);
    let step = "process: p\nitems:\n  kind: deployment\nsteps:\n  - name: s\n    commit: on a protected branch\n";
    for (answer, label) in [(HOLDS, "kept"), (LACKS, "broken"), (FAILED, "cannot tell")] {
        let mut responses = also_protected(&[("release/9", LACKS)]);
        let made = deployment(11, "production", "2026-03-10T10:00:00Z");
        responses.insert(
            format!("{API}/deployments?per_page=100"),
            page(&[made.replace(RELEASED, &deployed)]),
        );
        let succeeded = status(1, "success", "2026-03-10T10:05:00Z", "");
        let (url, listed) = statuses(11, &[succeeded]);
        responses.insert(url, listed);
        for (branch, answer) in [("main", HOLDS), ("release", LACKS), ("release/9", answer)] {
            let (url, answer) = compared(branch, answer);
            responses.insert(url.replace(RELEASED, &deployed), answer);
        }
        let (collection, _) = collect(&responses);
        let rows = checked_with(step, &collection).rows;
        assert_eq!(rows[0].outcomes[0].label(), label);
    }
}

#[test]
fn protected_branches_are_only_listed_while_the_answer_is_open() {
    let mut responses = also_protected(&[("release/8", HOLDS), ("release/9", HOLDS)]);
    let compared = |responses: &BTreeMap<String, (u16, String)>| {
        let (collection, transcripts) = collect(responses);
        assert_eq!(made_from(&collection)["v1"], Outcome::Kept);
        let count = |resource: &str, commit: Option<&str>| {
            let of = |reading: &&divinate::transcript::Transcript| {
                reading.contents.resource == resource && reading.parameter("commit") == commit
            };
            transcripts.iter().filter(of).count()
        };
        (
            count("github/protected-branches/v1", None),
            count("github/comparison/v1", Some(RELEASED)),
            count("github/comparison/v1", Some(&"a".repeat(40))),
        )
    };
    // main and release, and then the first that holds the commit. release
    // settles v2 on its own.
    assert_eq!(compared(&responses), (1, 3, 2));
    // the list names main as protected where its settings can't be read.
    responses.insert(
        format!("{API}/branches/main/protection"),
        (FORBIDDEN.0, FORBIDDEN.1.to_owned()),
    );
    protect(&mut responses, &["main", "release"]);
    assert_eq!(compared(&responses), (1, 2, 2));
    // with main protected, only the releases main does not hold are open.
    let only = page(&[format!(
        r#"{{"id":1,"tag_name":"v1","draft":false,"prerelease":false,"published_at":"2026-03-20T10:00:00Z","author":{},"assets":[]}}"#,
        user(2)
    )]);
    responses.insert(format!("{API}/releases?per_page=100"), only);
    responses.insert(
        format!("{API}/branches/main/protection"),
        protection(true, true, false),
    );
    responses.remove(&protected_branches());
    assert_eq!(compared(&responses), (0, 2, 0));
}

#[test]
fn a_release_commit_is_asked_for_in_words() {
    let refused = |text: &str, why: &str| {
        let error = definition(text).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    };
    let releases = "process: p\nitems:\n  kind: release\nsteps:\n  - name: s\n";
    refused(
        &format!("{releases}    commit: on main\n"),
        "`commit` is one of `on a protected branch`, not \"on main\"",
    );
    refused(
        &format!("{releases}    commit: on a protected branch\n    asset: '*'\n"),
        "exactly one of",
    );
    refused(
        &format!("{releases}    commit: on a protected branch\n    within: 7d\n"),
        "stand alone",
    );
    let process = definition(&format!("{releases}    commit: on a protected branch\n")).unwrap();
    assert_eq!(
        process.steps[0].commit,
        Some(process::Commit::OnProtectedBranch)
    );
}

#[test]
fn an_attestation_is_asked_for_in_words() {
    let refused = |text: &str, why: &str| {
        let error = definition(text).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    };
    let releases = "process: p\nitems:\n  kind: release\nsteps:\n  - name: s\n";
    refused(
        &format!("{releases}    attestation: signed\n"),
        "`attestation` is one of `provenance`, not \"signed\"",
    );
    refused(
        &format!("{releases}    attestation: provenance\n    event: published\n"),
        "exactly one of",
    );
    refused(
        &format!("{releases}    attestation: provenance\n    within: 7d\n"),
        "stand alone",
    );
    let process = definition(&format!("{releases}    attestation: provenance\n")).unwrap();
    assert_eq!(
        process.steps[0].attestation,
        Some(process::Attestation::Provenance)
    );
}

#[test]
fn only_a_provenance_attestation_keeps_the_step() {
    let mut responses = repository(3);
    let digest = |n: u32| format!("sha256:{}", n.to_string().repeat(64));
    let bundle = |payload: &str| {
        format!(
            r#"{{"bundle":{{"dsseEnvelope":{{"payloadType":"application/vnd.in-toto+json","payload":"{payload}"}}}}}}"#
        )
    };
    // a cyclonedx statement about sbom.cdx.json, and a slsa v0.2 one about old.tar.gz.
    let sbom = bundle("eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjEiLCJzdWJqZWN0IjpbeyJuYW1lIjoic2JvbS5jZHguanNvbiJ9XSwicHJlZGljYXRlVHlwZSI6Imh0dHBzOi8vY3ljbG9uZWR4Lm9yZy9ib20iLCJwcmVkaWNhdGUiOnt9fQ==");
    let old = bundle("eyJfdHlwZSI6Imh0dHBzOi8vaW4tdG90by5pby9TdGF0ZW1lbnQvdjAuMSIsInN1YmplY3QiOlt7Im5hbWUiOiJvbGQudGFyLmd6In1dLCJwcmVkaWNhdGVUeXBlIjoiaHR0cHM6Ly9zbHNhLmRldi9wcm92ZW5hbmNlL3YwLjIiLCJwcmVkaWNhdGUiOnsiYnVpbGRlciI6eyJpZCI6Imh0dHBzOi8vZ2l0aHViLmNvbS94In19fQ==");
    let unreadable = r#"{"bundle":{"messageSignature":{}}}"#;
    let files = [
        (
            "sbom.cdx.json",
            1,
            format!(r#"{{"attestations":[{sbom}]}}"#),
        ),
        ("old.tar.gz", 2, format!(r#"{{"attestations":[{old}]}}"#)),
        (
            "mixed.zip",
            3,
            format!(r#"{{"attestations":[{unreadable},{old}]}}"#),
        ),
    ];
    let asset =
        |name: &str, n: u32| format!(r#"{{"name":"{name}","size":1,"digest":"{}"}}"#, digest(n));
    let release = |id: u64, draft: bool, at: &str, assets: &str| {
        format!(
            r#"{{"id":{id},"tag_name":"v{id}","name":"v{id}","draft":{draft},"prerelease":false,"published_at":"{at}","author":{},"assets":[{assets}]}}"#,
            user(2)
        )
    };
    let attached = files
        .iter()
        .map(|(name, n, _)| asset(name, *n))
        .collect::<Vec<_>>();
    // the files of a draft and of a release before the period are not looked up.
    let listing = [
        release(92, false, "2026-03-20T10:00:00Z", &attached.join(",")),
        release(93, true, "2026-03-21T10:00:00Z", &asset("next.tar.gz", 4)),
        release(91, false, "2025-11-01T10:00:00Z", &asset("older.tar.gz", 5)),
    ];
    responses.insert(
        format!("{API}/releases?per_page=100"),
        (200, format!("[{}]", listing.join(","))),
    );
    tagged(&mut responses, "v92");
    for (_, n, body) in files {
        responses.insert(
            format!("{API}/attestations/{}?per_page=100", digest(n)),
            (200, body),
        );
    }
    let (mut collection, _) = collect(&responses);
    let release = "github:example/service release v92";
    let statement = collection.statement_about(release, "attestations").unwrap();
    let files = &statement.reading.value().unwrap()["files"];
    assert_eq!(
        files[1]["attestations"],
        serde_json::json!([{ "predicate_type": "https://slsa.dev/provenance/v0.2", "subjects": ["old.tar.gz"] }])
    );
    assert_eq!(
        files[2]["gap"],
        "an attestation holds no in-toto statement divinate can read"
    );
    let outcome = |kind: &str, asset: &str, collection: &Collection| {
        let step = format!("process: p\nitems:\n  kind: {kind}\nsteps:\n  - name: s\n    attestation: provenance\n    asset: '{asset}'\n");
        checked_with(&step, collection).rows[0].outcomes[0].clone()
    };
    assert_eq!(
        outcome("release", "*.cdx.json", &collection),
        Outcome::Broken("no attached file *.cdx.json has a provenance attestation".into())
    );
    assert_eq!(outcome("release", "old*", &collection), Outcome::Kept);
    assert_eq!(
        outcome("ticket", "*", &collection),
        Outcome::NotApplicable("a ticket has no attached files".into())
    );
    collection
        .contents
        .derived
        .statements
        .retain(|statement| statement.aspect != "attestations");
    assert_eq!(
        outcome("release", "*", &collection),
        Outcome::CannotTell(format!(
            "the attestations of {release} were not read in this collection"
        ))
    );
}

fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for chunk in bytes.chunks(3) {
        let bits = chunk
            .iter()
            .fold(0_u32, |bits, byte| bits << 8 | u32::from(*byte))
            << (8 * (3 - chunk.len()));
        for index in 0..=chunk.len() {
            text.push(char::from(
                ALPHABET[(bits >> (18 - 6 * index)) as usize & 63],
            ));
        }
    }
    text
}

/// github's answer for a file with one attestation per in-toto predicate:
/// a provenance naming a run by an invocation id, or naming none.
fn provenances(predicates: &[serde_json::Value]) -> String {
    let bundles = predicates
        .iter()
        .map(|predicate| {
            let statement = serde_json::json!({
                "_type": "https://in-toto.io/Statement/v1",
                "subject": [{ "name": "a" }],
                "predicateType": predicate["type"],
                "predicate": predicate["predicate"],
            });
            serde_json::json!({ "bundle": { "dsseEnvelope": {
                "payloadType": "application/vnd.in-toto+json",
                "payload": base64(statement.to_string().as_bytes()),
            } } })
        })
        .collect::<Vec<_>>();
    serde_json::json!({ "attestations": bundles }).to_string()
}

fn invoked(invocation: &str) -> serde_json::Value {
    serde_json::json!({
        "type": "https://slsa.dev/provenance/v1",
        "predicate": { "runDetails": { "metadata": { "invocationId": invocation } } },
    })
}

/// how the runs the files of `built` name ended, or that they couldn't be read.
fn ran(responses: &mut BTreeMap<String, (u16, String)>) {
    for (path, answer) in [
        (
            "example/service/actions/runs/101/attempts/1",
            (200, workflow_run(101, 1, "completed", "success")),
        ),
        (
            "example/service/actions/runs/102/attempts/2",
            (200, workflow_run(102, 2, "completed", "failure")),
        ),
        (
            "other/builder/actions/runs/103/attempts/1",
            (200, workflow_run(103, 1, "completed", "cancelled")),
        ),
        (
            "example/service/actions/runs/104",
            (200, workflow_run(104, 1, "in_progress", "")),
        ),
        (
            "example/service/actions/runs/105/attempts/1",
            (404, r#"{"message":"Not Found"}"#.to_owned()),
        ),
        (
            "other/private/actions/runs/106/attempts/1",
            (
                403,
                r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
            ),
        ),
    ] {
        responses.insert(format!("https://api.github.com/repos/{path}"), answer);
    }
}

/// a release whose files were built by runs that ended in every way, or whose
/// runs could not be read.
fn built() -> BTreeMap<String, (u16, String)> {
    let mut responses = repository(3);
    let denied = (
        403,
        r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
    );
    let run = |repository: &str, rest: &str| {
        format!("https://github.com/{repository}/actions/runs/{rest}")
    };
    let runs = |invocations: &[&str]| {
        let predicates = invocations.iter().map(|invocation| invoked(invocation));
        (200, provenances(&predicates.collect::<Vec<_>>()))
    };
    let other = |predicate: serde_json::Value| (200, provenances(&[predicate]));
    let files = [
        (
            "success-a.tar.gz",
            runs(&[&run("example/service", "101/attempts/1")]),
        ),
        (
            "success-b.tar.gz",
            runs(&[&run("example/service", "101/attempts/1")]),
        ),
        (
            "failure.tar.gz",
            runs(&[&run("example/service", "102/attempts/2")]),
        ),
        (
            "cancelled.tar.gz",
            runs(&[&run("other/builder", "103/attempts/1")]),
        ),
        ("running.tar.gz", runs(&[&run("example/service", "104")])),
        (
            "missing.tar.gz",
            runs(&[&run("example/service", "105/attempts/1")]),
        ),
        (
            "denied.tar.gz",
            runs(&[&run("other/private", "106/attempts/1")]),
        ),
        (
            "malformed.tar.gz",
            runs(&[&run("example/service", "+101/attempts/1")]),
        ),
        (
            "elsewhere.tar.gz",
            runs(&["https://ghe.example.com/example/service/actions/runs/101"]),
        ),
        (
            "unnamed.tar.gz",
            other(serde_json::json!({ "type": "https://slsa.dev/provenance/v1", "predicate": {} })),
        ),
        (
            "two.tar.gz",
            runs(&[
                &run("example/service", "101/attempts/1"),
                &run("example/service", "102/attempts/2"),
            ]),
        ),
        (
            "checksums.txt",
            (404, r#"{"message":"Not Found"}"#.to_owned()),
        ),
        ("unread.tar.gz", denied),
        (
            "sbom.cdx.json",
            other(serde_json::json!({ "type": "https://cyclonedx.org/bom", "predicate": {} })),
        ),
    ];
    let digest = |n: usize| format!("sha256:{n:064x}");
    let assets = (0..files.len())
        .map(|n| {
            format!(
                r#"{{"name":"{}","size":1,"digest":"{}"}}"#,
                files[n].0,
                digest(n)
            )
        })
        .collect::<Vec<_>>();
    responses.insert(
        format!("{API}/releases?per_page=100"),
        (
            200,
            format!(
                r#"[{{"id":94,"tag_name":"v2.0.0","name":"v2.0.0","draft":false,"prerelease":false,"published_at":"2026-03-20T10:00:00Z","author":{},"assets":[{}]}}]"#,
                user(2),
                assets.join(",")
            ),
        ),
    );
    tagged(&mut responses, "v2.0.0");
    for (n, (_, answer)) in files.into_iter().enumerate() {
        responses.insert(
            format!("{API}/attestations/{}?per_page=100", digest(n)),
            answer,
        );
    }
    ran(&mut responses);
    responses
}

#[test]
fn the_run_that_built_each_attached_file_is_read_with_how_it_ended() {
    let (collection, transcripts) = collect(&built());
    let release = "github:example/service release v2.0.0";
    let statement = collection.statement_about(release, "build").unwrap();
    let value = statement.reading.value().unwrap();
    assert_eq!(value["signatures_checked"], false);
    let file = |name: &str| {
        value["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|file| file["name"] == name)
            .unwrap()
            .clone()
    };
    let succeeded = serde_json::json!({
        "repository": "example/service", "id": 101, "attempt": 1,
        "workflow": ".github/workflows/release.yml", "event": "push",
        "head_sha": RELEASED, "status": "completed", "conclusion": "success",
    });
    assert_eq!(
        file("success-a.tar.gz")["runs"],
        serde_json::json!([succeeded])
    );
    assert_eq!(file("two.tar.gz")["runs"][0], succeeded);
    assert_eq!(file("two.tar.gz")["runs"][1]["conclusion"], "failure");
    assert_eq!(
        file("running.tar.gz")["runs"],
        serde_json::json!([{
            "repository": "example/service", "id": 104, "attempt": null,
            "workflow": ".github/workflows/release.yml", "event": "push",
            "head_sha": RELEASED, "status": "in_progress", "conclusion": null,
        }])
    );
    assert_eq!(
        file("missing.tar.gz")["runs"],
        serde_json::json!([{
            "repository": "example/service", "id": 105, "attempt": 1,
            "gap": "not found, or not visible to this credential: HTTP 404: Not Found",
        }])
    );
    assert_eq!(
        file("denied.tar.gz")["runs"][0]["gap"],
        "permission denied: HTTP 403: Resource not accessible by integration"
    );
    assert_eq!(
        file("malformed.tar.gz")["runs"],
        serde_json::json!([{
            "invocation": "https://github.com/example/service/actions/runs/+101/attempts/1",
            "gap": "its provenance names a run that is not a github actions run divinate reads",
        }])
    );
    assert_eq!(
        file("unnamed.tar.gz")["runs"],
        serde_json::json!([{ "gap": "its provenance names no run" }])
    );
    assert_eq!(
        file("checksums.txt")["gap"],
        "it has no provenance attestation"
    );
    assert_eq!(
        file("sbom.cdx.json")["gap"],
        "it has no provenance attestation"
    );
    assert_eq!(
        file("unread.tar.gz")["gap"],
        "its attestations could not be read: permission denied: HTTP 403: Resource not accessible by integration"
    );
    let read = |run: &str| {
        transcripts
            .iter()
            .filter(|transcript| {
                transcript.contents.resource == "github/workflow-run/v1"
                    && transcript.parameter("run") == Some(run)
            })
            .count()
    };
    assert_eq!(read("101"), 1);
    assert_eq!(
        ["102", "103", "104", "105", "106"].map(read),
        [1, 1, 1, 1, 1]
    );
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}

#[test]
fn a_build_step_is_kept_only_when_every_counted_file_came_from_a_run_that_succeeded() {
    let (mut collection, _) = collect(&built());
    let release = "github:example/service release v2.0.0";
    let outcome = |asset: &str, collection: &Collection| {
        let step = format!("process: releases\nitems:\n  kind: release\nsteps:\n  - name: built by a run that succeeded\n    build: succeeded\n    asset: {asset}\n");
        checked_with(&step, collection).rows[0].outcomes[0].clone()
    };
    let unknown = |why: &str| {
        Outcome::CannotTell(format!(
            "whether {why} came from a run that succeeded is not known"
        ))
    };
    assert_eq!(outcome("'success-*'", &collection), Outcome::Kept);
    assert_eq!(
        outcome("failure.tar.gz", &collection),
        Outcome::Broken("failure.tar.gz was built by run 102 attempt 2 of example/service, and the run as a whole concluded failure".into())
    );
    assert_eq!(
        outcome("cancelled.tar.gz", &collection),
        Outcome::Broken("cancelled.tar.gz was built by run 103 attempt 1 of other/builder, and the run as a whole concluded cancelled".into())
    );
    assert_eq!(
        outcome("two.tar.gz", &collection),
        Outcome::Broken("two.tar.gz was built by run 102 attempt 2 of example/service, and the run as a whole concluded failure".into())
    );
    assert_eq!(
        outcome("[running.tar.gz, failure.tar.gz]", &collection),
        Outcome::Broken("failure.tar.gz was built by run 102 attempt 2 of example/service, and the run as a whole concluded failure".into())
    );
    assert_eq!(
        outcome("running.tar.gz", &collection),
        unknown("running.tar.gz (run 104 of example/service has not finished: in_progress)")
    );
    assert_eq!(
        outcome("missing.tar.gz", &collection),
        unknown(
            "missing.tar.gz (not found, or not visible to this credential: HTTP 404: Not Found)"
        )
    );
    assert_eq!(
        outcome("denied.tar.gz", &collection),
        unknown(
            "denied.tar.gz (permission denied: HTTP 403: Resource not accessible by integration)"
        )
    );
    assert_eq!(
        outcome("elsewhere.tar.gz", &collection),
        unknown("elsewhere.tar.gz (its provenance names a run that is not a github actions run divinate reads)")
    );
    assert_eq!(
        outcome("unnamed.tar.gz", &collection),
        unknown("unnamed.tar.gz (its provenance names no run)")
    );
    assert_eq!(
        outcome("[success-a.tar.gz, checksums.txt]", &collection),
        unknown("checksums.txt (it has no provenance attestation)")
    );
    assert_eq!(
        outcome("unread.tar.gz", &collection),
        unknown("unread.tar.gz (its attestations could not be read: permission denied: HTTP 403: Resource not accessible by integration)")
    );
    assert_eq!(
        outcome("'*.sig'", &collection),
        Outcome::Broken("no attached file *.sig".into())
    );
    collection
        .contents
        .derived
        .statements
        .retain(|statement| statement.aspect != "build");
    assert_eq!(
        outcome("'*'", &collection),
        Outcome::CannotTell(format!(
            "the runs that built the files of {release} were not read in this collection"
        ))
    );
}

#[test]
fn a_build_is_asked_for_in_words() {
    let refused = |text: &str, why: &str| {
        let error = definition(text).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    };
    let releases = "process: p\nitems:\n  kind: release\nsteps:\n  - name: s\n";
    refused(
        &format!("{releases}    build: passed\n"),
        "`build` is one of `succeeded`, not \"passed\"",
    );
    for other in [
        "attestation: provenance",
        "commit: on a protected branch",
        "event: published",
    ] {
        refused(
            &format!("{releases}    build: succeeded\n    {other}\n"),
            "exactly one of",
        );
    }
    refused(
        &format!("{releases}    build: succeeded\n    within: 7d\n"),
        "stand alone",
    );
    let process = definition(&format!(
        "{releases}    build: succeeded\n    asset: '*.tar.gz'\n"
    ))
    .unwrap();
    assert_eq!(process.steps[0].build, Some(process::Build::Succeeded));
}

#[test]
fn a_process_can_ask_for_numbers() {
    let (collection, _) = collect(&repository(3));
    let definition = format!("{DEFINITION}measures:\n  - name: answered in time\n    share: answered\n  - name: time to close\n    from: opened\n    to: closed\n");
    let report = checked_with(&definition, &collection);
    // of the four tickets one was answered in time and one was not. the
    // other two are pending or unknown.
    assert_eq!(report.measures[0].value, Some(50.0));
    assert_eq!(
        report.measures[0].basis,
        "1 of 2 kept; 2 pending, unknown, or not applicable left out"
    );
    // ticket 1 was closed nineteen days and seven hours after it was opened.
    assert_eq!(report.measures[1].value, Some(463.0));
    let rendered = process::render(&report);
    assert!(rendered.contains("answered in time  50% (1 of 2 kept"));
    assert!(rendered
        .contains("time to close     19.3 days (median from opened to closed over 1 of 4 items)"));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["measures"][1]["unit"], "hours");
}

#[test]
fn the_new_keys_are_refused_where_they_cannot_be_checked() {
    let refused = |text: &str, why: &str| {
        let error = definition(text).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    };
    refused(
        &format!("{ALL_MERGED}steps:\n  - name: s\n    label: a\n    event: approval\n"),
        "exactly one of",
    );
    refused(
        &format!("{ALL_MERGED}steps:\n  - name: s\n    label: a\n    within: 7d\n"),
        "stand alone",
    );
    refused(
        &format!(
            "{ALL_MERGED}steps:\n  - name: s\n    event: check passed\n    named: a\n    at least: 2\n"
        ),
        "`named` cannot be used",
    );
    refused(
        &format!("{ALL_MERGED}measures:\n  - name: m\n    share: nothing\n"),
        "no step named",
    );
    refused(
        &format!("{ALL_MERGED}measures:\n  - name: m\n    from: opened\n"),
        "use `share`",
    );
}

const SETTINGS: &str = r"
process: branch settings
branches:
  - name: fresh approvals
    setting: stale approvals dismissed
  - name: admins bound
    setting: admins included
  - name: history kept
    setting: force pushes blocked
  - name: no exceptions
    setting: nobody may bypass
";

#[test]
fn a_branch_rule_names_one_setting_in_words() {
    let process = definition(SETTINGS).unwrap();
    let settings = process
        .branches
        .iter()
        .map(|rule| rule.setting.map(process::Setting::words))
        .collect::<Vec<_>>();
    assert_eq!(
        settings,
        [
            Some("stale approvals dismissed"),
            Some("admins included"),
            Some("force pushes blocked"),
            Some("nobody may bypass"),
        ]
    );
    let refused = |text: &str, why: &str| {
        let error = definition(text).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    };
    refused(
        "process: p\nbranches:\n  - name: r\n    setting: signed commits\n",
        "`setting` is one of `stale approvals dismissed`, `admins included`, `force pushes blocked`, `nobody may bypass`, not \"signed commits\"",
    );
    refused(
        "process: p\nbranches:\n  - name: r\n    setting: admins included\n    approvals: 1\n",
        "exactly one of `approvals`, `checks`, `without`, and `setting`",
    );
}

/// classic protection as github returned it for cyberwitchery/divinate,
/// with three of its settings in place.
fn protection(dismiss: bool, admins: bool, force: bool) -> (u16, String) {
    (
        200,
        format!(
            r#"{{"url":"https://api.github.com/repos/cyberwitchery/divinate/branches/main/protection","required_pull_request_reviews":{{"url":"https://api.github.com/repos/cyberwitchery/divinate/branches/main/protection/required_pull_request_reviews","dismiss_stale_reviews":{dismiss},"require_code_owner_reviews":false,"require_last_push_approval":false,"required_approving_review_count":1}},"required_signatures":{{"url":"https://api.github.com/repos/cyberwitchery/divinate/branches/main/protection/required_signatures","enabled":false}},"enforce_admins":{{"url":"https://api.github.com/repos/cyberwitchery/divinate/branches/main/protection/enforce_admins","enabled":{admins}}},"required_linear_history":{{"enabled":false}},"allow_force_pushes":{{"enabled":{force}}},"allow_deletions":{{"enabled":false}},"block_creations":{{"enabled":false}},"required_conversation_resolution":{{"enabled":false}},"lock_branch":{{"enabled":false}},"allow_fork_syncing":{{"enabled":false}}}}"#
        ),
    )
}

/// the rules of the rulesets github returned for cyberwitchery/divinate.
const RULESETS: &str = r#"[{"type":"required_status_checks","parameters":{"strict_required_status_checks_policy":false,"do_not_enforce_on_create":false,"required_status_checks":[{"context":"success","integration_id":15368}]},"ruleset_source_type":"Repository","ruleset_source":"cyberwitchery/divinate","ruleset_id":26609762},{"type":"deletion","ruleset_source_type":"Repository","ruleset_source":"cyberwitchery/divinate","ruleset_id":25620041},{"type":"non_fast_forward","ruleset_source_type":"Repository","ruleset_source":"cyberwitchery/divinate","ruleset_id":25620041}]"#;

#[test]
fn a_branch_is_checked_for_its_settings_on_github() {
    let mut responses = repository(3);
    let main = |responses: &BTreeMap<String, (u16, String)>| {
        let report = checked_with(SETTINGS, &collect(responses).0);
        assert_eq!(report.branches[0].item, "github:example/service@main");
        report.branches[0].outcomes.clone()
    };
    // a branch without protection or rulesets has none of them.
    assert_eq!(
        main(&responses),
        [
            Outcome::Broken("no review is required".into()),
            Outcome::Broken("the branch is not protected".into()),
            Outcome::Broken("neither branch protection nor a ruleset blocks force pushes".into()),
            Outcome::Broken("the branch is not protected".into()),
        ]
    );
    let protected = format!("{API}/branches/main/protection");
    let rulesets = format!("{API}/rules/branches/main?per_page=100");
    responses.insert(protected.clone(), protection(true, false, false));
    responses.insert(rulesets.clone(), (200, RULESETS.to_owned()));
    for id in [25_620_041, 26_609_762] {
        responses.insert(format!("{API}/rulesets/{id}"), ruleset(id, None));
    }
    history_denied(&mut responses);
    assert_eq!(
        main(&responses),
        [
            Outcome::Kept,
            Outcome::Broken("branch protection does not apply to admins".into()),
            Outcome::Kept,
            Outcome::Broken("branch protection may be bypassed by admins".into()),
        ]
    );
    // admins are bound by classic protection, but the rulesets' bypass lists
    // are hidden. a ruleset blocks force pushes that protection allows.
    responses.insert(protected.clone(), protection(false, true, true));
    let hidden = "who may bypass ruleset 25620041 was not read (github shows it only to a credential that may edit the ruleset)";
    assert_eq!(
        main(&responses),
        [
            Outcome::Broken("approvals stay after a push".into()),
            Outcome::CannotTell(hidden.into()),
            Outcome::Kept,
            Outcome::CannotTell(hidden.into()),
        ]
    );
    responses.insert(rulesets.clone(), (200, "[]".to_owned()));
    assert_eq!(
        main(&responses)
            .iter()
            .map(Outcome::label)
            .collect::<Vec<_>>(),
        ["broken", "kept", "broken", "kept"]
    );
    // with the rulesets unread, only what protection itself shows is known.
    responses.insert(
        rulesets,
        (
            403,
            r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
        ),
    );
    let unread =
        "its branch rules could not be read (permission denied: HTTP 403: Resource not accessible by integration)";
    assert_eq!(
        main(&responses),
        [
            Outcome::CannotTell(
                "branch rules could not be read (permission denied: HTTP 403: Resource not accessible by integration), so more may be required".into()
            ),
            Outcome::CannotTell(unread.into()),
            Outcome::CannotTell(unread.into()),
            Outcome::CannotTell(
                "who may bypass rulesets was not read (permission denied: HTTP 403: Resource not accessible by integration)".into()
            ),
        ]
    );
    responses.insert(protected, protection(true, false, false));
    assert_eq!(
        main(&responses)
            .iter()
            .map(Outcome::label)
            .collect::<Vec<_>>(),
        ["kept", "broken", "kept", "broken"]
    );
}

/// a ruleset as github shows it, with its bypass list only when `actors` is set.
fn ruleset(id: u64, actors: Option<&str>) -> (u16, String) {
    let listed = actors.map_or_else(String::new, |actors| {
        format!(r#""bypass_actors":{actors},"#)
    });
    (
        200,
        format!(
            r#"{{"id":{id},"name":"protect_main","target":"branch","source_type":"Repository","source":"example/service","enforcement":"active",{listed}"current_user_can_bypass":"never"}}"#
        ),
    )
}

/// the answer github gives the app for the history of either ruleset.
fn history_denied(responses: &mut BTreeMap<String, (u16, String)>) {
    for id in [25_620_041, 26_609_762] {
        responses.insert(
            format!("{API}/rulesets/{id}/history?per_page=100"),
            (
                403,
                r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
            ),
        );
    }
}

const BYPASS: &str = r"
process: bypass
branches:
  - name: admins bound
    setting: admins included
  - name: no exceptions
    setting: nobody may bypass
";

#[test]
fn who_may_bypass_a_ruleset_is_read_once_and_decides_both_settings() {
    let mut responses = repository(3);
    let protected = format!("{API}/branches/main/protection");
    responses.insert(protected.clone(), protection(true, true, false));
    for branch in ["main", "release"] {
        responses.insert(
            format!("{API}/rules/branches/{branch}?per_page=100"),
            (200, RULESETS.to_owned()),
        );
    }
    let first = format!("{API}/rulesets/25620041");
    let second = format!("{API}/rulesets/26609762");
    responses.insert(first.clone(), ruleset(25_620_041, Some("[]")));
    responses.insert(second.clone(), ruleset(26_609_762, Some("[]")));
    history_denied(&mut responses);
    let main = |responses: &BTreeMap<String, (u16, String)>| {
        let (collection, transcripts) = collect(responses);
        let read = transcripts
            .iter()
            .filter(|transcript| transcript.contents.resource == "github/ruleset/v1")
            .count();
        assert_eq!(read, 2);
        let histories = transcripts
            .iter()
            .filter(|transcript| transcript.contents.resource == "github/ruleset-history/v1")
            .count();
        assert_eq!(histories, 2);
        checked_with(BYPASS, &collection).branches[0]
            .outcomes
            .clone()
    };
    assert_eq!(main(&responses), [Outcome::Kept, Outcome::Kept]);
    let team = r#"[{"actor_id":234,"actor_type":"Team","bypass_mode":"always"}]"#;
    responses.insert(second, ruleset(26_609_762, Some(team)));
    let by_team = Outcome::Broken("ruleset 26609762 may be bypassed by team 234".into());
    assert_eq!(main(&responses), [Outcome::Kept, by_team.clone()]);
    let admins =
        r#"[{"actor_id":null,"actor_type":"OrganizationAdmin","bypass_mode":"pull_request"}]"#;
    responses.insert(first.clone(), ruleset(25_620_041, Some(admins)));
    let by_admins = Outcome::Broken("ruleset 25620041 lets organisation admins bypass it".into());
    assert_eq!(main(&responses)[0], by_admins);
    responses.insert(
        protected.clone(),
        (
            403,
            r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
        ),
    );
    assert_eq!(main(&responses)[0], by_admins);
    responses.insert(protected, protection(true, true, false));
    let role = r#"[{"actor_id":5,"actor_type":"RepositoryRole","bypass_mode":"always"}]"#;
    responses.insert(first.clone(), ruleset(25_620_041, Some(role)));
    assert_eq!(
        main(&responses),
        [
            Outcome::CannotTell(
                "ruleset 25620041 lets repository role 5 bypass it, and github does not say which role that is".into()
            ),
            Outcome::Broken("ruleset 25620041 may be bypassed by repository role 5".into()),
        ]
    );
    responses.insert(first, ruleset(25_620_041, None));
    assert_eq!(
        main(&responses),
        [
            Outcome::CannotTell(
                "who may bypass ruleset 25620041 was not read (github shows it only to a credential that may edit the ruleset)".into()
            ),
            by_team,
        ]
    );
}

#[test]
fn rulesets_alone_decide_both_settings_and_an_unknown_actor_is_not_harmless() {
    let mut responses = repository(3);
    let protected = format!("{API}/branches/main/protection");
    let first = format!("{API}/rulesets/25620041");
    responses.insert(
        format!("{API}/rules/branches/main?per_page=100"),
        (200, RULESETS.to_owned()),
    );
    responses.insert(first.clone(), ruleset(25_620_041, Some("[]")));
    responses.insert(
        format!("{API}/rulesets/26609762"),
        ruleset(26_609_762, Some("[]")),
    );
    history_denied(&mut responses);
    let main = |responses: &BTreeMap<String, (u16, String)>| {
        checked_with(BYPASS, &collect(responses).0).branches[0]
            .outcomes
            .clone()
    };
    // without classic protection, the rulesets alone bind everyone.
    assert_eq!(main(&responses), [Outcome::Kept, Outcome::Kept]);
    let mut silent: serde_json::Value =
        serde_json::from_str(&protection(true, true, false).1).unwrap();
    silent.as_object_mut().unwrap().remove("enforce_admins");
    responses.insert(protected.clone(), (200, silent.to_string()));
    let unsaid =
        Outcome::CannotTell("branch protection did not say whether it applies to admins".into());
    assert_eq!(main(&responses), [unsaid.clone(), unsaid]);
    let admins = r#"[{"actor_id":null,"actor_type":"OrganizationAdmin","bypass_mode":"always"}]"#;
    responses.insert(first.clone(), ruleset(25_620_041, Some(admins)));
    assert_eq!(
        main(&responses)[0],
        Outcome::Broken("ruleset 25620041 lets organisation admins bypass it".into())
    );
    responses.insert(protected, protection(true, true, false));
    let unknown = r#"[{"actor_id":1,"actor_type":"NewActorType","bypass_mode":"always"}]"#;
    responses.insert(first, ruleset(25_620_041, Some(unknown)));
    assert_eq!(
        main(&responses)[0],
        Outcome::CannotTell(
            "ruleset 25620041 lets NewActorType 1 bypass it, and divinate does not know that kind of actor".into()
        )
    );
}

/// a source pack whose record has one branch and nothing about it.
struct Branch;

impl divinate::pack::Packs for Branch {
    fn call(&self, pack: &str, _: &serde_json::Value) -> Result<serde_json::Value> {
        Ok(serde_json::json!({
            "entities": [{
                "uid": format!("{pack}/branch/1"),
                "class": "scope",
                "kind": "branch",
                "native_kind": "branch",
                "name": format!("{pack}:thing@main"),
            }],
            "statements": [],
        }))
    }
}

#[test]
fn a_setting_a_pack_does_not_record_names_the_pack() {
    let derived = divinate::pack::source::derive(&Branch, "sample", &[]).unwrap();
    let collection =
        record::seal_derived("sample:thing", NOW.into(), NOW.into(), &[], derived, None).unwrap();
    let report = checked_with(SETTINGS, &collection);
    assert_eq!(report.branches[0].item, "sample:thing@main");
    assert_eq!(
        report.branches[0].outcomes,
        [
            Outcome::CannotTell("its review policy was not read in this collection".into()),
            Outcome::CannotTell(
                "the pack sample records nothing about whether its rules apply to admins".into()
            ),
            Outcome::CannotTell(
                "the pack sample records nothing about whether force pushes are allowed".into()
            ),
            Outcome::CannotTell(
                "the pack sample records nothing about who may bypass its rules".into()
            ),
        ]
    );
}

/// a pack that runs in the test: it answers from what it is shown.
struct Sample;

impl divinate::pack::Packs for Sample {
    fn call(&self, pack: &str, request: &serde_json::Value) -> Result<serde_json::Value> {
        use serde_json::json;
        assert_eq!(pack, "sample");
        assert_eq!(request["protocol"], 1);
        if request["request"] == "describe" {
            return Ok(json!({
                "protocol": 1,
                "name": "sample",
                "version": "1.2.3",
                "checks": [
                    {"name": "names a ticket", "answers": "each_item"},
                    {"name": "enough work", "answers": "all_items"},
                    {"name": "comments", "answers": "number"},
                ],
            }));
        }
        let items = request["items"].as_array().unwrap();
        Ok(match request["check"].as_str().unwrap() {
            "names a ticket" => json!({
                "results": items.iter().map(|item| {
                    let description = item["state"]["description"].as_str().unwrap_or_default();
                    if description.contains(request["with"]["word"].as_str().unwrap()) {
                        json!({"item": item["id"], "outcome": "kept"})
                    } else {
                        json!({"item": item["id"], "outcome": "broken", "reason": "its description names no ticket"})
                    }
                }).collect::<Vec<_>>(),
            }),
            "enough work" => json!({
                "outcome": "broken",
                "reason": format!("{} items in {}", items.len(), request["collection"]["scope"].as_str().unwrap()),
            }),
            _ => json!({
                "value": items.iter().map(|item| {
                    // an item whose events could not be read has none to show.
                    item["events"].as_array().into_iter().flatten().filter(|event| event["kind"] == "comment").count()
                }).sum::<usize>(),
                "unit": "comments",
                "basis": "all of them",
            }),
        })
    }
}

fn judged(text: &str, collection: &Collection) -> Result<process::Report> {
    process::check_with(&definition(text)?, collection, &[], &Sample)
}

#[test]
fn a_pack_judges_each_item_all_items_together_and_numbers() {
    let (collection, _) = collect(&repository(3));
    let text = format!("{ALL_MERGED}steps:\n  - name: traced\n    ref: policy 4.2\n    uses: sample/names a ticket\n    with:\n      word: Fixes\noverall:\n  - name: busy enough\n    uses: sample/enough work\n");
    let report = judged(&text, &collection).unwrap();
    let found = report
        .rows
        .iter()
        .map(|row| {
            (
                row.item.rsplit('#').next().unwrap(),
                row.outcomes[0].clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(found["2"], Outcome::Kept);
    assert_eq!(
        found["8"],
        Outcome::Broken("its description names no ticket".into())
    );
    assert_eq!(
        report.overall[0].outcome,
        Outcome::Broken("2 items in github:example/service".into())
    );
    assert_eq!(report.packs, ["sample 1.2.3"]);
    let rendered = process::render(&report);
    assert!(rendered.contains("busy enough  broken"));
    assert!(rendered.contains("references\n  traced  policy 4.2"));
    assert!(rendered.contains("packs: sample 1.2.3"));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(json["overall"][0]["outcome"], "broken");

    // a pack is shown the tickets with what happened to them, and with a
    // linked step the changes that close them.
    let tickets = format!("{DEFINITION}  - name: fix traced\n    linked: change\n    uses: sample/names a ticket\n    with:\n      word: Fixes\nmeasures:\n  - name: discussion\n    uses: sample/comments\n");
    let report = judged(&tickets, &collection).unwrap();
    assert_eq!(report.rows[0].outcomes[3], Outcome::Kept);
    assert_eq!(report.rows[1].outcomes[3].label(), "n/a");
    // ticket 4 could not be read, and has no events to count.
    assert_eq!(report.measures[0].value, Some(2.0));
    assert_eq!(report.measures[0].unit, "comments");
}

#[test]
fn a_pack_is_asked_only_for_what_it_offers() {
    let (collection, _) = collect(&repository(3));
    let refused = |text: &str, why: &str| {
        let error = judged(text, &collection).unwrap_err().to_string();
        assert!(error.contains(why), "{error}");
    };
    refused(
        &format!("{ALL_MERGED}steps:\n  - name: s\n    uses: sample/nothing\n"),
        "has no check \"nothing\"",
    );
    refused(
        &format!("{ALL_MERGED}steps:\n  - name: s\n    uses: sample/enough work\n"),
        "belongs in `overall`, not in a step",
    );
    // without packs, a definition that uses one cannot be checked.
    let text = format!("{ALL_MERGED}steps:\n  - name: s\n    uses: sample/names a ticket\n");
    let error = process::check(&definition(&text).unwrap(), &collection, &[]).unwrap_err();
    assert!(error.to_string().contains("no packs are available"));
    assert!(definition(&format!(
        "{ALL_MERGED}steps:\n  - name: s\n    uses: sample/x\n    event: merge\n"
    ))
    .is_err());
}

/// a pack as a shell script. it calls itself what `PACK_NAME` says, judges by
/// whether it can see `DIVINATE_TEST_SECRET`, and as a source reads one thing.
#[cfg(unix)]
const SCRIPT: &str = r#"#!/bin/sh
request=$(cat)
case "$request" in
  *'"request":"describe"'*)
    printf '%s\n' '{"protocol":1,"name":"'"$PACK_NAME"'","version":"0.1.0","collects":{"scopes":"'"$PACK_NAME"':<thing>"},"checks":[{"name":"clean","answers":"all_items"}],"processes":[{"name":"merged","definition":"process: merged\nitems:\n  kind: change\n  when: merged\noverall:\n  - name: clean\n    uses: '"$PACK_NAME"'/clean\n"}]}' ;;
  *'"request":"collect"'*)
    printf '%s\n' '{"readings":[{"resource":"'"$PACK_NAME"'/thing/v1","subject":"'"$PACK_NAME"':thing","captured_at":"2026-03-27T00:00:00Z","exchanges":[{"request":{"method":"POST","url":"https://example.test/query","body":"{}"},"response":{"status":200,"body":"{\"n\":1,\"seen\":\"'"$DIVINATE_TEST_SECRET"'\"}"}}],"termination":{"kind":"exhausted"}}]}' ;;
  *'"request":"derive"'*)
    id=$(printf '%s' "$request" | sed 's/.*"id":"\(acq_[0-9a-f]*\)".*/\1/')
    case "$request" in *'"setup"'*) exit 3 ;; esac
    printf '%s\n' '{"entities":[{"uid":"'"$PACK_NAME"'/thing/1","class":"scope","kind":"repository","native_kind":"thing","name":"'"$PACK_NAME"':thing"}],"statements":[{"about":"'"$PACK_NAME"'/thing/1","aspect":"repository","value":{"visibility":"public","default_branch":"main","archived":false,"fork":false},"transcripts":["'"$id"'"]}]}' ;;
  *)
    if [ -n "$DIVINATE_TEST_SECRET" ]; then
      echo '{"outcome":"broken","reason":"the environment was passed on"}'
    else
      echo '{"outcome":"kept"}'
    fi ;;
esac
"#;

/// a directory with the script and a configuration that declares it twice:
/// once given nothing, and once given the secret.
#[cfg(unix)]
fn configured() -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("pack.sh");
    fs::write(&path, SCRIPT).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    let config = directory.path().join("divinate.yaml");
    fs::write(
        &config,
        "packs:\n  sample:\n    command: ./pack.sh\n    env:\n      PACK_NAME: sample\n    setup:\n      anything: 1\n  trusted:\n    command: ./pack.sh\n    inherit: [DIVINATE_TEST_SECRET]\n    env:\n      PACK_NAME: trusted\n  misnamed:\n    command: ./pack.sh\n    env:\n      PACK_NAME: sample\n  slow:\n    command: sleep\n    args: ['5']\n    timeout_seconds: 1\n",
    )
    .unwrap();
    std::env::set_var("DIVINATE_TEST_SECRET", "a-secret-value");
    (directory, config)
}

#[cfg(unix)]
#[test]
fn a_configured_pack_is_given_only_the_environment_its_entry_names() {
    let (_directory, config) = configured();
    let packs = divinate::pack::Configured::load(Some(&config)).unwrap();
    let (collection, _) = collect(&repository(3));
    let overall = |pack: &str| {
        let found = divinate::pack::describe(&packs, pack).unwrap();
        let shipped = process::parse(&found.processes[0].definition, &config).unwrap();
        let report = process::check_with(&shipped, &collection, &[], &packs).unwrap();
        report.overall[0].outcome.label()
    };
    assert_eq!(overall("sample"), "kept");
    assert_eq!(overall("trusted"), "broken");

    let refused = |pack: &str, why: &str| {
        let error = divinate::pack::describe(&packs, pack)
            .unwrap_err()
            .to_string();
        assert!(error.contains(why), "{error}");
    };
    refused("other", "is not configured");
    refused("misnamed", "calls itself \"sample\"");
    refused("slow", "did not answer within 1 seconds");
    // a configuration with a key it does not know is refused.
    fs::write(&config, "packs:\n  sample:\n    comand: x\n").unwrap();
    assert!(divinate::pack::Configured::load(Some(&config)).is_err());
}

#[cfg(unix)]
#[test]
fn a_pack_can_be_a_source_whose_readings_are_kept_and_verified() {
    let (directory, config) = configured();
    let config = config.to_str().unwrap();
    let state = directory.path().join("evidence");
    let run = |arguments: &[&str]| divinate(&state, arguments);

    let (ok, collected) = run(&["--config", config, "collect", "sample:thing"]);
    assert!(ok, "{collected}");
    assert!(collected.contains("collected sample:thing: 1 records, 0 gaps"));
    let (_, shown) = run(&["--config", config, "show"]);
    assert!(shown.contains("sample:thing\n  ■ repository  public, default branch main"));
    let stored = record::load(&state).unwrap();
    let stamp = stored[0].contents.pack.as_ref().unwrap();
    assert_eq!(
        (stamp.name.as_str(), stamp.version.as_str()),
        ("sample", "0.1.0")
    );
    // what the pack sent is kept with what it got back.
    let transcript = record::load_transcript(&state, &stored[0].contents.transcripts[0]).unwrap();
    assert_eq!(
        transcript.contents.exchanges[0].request.body.as_deref(),
        Some("{}")
    );

    // with the pack at hand the collection is derived again. without it the
    // bytes are checked, and the collection is named.
    let (ok, verified) = run(&["--config", config, "verify"]);
    assert!(
        ok && verified.trim() == "verified 1 collections and 1 transcripts",
        "{verified}"
    );
    let (ok, verified) = run(&["verify"]);
    assert!(ok, "{verified}");
    assert!(verified
        .contains("derived by the pack sample 0.1.0, which is not in a configuration given with --config; bytes checked"));

    // a pack that hands back the credential it was given has nothing kept.
    let (ok, refused) = run(&["--config", config, "collect", "trusted:thing"]);
    assert!(
        !ok && refused.contains("repeats a credential it was given"),
        "{refused}"
    );
    assert_eq!(record::load(&state).unwrap().len(), 1);
    // a scope that names neither a source nor a pack is refused as before.
    let (ok, unknown) = run(&["--config", config, "collect", "nothing:thing"]);
    assert!(!ok && unknown.contains("a scope is one of"), "{unknown}");
}

/// run the divinate binary in a directory, with no configuration given.
#[cfg(unix)]
fn in_directory(directory: &std::path::Path, arguments: &[&str]) -> (bool, String) {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_divinate"))
        .current_dir(directory)
        .args(arguments)
        .env("DIVINATE_TEST_SECRET", "a-secret-value")
        .output()
        .unwrap();
    let mut printed = String::from_utf8(output.stdout).unwrap();
    printed.push_str(&String::from_utf8(output.stderr).unwrap());
    (output.status.success(), printed)
}

#[cfg(unix)]
#[test]
fn a_pack_from_the_current_directory_is_announced_and_never_run_by_verify() {
    let (directory, _) = configured();
    let (ok, collected) = in_directory(directory.path(), &["collect", "sample:thing"]);
    assert!(ok, "{collected}");
    assert_eq!(collected.matches("running the pack").count(), 1);
    assert!(
        collected.contains("divinate.yaml in the current directory: ")
            && collected.contains("/pack.sh"),
        "{collected}"
    );
    let (_, trusted) = in_directory(directory.path(), &["pack", "trusted"]);
    assert!(
        trusted.contains(", given DIVINATE_TEST_SECRET\n"),
        "{trusted}"
    );

    // whoever wrote the record chose the name of the pack.
    fs::write(
        directory.path().join("pack.sh"),
        "#!/bin/sh\ntouch \"$PWD/ran\"\n",
    )
    .unwrap();
    let (ok, verified) = in_directory(directory.path(), &["verify"]);
    assert!(ok, "{verified}");
    assert!(verified.contains("statements not recomputed"), "{verified}");
    assert!(!directory.path().join("ran").exists());
}

#[cfg(unix)]
#[test]
fn a_pack_cannot_take_the_name_of_a_source() {
    let (directory, config) = configured();
    for name in ["github", "gitlab", "azure"] {
        fs::write(
            &config,
            format!(
                "packs:\n  {name}:\n    command: ./pack.sh\n    env:\n      PACK_NAME: {name}\n"
            ),
        )
        .unwrap();
        let scope = format!("{name}:example/service");
        let (ok, refused) = in_directory(directory.path(), &["collect", &scope]);
        assert!(
            !ok && refused.contains("is a source of divinate"),
            "{refused}"
        );
    }
}

#[test]
fn text_from_the_platform_cannot_steer_the_terminal() {
    let (mut collection, transcripts) = collect(&repository(3));
    let state = tempfile::tempdir().unwrap();
    for entity in &mut collection.contents.derived.entities {
        entity.name.push_str("\u{1b}[2J\u{202e}\nforged");
    }
    collection.id = divinate::content_id("col", &collection.contents).unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    let file = state.path().join("definition.yaml");
    fs::write(&file, DEFINITION).unwrap();
    for arguments in [
        &["show"][..],
        &["ledger"],
        &["check", file.to_str().unwrap()],
        &["check", file.to_str().unwrap(), "--json"],
    ] {
        let (ok, printed) = divinate(state.path(), arguments);
        assert!(ok, "{printed}");
        assert!(printed.contains("forged"), "{arguments:?} {printed}");
        assert!(
            !printed.contains(['\u{1b}', '\u{202e}']) && !printed.contains("\nforged"),
            "{arguments:?} {printed}"
        );
    }
}

/// run the divinate binary on a state directory and return what it printed.
fn divinate(state: &std::path::Path, arguments: &[&str]) -> (bool, String) {
    let examples = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/divinate.yaml");
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_divinate"));
    // the packs of the examples, unless the arguments name a configuration.
    if arguments[0] != "--config" {
        command.arg("--config").arg(examples);
    }
    command.args(arguments);
    // `pack` reads no record.
    if !arguments.contains(&"pack") {
        command.arg("--state").arg(state);
    }
    let output = command.output().unwrap();
    let mut printed = String::from_utf8(output.stdout).unwrap();
    printed.push_str(&String::from_utf8(output.stderr).unwrap());
    (output.status.success(), printed)
}

#[test]
fn the_commands_read_a_stored_record() {
    let (collection, transcripts) = collect(&repository(3));
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("evidence");
    record::store(&state, &collection, &transcripts).unwrap();
    let file = directory.path().join("security-tickets.yaml");
    fs::write(&file, DEFINITION).unwrap();
    let file = file.to_str().unwrap();

    let (ok, shown) = divinate(&state, &["show"]);
    assert!(ok, "{shown}");
    assert!(shown.contains("■ releases                1 release"));
    assert!(divinate(&state, &["show", &collection.id]).0);
    let (ok, shown) = divinate(&state, &["show", "col_none"]);
    assert!(!ok && shown.contains("error: no collection col_none"));
    let (ok, ledger) = divinate(&state, &["ledger"]);
    assert!(ok && ledger.contains("review policy"), "{ledger}");

    let (ok, checked) = divinate(&state, &["check", file]);
    assert!(ok, "{checked}");
    assert!(checked.contains("answered      1 kept, 1 broken, 1 pending, 1 cannot tell"));
    let (_, summary) = divinate(&state, &["check", file, "--all"]);
    assert!(summary.contains("github:example/service · as of 2026-03-27T00:00:00Z"));
    let (_, summary) = divinate(&state, &["check", file, "--last", "3"]);
    assert!(summary.contains("fix reviewed  1 kept, 3 n/a"));
    let (_, json) = divinate(&state, &["check", file, "--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json["rows"][0]["outcomes"][0]["outcome"], "kept");
    let (ok, missing) = divinate(&state, &["check", "nothing.yaml"]);
    assert!(!ok && missing.contains("nothing.yaml"));

    let (ok, verified) = divinate(&state, &["verify"]);
    assert!(
        ok && verified.starts_with("verified 1 collections and"),
        "{verified}"
    );
}

#[test]
fn no_command_reads_an_edited_collection() {
    let (collection, transcripts) = collect(&repository(3));
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("evidence");
    record::store(&state, &collection, &transcripts).unwrap();
    let file = directory.path().join("security-tickets.yaml");
    fs::write(&file, DEFINITION).unwrap();
    let file = file.to_str().unwrap();
    let (ok, checked) = divinate(&state, &["check", file]);
    assert!(ok && checked.contains("1 broken"), "{checked}");

    // the scope it is about is changed, and its id is left as it was.
    let path = state.join(format!("collections/{}.json", collection.id));
    let mut edited: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
    edited["contents"]["scope"] = "github:example/other".into();
    fs::write(&path, edited.to_string()).unwrap();

    // an intact collection of another scope next to it changes nothing.
    let intact = record::seal(
        "github:example/intact",
        "2026-03-28T00:00:00Z".into(),
        "2026-03-28T00:01:00Z".into(),
        &transcripts,
    )
    .unwrap();
    record::store(&state, &intact, &transcripts).unwrap();
    let why = format!("collection {} does not match its contents", collection.id);
    for arguments in [
        &["show"][..],
        &["show", &intact.id],
        &["ledger"],
        &["ledger", "--scope", "github:example/intact"],
        &["check", file],
        &["check", file, "--all"],
        &["check", file, "--json"],
        &["check", file, "--collection", &intact.id],
        &["verify"],
    ] {
        let (ok, printed) = divinate(&state, arguments);
        assert!(!ok && printed.contains(&why), "{arguments:?} {printed}");
    }

    record::store(&state, &collection, &transcripts).unwrap();
    assert!(divinate(&state, &["check", file, "--collection", &intact.id]).0);
}

/// the example pack is a python script. where there is no python, there is
/// nothing to run.
#[cfg(unix)]
#[test]
fn the_example_pack_checks_the_checklist_in_a_description() {
    if std::process::Command::new("python3")
        .arg("--version")
        .output()
        .is_err()
    {
        return;
    }
    let mut responses = repository(3);
    let listing = responses
        .keys()
        .find(|url| url.contains("/issues?"))
        .unwrap()
        .clone();
    let (status, body) = responses[&listing].clone();
    // change 2 gets a checklist with one box left open.
    let body = body.replace("Fixes #1", r"Fixes #1\n\n- [x] tests\n- [ ] docs");
    responses.insert(listing, (status, body));
    let (collection, transcripts) = collect(&responses);
    let directory = tempfile::tempdir().unwrap();
    record::store(directory.path(), &collection, &transcripts).unwrap();

    let (ok, offered) = divinate(directory.path(), &["pack", "checklist"]);
    assert!(ok, "{offered}");
    assert!(offered.contains("checklist/completed  for a step. every box is checked"));
    assert!(offered.contains("checklist:merged  merged changes have a completed checklist"));
    let (ok, checked) = divinate(directory.path(), &["check", "checklist:merged"]);
    assert!(ok, "{checked}");
    assert!(checked.contains("checklist completed: broken, 1 of 2 boxes are not checked"));
    assert!(checked.contains("checklist completed: broken, the description has no checklist"));
    assert!(checked.contains("completed share  0% (0 of 2 items)"));
    assert!(checked.contains("packs: checklist 0.1.0"));
    // the summary names the pack as well.
    let (_, summary) = divinate(directory.path(), &["check", "checklist:merged", "--all"]);
    assert!(summary.ends_with("\npacks: checklist 0.1.0\n"), "{summary}");
    let (ok, missing) = divinate(directory.path(), &["check", "checklist:nothing"]);
    assert!(!ok && missing.contains("ships no process definition \"nothing\"; it has: merged"));
}

const MAPPED: &str = r"
process: reviewed changes
frameworks:
  policy:
    title: our change policy
    targets:
      '4.10': emergency changes
      '4.2': review
      '4.3': testing
items:
  kind: change
  when: merged
steps:
  - name: reviewed
    event: approval
    by: someone else
    before: merge
    maps:
      - framework: policy
        target: '4.2'
        strength: partial
        limitation: that the reviewer understood the change
branches:
  - name: review required
    approvals: 1
    maps:
      - framework: policy
        target: '4.2'
        strength: full
";

#[test]
fn rules_map_to_the_requirements_of_a_framework() {
    let (collection, _) = collect(&repository(3));
    let report = checked_with(MAPPED, &collection);
    let policy = &report.frameworks[0];
    assert_eq!(policy.title.as_deref(), Some("our change policy"));
    let json = serde_json::to_value(&report).unwrap();
    assert_eq!(
        json["frameworks"][0]["targets"][1]["contributions"][0]["strength"],
        "partial"
    );
    // requirements are listed as people number them, and one that no rule
    // speaks to is listed as such.
    assert_eq!(
        process::coverage(&[report]),
        "\nour change policy\n  4.2 review\n    reviewed (partial): 1 kept, 1 broken\n      does not establish: that the reviewer understood the change\n    review required (full): 2 broken\n  4.3 testing: no rule\n  4.10 emergency changes: no rule\n"
    );

    // a second definition that names the same framework adds to the same list.
    let tested = "process: tested changes\nframeworks:\n  policy:\n    targets:\n      '4.3': testing\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: tested\n    event: check passed\n    before: merge\n    maps:\n      - framework: policy\n        target: '4.3'\n        strength: full\n";
    let both = [
        checked_with(MAPPED, &collection),
        checked_with(tested, &collection),
    ];
    let coverage = process::coverage(&both);
    assert!(coverage.contains("  4.3 testing\n    tested (full): 1 kept, 1 broken\n"));
    assert!(coverage.contains("  4.10 emergency changes: no rule\n"));

    let unknown = definition(&MAPPED.replace(
        "target: '4.2'\n        strength: full",
        "target: '9.9'\n        strength: full",
    ));
    assert!(unknown
        .unwrap_err()
        .to_string()
        .contains("which `frameworks` does not declare"));
    assert!(definition(&MAPPED.replace("strength: full", "strength: strong")).is_err());
}

#[test]
fn several_definitions_are_checked_in_one_run() {
    let (collection, transcripts) = collect(&repository(3));
    let directory = tempfile::tempdir().unwrap();
    let state = directory.path().join("evidence");
    record::store(&state, &collection, &transcripts).unwrap();
    let write = |name: &str, text: &str| {
        let path = directory.path().join(name);
        fs::write(&path, text).unwrap();
        path.to_str().unwrap().to_owned()
    };
    let (tickets, mapped) = (
        write("tickets.yaml", DEFINITION),
        write("mapped.yaml", MAPPED),
    );
    let (ok, printed) = divinate(&state, &["check", &tickets, &mapped]);
    assert!(ok, "{printed}");
    assert!(printed.contains("security tickets · github:example/service"));
    assert!(printed.contains("reviewed changes · github:example/service"));
    assert!(printed.ends_with("  4.3 testing: no rule\n  4.10 emergency changes: no rule\n"));
    let (_, json) = divinate(&state, &["check", &tickets, &mapped, "--json"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(json.as_array().unwrap().len(), 2);
    let (_, summary) = divinate(&state, &["check", &tickets, &mapped, "--all"]);
    assert!(summary.contains("security tickets\n") && summary.contains("reviewed changes\n"));
}

fn deployment(id: u64, environment: &str, at: &str) -> String {
    format!(
        r#"{{"id":{id},"sha":"{RELEASED}","ref":"v{id}","task":"deploy","environment":"{environment}","created_at":"{at}","creator":{}}}"#,
        user(1)
    )
}

fn status(id: u64, state: &str, at: &str, link: &str) -> String {
    format!(
        r#"{{"id":{id},"state":"{state}","created_at":"{at}","creator":{},"log_url":"{link}","target_url":"{link}"}}"#,
        user(1)
    )
}

fn review(state: &str, by: u64, environment: &str) -> String {
    format!(
        r#"{{"environments":[{{"id":1,"name":"{environment}"}}],"state":"{state}","user":{},"comment":"{state} by {by}"}}"#,
        user(by)
    )
}

const RUNS: &str = "https://github.com/example/service/actions/runs";

fn page(items: &[String]) -> (u16, String) {
    (200, format!("[{}]", items.join(",")))
}

fn denied() -> (u16, String) {
    (
        403,
        r#"{"message":"Resource not accessible by integration"}"#.to_owned(),
    )
}

fn statuses(id: u64, statuses: &[String]) -> (String, (u16, String)) {
    (
        format!("{API}/deployments/{id}/statuses?per_page=100"),
        page(statuses),
    )
}

/// deployments of the period on two pages, newest first, and one before it.
fn listed() -> BTreeMap<String, (u16, String)> {
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/deployments?per_page=100"),
        page(&[
            deployment(11, "production", "2026-03-20T10:00:00Z"),
            deployment(20, "production", "2026-03-16T10:00:00Z"),
            deployment(19, "production", "2026-03-15T10:00:00Z"),
            deployment(12, "production", "2026-03-10T10:00:00Z"),
            deployment(13, "staging", "2026-03-05T10:00:00Z"),
            deployment(14, "production", "2026-03-04T10:00:00Z"),
            deployment(15, "production", "2026-03-03T10:00:00Z"),
            deployment(16, "production", "2026-03-02T10:00:00Z"),
            deployment(17, "production", "2026-03-01T10:00:00Z"),
        ]),
    );
    responses.insert(
        format!("{API}/deployments?per_page=100&page=2"),
        page(&[
            deployment(18, "production", "2026-01-02T10:00:00Z"),
            deployment(10, "production", "2025-12-31T10:00:00Z"),
        ]),
    );
    responses
}

/// `listed`, with the statuses of each deployment of the period and the
/// reviews of each run they name.
fn deployed() -> BTreeMap<String, (u16, String)> {
    let mut responses = listed();
    for (url, answer) in [
        statuses(
            11,
            &[
                status(
                    3,
                    "success",
                    "2026-03-20T10:05:00Z",
                    &format!("{RUNS}/501/job/9"),
                ),
                status(
                    2,
                    "in_progress",
                    "2026-03-20T10:01:00Z",
                    &format!("{RUNS}/501/job/9"),
                ),
            ],
        ),
        statuses(
            20,
            &[
                status(
                    12,
                    "success",
                    "2026-03-16T10:05:00Z",
                    &format!("{RUNS}/505"),
                ),
                status(
                    11,
                    "in_progress",
                    "2026-03-16T10:01:00Z",
                    &format!("{RUNS}/506"),
                ),
            ],
        ),
        statuses(
            19,
            &[status(
                4,
                "success",
                "2026-03-15T10:05:00Z",
                &format!("{RUNS}/504"),
            )],
        ),
        statuses(
            12,
            &[
                status(
                    6,
                    "inactive",
                    "2026-03-20T10:05:00Z",
                    &format!("{RUNS}/502/attempts/2"),
                ),
                status(
                    5,
                    "success",
                    "2026-03-10T10:05:00Z",
                    &format!("{RUNS}/502/attempts/2"),
                ),
            ],
        ),
        statuses(
            13,
            &[status(
                7,
                "failure",
                "2026-03-05T10:05:00Z",
                &format!("{RUNS}/501"),
            )],
        ),
        statuses(
            15,
            &[status(
                8,
                "in_progress",
                "2026-03-03T10:05:00Z",
                "https://github.com/other/repo/actions/runs/7",
            )],
        ),
        statuses(16, &[status(9, "success", "2026-03-02T10:05:00Z", "")]),
        statuses(
            17,
            &[status(
                10,
                "success",
                "2026-03-01T10:05:00Z",
                &format!("{RUNS}/503"),
            )],
        ),
        statuses(18, &[]),
    ] {
        responses.insert(url, answer);
    }
    responses.insert(
        format!("{API}/deployments/14/statuses?per_page=100"),
        denied(),
    );
    runs_reviewed(&mut responses);
    responses
}

/// the reviews of the runs the statuses of `deployed` name.
fn runs_reviewed(responses: &mut BTreeMap<String, (u16, String)>) {
    let approvals = |run: u64, reviews: &[String]| {
        (format!("{API}/actions/runs/{run}/approvals"), page(reviews))
    };
    for (url, answer) in [
        approvals(
            501,
            &[
                review("approved", 2, "production"),
                review("rejected", 4, "production"),
                review("pending", 5, "production"),
                review("approved", 3, "staging"),
            ],
        ),
        approvals(502, &[review("approved", 1, "production")]),
        approvals(
            504,
            &[
                review("rejected", 2, "production"),
                review("pending", 3, "production"),
            ],
        ),
        approvals(505, &[]),
        approvals(506, &[]),
    ] {
        responses.insert(url, answer);
    }
    responses.insert(format!("{API}/actions/runs/503/approvals"), denied());
}

fn collect_deployed() -> (Collection, Vec<divinate::transcript::Transcript>) {
    let responses = deployed();
    let listing = format!("{API}/deployments?per_page=100");
    common::collect("github:example/service", FROM, NOW, |url| {
        let (status, mut headers, body) = common::answer(responses.get(url), url);
        if url == listing {
            headers.insert("link".into(), format!("<{listing}&page=2>; rel=\"next\""));
        }
        (status, headers, body)
    })
}

#[test]
fn each_deployment_of_the_period_is_read_with_its_statuses_run_and_reviews() {
    let (collection, transcripts) = collect_deployed();
    let deployments = collection
        .statement_about("github:example/service", "deployments")
        .unwrap();
    assert_eq!(
        deployments.reading.value().unwrap()["members"],
        serde_json::json!([11, 12, 13, 14, 15, 16, 17, 18, 19, 20]
            .map(|id| format!("github.com/deployment/{id}")))
    );
    let statement = |id: u64| {
        collection
            .contents
            .derived
            .statement(&format!("github.com/deployment/{id}"), "deployment")
    };
    let value = |id: u64| statement(id).unwrap().reading.value().unwrap().clone();
    assert_eq!(
        value(11),
        serde_json::json!({
            "id": 11, "environment": "production", "labels": ["production"],
            "sha": RELEASED, "ref": "v11", "task": "deploy",
            "created_at": "2026-03-20T10:00:00Z", "creator": "user1",
            "statuses": [
                {"state": "in_progress", "created_at": "2026-03-20T10:01:00Z", "creator": "user1"},
                {"state": "success", "created_at": "2026-03-20T10:05:00Z", "creator": "user1"},
            ],
            "run": {"repository": "example/service", "id": 501},
            "reviews": [
                {"state": "approved", "user": "user2", "comment": "approved by 2"},
                {"state": "rejected", "user": "user4", "comment": "rejected by 4"},
                {"state": "pending", "user": "user5", "comment": "pending by 5"},
            ],
            "held_back": null,
        })
    );
    let states = |id: u64| value(id)["statuses"].clone();
    assert_eq!(
        states(12),
        serde_json::json!([
            {"state": "success", "created_at": "2026-03-10T10:05:00Z", "creator": "user1"},
            {"state": "inactive", "created_at": "2026-03-20T10:05:00Z", "creator": "user1"},
        ])
    );
    assert_eq!(value(12)["run"]["id"], 502);
    assert_eq!(
        value(13)["reviews"],
        serde_json::json!([{"state": "approved", "user": "user3", "comment": "approved by 3"}])
    );
    assert_eq!(value(19)["reviews"][0]["state"], "rejected");
    assert_eq!(value(20)["run"]["runs"], serde_json::json!([505, 506]));
    assert_eq!(
        value(20)["run"]["gap"],
        "its statuses name more than one run"
    );
    let gap = |id: u64, part: &str| {
        value(id)[part]["gap"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    assert!(gap(14, "statuses").starts_with("its statuses could not be read"));
    assert_eq!(
        gap(14, "run"),
        "no run is known: its statuses could not be read"
    );
    assert_eq!(gap(14, "reviews"), "no run is known");
    assert_eq!(
        value(15)["run"]["link"],
        "https://github.com/other/repo/actions/runs/7"
    );
    assert_eq!(
        gap(15, "run"),
        "its statuses name a link that is not a github actions run of example/service divinate reads"
    );
    assert_eq!(gap(16, "run"), "no status names a run");
    assert_eq!(gap(18, "run"), "no status names a run");
    assert!(gap(17, "reviews").starts_with("the run's reviews could not be read"));
    assert!(statement(10).is_none());
    let approvals_of_501 = transcripts
        .iter()
        .filter(|transcript| {
            transcript.contents.resource == "github/run-approvals/v1"
                && transcript.parameter("run") == Some("501")
        })
        .count();
    assert_eq!(approvals_of_501, 1);
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}

#[test]
fn a_deployment_is_approved_by_a_review_of_its_run_for_its_environment() {
    let (collection, _) = collect_deployed();
    let text = |label: &str| {
        format!("process: deployments\nitems:\n  kind: deployment\n  label: {label}\nsteps:\n  - name: approved\n    event: approval\n  - name: approved by someone else\n    event: approval\n    by: someone else\n  - name: approved before it was made\n    event: approval\n    before: deployed\n  - name: approved within a day\n    event: approval\n    within: 1d\n")
    };
    let report = checked_with(&text("production"), &collection);
    let found = report
        .rows
        .iter()
        .map(|row| {
            let id = row.item.split(' ').nth(2).unwrap().to_owned();
            (id, row.outcomes.clone())
        })
        .collect::<Vec<_>>();
    let unknown = |id: u64, reason: &str| {
        Outcome::CannotTell(format!(
            "whether github:example/service deployment {id} to production had a approval could not be read ({reason})"
        ))
    };
    let untimed = |id: u64| {
        Outcome::CannotTell(format!(
            "the source does not say when each approval of github:example/service deployment {id} to production was given"
        ))
    };
    let expected = [
        (11, vec![Outcome::Kept, Outcome::Kept, untimed(11), untimed(11)]),
        (
            12,
            vec![
                Outcome::Kept,
                Outcome::Broken("deployed without approval by someone else".into()),
                untimed(12),
                untimed(12),
            ],
        ),
        (14, vec![unknown(14, "no run is known"); 4]),
        (15, vec![unknown(15, "no run is known"); 4]),
        (16, vec![unknown(16, "no run is known"); 4]),
        (17, vec![unknown(17, "the run's reviews could not be read: permission denied: HTTP 403: Resource not accessible by integration"); 4]),
        (18, vec![unknown(18, "no run is known"); 4]),
        (
            19,
            vec![
                Outcome::Broken("deployed without approval".into()),
                Outcome::Broken("deployed without approval by someone else".into()),
                Outcome::Broken("deployed without approval before it".into()),
                Outcome::CannotTell(
                    "github:example/service deployment 19 to production has no recorded opening time"
                        .into(),
                ),
            ],
        ),
        (20, vec![unknown(20, "no run is known"); 4]),
    ]
    .map(|(id, outcomes)| (id.to_string(), outcomes));
    assert_eq!(found, expected);
    let measured = checked_with(
        &format!(
            "{}measures:\n  - name: time to approval\n    from: deployed\n    to: approval\n",
            text("production")
        ),
        &collection,
    );
    assert_eq!(measured.measures[0].value, None);
    let staging = checked_with(&text("staging"), &collection);
    assert_eq!(staging.rows.len(), 1);
    assert_eq!(
        labels(&staging.rows[0]),
        ["kept", "kept", "cannot tell", "cannot tell"]
    );
}

/// one deployment whose statuses went through `states`, made by a run with
/// `reviews`.
fn gated(states: &[&str], reviews: (u16, String)) -> Collection {
    let listed = states
        .iter()
        .zip(1..)
        .map(|(state, id)| {
            let at = format!("2026-03-20T10:{id:02}:00Z");
            status(id, state, &at, &format!("{RUNS}/601/job/1"))
        })
        .collect::<Vec<_>>();
    gated_by(&listed, reviews)
}

/// `gated`, with the statuses as github answers them.
fn gated_by(listed: &[String], reviews: (u16, String)) -> Collection {
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/deployments?per_page=100"),
        page(&[deployment(31, "production", "2026-03-20T10:00:00Z")]),
    );
    let (url, answer) = statuses(31, listed);
    responses.insert(url, answer);
    responses.insert(format!("{API}/actions/runs/601/approvals"), reviews);
    common::collect("github:example/service", FROM, NOW, |url| {
        common::answer(responses.get(url), url)
    })
    .0
}

const APPROVED: &str = "process: deployments\nitems:\n  kind: deployment\nsteps:\n  - name: approved\n    event: approval\n    by: someone else\n";

#[test]
fn a_deployment_that_never_ran_is_not_judged_by_the_reviews_of_its_run() {
    let mixed = || {
        page(&[
            review("approved", 2, "production"),
            review("rejected", 3, "production"),
        ])
    };
    let judged = |collection: &Collection| {
        let report = checked_with(APPROVED, collection);
        assert_eq!(report.rows.len(), 1);
        report.rows[0].outcomes[0].clone()
    };
    let outcome = |states: &[&str], reviews| {
        let mut collection = gated(states, reviews);
        let found = judged(&collection);
        // derivation 27 kept the statuses alone.
        for statement in &mut collection.contents.derived.statements {
            if let Reading::Recorded { value, .. } = &mut statement.reading {
                if statement.aspect == "deployment" {
                    value.as_object_mut().unwrap().remove("held_back").unwrap();
                }
            }
        }
        assert_eq!(judged(&collection), found, "{states:?}");
        found
    };
    let waiting = Outcome::Pending("it was still waiting to run when it was read".into());
    let stopped =
        Outcome::NotApplicable("it never ran: its status went from waiting to failure".into());
    let unapproved = Outcome::Broken("deployed without approval by someone else".into());
    for (states, reviews, expected) in [
        (&["waiting"][..], page(&[]), &waiting),
        (&["waiting"], mixed(), &waiting),
        (&["waiting", "pending"], page(&[]), &waiting),
        (&["waiting", "failure"], mixed(), &stopped),
        (&["waiting", "failure"], denied(), &stopped),
        (&["queued", "waiting", "failure"], page(&[]), &stopped),
        (&["waiting", "queued", "success"], mixed(), &Outcome::Kept),
        (&["waiting", "queued"], page(&[]), &unapproved),
        (
            &["waiting", "in_progress", "failure"],
            page(&[]),
            &unapproved,
        ),
        (&["waiting", "success"], page(&[]), &unapproved),
        (&["waiting", "inactive"], page(&[]), &unapproved),
        (&["failure"], page(&[]), &unapproved),
    ] {
        assert_eq!(&outcome(states, reviews), expected, "{states:?}");
    }
}

#[test]
fn a_step_that_puts_an_untimed_approval_in_time_cannot_be_told() {
    let collection = gated(
        &["waiting", "queued", "success"],
        page(&[review("approved", 2, "production")]),
    );
    for step in [
        "event: deployed\n    before: approval",
        "event: deployed\n    after: approval",
        "event: approval\n    after: deployed",
        "event: approval\n    before: deployed",
        "event: approval\n    within: 1d",
    ] {
        let text = format!(
            "process: deployments\nitems:\n  kind: deployment\nsteps:\n  - name: timed\n    {step}\n"
        );
        let report = checked_with(&text, &collection);
        assert_eq!(
            report.rows[0].outcomes[0],
            Outcome::CannotTell(
                "the source does not say when each approval of github:example/service deployment 31 to production was given".into()
            ),
            "{step}"
        );
    }
}

#[test]
fn an_answer_about_a_deployment_divinate_cannot_read_is_a_gap() {
    let gap = |collection: &Collection, part: &str| {
        let statement = collection
            .contents
            .derived
            .statement("github.com/deployment/31", "deployment")
            .unwrap();
        statement.reading.value().unwrap()[part]["gap"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    };
    let stateless = gated_by(&[r#"{"id":1}"#.to_owned()], page(&[]));
    assert_eq!(
        gap(&stateless, "statuses"),
        "github's answer holds a status divinate cannot read"
    );
    let unlisted = gated(&["success"], (200, r#"{"reviews":[]}"#.to_owned()));
    assert_eq!(
        gap(&unlisted, "reviews"),
        "github's answer is not a list of reviews divinate can read"
    );
    let unnamed = gated(&["success"], (200, r#"[{"state":"approved"}]"#.to_owned()));
    assert_eq!(
        gap(&unnamed, "reviews"),
        "a review names no environments divinate can read"
    );
    for collection in [&stateless, &unlisted, &unnamed] {
        let report = checked_with(APPROVED, collection);
        assert_eq!(labels(&report.rows[0]), ["cannot tell"]);
    }
}

#[test]
fn a_report_says_deployments_were_created_in_the_period() {
    let collection = gated(&["success"], page(&[]));
    let report = checked_with(APPROVED, &collection);
    assert!(divinate::process::render(&report).contains("deployments created "));
}

/// the address of the bypasses of one branch in the month before the reading.
fn bypasses_of(branch: &str) -> String {
    format!("{API}/rulesets/rule-suites?ref=refs%2Fheads%2F{branch}&time_period=month&rule_suite_result=bypass&per_page=100")
}

fn rule_suite(id: u64, result: &str, at: &str, by: u64) -> String {
    format!(
        r#"{{"id":{id},"actor_id":{by},"actor_name":"user{by}","ref":"refs/heads/main","pushed_at":"{at}","result":"{result}"}}"#
    )
}

/// `repository`, read for a period that starts at `from`, with `suites` as
/// the bypasses of the default branch. github's second page repeats the first.
fn bypassed(
    from: &str,
    suites: &(u16, String),
) -> (Collection, Vec<divinate::transcript::Transcript>) {
    bypassed_in(repository(3), from, suites)
}

/// the same, of a repository with these answers.
fn bypassed_in(
    mut responses: BTreeMap<String, (u16, String)>,
    from: &str,
    suites: &(u16, String),
) -> (Collection, Vec<divinate::transcript::Transcript>) {
    responses.insert(bypasses_of("main"), suites.clone());
    responses.insert(format!("{}&page=1", bypasses_of("main")), suites.clone());
    common::collect("github:example/service", from, NOW, |url| {
        // the answers of `repository` are listed for the period from `FROM`.
        let listed = url
            .replace(&from.replace(':', "%3A"), &FROM.replace(':', "%3A"))
            .replace("time_period=month&per_page", "time_period=quarter&per_page");
        let (status, mut headers, body) = common::answer(responses.get(&listed), url);
        if url == bypasses_of("main") && status == 200 {
            headers.insert("link".into(), format!("<{url}&page=1>; rel=\"next\""));
        }
        (status, headers, body)
    })
}

const NO_BYPASS: &str = "process: rules\nbranches:\n  - name: no bypass\n    without: bypass\n  - name: neither\n    without: [push, bypass]\n  - name: no push\n    without: force push\n";
const RECENT: &str = "2026-03-05T00:00:00Z";

#[test]
fn a_bot_that_bypassed_the_rules_is_still_a_bot() {
    // github names who bypassed a branch's rules without the kind of account.
    let suites = page(&[rule_suite(2, "bypass", "2026-03-20T09:00:00Z", 9)]);
    let mut responses = repository(3);
    responses.insert(
        format!("{API}/issues/2/timeline?per_page=100"),
        (
            200,
            format!(
                "[{},{}]",
                approved_by(9, Some("Bot")),
                happened(22, "merged", 2, "2026-03-19T12:00:00Z")
            ),
        ),
    );
    let (collection, _) = bypassed_in(responses, RECENT, &suites);
    let account = collection
        .contents
        .derived
        .named("github:user9")
        .expect("user 9 is in the record");
    assert_eq!(account.native_kind, "bot");
    assert_eq!(by("another person", &collection).label(), "broken");
}

#[test]
fn each_bypass_of_a_branch_is_read_once_with_who_and_when() {
    let suites = page(&[
        rule_suite(3, "bypass", "2026-03-21T01:30:00+02:00", 2),
        rule_suite(2, "bypass", "2026-03-20T09:00:00Z", 3),
        rule_suite(1, "bypass", "2026-03-01T09:00:00Z", 3),
    ]);
    let (collection, transcripts) = bypassed(RECENT, &suites);
    let derived = &collection.contents.derived;
    let found = derived
        .entities
        .iter()
        .filter(|entity| entity.kind == "bypass")
        .map(|entity| {
            let by = derived
                .relations
                .iter()
                .find(|link| link.kind == "by" && link.from == entity.uid)
                .map(|link| derived.name(&link.to).to_owned());
            (entity.occurred_at.clone().unwrap(), by.unwrap())
        })
        .collect::<BTreeSet<_>>();
    // the one before the period is left out.
    assert_eq!(
        found,
        BTreeSet::from([
            ("2026-03-20T09:00:00Z".to_owned(), "github:user3".to_owned()),
            ("2026-03-20T23:30:00Z".to_owned(), "github:user2".to_owned()),
        ])
    );
    let report = checked_with(NO_BYPASS, &collection);
    let broken = Outcome::Broken("2 of them, the first a bypass at 2026-03-20T09:00:00Z".into());
    assert_eq!(report.branches[0].outcomes[0], broken);
    assert_eq!(labels(&report.branches[0]), ["broken", "broken", "kept"]);
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}

#[test]
fn no_bypass_is_told_only_from_a_reading_of_the_whole_period() {
    let outcome = |from: &str, suites: &(u16, String)| {
        let (collection, _) = bypassed(from, suites);
        checked_with(NO_BYPASS, &collection).branches[0].outcomes[0].clone()
    };
    let none = page(&[]);
    assert_eq!(outcome(RECENT, &none), Outcome::Kept);
    assert_eq!(
        outcome(FROM, &none),
        Outcome::CannotTell(
            "github reports one month of bypasses, so earlier ones are missing".into()
        )
    );
    // one that was found is one, however short the reading fell.
    let one = page(&[rule_suite(2, "bypass", "2026-03-20T09:00:00Z", 3)]);
    assert!(matches!(outcome(FROM, &one), Outcome::Broken(_)));
    let Outcome::CannotTell(reason) = outcome(RECENT, &denied()) else {
        panic!("a reading that was refused shows nothing");
    };
    assert!(reason.starts_with("its bypasses could not be read (permission denied"));
    let unreadable = page(&["{\"id\":2}".to_owned()]);
    assert_eq!(
        outcome(RECENT, &unreadable),
        Outcome::CannotTell(
            "its bypasses could not be read (github's answer holds a bypass divinate cannot read)"
                .into()
        )
    );
}

const ON_MAIN: &str = r#"{"ref_name":{"include":["~DEFAULT_BRANCH"],"exclude":[]}}"#;

/// one version of ruleset 5: when it was made, whether it was active, its
/// conditions, and the approvals and the check it requires.
type Version<'a> = (&'a str, &'a str, &'a str, u64, &'a str);

/// `repository`, with main governed by ruleset 5, made at `created` and now as
/// the last of `versions` says. change 2 went into main at 12:00 on 19 march,
/// with one approval and the check `build`.
fn ruled(created: &str, versions: &[Version]) -> BTreeMap<String, (u16, String)> {
    let mut responses = repository(3);
    let rules = |(_, _, _, approvals, check): &Version, of: &str| {
        format!(
            r#"[{{"type":"pull_request","parameters":{{"required_approving_review_count":{approvals}}}{of}}},{{"type":"required_status_checks","parameters":{{"required_status_checks":[{{"context":"{check}"}}]}}{of}}}]"#
        )
    };
    let now = versions.last().unwrap();
    responses.insert(
        format!("{API}/rules/branches/main?per_page=100"),
        (200, rules(now, r#","ruleset_source_type":"Repository","ruleset_source":"example/service","ruleset_id":5"#)),
    );
    responses.insert(
        format!("{API}/rulesets/5"),
        (200, format!(r#"{{"id":5,"source_type":"Repository","source":"example/service","enforcement":"active","conditions":{},"created_at":"{created}","updated_at":"{}"}}"#, now.2, now.0)),
    );
    let mut listed = Vec::new();
    for (id, version) in (1..).zip(versions) {
        let (at, enforcement, conditions, ..) = version;
        listed.push(format!(
            r#"{{"version_id":{id},"actor":{{"id":5,"type":"User"}},"updated_at":"{at}"}}"#
        ));
        responses.insert(
            format!("{API}/rulesets/5/history/{id}"),
            (200, format!(r#"{{"version_id":{id},"actor":{{"id":5,"type":"User"}},"updated_at":"{at}","state":{{"target":"branch","enforcement":"{enforcement}","conditions":{conditions},"rules":{}}}}}"#, rules(version, ""))),
        );
    }
    listed.reverse();
    responses.insert(
        format!("{API}/rulesets/5/history?per_page=100"),
        page(&listed),
    );
    responses
}

const AS_REQUIRED: &str = "process: p\nitems:\n  kind: change\n  when: merged\n  into: default branch\nsteps:\n  - name: reviewed\n    event: approval\n    at least: required\n    before: merge\n  - name: validated\n    event: check passed\n    of: required checks\n    before: merge\n";
const LONG_AGO: &str = "2025-09-01T08:00:00Z";
const BEFORE_MERGE: &str = "2026-03-19T11:59:59Z";
const AT_MERGE: &str = "2026-03-19T13:00:00+01:00";
const AFTER_MERGE: &str = "2026-03-19T12:00:01Z";

#[test]
fn a_change_is_held_to_each_ruleset_as_it_was_at_its_merge() {
    let met = (LONG_AGO, "active", ON_MAIN, 1, "build");
    let unmet = |at: &'static str| (at, "active", ON_MAIN, 2, "deploy");
    let met_at = |at: &'static str| (at, "active", ON_MAIN, 1, "build");
    let off = |at: &'static str| (at, "disabled", ON_MAIN, 2, "deploy");
    let elsewhere = r#"{"ref_name":{"include":["refs/heads/x"],"exclude":[]}}"#;
    let moved = |at: &'static str| (at, "active", elsewhere, 2, "deploy");
    for (created, versions, expected) in [
        (LONG_AGO, vec![met], ["kept", "kept"]),
        // what was asked for after the merge does not count against it, or for it.
        (LONG_AGO, vec![met, unmet(AFTER_MERGE)], ["kept", "kept"]),
        (
            LONG_AGO,
            vec![unmet(LONG_AGO), met_at(AFTER_MERGE)],
            ["broken", "broken"],
        ),
        (
            LONG_AGO,
            vec![met, unmet(BEFORE_MERGE)],
            ["broken", "broken"],
        ),
        (LONG_AGO, vec![met, unmet(AT_MERGE)], ["broken", "broken"]),
        (
            LONG_AGO,
            vec![met, unmet(BEFORE_MERGE), met_at(AFTER_MERGE)],
            ["broken", "broken"],
        ),
        // it asked for nothing while it was off, or before it was made.
        (
            LONG_AGO,
            vec![off(LONG_AGO), unmet(AFTER_MERGE)],
            ["kept", "n/a"],
        ),
        (AFTER_MERGE, vec![unmet(AFTER_MERGE)], ["kept", "n/a"]),
        // it is known to have been something else, and not what.
        (
            LONG_AGO,
            vec![moved(LONG_AGO), met_at(AFTER_MERGE)],
            ["cannot tell", "cannot tell"],
        ),
        // it asked for no approvals, so whether it governed main changes nothing for them.
        (
            LONG_AGO,
            vec![
                (LONG_AGO, "active", elsewhere, 0, "deploy"),
                met_at(AFTER_MERGE),
            ],
            ["kept", "cannot tell"],
        ),
        (
            "2026-02-01T00:00:00Z",
            vec![met_at(AFTER_MERGE)],
            ["cannot tell", "cannot tell"],
        ),
    ] {
        let (collection, transcripts) = collect(&ruled(created, &versions));
        let report = checked_with(AS_REQUIRED, &collection);
        assert_eq!(report.rows[0].item, "github:example/service#2");
        assert_eq!(labels(&report.rows[0]), expected, "{created} {versions:?}");
        let state = tempfile::tempdir().unwrap();
        record::store(state.path(), &collection, &transcripts).unwrap();
        assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
    }
}

#[test]
fn what_has_no_history_still_counts_as_it_was_read() {
    let met = (LONG_AGO, "active", ON_MAIN, 1, "build");
    let unmet = (AFTER_MERGE, "active", ON_MAIN, 2, "deploy");
    // without its history, the ruleset counts as it is now.
    let mut unread = ruled(LONG_AGO, &[met, unmet]);
    unread.insert(format!("{API}/rulesets/5/history?per_page=100"), denied());
    let report = checked_with(AS_REQUIRED, &collect(&unread).0);
    assert_eq!(labels(&report.rows[0]), ["broken", "broken"]);
    // classic protection has none, and asks for more than the ruleset did.
    let classic = |approvals: u64| {
        let mut responses = ruled(LONG_AGO, &[met, unmet]);
        responses.insert(
            format!("{API}/branches/main/protection"),
            (200, format!(r#"{{"required_pull_request_reviews":{{"required_approving_review_count":{approvals}}}}}"#)),
        );
        collect(&responses).0
    };
    let today = classic(2);
    let report = checked_with(AS_REQUIRED, &today);
    assert_eq!(labels(&report.rows[0]), ["broken", "kept"]);

    // two readings around the merge that differ only in the ruleset are told
    // apart by its history. ones that differ in classic protection are not.
    let sampled = |mut collection: Collection, at: &str| {
        collection.contents.completed_at = at.into();
        collection
    };
    let earlier = |collection| sampled(collection, "2026-03-18T00:00:00Z");
    let outcomes = |now: &Collection, before: Collection| {
        let process = definition(AS_REQUIRED).unwrap();
        let report = process::check(&process, now, &[before]).unwrap();
        labels(&report.rows[0])
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
    };
    let now = collect(&ruled(LONG_AGO, &[met, unmet])).0;
    let then = || earlier(collect(&ruled(LONG_AGO, &[met])).0);
    assert_eq!(outcomes(&now, then()), ["kept", "kept"]);
    assert_eq!(
        outcomes(&today, earlier(classic(1))),
        ["cannot tell", "kept"]
    );
}

#[test]
fn the_commit_of_each_deployment_is_read_with_the_branches_that_hold_it() {
    // of the branches read, release is protected and main is not.
    let mut responses = released();
    let (on_release, on_main) = ("a".repeat(40), RELEASED.to_owned());
    let (elsewhere, only_deployed) = ("c".repeat(40), "d".repeat(40));
    let made = [
        (11, &on_release),
        (12, &on_main),
        (13, &elsewhere),
        (14, &only_deployed),
        (15, &"../../user".to_owned()),
        (16, &on_main),
    ];
    let listing = made.map(|(id, sha)| {
        deployment(id, "production", "2026-03-10T10:00:00Z").replace(RELEASED, sha)
    });
    responses.insert(
        format!("{API}/deployments?per_page=100"),
        page(listing.as_slice()),
    );
    for (id, _) in made {
        let ended = if id == 16 { "failure" } else { "success" };
        let first = if id == 16 { "waiting" } else { "queued" };
        let (url, answer) = statuses(
            id,
            &[
                status(2, ended, "2026-03-10T10:05:00Z", ""),
                status(1, first, "2026-03-10T10:01:00Z", ""),
            ],
        );
        responses.insert(url, answer);
    }
    for (branch, answer) in [("main", "diverged"), ("release", "identical")] {
        responses.insert(
            format!("{API}/compare/{branch}...{only_deployed}?per_page=100"),
            (200, format!(r#"{{"status":"{answer}"}}"#)),
        );
    }
    let (collection, transcripts) = collect(&responses);
    let text = "process: p\nitems:\n  kind: deployment\nsteps:\n  - name: s\n    commit: on a protected branch\n";
    let found = checked_with(text, &collection)
        .rows
        .into_iter()
        .map(|mut row| {
            let id = row.item.split(' ').nth(2).unwrap().parse().unwrap();
            (id, row.outcomes.remove(0))
        })
        .collect::<BTreeMap<u64, _>>();
    assert_eq!(
        found,
        BTreeMap::from([
            (11, Outcome::Kept),
            (
                12,
                Outcome::Broken(format!(
                    "no branch read that holds commit {RELEASED} is protected"
                ))
            ),
            (
                13,
                Outcome::CannotTell(format!(
                    "no branch read holds commit {elsewhere}, and it may be on a branch the collection did not read"
                ))
            ),
            (14, Outcome::Kept),
            (
                15,
                Outcome::CannotTell(
                    "its commit could not be read (github's answer names no commit it deployed)"
                        .into()
                )
            ),
            (
                16,
                Outcome::NotApplicable(
                    "it never ran: its status went from waiting to failure".into()
                )
            ),
        ])
    );
    // a commit a release was made from isn't compared again.
    let compared = transcripts
        .iter()
        .filter(|transcript| transcript.contents.resource == "github/comparison/v1")
        .count();
    assert_eq!(compared, 8 + 2);
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}
