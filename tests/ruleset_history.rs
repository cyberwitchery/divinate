//! the history of the rulesets that govern a branch, read for the period.
//!
//! the history and version bodies are written from the schema in github's
//! rest api description and were not read from a live server: github answers
//! the app's token 403 for them, asking for `administration=write`.

use std::collections::BTreeMap;

use divinate::facts::summary;
use divinate::model::aspect::RULES_HISTORY;
use divinate::model::Statement;
use divinate::record::{self, Collection};
use divinate::transcript::Transcript;
use divinate::verify;
use serde_json::Value;

mod common;

const API: &str = "https://api.github.com/repos/example/service";
const ORGANISATION: &str = "https://api.github.com/orgs/example/rulesets/26609762/history";
const FROM: &str = "2026-01-01T00:00:00Z";
const NOW: &str = "2026-03-27T00:00:00Z";
const BRANCH: &str = "github:example/service@main";
const RULES: &str = r#"[{"type":"pull_request","parameters":{"required_approving_review_count":1},"ruleset_source_type":"Repository","ruleset_source":"example/service","ruleset_id":25620041},{"type":"required_status_checks","parameters":{"required_status_checks":[{"context":"ci"}]},"ruleset_source_type":"Organization","ruleset_source":"example","ruleset_id":26609762}]"#;
const DENIED: &str = r#"{"message":"Resource not accessible by integration"}"#;

type Responses = BTreeMap<String, (u16, String)>;

/// a repository with no work in the period. main is governed by a repository
/// ruleset whose history lists `versions`, and an organisation one github hides.
fn repository(versions: &[(u64, &str)]) -> Responses {
    let mut responses = Responses::new();
    let mut answer = |url: String, status: u16, body: &str| {
        responses.insert(url, (status, body.to_owned()));
    };
    answer(
        API.into(),
        200,
        r#"{"id":7,"name":"service","owner":{"id":1,"login":"example","type":"Organization"},"visibility":"private","archived":false,"fork":false,"default_branch":"main"}"#,
    );
    answer(
        format!("{API}/branches/main/protection"),
        404,
        r#"{"message":"Branch not protected"}"#,
    );
    answer(
        format!("{API}/rules/branches/main?per_page=100"),
        200,
        RULES,
    );
    answer(
        format!("{API}/rulesets/25620041"),
        200,
        &ruleset(25_620_041, "Repository", "example/service"),
    );
    answer(
        format!("{API}/rulesets/26609762"),
        200,
        &ruleset(26_609_762, "Organization", "example"),
    );
    answer(format!("{ORGANISATION}?per_page=100"), 403, DENIED);
    answer(
        format!("{API}/activity?ref=refs%2Fheads%2Fmain&time_period=quarter&per_page=100"),
        200,
        "[]",
    );
    answer(
        format!("{API}/rulesets/rule-suites?ref=refs%2Fheads%2Fmain&time_period=month&rule_suite_result=bypass&per_page=100"),
        200,
        "[]",
    );
    answer(
        format!("{API}/issues?state=all&sort=created&direction=asc&per_page=100&since=2026-01-01T00%3A00%3A00Z"),
        200,
        "[]",
    );
    for path in [
        "releases?per_page=100",
        "deployments?per_page=100",
        "code-scanning/alerts?state=all&per_page=100",
        "dependabot/alerts?per_page=100",
        "secret-scanning/alerts?per_page=100",
    ] {
        answer(format!("{API}/{path}"), 200, "[]");
    }
    let listed = versions
        .iter()
        .map(|(id, at)| {
            format!(r#"{{"version_id":{id},"actor":{{"id":5,"type":"User"}},"updated_at":"{at}"}}"#)
        })
        .collect::<Vec<_>>();
    answer(
        format!("{API}/rulesets/25620041/history?per_page=100"),
        200,
        &format!("[{}]", listed.join(",")),
    );
    responses
}

fn ruleset(id: u64, level: &str, source: &str) -> String {
    format!(
        r#"{{"id":{id},"name":"main","target":"branch","source_type":"{level}","source":"{source}","enforcement":"active","created_at":"2025-09-01T10:00:00.000+02:00","updated_at":"2026-03-26T10:00:00.000+01:00"}}"#
    )
}

/// one version of the repository's ruleset, as github returns it.
fn version(responses: &mut Responses, id: u64, at: &str, enforcement: &str, approvals: u64) {
    responses.insert(
        format!("{API}/rulesets/25620041/history/{id}"),
        (
            200,
            format!(
                r#"{{"version_id":{id},"actor":{{"id":5,"type":"User"}},"updated_at":"{at}","state":{{"id":25620041,"name":"main","target":"branch","source_type":"Repository","source":"example/service","enforcement":"{enforcement}","conditions":{{"ref_name":{{"include":["~DEFAULT_BRANCH"],"exclude":[]}}}},"rules":[{{"type":"pull_request","parameters":{{"required_approving_review_count":{approvals}}}}}]}}}}"#
            ),
        ),
    );
}

fn collect(
    responses: &Responses,
    pages: &BTreeMap<String, (String, String)>,
) -> (Collection, Vec<Transcript>) {
    common::collect("github:example/service", FROM, NOW, |url| {
        match pages.get(url) {
            Some((next, body)) => (
                200,
                BTreeMap::from([("link".into(), format!("<{next}>; rel=\"next\""))]),
                body.clone(),
            ),
            None => common::answer(responses.get(url), url),
        }
    })
}

fn history(collection: &Collection) -> &Statement {
    collection.statement_about(BRANCH, RULES_HISTORY).unwrap()
}

fn read(statement: &Statement) -> &Value {
    statement.reading.value().unwrap()
}

#[test]
fn each_version_of_the_period_and_the_one_before_it_is_read_and_recorded() {
    // version 2 was made at the period's start, written in another offset.
    let mut responses = repository(&[
        (2, "2026-01-01T01:00:00+01:00"),
        (1, "2025-09-01T08:00:00Z"),
    ]);
    let first = format!("{API}/rulesets/25620041/history?per_page=100");
    let second = format!("{first}&page=2");
    let moved = responses.remove(&first).unwrap();
    responses.insert(second.clone(), moved);
    let newest = r#"[{"version_id":4,"actor":{"id":5,"type":"User"},"updated_at":"2026-03-26T09:00:00Z"},{"version_id":3,"actor":{"id":5,"type":"User"},"updated_at":"2026-02-10T09:00:00Z"}]"#;
    let pages = BTreeMap::from([(first, (second, newest.to_owned()))]);
    version(
        &mut responses,
        2,
        "2026-01-01T01:00:00+01:00",
        "disabled",
        2,
    );
    version(&mut responses, 3, "2026-02-10T09:00:00Z", "active", 2);
    version(&mut responses, 4, "2026-03-26T09:00:00Z", "active", 1);
    let (collection, transcripts) = collect(&responses, &pages);

    let statement = history(&collection);
    assert_eq!(
        summary(statement),
        "ruleset 25620041 changed 2 times; organisation ruleset 26609762 not read"
    );
    assert_eq!(
        statement.note.as_deref(),
        Some("the history of organisation ruleset 26609762 is not known")
    );
    let rulesets = read(statement)["rulesets"].as_array().unwrap();
    let ours = &rulesets[0]["history"];
    assert_eq!(ours["created_at"], "2025-09-01T10:00:00.000+02:00");
    assert_eq!(ours["updated_at"], "2026-03-26T10:00:00.000+01:00");
    assert_eq!(ours["before"]["version"], 2);
    assert_eq!(ours["before"]["enforcement"], "disabled");
    let changes = ours["changes"].as_array().unwrap();
    let made = changes
        .iter()
        .map(|change| {
            (
                change["version"].as_u64().unwrap(),
                change["actor"]["type"].as_str().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(made, [(3, "User"), (4, "User")]);
    assert_eq!(changes[0]["target"], "branch");
    assert_eq!(
        changes[1]["rules"][0]["parameters"]["required_approving_review_count"],
        1
    );
    assert_eq!(
        changes[0]["conditions"]["ref_name"]["include"][0],
        "~DEFAULT_BRANCH"
    );
    assert_eq!(
        rulesets[1]["gap"],
        "permission denied: HTTP 403: Resource not accessible by integration"
    );

    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    let report = verify::verify(state.path()).unwrap();
    assert_eq!(report.collections, 1);
    // the rules, both rulesets, both histories, and the three versions read.
    assert_eq!(statement.transcripts.len(), 8);
}

#[test]
fn a_history_github_does_not_show_is_a_gap_with_its_reason() {
    let mut responses = repository(&[]);
    responses.insert(
        format!("{API}/rulesets/25620041/history?per_page=100"),
        (404, r#"{"message":"Not Found"}"#.to_owned()),
    );
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    assert_eq!(
        statement.reading.gap_reason(),
        Some("ruleset 25620041: not found, or not visible to this credential: HTTP 404: Not Found; organisation ruleset 26609762: permission denied: HTTP 403: Resource not accessible by integration")
    );
}

#[test]
fn a_ruleset_unchanged_in_the_period_is_known_by_the_version_before_it() {
    let mut responses = repository(&[(1, "2025-09-01T08:00:00Z")]);
    version(&mut responses, 1, "2025-09-01T08:00:00Z", "active", 1);
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    assert!(summary(&statement).starts_with("ruleset 25620041 unchanged;"));
    assert_eq!(
        read(&statement)["rulesets"][0]["history"]["before"]["version"],
        1
    );
}

#[test]
fn too_many_versions_are_a_gap_and_none_of_them_is_read() {
    let made = (1..=21)
        .map(|day| (day, format!("2026-02-{day:02}T09:00:00Z")))
        .collect::<Vec<_>>();
    let made = made
        .iter()
        .map(|(id, at)| (*id, at.as_str()))
        .collect::<Vec<_>>();
    let responses = repository(&made);
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    assert_eq!(
        statement.reading.gap_reason(),
        Some("ruleset 25620041: 21 versions are needed, more than the 20 divinate reads; organisation ruleset 26609762: permission denied: HTTP 403: Resource not accessible by integration")
    );
}

#[test]
fn a_version_that_cannot_be_read_leaves_its_ruleset_unknown() {
    let mut responses = repository(&[(2, "2026-02-10T09:00:00Z"), (1, "2025-09-01T08:00:00Z")]);
    version(&mut responses, 1, "2025-09-01T08:00:00Z", "active", 1);
    responses.insert(
        format!("{API}/rulesets/25620041/history/2"),
        (403, DENIED.to_owned()),
    );
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    assert_eq!(
        statement.reading.gap_reason(),
        Some("ruleset 25620041: version 2: permission denied: HTTP 403: Resource not accessible by integration; organisation ruleset 26609762: permission denied: HTTP 403: Resource not accessible by integration")
    );
}

#[test]
fn only_a_readable_repository_or_organisation_ruleset_has_its_history_read() {
    let mut responses = repository(&[]);
    responses.remove(&format!("{API}/rulesets/25620041/history?per_page=100"));
    responses.remove(&format!("{ORGANISATION}?per_page=100"));
    responses.insert(format!("{API}/rulesets/25620041"), (403, DENIED.to_owned()));
    responses.insert(
        format!("{API}/rulesets/26609762"),
        (200, ruleset(26_609_762, "Enterprise", "example-enterprise")),
    );
    let (collection, transcripts) = collect(&responses, &BTreeMap::new());
    assert!(!transcripts
        .iter()
        .any(|transcript| transcript.contents.resource == "github/ruleset-history/v1"));
    assert_eq!(
        history(&collection).reading.gap_reason(),
        Some("ruleset 25620041: permission denied: HTTP 403: Resource not accessible by integration; organisation ruleset 26609762: its history was not read")
    );
}

#[test]
fn twenty_versions_are_read_and_the_one_before_the_period_counts_toward_them() {
    let mut made = vec![(1, "2025-12-01T09:00:00Z".to_owned())];
    made.extend((2..=20).map(|id| (id, format!("2026-02-{id:02}T09:00:00Z"))));
    let mut listed = made
        .iter()
        .map(|(id, at)| (*id, at.as_str()))
        .collect::<Vec<_>>();
    let mut responses = repository(&listed);
    for (id, at) in &made {
        version(&mut responses, *id, at, "active", 1);
    }
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    let ours = &read(&statement)["rulesets"][0]["history"];
    assert_eq!(ours["before"]["version"], 1);
    assert_eq!(ours["changes"].as_array().unwrap().len(), 19);

    listed.push((21, "2026-02-21T09:00:00Z"));
    let statement = history(&collect(&repository(&listed), &BTreeMap::new()).0).clone();
    assert!(statement
        .reading
        .gap_reason()
        .unwrap()
        .starts_with("ruleset 25620041: 21 versions are needed"));
}

#[test]
fn a_version_made_after_the_period_is_neither_read_nor_recorded() {
    let mut responses = repository(&[
        (3, "2026-03-28T00:00:00Z"),
        (2, NOW),
        (1, "2025-09-01T08:00:00Z"),
    ]);
    version(&mut responses, 1, "2025-09-01T08:00:00Z", "active", 1);
    version(&mut responses, 2, NOW, "active", 2);
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    let changes = &read(&statement)["rulesets"][0]["history"]["changes"];
    assert_eq!(changes.as_array().unwrap().len(), 1);
    assert_eq!(changes[0]["version"], 2);
    assert_eq!(changes[0]["updated_at"], NOW);
}

#[test]
fn rules_that_cannot_be_read_make_the_history_a_gap() {
    let mut responses = repository(&[]);
    responses.insert(
        format!("{API}/rules/branches/main?per_page=100"),
        (403, DENIED.to_owned()),
    );
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    assert_eq!(
        statement.reading.gap_reason(),
        Some("branch rules could not be read (permission denied: HTTP 403: Resource not accessible by integration)")
    );
}

#[test]
fn a_version_that_does_not_say_when_it_was_made_leaves_its_ruleset_unknown() {
    let mut responses = repository(&[]);
    responses.insert(
        format!("{API}/rulesets/25620041/history?per_page=100"),
        (
            200,
            r#"[{"version_id":2,"actor":{"id":5,"type":"User"}},{"version_id":1,"actor":{"id":5,"type":"User"},"updated_at":"2025-09-01T08:00:00Z"}]"#.to_owned(),
        ),
    );
    let statement = history(&collect(&responses, &BTreeMap::new()).0).clone();
    assert_eq!(
        statement.reading.gap_reason(),
        Some("ruleset 25620041: a version does not say when it was made; organisation ruleset 26609762: permission denied: HTTP 403: Resource not accessible by integration")
    );
}

/// main's repository ruleset, made at `made`, has one version listed: in the period.
fn made_at(made: Option<&str>) -> Responses {
    let mut responses = repository(&[(3, "2026-02-10T09:00:00Z")]);
    version(&mut responses, 3, "2026-02-10T09:00:00Z", "active", 2);
    let made = made.map_or(String::new(), |at| format!(r#""created_at":"{at}","#));
    let body = ruleset(25_620_041, "Repository", "example/service")
        .replace(r#""created_at":"2025-09-01T10:00:00.000+02:00","#, &made);
    responses.insert(format!("{API}/rulesets/25620041"), (200, body));
    responses
}

#[test]
fn a_ruleset_made_by_the_start_with_no_version_listed_by_it_is_a_gap() {
    for made in [
        "2025-09-01T10:00:00.000+02:00",
        "2026-01-01T01:00:00.000+01:00",
    ] {
        let (collection, transcripts) = collect(&made_at(Some(made)), &BTreeMap::new());
        assert_eq!(
            history(&collection).reading.gap_reason(),
            Some("ruleset 25620041: its history does not reach the start of the period; organisation ruleset 26609762: permission denied: HTTP 403: Resource not accessible by integration"),
            "made {made}"
        );
        let state = tempfile::tempdir().unwrap();
        record::store(state.path(), &collection, &transcripts).unwrap();
        verify::verify(state.path()).unwrap();
    }

    let statement = history(
        &collect(
            &made_at(Some("2026-02-10T10:00:00.000+01:00")),
            &BTreeMap::new(),
        )
        .0,
    )
    .clone();
    let ours = &read(&statement)["rulesets"][0]["history"];
    assert!(ours["before"].is_null());
    assert_eq!(ours["changes"][0]["version"], 3);
}

#[test]
fn a_ruleset_that_does_not_say_when_it_was_made_is_a_gap_without_a_version_by_the_start() {
    for made in [None, Some("yesterday")] {
        let statement = history(&collect(&made_at(made), &BTreeMap::new()).0).clone();
        assert_eq!(
            statement.reading.gap_reason(),
            Some("ruleset 25620041: the ruleset does not say when it was made; organisation ruleset 26609762: permission denied: HTTP 403: Resource not accessible by integration"),
            "made {made:?}"
        );
    }
}

#[test]
fn a_version_listed_on_two_pages_is_recorded_once() {
    let mut responses = repository(&[(3, "2026-02-10T09:00:00Z"), (2, "2025-12-01T09:00:00Z")]);
    let first = format!("{API}/rulesets/25620041/history?per_page=100");
    let second = format!("{first}&page=2");
    let moved = responses.remove(&first).unwrap();
    responses.insert(second.clone(), moved);
    let newest = r#"[{"version_id":4,"actor":{"id":5,"type":"User"},"updated_at":"2026-03-26T09:00:00Z"},{"version_id":3,"actor":{"id":5,"type":"User"},"updated_at":"2026-02-10T09:00:00Z"}]"#;
    let pages = BTreeMap::from([(first, (second, newest.to_owned()))]);
    version(&mut responses, 2, "2025-12-01T09:00:00Z", "active", 2);
    version(&mut responses, 3, "2026-02-10T09:00:00Z", "active", 2);
    version(&mut responses, 4, "2026-03-26T09:00:00Z", "active", 1);
    let statement = history(&collect(&responses, &pages).0).clone();
    assert!(summary(&statement).starts_with("ruleset 25620041 changed 2 times;"));
    let changes = &read(&statement)["rulesets"][0]["history"]["changes"];
    let versions = changes
        .as_array()
        .unwrap()
        .iter()
        .map(|change| change["version"].as_u64().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(versions, [3, 4]);
}
