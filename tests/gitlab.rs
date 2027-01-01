//! a gitlab project read with its issues and merge requests, checked with the
//! same process definition a github repository is checked with.

use std::collections::BTreeMap;
use std::fs;

use divinate::facts::summary;
use divinate::model::{aspect, Statement};
use divinate::process::{self, Outcome};
use divinate::record::{self, Collection};
use divinate::source;
use divinate::source::gitlab::{HOLDERS, MERGE_BASE, PACKAGES, PACKAGE_FILES};
use divinate::transcript::Transcript;
use divinate::verify;
use serde_json::{json, Value};

mod common;

const API: &str = "https://gitlab.com/api/v4";
const NOW: &str = "2026-03-27T00:00:00Z";
const OPENED: &str = "created_after=2026-01-01T00%3A00%3A00Z&created_before=2026-03-27T00%3A00%3A00Z&order_by=created_at&sort=asc&per_page=100";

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

type Responses = BTreeMap<String, (u16, String)>;

fn user(id: u64) -> String {
    let name = match id {
        1_243_277 => "ghost1".into(),
        6768 => "ghost".into(),
        _ => format!("user{id}"),
    };
    format!(r#"{{"id":{id},"username":"{name}"}}"#)
}

/// a project with one security issue, answered, closed, and closed by a merge
/// request that `approver` approved.
fn project(approver: u64) -> Responses {
    let base = format!("{API}/projects/7");
    let issue = format!(
        r#"{{"id":101,"iid":1,"title":"t","state":"closed","labels":["security"],"author":{},"created_at":"2026-03-01T09:00:00.000Z","closed_at":"2026-03-20T16:00:00.000Z"}}"#,
        user(1)
    );
    let merge_request = format!(
        r#"{{"id":202,"iid":2,"project_id":7,"title":"c","state":"merged","labels":[],"author":{},"created_at":"2026-03-02T09:00:00.000Z","merged_at":"2026-03-19T12:00:00.000Z","closed_at":null,"target_branch":"main","sha":"3f467b9e7ed6241bf3052cdccd47f4c2aec6c924","merge_commit_sha":"af56d96fdbd7c26e9fc94336b6f50dcc6ceff484","squash_commit_sha":null,"references":{{"full":"example/platform/service!2"}}}}"#,
        user(2)
    );
    let ok = |body: String| (200, body);
    BTreeMap::from([
        (format!("{API}/groups/example%2Fplatform%2Fservice?with_projects=false"), (404, r#"{"message":"404 Group Not Found"}"#.to_owned())),
        (format!("{API}/projects/example%2Fplatform%2Fservice"), ok(r#"{"id":7,"path_with_namespace":"example/platform/service","namespace":{"id":3,"kind":"group","full_path":"example/platform"},"visibility":"private","archived":false,"default_branch":"main","only_allow_merge_if_pipeline_succeeds":true}"#.to_owned())),
        (format!("{base}/protected_branches?per_page=100"), ok("[]".to_owned())),
        (format!("{base}/approvals"), ok(r#"{"approvals_before_merge":0}"#.to_owned())),
        (format!("{base}/approval_rules?per_page=100"), ok("[]".to_owned())),
        (format!("{base}/issues?scope=all&{OPENED}"), ok(format!("[{issue}]"))),
        (format!("{base}/merge_requests?scope=all&state=all&{OPENED}"), ok(format!("[{merge_request}]"))),
        (format!("{base}/issues/1/notes?sort=asc&per_page=100"), ok(format!(
            r#"[{{"id":11,"system":true,"body":"changed the description","author":{},"created_at":"2026-03-01T09:05:00.000Z"}},{{"id":12,"system":false,"body":"on it","author":{},"created_at":"2026-03-03T10:00:00.000Z"}}]"#,
            user(1), user(3)
        ))),
        (format!("{base}/issues/1/resource_state_events?per_page=100"), ok(format!(
            r#"[{{"id":13,"state":"closed","user":{},"created_at":"2026-03-20T16:00:00.000Z"}}]"#, user(2)
        ))),
        (format!("{base}/issues/1/closed_by?per_page=100"), ok(format!("[{merge_request}]"))),
        (format!("{base}/merge_requests/2/notes?sort=asc&per_page=100"), ok("[]".to_owned())),
        (format!("{base}/merge_requests/2/resource_state_events?per_page=100"), ok(format!(
            r#"[{{"id":21,"state":"merged","user":{},"created_at":"2026-03-19T12:00:00.000Z","source_commit":null,"source_merge_request_id":null}}]"#, user(2)
        ))),
        (format!("{base}/merge_requests?scope=all&state=merged&updated_after=2026-01-01T00%3A00%3A00Z&order_by=updated_at&sort=asc&per_page=100"), ok(format!("[{merge_request}]"))),
        (format!("{base}/merge_requests/2/pipelines?per_page=100"), ok(r#"[{"id":32,"sha":"3f467b9e7ed6241bf3052cdccd47f4c2aec6c924","ref":"fix","source":"schedule","status":"failed","created_at":"2026-03-19T09:40:00.000Z","updated_at":"2026-03-19T09:50:00.000Z"},{"id":31,"sha":"3f467b9e7ed6241bf3052cdccd47f4c2aec6c924","ref":"fix","source":"merge_request_event","status":"success","created_at":"2026-03-19T09:00:00.000Z","updated_at":"2026-03-19T09:30:00.000Z"},{"id":30,"sha":"1111111111111111111111111111111111111111","ref":"fix","status":"failed","created_at":"2026-03-18T09:00:00.000Z","updated_at":"2026-03-18T09:30:00.000Z"}]"#.to_owned())),
        // the first push merged the merge request, the second went around one,
        // and the third was to another branch.
        (format!("{base}/events?action=pushed&after=2025-12-31&before=2026-03-28&sort=asc&per_page=100"), ok(format!(
            r#"[{{"id":41,"action_name":"pushed to","author":{by},"created_at":"2026-03-19T12:00:00.000Z","push_data":{{"action":"pushed","ref_type":"branch","ref":"main","commit_to":"af56d96fdbd7c26e9fc94336b6f50dcc6ceff484"}}}},{{"id":42,"action_name":"pushed to","author":{by},"created_at":"2026-02-10T12:00:00.000Z","push_data":{{"action":"pushed","ref_type":"branch","ref":"main","commit_to":"2adc745e20d7a07fb7f177853d3e78a95b007aef"}}}},{{"id":43,"action_name":"pushed to","author":{by},"created_at":"2026-02-11T12:00:00.000Z","push_data":{{"action":"pushed","ref_type":"branch","ref":"fix","commit_to":"3f467b9e7ed6241bf3052cdccd47f4c2aec6c924"}}}}]"#,
            by = user(2)
        ))),
        (format!("{base}/merge_requests/2/diffs?per_page=100"), ok(r#"[{"old_path":"auth/login.rb","new_path":"auth/login.rb","diff":"@@"},{"old_path":"docs/old.md","new_path":"docs/new.md","diff":"@@"}]"#.to_owned())),
        (format!("{base}/releases?per_page=100"), ok(r#"[{"tag_name":"v2.0.0","name":"two","released_at":"2026-03-20T10:00:00.000Z","upcoming_release":false,"author":{"id":2,"username":"user2"},"assets":{"links":[{"id":1,"name":"sbom","url":"https://example.test/sbom.json","link_type":"other"}]}}]"#.to_owned())),
        (format!("{base}/pipelines/31/jobs?per_page=100"), ok(r#"[{"id":313,"name":"deploy","status":"manual","finished_at":null},{"id":312,"name":"secret-scan","status":"failed","finished_at":"2026-03-19T09:20:00.000Z"},{"id":311,"name":"sast","status":"success","finished_at":"2026-03-19T09:25:00.000Z"}]"#.to_owned())),
        (format!("{base}/merge_requests/2/approvals"), ok(format!(
            r#"{{"approved_by":[{{"user":{},"approved_at":"2026-03-19T11:00:00.000Z"}}]}}"#, user(approver)
        ))),
    ])
}

/// a list goes on with the page 2 the responses hold for it, if any.
fn collect(responses: &Responses) -> (Collection, Vec<Transcript>) {
    let scope = "gitlab:example/platform/service";
    common::collect(scope, "2026-01-01T00:00:00Z", NOW, |url| {
        let (status, mut headers, body) = common::answer(responses.get(url), url);
        let next = format!("{url}&page=2");
        if responses.contains_key(&next) {
            headers.insert("link".into(), format!("<{next}>; rel=\"next\""));
        }
        (status, headers, body)
    })
}

fn outcomes(collection: &Collection) -> Vec<&'static str> {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("process.yaml");
    fs::write(&path, DEFINITION).unwrap();
    let report = process::check(&process::load(&path).unwrap(), collection, &[]).unwrap();
    assert_eq!(report.rows.len(), 1);
    assert_eq!(report.rows[0].item, "gitlab:example/platform/service#1");
    report.rows[0].outcomes.iter().map(Outcome::label).collect()
}

#[test]
fn a_project_is_read_when_the_path_names_no_group() {
    let (collection, transcripts) = collect(&project(3));
    let derived = &collection.contents.derived;
    let service = derived.named("gitlab:example/platform/service").unwrap();
    assert_eq!(
        (service.uid.as_str(), service.native_kind.as_str()),
        ("gitlab.com/repository/7", "project")
    );
    assert_eq!(
        derived
            .entity(service.parent.as_deref().unwrap())
            .unwrap()
            .name,
        "gitlab:example/platform"
    );
    let state =
        |name: &str, aspect: &str| summary(collection.statement_about(name, aspect).unwrap());
    assert_eq!(
        state("gitlab:example/platform/service", aspect::TICKETS),
        "1 ticket"
    );
    assert_eq!(
        state("gitlab:example/platform/service", aspect::CHANGES),
        "1 change"
    );
    assert_eq!(
        state(
            "gitlab:example/platform/service@main",
            aspect::REQUIRED_CHECKS
        ),
        "pipeline (project setting)"
    );
    // the merge request is named as gitlab names it, and identified by its global id.
    let change = derived.named("gitlab:example/platform/service!2").unwrap();
    assert_eq!(
        (change.uid.as_str(), change.native_kind.as_str()),
        ("gitlab.com/change/202", "merge request")
    );
    // a system note is not a comment. the one in the fixture says nothing the
    // record keeps.
    let comments = derived
        .entities
        .iter()
        .filter(|entity| entity.kind == "comment")
        .count();
    assert_eq!(comments, 1);
    assert_eq!(
        state("gitlab:example/platform/service", aspect::MERGED_CHANGES),
        "1 change"
    );
    let kinds = |parent: &str, kind: &str| {
        derived
            .entities
            .iter()
            .filter(|entity| entity.parent.as_deref() == Some(parent) && entity.kind == kind)
            .count()
    };
    let about = derived.statement(&change.uid, aspect::CHANGE).unwrap();
    let value = about.reading.value().unwrap();
    assert_eq!(value["target_branch"], "main");
    assert_eq!(value["targets_default_branch"], true);
    // the pipeline on the newest commit passed. the one that failed ran on an
    // earlier commit. of the three jobs of the pipeline that counts, one
    // passed, one failed, and one never ran.
    assert_eq!(kinds(&change.uid, "check passed"), 2);
    assert_eq!(kinds(&change.uid, "check failed"), 1);
    let named = |name: &str| {
        derived
            .entities
            .iter()
            .find(|entity| entity.parent.as_deref() == Some(&change.uid) && entity.name == name)
            .map(|entity| entity.kind.as_str())
    };
    assert_eq!(named("sast"), Some("check passed"));
    assert_eq!(named("secret-scan"), Some("check failed"));
    assert_eq!(named("deploy"), None);
    // of the two pushes to the default branch, one ends on the merge commit.
    let branch = derived
        .named("gitlab:example/platform/service@main")
        .unwrap();
    assert_eq!(kinds(&branch.uid, "merge"), 1);
    assert_eq!(kinds(&branch.uid, "push"), 1);

    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    verify::verify(state.path()).unwrap();
}

#[test]
fn the_definition_written_for_github_checks_a_gitlab_project() {
    assert_eq!(outcomes(&collect(&project(3)).0), ["kept", "kept", "kept"]);
    // the merge request's own author approving it does not count.
    assert_eq!(
        outcomes(&collect(&project(2)).0),
        ["kept", "kept", "broken"]
    );
}

#[test]
fn an_approver_is_a_person_or_a_bot_when_gitlab_says_so_anywhere() {
    // the approvals name an account without `bot`. other responses have it.
    let outcome = |said: &str| {
        let mut responses = project(3);
        let notes = responses
            .get_mut(&format!(
                "{API}/projects/7/issues/1/notes?sort=asc&per_page=100"
            ))
            .unwrap();
        let author = user(3);
        assert!(notes.1.contains(&author));
        notes.1 = notes
            .1
            .replace(&author, &author.replace('}', &format!("{said}}}")));
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("process.yaml");
        fs::write(&path, DEFINITION.replace("someone else", "another person")).unwrap();
        let (collection, _) = collect(&responses);
        let report = process::check(&process::load(&path).unwrap(), &collection, &[]).unwrap();
        report.rows[0].outcomes[2].clone()
    };
    assert_eq!(outcome(r#","bot":false"#), Outcome::Kept);
    assert_eq!(outcome(r#","bot":true"#).label(), "broken");
    assert_eq!(outcome("").label(), "cannot tell");
}

#[test]
fn one_unreadable_reading_about_an_item_leaves_its_steps_unknown() {
    let mut responses = project(3);
    let denied = (403, r#"{"message":"403 Forbidden"}"#.to_owned());
    responses.insert(
        format!("{API}/projects/7/merge_requests/2/approvals"),
        denied.clone(),
    );
    assert_eq!(
        outcomes(&collect(&responses).0),
        ["kept", "kept", "cannot tell"]
    );
    responses.insert(
        format!("{API}/projects/7/issues/1/resource_state_events?per_page=100"),
        denied,
    );
    assert_eq!(
        outcomes(&collect(&responses).0),
        ["cannot tell", "cannot tell", "n/a"]
    );
}

#[test]
fn a_scope_names_its_source() {
    assert_eq!(
        source::for_scope("github:example").unwrap().0.name(),
        "github"
    );
    assert_eq!(
        source::for_scope("gitlab:example/platform").unwrap().1,
        "example/platform"
    );
    let unknown = source::for_scope("bitbucket:example")
        .err()
        .unwrap()
        .to_string();
    assert!(unknown.contains("github:<organisation>") && unknown.contains("gitlab:<group>"));
    assert!(unknown.contains("azure:<organisation>/<project>"));
    assert!(source::for_scope("example").is_err());
}

#[test]
fn approvals_over_time_come_from_the_notes_gitlab_keeps() {
    let mut responses = project(3);
    let base = format!("{API}/projects/7");
    let note = |id: u64, body: &str, by: u64, at: &str| {
        format!(
            r#"{{"id":{id},"system":true,"body":"{body}","author":{},"created_at":"{at}"}}"#,
            user(by)
        )
    };
    // user 4 approved and took it back before the merge. the approvals
    // gitlab lists today do not show that it ever happened.
    responses.insert(
        format!("{base}/merge_requests/2/notes?sort=asc&per_page=100"),
        (
            200,
            format!(
                "[{}]",
                [
                    note(
                        51,
                        "approved this merge request",
                        4,
                        "2026-03-18T10:00:00.000Z"
                    ),
                    note(
                        52,
                        "unapproved this merge request",
                        4,
                        "2026-03-18T11:00:00.000Z"
                    ),
                    note(
                        53,
                        "added 1 commit\\n\\n<ul><li>3f467b9e - fix</li></ul>",
                        2,
                        "2026-03-19T11:30:00.000Z"
                    ),
                ]
                .join(",")
            ),
        ),
    );
    let (collection, _) = collect(&responses);
    let derived = &collection.contents.derived;
    let change = derived.named("gitlab:example/platform/service!2").unwrap();
    let kinds = |kind: &str| {
        derived
            .entities
            .iter()
            .filter(|entity| entity.parent.as_deref() == Some(&change.uid) && entity.kind == kind)
            .count()
    };
    assert_eq!(kinds("approval"), 2);
    assert_eq!(kinds("approval withdrawn"), 1);
    assert_eq!(kinds("commit"), 1);
    // user 3's approval at 11:00 on the 19th came before the last commit.
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("process.yaml");
    fs::write(
        &path,
        "process: p\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: fresh\n    event: approval\n    by: someone else\n    after: commit\n    before: merge\n  - name: two\n    event: approval\n    by: someone else\n    at least: 2\n    before: merge\n",
    )
    .unwrap();
    let report = process::check(&process::load(&path).unwrap(), &collection, &[]).unwrap();
    let labels = report.rows[0]
        .outcomes
        .iter()
        .map(Outcome::label)
        .collect::<Vec<_>>();
    // and the approval that was taken back is not a second approval.
    assert_eq!(labels, ["broken", "broken"]);
}

/// `hour` hours into 2026-03-18, as gitlab writes it.
fn hour(hour: u64) -> String {
    format!("2026-03-{}T{:02}:00:00.000Z", 18 + hour / 24, hour % 24)
}

/// a note such as `10 4 approves`: the hour, the account, and what it did.
fn note(short: &str) -> String {
    let words = short.trim().splitn(4, ' ').collect::<Vec<_>>();
    let (at, by) = (words[0].parse().unwrap(), words[1].parse().unwrap());
    let body = match words[2..] {
        ["approves"] => "approved this merge request".into(),
        ["unapproves"] => "unapproved this merge request".into(),
        ["asks"] => "requested changes".into(),
        ["commits"] => "added 1 commit".into(),
        ["again", name] => format!("requested review from {name} and removed approval"),
        ["resets" | "quotes", names] => {
            format!("reset approvals from {names} by pushing to the branch")
        }
        _ => panic!("{short}"),
    };
    format!(
        r#"{{"id":{},"system":{},"body":"{body}","author":{},"created_at":"{}"}}"#,
        at * 10_000_000 + by,
        words[2] != "quotes",
        user(by),
        hour(at)
    )
}

/// merge request 2 with these notes and the approvals gitlab lists, as `10 4` for
/// one of account 4. user 2 closed a merged one at 12, opened it again at 13, and
/// merged it at 36.
fn recorded(state: &str, notes: &str, listed: &str) -> Collection {
    let each = |list: &str, one: &dyn Fn(&str) -> String| {
        let list = list.split(';').map(str::trim).filter(|one| !one.is_empty());
        list.map(one).collect::<Vec<_>>().join(",")
    };
    let approval = |short: &str| {
        let (at, by) = short.split_once(' ').unwrap();
        let (at, by) = (hour(at.parse().unwrap()), user(by.parse().unwrap()));
        format!(r#"{{"user":{by},"approved_at":"{at}"}}"#)
    };
    let happened = |short: &str| {
        let (at, state) = short.split_once(' ').unwrap();
        let (by, time) = (user(2), hour(at.parse().unwrap()));
        format!(r#"{{"id":{at},"state":"{state}","user":{by},"created_at":"{time}"}}"#)
    };
    let states = match state {
        "opened" => "",
        "closed" => "12 closed",
        _ => "12 closed; 13 reopened; 36 merged",
    };
    let mut responses = project(3);
    if state != "merged" {
        for (url, answer) in &mut responses {
            if url.contains("state=merged") || url.contains("action=pushed") {
                answer.1 = "[]".into();
            }
            answer.1 = answer
                .1
                .replace(r#""state":"merged""#, &format!(r#""state":"{state}""#))
                .replace(
                    r#""merged_at":"2026-03-19T12:00:00.000Z""#,
                    r#""merged_at":null"#,
                );
        }
    }
    for (what, answer) in [
        (
            "notes?sort=asc&per_page=100",
            format!("[{}]", each(notes, &note)),
        ),
        (
            "resource_state_events?per_page=100",
            format!("[{}]", each(states, &happened)),
        ),
        (
            "approvals",
            format!(r#"{{"approved_by":[{}]}}"#, each(listed, &approval)),
        ),
    ] {
        let url = format!("{API}/projects/7/merge_requests/2/{what}");
        assert!(responses.insert(url, (200, answer)).is_some());
    }
    collect(&responses).0
}

/// what a step that asks for an approval makes of such a merge request.
fn reviewed(step: &str, notes: &str, listed: &str) -> Outcome {
    let (state, keys) = match step {
        "merge" => ("merged", "by: someone else\n    before: merge"),
        "two" => (
            "merged",
            "by: someone else\n    at least: 2\n    before: merge",
        ),
        "fresh" => (
            "merged",
            "by: someone else\n    after: commit\n    before: merge",
        ),
        "person" => ("merged", "by: another person\n    before: merge"),
        "user5" => ("merged", "by: [user5]\n    before: merge"),
        "close" => ("merged", "by: someone else\n    before: closed"),
        // opened on 2026-03-02 at 09:00, so 17 days are over at hour 33.
        "within" => ("merged", "by: someone else\n    within: 17d"),
        "both" => (
            "merged",
            "by: someone else\n    at least: 2\n    within: 17d",
        ),
        "pushed" => (
            "merged",
            "by: someone else\n    after: commit\n    within: 17d",
        ),
        "longer" => ("merged", "by: someone else\n    within: 20d"),
        "due" => ("opened", "by: someone else\n    within: 30d"),
        state => (state, "by: someone else"),
    };
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("process.yaml");
    let text =
        "process: p\nitems:\n  kind: change\nsteps:\n  - name: reviewed\n    event: approval";
    fs::write(&path, format!("{text}\n    {keys}\n")).unwrap();
    let process = process::load(&path).unwrap();
    let mut report = process::check(&process, &recorded(state, notes, listed), &[]).unwrap();
    report.rows[0].outcomes.remove(0)
}

#[test]
fn an_approval_counts_as_long_as_gitlab_lets_it_stand() {
    // before the close, only the notes say when an approval was gone. the notes
    // of deleted accounts are 1243277's, and 6768 is someone called ghost.
    let table = "
        it stands                               | merge  | 10 4 approves                                       | 10 4 | kept
        listed without a note                   | merge  |                                                     | 10 4 | kept
        taken back                              | close  | 10 4 approves; 11 4 unapproves                      |      | broken
        asked for changes                       | close  | 10 4 approves; 11 4 asks                            |      | broken
        reset by a push                         | close  | 10 4 approves; 11 2 resets @user4                   |      | broken
        asked to review again                   | close  | 10 4 approves; 11 2 again @user4                    |      | broken
        three reset at once                     | close  | 9 4 approves; 9 5 approves; 9 6 approves; 11 2 resets @user4, @user5, and @user6 | | broken
        reset after the close                   | close  | 10 4 approves; 14 2 resets @user4                   |      | kept
        asked for changes after the close       | close  | 10 4 approves; 14 4 asks                            |      | kept
        given again after the close             | close  | 10 4 approves; 13 4 unapproves; 14 4 approves       | 14 4 | kept
        gone without a note                     | merge  | 10 4 approves                                       |      | broken
        gone without a note, at some time       | close  | 10 4 approves                                       |      | cannot tell
        gone, and maybe a bot's                 | person | 10 4 approves                                       |      | broken
        approved again after a reset            | merge  | 10 4 approves; 11 2 resets @user4; 14 4 approves    | 14 4 | kept
        approved again after asking for changes | merge  | 10 4 approves; 11 4 asks; 14 4 approves             | 14 4 | kept
        approved again, and gone without a note | merge  | 10 4 approves; 11 2 resets @user4; 14 4 approves    |      | broken
        one of two reset                        | merge  | 10 4 approves; 10 5 approves; 11 2 resets @user4    | 10 5 | kept
        one of two reset, and two needed        | two    | 10 4 approves; 10 5 approves; 11 2 resets @user4    | 10 5 | broken
        one of two gone without a note          | merge  | 10 4 approves; 10 5 approves                        | 10 5 | kept
        a reset of someone who never approved   | merge  | 10 4 approves; 11 2 resets @user9                   | 10 4 | kept
        a comment that reads like a reset       | merge  | 10 4 approves; 11 5 quotes @user4                   | 10 4 | kept
        asked for changes, and still listed     | merge  | 10 4 approves; 11 4 asks                            | 10 4 | broken
        asked for changes after the merge       | merge  | 10 4 approves; 37 4 asks                            | 10 4 | kept
        gone before that, without a note        | merge  | 10 4 approves; 37 4 asks                            |      | broken
        taken back after the merge              | merge  | 10 4 approves; 37 4 unapproves                      |      | kept
        taken back in the moment of the merge   | merge  | 10 4 approves; 36 4 unapproves                      |      | kept
        given in the moment of the merge        | merge  | 36 4 approves                                       | 36 4 | broken
        gone, then given and taken back after   | merge  | 10 4 approves; 37 4 approves; 38 4 unapproves       |      | broken
        gone, and given again after the merge   | merge  | 10 4 approves; 37 4 approves                        | 37 4 | broken
        the same, and when does not matter      | merged | 10 4 approves; 37 4 approves                        | 37 4 | kept
        given before a commit, noted after it   | fresh  | 15 2 commits; 16 4 approves                         | 14 4 | broken
        a deleted account                       | merge  | 10 1243277 approves                                 |      | cannot tell
        a deleted account, and what another did | merge  | 10 1243277 approves; 11 1243277 asks                |      | cannot tell
        a deleted account beside enough others  | merge  | 10 1243277 approves; 10 4 approves                  | 10 4 | kept
        a deleted account beside too few others | two    | 10 1243277 approves; 10 4 approves                  | 10 4 | cannot tell
        two deleted accounts                    | two    | 10 1243277 approves; 11 1243277 approves            |      | cannot tell
        a deleted account that may be user 5    | user5  | 10 1243277 approves                                 |      | cannot tell
        someone called ghost                    | merge  | 10 6768 approves                                    |      | broken
        in time, and reset after the deadline   | within | 10 4 approves; 34 2 resets @user4                   |      | kept
        in time, and asked for changes after it | within | 10 4 approves; 34 4 asks                            | 10 4 | kept
        in time, and taken back at the deadline | within | 10 4 approves; 33 4 unapproves                      |      | broken
        given at the deadline                   | within | 33 4 approves                                       | 33 4 | kept
        in time, reset, and again too late      | within | 10 4 approves; 11 2 resets @user4; 34 4 approves    | 34 4 | broken
        in time, and gone at some time          | within | 10 4 approves                                       |      | cannot tell
        gone at some time, and merged in time   | longer | 10 4 approves                                       |      | broken
        gone at some time, and still open       | due    | 10 4 approves                                       |      | pending
        two in time, and one reset later        | both   | 10 4 approves; 11 5 approves; 34 2 resets @user4    | 11 5 | kept
        two in time, and one gone at some time  | both   | 10 4 approves; 11 5 approves                        | 11 5 | cannot tell
        in time, and a commit after the deadline | pushed | 10 4 approves; 34 2 commits                         | 10 4 | broken
        open, and it stands                     | opened | 10 4 approves                                       | 10 4 | kept
        open, and gone without a note           | opened | 10 4 approves                                       |      | pending
        closed, and gone without a note         | closed | 10 4 approves                                       |      | broken";
    for row in table.lines().skip(1) {
        let columns = row.split('|').map(str::trim).collect::<Vec<_>>();
        let [case, step, notes, listed, expected] = columns[..] else {
            panic!("{row}");
        };
        let outcome = reviewed(step, notes, listed);
        assert_eq!(outcome.label(), expected, "{case}: {outcome:?}");
    }
    assert_eq!(
        reviewed("close", "10 4 approves", ""),
        Outcome::CannotTell(
            "the source does not say when the approval by gitlab:user4 was taken back".into()
        )
    );
    assert_eq!(
        reviewed("merge", "10 1243277 approves", ""),
        Outcome::CannotTell(
            "an approval is by an account that was deleted, and the source no longer says whether it stood".into()
        )
    );
}

#[test]
fn a_withdrawn_approval_is_recorded_under_its_reviewer() {
    let approvals = "9 4 approves; 9 5 approves; 9 1243277 approves; 11 2 resets @user4";
    let derived = recorded("merged", approvals, "").contents.derived;
    let withdrawn = derived
        .entities
        .iter()
        .filter(|entity| entity.kind == "approval withdrawn")
        .map(|entity| {
            let mut links = derived.relations.iter();
            let by = links.find(|link| link.from == entity.uid).unwrap();
            (derived.name(&by.to), entity.occurred_at.clone())
        })
        .collect::<Vec<_>>();
    // no note says when user 5's went, and nothing says that the deleted one's did.
    assert_eq!(
        withdrawn,
        [("gitlab:user4", Some(hour(11))), ("gitlab:user5", None)]
    );
}

#[test]
fn unreadable_jobs_leave_the_checks_unknown_and_the_reviews_standing() {
    let mut responses = project(3);
    responses.insert(
        format!("{API}/projects/7/pipelines/31/jobs?per_page=100"),
        (403, r#"{"message":"403 Forbidden"}"#.to_owned()),
    );
    let (collection, _) = collect(&responses);
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("process.yaml");
    fs::write(
        &path,
        "process: p\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: reviewed\n    event: approval\n    by: someone else\n    before: merge\n  - name: validated\n    event: check passed\n    before: merge\n",
    )
    .unwrap();
    let report = process::check(&process::load(&path).unwrap(), &collection, &[]).unwrap();
    let labels = report.rows[0]
        .outcomes
        .iter()
        .map(Outcome::label)
        .collect::<Vec<_>>();
    assert_eq!(labels, ["kept", "cannot tell"]);
}

/// the newest commit of the merge request, and one it had before.
const HEAD: &str = "3f467b9e7ed6241bf3052cdccd47f4c2aec6c924";
const EARLIER: &str = "1111111111111111111111111111111111111111";

/// a pipeline of the merge request, as gitlab lists it.
fn pipeline(id: u64, sha: &str, reference: &str, status: &str) -> String {
    format!(
        r#"{{"id":{id},"sha":"{sha}","ref":"{reference}","source":"merge_request_event","status":"{status}","created_at":"2026-03-19T09:00:00.000Z","updated_at":"2026-03-19T09:30:00.000Z"}}"#
    )
}

/// the project with other pipelines, each with one job called `test` that
/// ended the same way, and with the commits gitlab made to run them on, each
/// with the commit it was made from.
fn piped(pipelines: &[(u64, &str, &str, &str)], made: &[(&str, &str)]) -> Responses {
    let base = format!("{API}/projects/7");
    let mut responses = project(3);
    let listed = pipelines
        .iter()
        .map(|(id, sha, reference, status)| pipeline(*id, sha, reference, status))
        .collect::<Vec<_>>();
    responses.insert(
        format!("{base}/merge_requests/2/pipelines?per_page=100"),
        (200, format!("[{}]", listed.join(","))),
    );
    for (id, _, _, status) in pipelines {
        responses.insert(
            format!("{base}/pipelines/{id}/jobs?per_page=100"),
            (200, format!(r#"[{{"id":{id}1,"name":"test","status":"{status}","finished_at":"2026-03-19T09:25:00.000Z"}}]"#)),
        );
    }
    for (sha, from) in made {
        responses.insert(
            format!("{base}/repository/commits/{sha}?stats=false"),
            (200, format!(r#"{{"id":"{sha}","title":"Merge branch 'fix' into 'main'","parent_ids":["2adc745e20d7a07fb7f177853d3e78a95b007aef","{from}"]}}"#)),
        );
    }
    responses
}

/// whether the pipeline and its job passed before the merge. the collection
/// is also stored and derived again.
fn validated(responses: &Responses) -> [Outcome; 2] {
    let (collection, transcripts) = collect(responses);
    let directory = tempfile::tempdir().unwrap();
    record::store(directory.path(), &collection, &transcripts).unwrap();
    verify::verify(directory.path()).unwrap();
    let path = directory.path().join("process.yaml");
    fs::write(
        &path,
        "process: p\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: pipeline\n    event: check passed\n    named: [pipeline]\n    before: merge\n  - name: job\n    event: check passed\n    named: [test]\n    before: merge\n",
    )
    .unwrap();
    let mut report = process::check(&process::load(&path).unwrap(), &collection, &[]).unwrap();
    report.rows.remove(0).outcomes.try_into().unwrap()
}

fn passed(responses: &Responses) -> [&'static str; 2] {
    validated(responses).map(|outcome| outcome.label())
}

#[test]
fn a_pipeline_on_an_earlier_commit_says_nothing_of_a_merge_request() {
    let on_head = piped(&[(31, HEAD, "fix", "success")], &[]);
    assert_eq!(passed(&on_head), ["kept", "kept"]);
    // nothing ran on the newest commit.
    let before = piped(&[(30, EARLIER, "fix", "success")], &[]);
    assert_eq!(passed(&before), ["broken", "broken"]);
    // what ran on it failed, and a pipeline that was started again on the
    // earlier commit is the newest one.
    let again = [
        (30, EARLIER, "fix", "success"),
        (31, HEAD, "fix", "failed"),
        (32, EARLIER, "fix", "success"),
    ];
    assert_eq!(passed(&piped(&again, &[])), ["broken", "broken"]);
}

#[test]
fn a_pipeline_on_a_merge_gitlab_made_counts_for_the_commit_it_was_made_from() {
    const MADE: &str = "5547bf28fd5547bf28fd5547bf28fd5547bf28fd";
    let merged = [(31, MADE, "refs/merge-requests/2/merge", "success")];
    assert_eq!(passed(&piped(&merged, &[(MADE, HEAD)])), ["kept", "kept"]);
    assert_eq!(
        passed(&piped(&merged, &[(MADE, EARLIER)])),
        ["broken", "broken"]
    );
    // a commit that cannot be read leaves it open.
    let mut denied = piped(&merged, &[]);
    denied.insert(
        format!("{API}/projects/7/repository/commits/{MADE}?stats=false"),
        (403, r#"{"message":"403 Forbidden"}"#.to_owned()),
    );
    assert_eq!(passed(&denied), ["cannot tell", "cannot tell"]);
}

#[test]
fn a_merge_train_that_squashes_counts_after_a_pipeline_on_the_newest_commit() {
    // the commit a train made from a squashed one, which gitlab names nowhere.
    const MADE: &str = "456bf12911456bf12911456bf12911456bf12911";
    const SQUASHED: &str = "974715247e974715247e974715247e974715247e";
    let train = (32, MADE, "refs/merge-requests/2/train", "success");
    let made = [(MADE, SQUASHED)];
    let after = piped(&[(31, HEAD, "fix", "failed"), train], &made);
    assert_eq!(passed(&after), ["kept", "kept"]);
    let alone = piped(&[(30, EARLIER, "fix", "success"), train], &made);
    let unknown =
        "gitlab does not say which commit a pipeline of its merge train was for".to_owned();
    for outcome in validated(&alone) {
        let Outcome::CannotTell(reason) = outcome else {
            panic!("{outcome:?}")
        };
        assert!(reason.contains(&unknown), "{reason}");
    }
}

/// a merge commit, a squashed commit, one gitlab rebased, and one that belongs
/// to no merge request.
const MERGE: &str = "af56d96fdbd7c26e9fc94336b6f50dcc6ceff484";
const SQUASH: &str = "974715247e974715247e974715247e974715247e";
const REBASED: &str = "5547bf28fd5547bf28fd5547bf28fd5547bf28fd";
const DIRECT: &str = "2adc745e20d7a07fb7f177853d3e78a95b007aef";
/// when a merge request was merged, and when gitlab lists the push it made.
const MERGED: &str = "2026-03-19T12:00:02.000Z";
const PUSHED: &str = "2026-03-19T12:00:00.000Z";
/// what the state events of a merge request say gitlab merged itself.
const BY_GITLAB: &str = r#""source_commit":null,"source_merge_request_id":null"#;

/// a merged merge request: its number, its branch, when it was merged, and its
/// newest, merge, and squashed commits, empty where gitlab lists none.
type Merge<'a> = (u64, &'a str, &'a str, [&'a str; 3]);
/// a push to `main`: its number, when it was made, and the commit it ended on.
type Push<'a> = (u64, &'a str, &'a str);

/// the project with other merged merge requests, all opened before the period
/// and merged by gitlab, and other pushes.
fn updated(merges: &[Merge], pushes: &[Push]) -> Responses {
    let base = format!("{API}/projects/7");
    let mut responses = project(3);
    let commit = |sha: &str| serde_json::json!((!sha.is_empty()).then_some(sha));
    let mut listed = Vec::new();
    for (number, branch, at, [newest, merge, squash]) in merges {
        listed.push(format!(
            r#"{{"id":{number}00,"iid":{number},"title":"c","state":"merged","author":{},"created_at":"2025-12-01T09:00:00.000Z","merged_at":"{at}","target_branch":"{branch}","sha":{},"merge_commit_sha":{},"squash_commit_sha":{}}}"#,
            user(2), commit(newest), commit(merge), commit(squash)
        ));
        for (path, body) in [
            ("notes?sort=asc&per_page=100", "[]"),
            ("approvals", r#"{"approved_by":[]}"#),
            ("pipelines?per_page=100", "[]"),
            ("diffs?per_page=100", "[]"),
        ] {
            responses.insert(
                format!("{base}/merge_requests/{number}/{path}"),
                (200, body.to_owned()),
            );
        }
        merged_by(&mut responses, *number, at, BY_GITLAB);
    }
    let pushes = pushes.iter().map(|(id, at, commit)| {
        format!(
            r#"{{"id":{id},"author":{},"created_at":"{at}","push_data":{{"action":"pushed","ref_type":"branch","ref":"main","commit_to":"{commit}"}}}}"#,
            user(2)
        )
    });
    let pushes = pushes.collect::<Vec<_>>().join(",");
    for (url, (_, body)) in &mut responses {
        if url.contains("/merge_requests?scope=all&state=merged") {
            *body = format!("[{}]", listed.join(","));
        } else if url.contains("/merge_requests?scope=all&state=all") {
            *body = "[]".into();
        } else if url.contains("/events?action=pushed") {
            *body = format!("[{pushes}]");
        }
    }
    responses
}

fn state_events(number: u64) -> String {
    format!("{API}/projects/7/merge_requests/{number}/resource_state_events?per_page=100")
}

/// what the state event of a merge says of its source, after one from before
/// gitlab named any.
fn merged_by(responses: &mut Responses, number: u64, at: &str, source: &str) {
    let events = format!(
        r#"[{{"id":{number}0,"state":"reopened","user":{by},"created_at":"2024-01-02T09:00:00.000Z",{BY_GITLAB}}},{{"id":{number}1,"state":"merged","user":{by},"created_at":"{at}",{source}}}]"#,
        by = user(2)
    );
    responses.insert(state_events(number), (200, events));
}

/// where gitlab says which merged merge requests a commit belongs to.
fn belongs(commit: &str) -> String {
    let commit = format!("{API}/projects/7/repository/commits/{commit}");
    format!("{commit}/merge_requests?state=merged&per_page=100")
}

fn tied(numbers: &[u64]) -> (u16, String) {
    let named = numbers
        .iter()
        .map(|number| format!(r#"{{"id":{number}00}}"#));
    (200, format!("[{}]", named.collect::<Vec<_>>().join(",")))
}

fn forbidden() -> (u16, String) {
    (403, r#"{"message":"403 Forbidden"}"#.to_owned())
}

/// what [`direct`] says when it is not known who made the one merge.
fn unknown(reason: &str) -> (Vec<u64>, Outcome) {
    let what = "whether gitlab or a push by hand made 1 of its merges";
    let note = format!("it is not known {what} ({reason})");
    (vec![], Outcome::CannotTell(note))
}

/// the pushes to a branch the record calls direct, and what a rule against them
/// answers. the collection is also stored and derived again.
fn direct(responses: &Responses, branch: &str) -> (Vec<u64>, Outcome) {
    let (collection, transcripts) = collect(responses);
    let directory = tempfile::tempdir().unwrap();
    record::store(directory.path(), &collection, &transcripts).unwrap();
    verify::verify(directory.path()).unwrap();
    let derived = &collection.contents.derived;
    let name = format!("gitlab:example/platform/service@{branch}");
    let of = &derived.named(&name).unwrap().uid;
    let pushes = derived
        .entities
        .iter()
        .filter(|entity| entity.kind == "push" && entity.parent.as_deref() == Some(of))
        .map(|entity| entity.uid.rsplit('/').next().unwrap().parse().unwrap())
        .collect();
    let definition = "process: p\nbranches:\n  - name: reviewed\n    without: push\n";
    let definition = process::parse(definition, std::path::Path::new("inline")).unwrap();
    let report = process::check(&definition, &collection, &[]).unwrap();
    let row = report.branches.into_iter().find(|row| row.item == name);
    (pushes, row.unwrap().outcomes.remove(0))
}

#[test]
fn a_push_is_a_merge_when_gitlab_left_the_commit_of_one_with_it() {
    for (left, commits, commits_tell) in [
        (MERGE, [HEAD, MERGE, ""], false),
        (MERGE, [HEAD, MERGE, SQUASH], true),
        (SQUASH, [HEAD, "", SQUASH], true),
        (HEAD, [HEAD, "", ""], true),
    ] {
        let merge = [(3, "main", MERGED, commits)];
        let (pushes, outcome) = direct(&updated(&merge, &[(41, PUSHED, left)]), "main");
        assert_eq!((pushes, outcome), (vec![], Outcome::Kept), "{commits:?}");
        // it accounts for one push. a later one went back to its commit, and
        // the last one came after the period.
        let twice = [
            (41, PUSHED, left),
            (42, "2026-03-19T12:30:00.000Z", left),
            (43, "2026-03-27T09:00:00.000Z", DIRECT),
        ];
        let (pushes, outcome) = direct(&updated(&merge, &twice), "main");
        assert_eq!((pushes, outcome.label()), (vec![42], "broken"));
        // only a merge commit needs the state events.
        let mut denied = updated(&merge, &[(41, PUSHED, left)]);
        denied.insert(state_events(3), forbidden());
        let told = if commits_tell {
            (vec![], Outcome::Kept)
        } else {
            unknown("permission denied: HTTP 403: 403 Forbidden")
        };
        assert_eq!(direct(&denied, "main"), told, "{commits:?}");
    }
}

#[test]
fn a_push_that_only_ends_on_the_commit_of_a_merge_is_direct() {
    let by_hand = [HEAD, HEAD, ""];
    let merge_commit = [HEAD, MERGE, ""];
    let long_ago = "2025-11-03T10:00:00.000Z";
    for (what, merge, left) in [
        (
            "the commits, pushed by hand",
            (3, "main", MERGED, by_hand),
            HEAD,
        ),
        (
            "into another branch",
            (3, "develop", MERGED, merge_commit),
            MERGE,
        ),
        (
            "back to an old merge",
            (3, "main", long_ago, merge_commit),
            MERGE,
        ),
        (
            "the head of a squashed one",
            (3, "main", MERGED, [HEAD, "", SQUASH]),
            HEAD,
        ),
        ("nothing merged", (3, "main", MERGED, merge_commit), DIRECT),
    ] {
        let (pushes, outcome) = direct(&updated(&[merge], &[(41, PUSHED, left)]), "main");
        assert_eq!((pushes, outcome.label()), (vec![41], "broken"), "{what}");
    }
}

#[test]
fn the_state_events_say_who_made_a_merge_commit() {
    let merge = (3, "main", MERGED, [HEAD, MERGE, ""]);
    let push = (41, PUSHED, MERGE);
    let merged = updated(&[merge], &[push]);
    let said = |at: &str, source: &str| {
        let mut responses = merged.clone();
        merged_by(&mut responses, 3, at, source);
        direct(&responses, "main")
    };
    let by_push = format!(r#""source_commit":"{MERGE}","source_merge_request_id":null"#);
    assert_eq!(said(MERGED, &by_push).1.label(), "broken");
    let unsaid = "gitlab does not say what merged its merge request";
    let commit_only = r#""source_commit":null"#;
    assert_eq!(said(MERGED, commit_only), unknown(unsaid));
    // gitlab did not name sources yet.
    let earlier = "2024-04-17T12:00:00.000Z";
    assert_eq!(said(earlier, BY_GITLAB), unknown(unsaid));

    // gitlab merged 4, which held the commits of 3, into this branch or another.
    for (branch, answer) in [("main", "kept"), ("develop", "broken")] {
        let holds = (4, branch, MERGED, [EARLIER, MERGE, ""]);
        let mut stacked = updated(&[merge, holds], &[push]);
        let by_merge = r#""source_commit":null,"source_merge_request_id":400"#;
        merged_by(&mut stacked, 3, MERGED, by_merge);
        assert_eq!(direct(&stacked, "main").1.label(), answer, "{branch}");
    }

    // the period ends between the push and the merge.
    let late = (3, "main", "2026-03-27T00:00:01.000Z", [HEAD, MERGE, ""]);
    let late = updated(&[late], &[(41, "2026-03-26T23:59:59.000Z", MERGE)]);
    let unread = "the state events of its merge request were not read";
    assert_eq!(direct(&late, "main"), unknown(unread));

    // a push that is known to be direct breaks the rule all the same.
    let mut denied = updated(&[merge], &[push, (42, PUSHED, DIRECT)]);
    denied.insert(state_events(3), forbidden());
    let (pushes, outcome) = direct(&denied, "main");
    assert_eq!((pushes, outcome.label()), (vec![42], "broken"));
}

#[test]
fn gitlab_says_which_merge_request_a_rebased_commit_belongs_to() {
    let rebased = (3, "main", MERGED, [HEAD, "", ""]);
    let alone = updated(&[rebased], &[(41, PUSHED, REBASED)]);
    let answered = |answer: (u16, String)| {
        let mut responses = alone.clone();
        responses.insert(belongs(REBASED), answer);
        direct(&responses, "main")
    };
    assert_eq!(answered(tied(&[3])), (vec![], Outcome::Kept));
    for other in [tied(&[]), tied(&[5])] {
        let (pushes, outcome) = answered(other);
        assert_eq!((pushes, outcome.label()), (vec![41], "broken"));
    }
    let gone = (404, r#"{"message":"404 Commit Not Found"}"#.to_owned());
    let reason = "not found, or not visible to this credential: HTTP 404: 404 Commit Not Found";
    assert_eq!(answered(gone), unknown(reason));
    let reason = "permission denied: HTTP 403: 403 Forbidden";
    assert_eq!(answered(forbidden()), unknown(reason));
    // only a commit goes into a request.
    let odd = updated(&[rebased], &[(41, PUSHED, "../3")]);
    let reason = "gitlab was not asked which merge request it belongs to";
    assert_eq!(direct(&odd, "main"), unknown(reason));
}

#[test]
fn one_rebased_merge_accounts_for_the_push_nearest_to_it() {
    let rebased = (3, "main", MERGED, [HEAD, "", ""]);
    // a merge train merges one after another.
    let train = [rebased, (4, "main", MERGED, [EARLIER, "", ""])];
    let mut train = updated(&train, &[(41, PUSHED, REBASED), (42, PUSHED, SQUASH)]);
    train.insert(belongs(REBASED), tied(&[3]));
    train.insert(belongs(SQUASH), tied(&[4]));
    assert_eq!(direct(&train, "main"), (vec![], Outcome::Kept));
    // one of its commits was pushed by hand before: days, or minutes, or
    // minutes before the period ends.
    let late = "2026-03-27T00:05:00.000Z";
    for (merged, by_hand, pushed) in [
        (MERGED, "2026-03-10T12:00:00.000Z", PUSHED),
        (MERGED, "2026-03-19T11:50:00.000Z", PUSHED),
        (late, "2026-03-26T23:55:00.000Z", late),
    ] {
        let merge = (3, "main", merged, [HEAD, "", ""]);
        let pushes = [(41, by_hand, EARLIER), (42, pushed, REBASED)];
        let mut responses = updated(&[merge], &pushes);
        for commit in [EARLIER, REBASED] {
            responses.insert(belongs(commit), tied(&[3]));
        }
        let (pushes, outcome) = direct(&responses, "main");
        assert_eq!((pushes, outcome.label()), (vec![41], "broken"));
    }
}

#[test]
fn a_nearer_push_without_an_answer_may_be_the_merge() {
    // someone pushes a commit of the merge request just before the period ends,
    // and gitlab rebases and merges it just after.
    let merge = (3, "main", "2026-03-27T00:05:02.000Z", [HEAD, "", ""]);
    let by_hand = (41, "2026-03-26T23:50:00.000Z", EARLIER);
    let mut responses = updated(
        &[merge],
        &[by_hand, (42, "2026-03-27T00:05:00.000Z", REBASED)],
    );
    responses.insert(belongs(EARLIER), tied(&[3]));
    responses.insert(belongs(REBASED), tied(&[3]));
    assert_eq!(direct(&responses, "main").0, [41]);
    responses.insert(belongs(REBASED), forbidden());
    let reason = "permission denied: HTTP 403: 403 Forbidden";
    assert_eq!(direct(&responses, "main"), unknown(reason));
}

#[test]
fn the_updates_cite_what_told_a_merge_from_a_push() {
    // beside the lists: nothing, the state events, or the lookup of the commit.
    for (left, commits, cited) in [
        (HEAD, [HEAD, "", ""], 2),
        (MERGE, [HEAD, MERGE, ""], 3),
        (REBASED, [HEAD, "", ""], 3),
    ] {
        let mut responses = updated(&[(3, "main", MERGED, commits)], &[(41, PUSHED, left)]);
        responses.insert(belongs(REBASED), tied(&[3]));
        let (collection, _) = collect(&responses);
        let main = "gitlab:example/platform/service@main";
        let updates = collection.statement_about(main, aspect::UPDATES).unwrap();
        assert_eq!(updates.transcripts.len(), cited, "{left}");
    }
}

#[test]
fn updates_need_the_whole_lists_of_pushes_and_merges() {
    for list in ["/events?action=pushed", "state=merged"] {
        let mut responses = updated(&[], &[(41, PUSHED, DIRECT)]);
        for (url, answer) in &mut responses {
            if url.contains(list) {
                *answer = forbidden();
            }
        }
        let reason = "its updates could not be read (permission denied: HTTP 403: 403 Forbidden)";
        assert_eq!(
            direct(&responses, "main"),
            (vec![], Outcome::CannotTell(reason.into()))
        );
    }
}

#[test]
fn gitlab_may_date_a_merge_before_the_push_it_made() {
    let merge = (3, "main", "2026-03-19T11:57:35.000Z", [HEAD, MERGE, ""]);
    let responses = updated(&[merge], &[(41, PUSHED, MERGE)]);
    assert_eq!(direct(&responses, "main"), (vec![], Outcome::Kept));
}

#[test]
fn another_branch_is_held_against_what_went_into_it() {
    let merge = (3, "release@2", MERGED, [HEAD, "", ""]);
    let mut responses = updated(&[merge], &[(41, PUSHED, REBASED), (42, PUSHED, DIRECT)]);
    for (url, (_, body)) in &mut responses {
        if url.contains("/events?action=pushed") {
            *body = body.replace(r#""ref":"main""#, r#""ref":"release@2""#);
        }
    }
    responses.insert(belongs(REBASED), tied(&[3]));
    responses.insert(belongs(DIRECT), tied(&[]));
    assert_eq!(direct(&responses, "release@2").0, [42]);
}

#[test]
fn a_merge_request_is_read_with_its_files_and_a_project_with_its_releases() {
    let (collection, transcripts) = collect(&project(3));
    let change = collection
        .statement_about("gitlab:example/platform/service!2", "change")
        .unwrap();
    // a renamed file counts under both of its names.
    assert_eq!(
        change.reading.value().unwrap()["paths"],
        serde_json::json!(["auth/login.rb", "docs/new.md", "docs/old.md"])
    );
    // the paths are traced to the reading they came from.
    assert_eq!(change.transcripts.len(), 2);
    let release = collection
        .statement_about("gitlab:example/platform/service release v2.0.0", "release")
        .unwrap();
    assert_eq!(
        release.reading.value().unwrap()["assets"],
        serde_json::json!([{"name": "sbom", "kind": "other"}])
    );
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    verify::verify(state.path()).unwrap();
}

/// the commit a release was made from.
const RELEASED: &str = "31c6e755eec2dab1fdc048e9ba6b03be920b8e7a";
const FROM_PROTECTED: &str = "commit: on a protected branch";
const BUILT: &str = "build: succeeded";

/// a release of the period, with the commit gitlab lists for it and its links.
fn release(tag: &str, commit: &str, links: &str) -> String {
    format!(
        r#"{{"tag_name":"{tag}","name":"{tag}","released_at":"2026-03-20T10:00:00.000Z","upcoming_release":false,"author":{},"commit":{commit},"assets":{{"links":[{links}]}}}}"#,
        user(2)
    )
}

fn page(items: &[&str]) -> (u16, String) {
    (200, format!("[{}]", items.join(",")))
}

/// the project with these releases, and a merge request merged into `release/2`.
fn releasing(releases: &[&str]) -> Responses {
    let mut responses = updated(&[(3, "release/2", MERGED, [HEAD, "", SQUASH])], &[]);
    let listing = format!("{API}/projects/7/releases?per_page=100");
    responses.insert(listing, page(releases));
    responses
}

/// what a step says of each release, by its tag.
fn of_releases(collection: &Collection, step: &str) -> BTreeMap<String, Outcome> {
    let definition =
        format!("process: p\nitems:\n  kind: release\nsteps:\n  - name: s\n    {step}\n");
    let definition = process::parse(&definition, std::path::Path::new("inline")).unwrap();
    let report = process::check(&definition, collection, &[]).unwrap();
    let rows = report.rows.into_iter().map(|mut row| {
        let tag = row.item.rsplit(' ').next().unwrap().to_owned();
        (tag, row.outcomes.remove(0))
    });
    rows.collect()
}

/// what the record says of the release v1 and what a step does. the collection
/// is also stored and derived again.
fn asked(responses: &Responses, aspect: &str, step: &str) -> (Statement, Outcome) {
    let (collection, transcripts) = collect(responses);
    let directory = tempfile::tempdir().unwrap();
    record::store(directory.path(), &collection, &transcripts).unwrap();
    verify::verify(directory.path()).unwrap();
    let name = "gitlab:example/platform/service release v1";
    let statement = collection.statement_about(name, aspect).unwrap().clone();
    let outcome = of_releases(&collection, step).remove("v1").unwrap();
    (statement, outcome)
}

/// what a step says of v1 when a collection lacks the readings of `resource`,
/// of which there are `count`.
fn without(responses: &Responses, resource: &str, count: usize, step: &str) -> Outcome {
    let (_, mut transcripts) = collect(responses);
    let all = transcripts.len();
    transcripts.retain(|read| read.contents.resource != resource);
    assert_eq!(all - transcripts.len(), count);
    let scope = "gitlab:example/platform/service";
    let collection = record::seal(scope, NOW.into(), NOW.into(), &transcripts).unwrap();
    of_releases(&collection, step).remove("v1").unwrap()
}

/// where gitlab says what a branch and the commit of a release have in common.
fn merge_base(branch: &str) -> String {
    format!("{API}/projects/7/repository/merge_base?refs%5B%5D={RELEASED}&refs%5B%5D=refs%2Fheads%2F{branch}")
}

/// where gitlab lists every branch that holds the commit of a release.
fn holders() -> String {
    format!("{API}/projects/7/repository/commits/{RELEASED}/refs?type=branch&per_page=100")
}

/// the protected branches of the project.
fn protect(responses: &mut Responses, names: &[&str]) {
    let rules = names.iter().map(|name| format!(r#"{{"name":"{name}"}}"#));
    let rules = rules.collect::<Vec<_>>().join(",");
    let listing = format!("{API}/projects/7/protected_branches?per_page=100");
    responses.insert(listing, page(&[&rules]));
}

/// a list of branches, as gitlab answers for a commit.
fn refs(names: &[&str]) -> (u16, String) {
    let names = names
        .iter()
        .map(|name| format!(r#"{{"type":"branch","name":"{name}"}}"#));
    page(&[&names.collect::<Vec<_>>().join(",")])
}

/// a release `main` holds and `release/2` does not, with these protected
/// branches, and every branch that holds it.
fn held_by(protected: &[&str], all: &[&str]) -> Responses {
    let mut responses = releasing(&[&release("v1", &commit(RELEASED), "")]);
    responses.insert(merge_base("main"), (200, commit(RELEASED)));
    responses.insert(merge_base("release%2F2"), (200, commit(EARLIER)));
    protect(&mut responses, protected);
    responses.insert(holders(), refs(all));
    responses
}

fn commit(sha: &str) -> String {
    format!(r#"{{"id":"{sha}","short_id":"{}"}}"#, &sha[..8])
}

#[test]
fn a_release_is_kept_when_a_protected_branch_holds_its_commit() {
    let answered = |status: u16, said: &str| (status, format!(r#"{{"message":"{said}"}}"#));
    let (held, older) = ((200, commit(RELEASED)), (200, commit(EARLIER)));
    let unrelated = answered(404, "404 Merge Base Not Found");
    let hidden = answered(404, "404 Project Not Found");
    let gone = answered(400, "Could not find ref: refs/heads/release/2");
    let (denied, odd) = (forbidden(), answered(200, "OK"));
    let is_gone = Err("failed: HTTP 400: Could not find ref: refs/heads/release/2");
    let is_hidden =
        Err("not found, or not visible to this credential: HTTP 404: 404 Project Not Found");
    let is_denied = Err("permission denied: HTTP 403: 403 Forbidden");
    let is_odd = Err("gitlab's answer is no commit");
    // what gitlab answers for `main` and `release/2`, what is protected, what
    // the record says of `release/2`, and what the step does.
    for (main, other, protected, contains, answer) in [
        (&held, &older, "main", Ok(false), "kept"),
        (&held, &unrelated, "main", Ok(false), "kept"),
        (&older, &held, "release/*", Ok(true), "kept"),
        (&held, &older, "release/*", Ok(false), "broken"),
        (&held, &held, "master", Ok(true), "broken"),
        (&older, &unrelated, "main", Ok(false), "cannot tell"),
        (&held, &gone, "main", is_gone, "kept"),
        (&held, &gone, "master", is_gone, "cannot tell"),
        (&held, &hidden, "master", is_hidden, "cannot tell"),
        (&held, &denied, "master", is_denied, "cannot tell"),
        (&held, &odd, "master", is_odd, "cannot tell"),
    ] {
        let mut responses = releasing(&[&release("v1", &commit(RELEASED), "")]);
        responses.insert(merge_base("main"), main.clone());
        responses.insert(merge_base("release%2F2"), other.clone());
        let rules = format!("{API}/projects/7/protected_branches?per_page=100");
        responses.insert(rules, page(&[&format!(r#"{{"name":"{protected}"}}"#)]));
        responses.insert(holders(), refs(&["main"]));
        let (made_from, outcome) = asked(&responses, aspect::COMMIT, FROM_PROTECTED);
        let (field, said) = match contains {
            Ok(contains) => ("contains", json!(contains)),
            Err(reason) => ("gap", json!(reason)),
        };
        let mut expected = json!({ "tag": "v1", "commit": RELEASED, "branches": [
            { "branch": "gitlab.com/branch/7/main", "name": "main", "contains": main == &held },
            { "branch": "gitlab.com/branch/7/release/2", "name": "release/2", field: said },
        ]});
        // gitlab is asked for all branches that hold the commit only where a
        // protected one may be among those not compared.
        let listed = answer != "kept" && protected != "main";
        if listed {
            expected["protected_branches"] = json!([]);
        }
        assert_eq!(made_from.reading.value(), Some(&expected));
        assert_eq!(made_from.note.is_some(), contains.is_err());
        // the list of releases, and an answer for each branch. then the
        // protected branches, and the list of those that hold the commit.
        assert_eq!(made_from.transcripts.len(), if listed { 5 } else { 3 });
        assert_eq!(outcome.label(), answer, "{other:?} {protected}");
    }
}

#[test]
fn a_branch_with_a_comma_in_its_name_is_not_compared() {
    let mut responses = updated(&[(3, "x,main", MERGED, [HEAD, "", SQUASH])], &[]);
    let listing = format!("{API}/projects/7/releases?per_page=100");
    responses.insert(listing, page(&[&release("v1", &commit(RELEASED), "")]));
    let rules = format!("{API}/projects/7/protected_branches?per_page=100");
    responses.insert(rules, page(&[r#"{"name":"x,main"}"#]));
    responses.insert(holders(), refs(&["main"]));
    // asked about `x,main`, gitlab answers for `x` and `main`.
    for branch in ["main", "x%2Cmain"] {
        responses.insert(merge_base(branch), (200, commit(RELEASED)));
    }
    let (made_from, outcome) = asked(&responses, aspect::COMMIT, FROM_PROTECTED);
    let expected = json!([
        { "branch": "gitlab.com/branch/7/main", "name": "main", "contains": true },
        { "branch": "gitlab.com/branch/7/x,main", "name": "x,main", "gap": "it was not compared" },
    ]);
    assert_eq!(made_from.reading.value().unwrap()["branches"], expected);
    assert_eq!(outcome.label(), "cannot tell");
}

#[test]
fn a_protected_branch_nothing_was_merged_into_counts() {
    for (protected, all, listed, answer) in [
        (
            &["release/9"][..],
            &["main", "release/9"][..],
            &["release/9"][..],
            "kept",
        ),
        (
            &["release/*"],
            &["main", "release/9"],
            &["release/9"],
            "kept",
        ),
        (&["x,main"], &["main", "x,main"], &["x,main"], "kept"),
        (&["release/9"], &["main"], &[], "broken"),
        (&["release/*"], &["main", "releases"], &[], "broken"),
        // no branch has this name.
        (&["master"], &["main", "fix"], &[], "broken"),
    ] {
        let responses = held_by(protected, all);
        let (made_from, outcome) = asked(&responses, aspect::COMMIT, FROM_PROTECTED);
        let value = made_from.reading.value().unwrap();
        assert_eq!(value["protected_branches"], json!(listed));
        assert_eq!(made_from.note, None);
        assert_eq!(outcome.label(), answer, "{protected:?} {all:?}");
    }
    // the list can go on.
    let mut responses = held_by(&["release/*"], &["main"]);
    responses.insert(format!("{}&page=2", holders()), refs(&["release/9"]));
    let outcome = asked(&responses, aspect::COMMIT, FROM_PROTECTED).1;
    assert_eq!(outcome, Outcome::Kept);
}

#[test]
fn a_release_is_not_broken_while_a_protected_branch_may_be_missing() {
    let failed = (500, r#"{"message":"500 Internal Server Error"}"#.to_owned());
    let odd = (200, r#"{"message":"OK"}"#.to_owned());
    let unlisted = "the list of the branches that hold it";
    for protected in ["release/9", "release/*"] {
        let whole = held_by(&[protected], &["main"]);
        for answer in [&failed, &forbidden(), &odd] {
            let mut responses = whole.clone();
            responses.insert(holders(), answer.clone());
            let (made_from, outcome) = asked(&responses, aspect::COMMIT, FROM_PROTECTED);
            assert!(made_from.note.unwrap().contains(unlisted));
            assert!(matches!(outcome, Outcome::CannotTell(why) if why.contains(unlisted)));
        }
        let mut cut = whole.clone();
        cut.insert(format!("{}&page=2", holders()), forbidden());
        let outcome = asked(&cut, aspect::COMMIT, FROM_PROTECTED).1;
        assert_eq!(outcome.label(), "cannot tell");
        let outcome = without(&whole, HOLDERS, 1, FROM_PROTECTED);
        assert_eq!(outcome.label(), "cannot tell");
    }
}

#[test]
fn a_release_is_not_broken_while_the_merged_merge_requests_are_unread() {
    let failed = (500, r#"{"message":"500 Internal Server Error"}"#.to_owned());
    let missing = "the branches something was merged into could not be read";
    let listing = format!("{API}/projects/7/merge_requests?scope=all&state=merged&updated_after=2026-01-01T00%3A00%3A00Z&order_by=updated_at&sort=asc&per_page=100");
    let later = format!("{listing}&page=2");
    for (url, answer) in [
        (&listing, failed),
        (&listing, forbidden()),
        (&later, forbidden()),
    ] {
        // with nothing protected, gitlab is not asked for more branches.
        for protected in [&[][..], &["master"]] {
            let mut responses = held_by(protected, &["main"]);
            assert_eq!(
                asked(&responses, aspect::COMMIT, FROM_PROTECTED).1.label(),
                "broken"
            );
            responses.insert(url.clone(), answer.clone());
            let (made_from, outcome) = asked(&responses, aspect::COMMIT, FROM_PROTECTED);
            let gap = &made_from.reading.value().unwrap()["gap"];
            assert!(gap.as_str().unwrap().starts_with(missing));
            assert_eq!(made_from.note.as_deref(), gap.as_str());
            assert!(matches!(outcome, Outcome::CannotTell(why) if why.contains(missing)));
        }
        // a protected branch that holds the commit is enough.
        for (protected, all) in [("main", &[][..]), ("release/2", &["main", "release/2"])] {
            let mut responses = held_by(&[protected], all);
            responses.insert(url.clone(), answer.clone());
            if all.is_empty() {
                responses.remove(&holders());
            } else {
                responses.insert(merge_base("release%2F2"), (200, commit(RELEASED)));
            }
            let outcome = asked(&responses, aspect::COMMIT, FROM_PROTECTED).1;
            assert_eq!(outcome, Outcome::Kept);
        }
    }
}

#[test]
fn only_the_commits_gitlab_lists_for_the_releases_of_the_period_are_compared() {
    let (this, other) = (commit(RELEASED), commit(EARLIER));
    let mut responses = releasing(&[
        &release("v1", &this, ""),
        &release("v2", &this, ""),
        &release("unlisted", "null", ""),
        &release("odd", r#"{"id":"../../7"}"#, ""),
        &release("late", &other, "").replace("2026-03-20", "2026-03-28"),
        &release("upcoming", &other, "").replace("false", "true"),
    ]);
    for branch in ["main", "release%2F2"] {
        responses.insert(merge_base(branch), (200, commit(RELEASED)));
    }
    let outcomes = of_releases(&collect(&responses).0, FROM_PROTECTED);
    assert!(outcomes.keys().eq(["odd", "unlisted", "v1", "v2"]));
    let unsaid = "its commit could not be read (gitlab does not say which commit it was made from)";
    assert_eq!(outcomes["odd"], Outcome::CannotTell(unsaid.into()));
    assert_eq!(outcomes["unlisted"], outcomes["odd"]);
    let unprotected = format!("no branch read that holds commit {RELEASED} is protected");
    assert_eq!(outcomes["v2"], Outcome::Broken(unprotected));

    // the two releases of one commit need one answer for each branch.
    let earlier = without(&responses, MERGE_BASE, 2, FROM_PROTECTED);
    assert!(matches!(earlier, Outcome::CannotTell(why) if why.contains("it was not compared")));
    let rules = format!("{API}/projects/7/protected_branches?per_page=100");
    responses.insert(rules, forbidden());
    let unread = asked(&responses, aspect::COMMIT, FROM_PROTECTED).1;
    let reason = "main (its branch protection could not be read (permission denied";
    assert!(matches!(unread, Outcome::CannotTell(why) if why.contains(reason)));
}

/// the package the links of a release are to, and the lists it is found in.
const TOOL: &str = "https://gitlab.com/api/v4/projects/7/packages/generic/tool/1.0";
const TOOLS: &str = "https://gitlab.com/api/v4/projects/7/packages?package_type=generic&package_name=tool&package_version=1.0&per_page=100";
const FILES: &str = "https://gitlab.com/api/v4/projects/7/packages/70/package_files?per_page=100";

fn package(id: u64, name: &str, version: &str) -> String {
    format!(r#"{{"id":{id},"name":"{name}","version":"{version}","package_type":"generic"}}"#)
}

/// a file of a package, uploaded by one pipeline that has this status.
fn uploaded(id: u64, name: &str, status: &str) -> String {
    format!(
        r#"{{"id":{id},"package_id":70,"file_name":"{name}","file_sha256":"{id}af5","pipelines":[{{"id":31{id},"project_id":7,"sha":"{RELEASED}","ref":"main","status":"{status}","source":"push","web_url":"https://gitlab.com/example/platform/service/-/pipelines/31{id}"}}]}}"#
    )
}

/// the project with a release that links to `urls` under the names `a` and
/// `b`, and the package `tool` with these files.
fn packaged(urls: &[&str], files: &[&str]) -> Responses {
    let links = ["a", "b"].into_iter().zip(urls);
    let links = links.map(|(name, url)| format!(r#"{{"name":"{name}","url":"{url}"}}"#));
    let links = links.collect::<Vec<_>>().join(",");
    let mut responses = releasing(&[&release("v1", "null", &links)]);
    responses.insert(TOOLS.into(), page(&[&package(70, "tool", "1.0")]));
    responses.insert(FILES.into(), page(files));
    responses
}

/// what the record says built the files of the release, and what the step does.
fn built(responses: &Responses) -> (Value, Outcome) {
    let (build, outcome) = asked(responses, aspect::BUILD, BUILT);
    let value = build.reading.value().unwrap();
    assert_eq!(value.as_object().unwrap().len(), 1);
    let gap = value.to_string().contains(r#""gap":"#);
    assert_eq!(build.note.is_some(), gap);
    (value["files"].clone(), outcome)
}

#[test]
fn a_file_was_built_by_the_pipeline_that_uploaded_it() {
    for (status, recorded, conclusion, answer) in [
        ("success", "completed", Some("success"), "kept"),
        ("failed", "completed", Some("failed"), "broken"),
        ("canceled", "completed", Some("canceled"), "broken"),
        ("skipped", "completed", Some("skipped"), "broken"),
        ("running", "running", None, "cannot tell"),
        ("canceling", "canceling", None, "cannot tell"),
        ("manual", "manual", None, "cannot tell"),
    ] {
        let urls = [&*format!("{TOOL}/a.gz"), &format!("{TOOL}/b.gz")];
        let files = [
            &*uploaded(1, "a.gz", "success"),
            &uploaded(2, "b.gz", status),
        ];
        let (files, outcome) = built(&packaged(&urls, &files));
        let file = |name: &str, id: u64, status: &str, conclusion: Option<&str>| {
            json!({ "name": name, "digest": format!("sha256:{id}af5"), "runs": [{
                "repository": "example/platform/service",
                "id": 310 + id,
                "event": "push",
                "head_sha": RELEASED,
                "status": status,
                "conclusion": conclusion,
            }]})
        };
        let first = file("a", 1, "completed", Some("success"));
        let second = file("b", 2, recorded, conclusion);
        assert_eq!(files, json!([first, second]));
        assert_eq!(outcome.label(), answer, "{status}");
    }
}

#[test]
fn a_link_is_followed_only_to_a_file_in_a_package_of_the_project() {
    let projects = "https://gitlab.com/api/v4/projects";
    let tool = "packages/generic/tool";
    for url in [
        format!("{TOOL}/a.gz"),
        format!("{projects}/example%2Fplatform%2Fservice/{tool}/1%2E0/a%2egz"),
        format!("{projects}/Example%2FPlatform%2FService/{tool}/1.0/a.gz"),
    ] {
        let (_, outcome) = built(&packaged(&[&url], &[&uploaded(1, "a.gz", "success")]));
        assert_eq!(outcome, Outcome::Kept, "{url}");
    }
    // gitlab lists a file in a directory by its encoded path.
    let url = format!("{projects}/7/packages/generic/my%20tool/1+%25/docs/a+1.gz");
    let file = uploaded(1, "docs%2Fa%2B1.gz", "success");
    let mut responses = packaged(&[&url], &[&file]);
    responses.remove(TOOLS);
    let asked = TOOLS.replace("tool", "my%20tool").replace("1.0", "1%2B%25");
    responses.insert(asked, page(&[&package(70, "my tool", "1+%")]));
    assert_eq!(built(&responses).1, Outcome::Kept);

    for url in [
        format!("{projects}/8/{tool}/1.0/a.gz"),
        format!("{projects}/example%2Fother/{tool}/1.0/a.gz"),
        format!("{projects}/7/packages/maven/tool/1.0/a.gz"),
        format!("{projects}/7/{tool}/a.gz"),
        format!("{TOOL}/"),
        format!("{TOOL}/%2E%2E/a.gz"),
        format!("{projects}/7/{tool}//a.gz"),
        format!("{projects}/7/{tool}/%2E%2E/a.gz"),
        format!("{TOOL}/x%2Fa.gz"),
        format!("{TOOL}/a.gz%0A"),
        format!("{TOOL}/a.gz%2"),
        format!("{TOOL}/a.gz?x=1"),
        format!("{TOOL}/a.gz#x"),
        TOOL.replace("gitlab.com", "gitlab.com.example.test") + "/a.gz",
        TOOL.replace("https", "http") + "/a.gz",
        "https://gitlab.com/example/platform/service/-/jobs/1/artifacts/download".into(),
        "https://gitlab.com/example/platform/service/-/package_files/1/download".into(),
    ] {
        // a request that has no answer here fails the test.
        let mut responses = packaged(&[&url], &[]);
        responses.retain(|asked, _| asked != TOOLS && asked != FILES);
        let (files, outcome) = built(&responses);
        let gap = "its link is not one divinate can follow to a generic package of the project";
        let expected = json!([{ "name": "a", "digest": null, "gap": gap }]);
        assert_eq!(files, expected, "{url}");
        assert_eq!(outcome.label(), "cannot tell");
    }
}

#[test]
fn the_pipeline_of_a_file_is_known_only_from_whole_lists() {
    let one = uploaded(1, "a.gz", "success");
    let two = uploaded(2, "a.gz", "failed");
    let signature = uploaded(3, "a.gz.sig", "success");
    let bare = one.split(r#","pipelines""#).next().unwrap().to_owned() + "}";
    let none = bare.replace('}', r#","pipelines":[]}"#);
    let unsaid = one.replace(r#""status":"success","#, "");
    let both = |first: &str, second: &str| {
        let (_, pipeline) = second.split_once(r#""pipelines":["#).unwrap();
        first.replace("]}", &format!(",{pipeline}"))
    };
    let (mixed, reversed) = (both(&one, &two), both(&two, &one));
    let (tool, again) = (package(70, "tool", "1.0"), package(71, "tool", "1.0"));
    let (tools, older) = (package(69, "tools", "1.0"), package(68, "tool", "1.0.1"));
    let (more_tools, more_files) = (&*format!("{TOOLS}&page=2"), &*format!("{FILES}&page=2"));
    let no_pipeline = Err("gitlab lists no pipeline for it");
    let no_file = Err("gitlab lists no such file in its package");
    let no_package = Err("gitlab lists no such package");
    let several = Err("gitlab lists several such packages");
    let no_status = Err("gitlab does not say how the pipeline ended");
    let unread = "could not be read: permission denied: HTTP 403: 403 Forbidden";
    let files_unread = format!("the files of its package {unread}");
    let package_unread = format!("its package {unread}");
    for (changed, said) in [
        // the link serves the newer of two uploads, wherever it is listed.
        (vec![(FILES, page(&[&two, &one]))], Ok("failed")),
        (vec![(FILES, page(&[&one, &two]))], Ok("failed")),
        (vec![(FILES, page(&[&one, &signature]))], Ok("success")),
        (vec![(FILES, page(&[&signature]))], no_file),
        (vec![(FILES, page(&[&bare]))], no_pipeline),
        (vec![(FILES, page(&[&none]))], no_pipeline),
        (vec![(FILES, page(&[&unsaid]))], no_status),
        (vec![(FILES, page(&[&mixed]))], Ok("success failed")),
        (vec![(FILES, page(&[&reversed]))], Ok("failed success")),
        (vec![(more_files, page(&[&two]))], Ok("failed")),
        (vec![(more_files, forbidden())], Err(&*files_unread)),
        (vec![(TOOLS, page(&[&tools, &older, &tool]))], Ok("success")),
        (vec![(TOOLS, page(&[&tools, &older]))], no_package),
        (vec![(TOOLS, page(&[&tool, &again]))], several),
        (
            vec![(TOOLS, page(&[&tools])), (more_tools, page(&[&tool]))],
            Ok("success"),
        ),
        (vec![(more_tools, forbidden())], Err(&*package_unread)),
    ] {
        let mut responses = packaged(&[&format!("{TOOL}/a.gz")], &[&one]);
        for (url, answer) in changed {
            responses.insert(url.to_owned(), answer);
        }
        let (files, outcome) = built(&responses);
        let run = &files[0]["runs"][0];
        let gap = files[0]["gap"].as_str().or(run["gap"].as_str());
        let runs = files[0]["runs"].as_array().into_iter().flatten();
        let ended = runs.filter_map(|run| run["conclusion"].as_str());
        let ended = ended.collect::<Vec<_>>().join(" ");
        let found = gap.map_or_else(|| Ok(&*ended), Err);
        assert_eq!(found, said);
        let answer = match said {
            Ok("success") => "kept",
            Ok(_) => "broken",
            Err(_) => "cannot tell",
        };
        assert_eq!(outcome.label(), answer, "{said:?}");
    }
}

#[test]
fn a_package_is_read_once_for_every_file_in_it() {
    let link = |name: &str| format!(r#"{{"name":"{name}","url":"{TOOL}/{name}"}}"#);
    let one = uploaded(1, "a.gz", "success");
    let two = uploaded(2, "b.gz", "success");
    let mut responses = packaged(&[], &[&one, &two]);
    let elsewhere = link("c.gz").replace("tool", "other");
    let releases = [
        &*release("v1", "null", &format!("{},{}", link("a.gz"), link("b.gz"))),
        &release("v2", "null", &link("b.gz")),
        &release("v0", "null", &elsewhere).replace("2026-03-20", "2025-12-20"),
    ];
    responses.extend(releasing(&releases));
    let (build, outcome) = asked(&responses, aspect::BUILD, BUILT);
    assert_eq!(outcome, Outcome::Kept);
    // the list of releases, the package, and its files.
    assert_eq!(build.transcripts.len(), 3);
    let unread = [
        "its package was not read",
        "the files of its package were not read",
    ];
    for (resource, reason) in [PACKAGES, PACKAGE_FILES].into_iter().zip(unread) {
        let earlier = without(&responses, resource, 1, BUILT);
        assert!(matches!(earlier, Outcome::CannotTell(why) if why.contains(reason)));
    }
}

#[test]
fn a_collection_can_leave_out_the_files_of_each_merge_request() {
    let mut responses = project(3);
    // nothing asks for the diffs, so nothing has to answer for them.
    responses.remove(&format!(
        "{API}/projects/7/merge_requests/2/diffs?per_page=100"
    ));
    let (collection, transcripts) = common::collect_with(
        "gitlab:example/platform/service",
        "2026-01-01T00:00:00Z",
        NOW,
        false,
        |url| common::answer(responses.get(url), url),
    );
    assert!(transcripts
        .iter()
        .all(|transcript| transcript.contents.resource != source::gitlab::DIFFS));
    let change = collection
        .statement_about("gitlab:example/platform/service!2", "change")
        .unwrap();
    // the paths are unknown, which is not the same as none.
    assert!(change.reading.value().unwrap()["paths"].is_null());
    let definition = "process: p\nitems:\n  kind: change\n  paths: auth/**\nsteps:\n  - name: reviewed\n    event: approval\n";
    let definition = process::parse(definition, std::path::Path::new("inline")).unwrap();
    let report = process::check(&definition, &collection, &[]).unwrap();
    assert_eq!(
        report.rows[0].outcomes[0],
        Outcome::CannotTell(
            "not all files gitlab:example/platform/service!2 touches were read".into()
        )
    );
}

#[test]
fn a_branch_is_checked_for_its_settings_on_gitlab() {
    let mut responses = project(3);
    let main = |responses: &Responses| {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("process.yaml");
        fs::write(
            &path,
            "process: p\nbranches:\n  - name: fresh\n    setting: stale approvals dismissed\n  - name: admins\n    setting: admins included\n  - name: history\n    setting: force pushes blocked\n",
        )
        .unwrap();
        let (collection, _) = collect(responses);
        let report = process::check(&process::load(&path).unwrap(), &collection, &[]).unwrap();
        assert_eq!(
            report.branches[0].item,
            "gitlab:example/platform/service@main"
        );
        report.branches[0].outcomes.clone()
    };
    assert_eq!(
        main(&responses),
        [
            Outcome::Broken("no review is required".into()),
            Outcome::CannotTell(
                "gitlab records nothing about whether its rules apply to admins".into()
            ),
            Outcome::Broken("the branch is not protected".into()),
        ]
    );
    // the protected branch rule as gitlab returned it for a public project.
    let rule = |name: &str, force: bool| {
        format!(
            r#"{{"id":170276658,"name":"{name}","push_access_levels":[{{"id":219786192,"access_level":40,"access_level_description":"Maintainers","deploy_key_id":null,"user_id":null,"group_id":null}}],"merge_access_levels":[{{"id":179678248,"access_level":40,"access_level_description":"Maintainers","user_id":null,"group_id":null}}],"allow_force_push":{force},"unprotect_access_levels":[],"code_owner_approval_required":false,"inherited":false}}"#
        )
    };
    let protected = format!("{API}/projects/7/protected_branches?per_page=100");
    responses.insert(
        protected.clone(),
        (200, format!("[{}]", rule("main", false))),
    );
    responses.insert(
        format!("{API}/projects/7/approvals"),
        (
            200,
            r#"{"approvals_before_merge":1,"reset_approvals_on_push":true}"#.to_owned(),
        ),
    );
    let labels = |outcomes: Vec<Outcome>| outcomes.iter().map(Outcome::label).collect::<Vec<_>>();
    assert_eq!(labels(main(&responses)), ["kept", "cannot tell", "kept"]);
    // resetting approvals means nothing where no review is required.
    responses.insert(
        format!("{API}/projects/7/approvals"),
        (
            200,
            r#"{"approvals_before_merge":0,"reset_approvals_on_push":true}"#.to_owned(),
        ),
    );
    assert_eq!(
        main(&responses)[0],
        Outcome::Broken("no review is required".into())
    );
    // gitlab allows a force push when any rule that matches the branch allows
    // it.
    let allowing = Outcome::Broken("a protected branch rule allows force pushes".into());
    responses.insert(
        protected.clone(),
        (
            200,
            format!("[{},{}]", rule("main", false), rule("ma*", true)),
        ),
    );
    assert_eq!(main(&responses)[2], allowing);
    // a rule that does not say leaves it unknown only when no other rule
    // allows them.
    let unsaid = rule("m*", false).replace(r#""allow_force_push":false,"#, "");
    responses.insert(
        protected.clone(),
        (200, format!("[{unsaid},{}]", rule("ma*", true))),
    );
    assert_eq!(main(&responses)[2], allowing);
    responses.insert(
        protected.clone(),
        (200, format!("[{unsaid},{}]", rule("main", false))),
    );
    assert_eq!(
        main(&responses)[2],
        Outcome::CannotTell(
            "a protected branch rule did not say whether force pushes are allowed".into()
        )
    );
    responses.insert(protected, (200, format!("[{}]", rule("*", true))));
    responses.insert(
        format!("{API}/projects/7/approvals"),
        (
            200,
            r#"{"approvals_before_merge":1,"reset_approvals_on_push":false}"#.to_owned(),
        ),
    );
    assert_eq!(
        main(&responses),
        [
            Outcome::Broken("approvals stay after a push".into()),
            Outcome::CannotTell(
                "gitlab records nothing about whether its rules apply to admins".into()
            ),
            allowing,
        ]
    );
}
