//! an azure devops project read with its work items and pull requests,
//! checked with the same process definition a github repository is checked
//! with.
//!
//! the thread shapes for a status change and a comment are what dev.azure.com
//! returned for a public project on 2026-11-24. the vote thread follows the
//! earlier azure devops collector. the comparisons of two commits are cut down
//! from what it returned for public projects on 2026-12-26, and the lists of a
//! folder from 2026-12-27. the deployments are cut down from its answers for
//! public projects on 2026-12-28. the work item bodies and the folders with modes
//! are written from the api's description and were not read from a live server.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::process::{Command, Stdio};
use std::sync::LazyLock;

use divinate::facts::summary;
use divinate::model::{aspect, event, relation};
use divinate::process::{self, Outcome};
use divinate::record::{self, Collection};
use divinate::transcript::Transcript;
use divinate::verify;
use serde_json::{json, Value};

mod common;

const ROOT: &str = "https://dev.azure.com/example";
const BASE: &str = "https://dev.azure.com/example/platform/_apis";
const NOW: &str = "2026-03-27T00:00:00Z";
const PROJECT_ID: &str = "cbb18261-c48f-4abb-8651-8cdcb5474649";
const REPOSITORY_ID: &str = "2459d599-fdb2-4d28-9810-daeec061cf90";
const REVISIONS: &str = "wit/reporting/workitemrevisions?fields=System.Id%2CSystem.Rev%2CSystem.WorkItemType%2CSystem.State%2CSystem.Title%2CSystem.Tags%2CSystem.CreatedDate%2CSystem.CreatedBy%2CSystem.ChangedDate%2CSystem.ChangedBy%2CSystem.CommentCount&startDateTime=2026-01-01T00%3A00%3A00Z&includeIdentityRef=true&%24maxPageSize=200&api-version=7.1";

const EVALUATIONS: &str = "policy/evaluations?artifactId=vstfs%3A%2F%2F%2FCodeReview%2FCodeReviewId%2Fcbb18261-c48f-4abb-8651-8cdcb5474649%2F12&includeNotApplicable=true&%24top=100&%24skip=0&api-version=7.1-preview.1";
const PUSHES: &str = "git/repositories/2459d599-fdb2-4d28-9810-daeec061cf90/pushes?searchCriteria.refName=refs%2Fheads%2Fmain&searchCriteria.fromDate=2026-01-01T00%3A00%3A00Z&searchCriteria.toDate=2026-03-27T00%3A00%3A00Z&searchCriteria.includeRefUpdates=true&%24top=100&%24skip=0&api-version=7.1";

const COMPLETED: &str = "git/pullrequests?searchCriteria.status=completed&searchCriteria.minTime=2026-01-01T00%3A00%3A00Z&searchCriteria.maxTime=2026-03-27T00%3A00%3A00Z&searchCriteria.queryTimeRangeType=closed&%24top=100&%24skip=0&api-version=7.1";
const THREADS: &str =
    "git/repositories/2459d599-fdb2-4d28-9810-daeec061cf90/pullRequests/12/threads?api-version=7.1";
const POLICIES: &str = "git/policy/configurations?repositoryId=2459d599-fdb2-4d28-9810-daeec061cf90&refName=refs%2Fheads%2Fmain&%24top=100&api-version=7.1";
const DEPLOYMENTS: &str = "https://vsrm.dev.azure.com/example/platform/_apis/release/deployments?minModifiedTime=2026-01-01T00%3A00%3A00Z&queryOrder=ascending&%24top=100&api-version=7.1";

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
    format!(
        r#"{{"id":"00000000-0000-0000-0000-00000000000{id}","displayName":"User {id}","uniqueName":"user{id}@example.org"}}"#
    )
}

fn revision(rev: u64, state: &str, comments: u64, changed: &str, by: u64) -> String {
    format!(
        r#"{{"id":34,"rev":{rev},"fields":{{"System.Id":34,"System.Rev":{rev},"System.WorkItemType":"Bug","System.State":"{state}","System.Title":"t","System.Tags":"security; backend","System.CreatedDate":"2026-03-01T09:00:00.123Z","System.CreatedBy":{},"System.ChangedDate":"{changed}","System.ChangedBy":{},"System.CommentCount":{comments}}}}}"#,
        user(1),
        user(by)
    )
}

/// a project with one security bug, answered, closed, and linked to a pull
/// request that `approver` approved before it was completed.
fn project(approver: u64) -> Responses {
    let ok = |body: String| (200, body);
    let pull = format!(
        r#"{{"repository":{{"id":"{REPOSITORY_ID}","name":"service","project":{{"id":"{PROJECT_ID}","name":"platform"}}}},"pullRequestId":12,"codeReviewId":12,"status":"completed","createdBy":{},"creationDate":"2026-03-02T09:00:00.9643061Z","closedDate":"2026-03-19T12:00:00.1682215Z","title":"c","sourceRefName":"refs/heads/fix","targetRefName":"refs/heads/main","lastMergeTargetCommit":{{"commitId":"2adc745e20d7a07fb7f177853d3e78a95b007aef"}},"lastMergeCommit":{{"commitId":"af56d96fdbd7c26e9fc94336b6f50dcc6ceff484"}}}}"#,
        user(2)
    );
    let threads = format!(
        r#"{{"value":[
            {{"id":1,"publishedDate":"2026-03-19T11:00:00.5Z","comments":[{{"id":1,"author":{approved_by},"content":"User voted 10","publishedDate":"2026-03-19T11:00:00.5Z","commentType":"system"}}],"identities":{{"1":{approved_by}}},"properties":{{"CodeReviewThreadType":{{"$type":"System.String","$value":"VoteUpdate"}},"CodeReviewVoteResult":{{"$type":"System.String","$value":"10"}},"CodeReviewVotedByIdentity":{{"$type":"System.String","$value":"1"}}}},"isDeleted":false}},
            {{"id":2,"publishedDate":"2026-03-19T12:00:00.657Z","comments":[{{"id":1,"author":{author},"content":"User 2 updated the pull request status to Completed","publishedDate":"2026-03-19T12:00:00.657Z","commentType":"system"}}],"identities":{{"1":{author}}},"properties":{{"BypassPolicy":{{"$type":"System.String","$value":"False"}},"CodeReviewStatus":{{"$type":"System.String","$value":"Completed"}},"CodeReviewThreadType":{{"$type":"System.String","$value":"StatusUpdate"}},"CodeReviewStatusUpdatedByIdentity":{{"$type":"System.String","$value":"1"}}}},"isDeleted":false}},
            {{"id":3,"publishedDate":"2026-03-18T10:00:00.04Z","comments":[{{"id":1,"author":{author},"content":"ready","publishedDate":"2026-03-18T10:00:00.04Z","commentType":"text"}}],"status":"closed","properties":{{}},"identities":null,"isDeleted":false}},
            {{"id":4,"publishedDate":"2026-03-18T10:05:00Z","comments":[{{"id":1,"author":{author},"publishedDate":"2026-03-18T10:05:00Z","commentType":"text","isDeleted":true}}],"status":"closed","properties":{{}},"identities":null,"isDeleted":true}}
        ],"count":4}}"#,
        approved_by = user(approver),
        author = user(2)
    );
    let revisions = [
        revision(1, "New", 0, "2026-03-01T09:00:00.123Z", 1),
        revision(2, "New", 1, "2026-03-01T09:05:00Z", 1),
        revision(3, "Active", 2, "2026-03-03T10:00:00.5Z", 3),
        revision(4, "Closed", 2, "2026-03-20T16:00:00Z", 2),
    ]
    .join(",");
    BTreeMap::from([
        (
            format!("{ROOT}/_apis/connectionData?api-version=7.1-preview.1"),
            ok(r#"{"instanceId":"b55de4ed-4b5a-4215-a8e4-0a0a5f71e7d8"}"#.to_owned()),
        ),
        (
            format!("{ROOT}/_apis/projects/platform?api-version=7.1"),
            ok(format!(
                r#"{{"id":"{PROJECT_ID}","name":"platform","state":"wellFormed","visibility":"private"}}"#
            )),
        ),
        (
            format!("{BASE}/git/repositories?api-version=7.1"),
            ok(format!(
                r#"{{"value":[{{"id":"{REPOSITORY_ID}","name":"service","project":{{"id":"{PROJECT_ID}","name":"platform","visibility":"private"}},"defaultBranch":"refs/heads/main","isDisabled":false}}],"count":1}}"#
            )),
        ),
        (
            format!("{BASE}/git/policy/configurations?repositoryId={REPOSITORY_ID}&refName=refs%2Fheads%2Fmain&%24top=100&api-version=7.1"),
            ok(r#"{"count":1,"value":[{"id":7,"revision":1,"createdDate":"2025-01-10T12:23:16.1818124Z","isEnabled":true,"isBlocking":true,"isDeleted":false,"type":{"id":"fa4e907d-c16b-4a4c-9dfa-4906e5d171dd","displayName":"Minimum number of reviewers"},"settings":{"minimumApproverCount":1,"creatorVoteCounts":false}}]}"#.to_owned()),
        ),
        (
            format!("{BASE}/git/pullrequests?searchCriteria.status=all&searchCriteria.minTime=2026-01-01T00%3A00%3A00Z&searchCriteria.maxTime=2026-03-27T00%3A00%3A00Z&searchCriteria.queryTimeRangeType=created&%24top=100&%24skip=0&api-version=7.1"),
            ok(format!(r#"{{"value":[{pull}],"count":1}}"#)),
        ),
        (
            format!("{BASE}/git/repositories/{REPOSITORY_ID}/pullRequests/12/threads?api-version=7.1"),
            ok(threads),
        ),
        (
            format!("{BASE}/git/pullrequests?searchCriteria.status=completed&searchCriteria.minTime=2026-01-01T00%3A00%3A00Z&searchCriteria.maxTime=2026-03-27T00%3A00%3A00Z&searchCriteria.queryTimeRangeType=closed&%24top=100&%24skip=0&api-version=7.1"),
            ok(format!(r#"{{"value":[{pull}],"count":1}}"#)),
        ),
        (
            format!("{BASE}/{EVALUATIONS}"),
            ok(r#"{"count":2,"value":[{"evaluationId":"6a4f9c1e-0d5b-4a52-8f0e-3d2c1b0a9f8e","status":"approved","completedDate":"2026-03-19T10:30:00.1Z","configuration":{"id":9,"type":{"id":"0609b952-1397-4640-95ec-e00a01b2c241","displayName":"Build"},"settings":{"buildDefinitionId":12,"displayName":"ci"}}},{"evaluationId":"7b5f9c1e-0d5b-4a52-8f0e-3d2c1b0a9f8e","status":"approved","completedDate":"2026-03-19T11:00:00.5Z","configuration":{"id":7,"type":{"id":"fa4e907d-c16b-4a4c-9dfa-4906e5d171dd","displayName":"Minimum number of reviewers"},"settings":{"minimumApproverCount":1}}}]}"#.to_owned()),
        ),
        (
            format!("{BASE}/{PUSHES}"),
            // the first push completed the pull request, the second went around one.
            ok(format!(
                r#"{{"count":2,"value":[{{"pushId":36,"date":"2026-03-19T12:00:00.1Z","pushedBy":{by},"refUpdates":[{{"repositoryId":"{REPOSITORY_ID}","name":"refs/heads/main","oldObjectId":"2adc745e20d7a07fb7f177853d3e78a95b007aef","newObjectId":"af56d96fdbd7c26e9fc94336b6f50dcc6ceff484"}}]}},{{"pushId":31,"date":"2026-02-22T01:21:46.8136905Z","pushedBy":{by},"refUpdates":[{{"repositoryId":"{REPOSITORY_ID}","name":"refs/heads/main","oldObjectId":"f5fd3d0d7b9c3b84ebd58df595fbe7d44f1bcb03","newObjectId":"2adc745e20d7a07fb7f177853d3e78a95b007aef"}}]}}]}}"#,
                by = user(2)
            )),
        ),
        (
            format!("{BASE}/{REVISIONS}"),
            ok(format!(
                r#"{{"values":[{revisions}],"nextLink":"{BASE}/wit/reporting/workItemRevisions?continuationToken=9","continuationToken":"9","isLastBatch":true}}"#
            )),
        ),
        (
            format!("{BASE}/wit/workitemtypes/Bug/states?api-version=7.1"),
            ok(r#"{"count":4,"value":[{"name":"New","color":"b2b2b2","category":"Proposed"},{"name":"Active","color":"007acc","category":"InProgress"},{"name":"Resolved","color":"ff9d00","category":"Resolved"},{"name":"Closed","color":"339933","category":"Completed"}]}"#.to_owned()),
        ),
        (
            format!("{BASE}/wit/workitems?ids=34&%24expand=relations&api-version=7.1"),
            ok(format!(
                r#"{{"count":1,"value":[{{"id":34,"rev":4,"fields":{{"System.Title":"t"}},"relations":[{{"rel":"System.LinkTypes.Hierarchy-Reverse","url":"{BASE}/wit/workItems/30","attributes":{{"name":"Parent"}}}},{{"rel":"ArtifactLink","url":"vstfs:///Git/PullRequestId/{PROJECT_ID}%2f{REPOSITORY_ID}%2f12","attributes":{{"name":"Pull Request"}}}}]}}]}}"#
            )),
        ),
        (DEPLOYMENTS.to_owned(), listed(&[])),
    ])
}

fn collect(responses: &Responses) -> (Collection, Vec<Transcript>) {
    common::collect(
        "azure:example/platform",
        "2026-01-01T00:00:00Z",
        NOW,
        |url| {
            let (status, mut headers, body) = common::answer(responses.get(url), url);
            if responses.contains_key(&format!("{url}&continuationToken=2")) {
                headers.insert("x-ms-continuationtoken".into(), "2".into());
            }
            (status, headers, body)
        },
    )
}

fn load(text: &str) -> process::Process {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("process.yaml");
    fs::write(&path, text).unwrap();
    process::load(&path).unwrap()
}

fn outcomes(collection: &Collection) -> Vec<&'static str> {
    let report = process::check(&load(DEFINITION), collection, &[]).unwrap();
    assert_eq!(report.rows.len(), 1);
    assert_eq!(report.rows[0].item, "azure:example/platform#34");
    report.rows[0].outcomes.iter().map(Outcome::label).collect()
}

#[test]
fn a_project_is_read_with_its_work_items_and_pull_requests() {
    let (collection, transcripts) = collect(&project(3));
    // it has no classic release.
    assert_eq!(collection.gaps(), 1);
    let derived = &collection.contents.derived;
    let state =
        |name: &str, aspect: &str| summary(collection.statement_about(name, aspect).unwrap());
    assert_eq!(state("azure:example/platform", aspect::PROJECT), "private");
    assert_eq!(state("azure:example/platform", aspect::TICKETS), "1 ticket");
    assert_eq!(state("azure:example/platform", aspect::CHANGES), "1 change");
    assert_eq!(
        state("azure:example/platform/service@main", aspect::REVIEW_POLICY),
        "1 approval (policy 7)"
    );
    // a work item belongs to the project, a pull request to a repository in it.
    let ticket = derived.named("azure:example/platform#34").unwrap();
    assert_eq!(
        (ticket.uid.as_str(), ticket.native_kind.as_str()),
        ("dev.azure.com/ticket/34", "bug")
    );
    let about = derived.statement(&ticket.uid, aspect::TICKET).unwrap();
    let value = about.reading.value().unwrap();
    assert_eq!(value["state"], "closed");
    assert_eq!(value["labels"], serde_json::json!(["security", "backend"]));
    assert_eq!(value["closed_at"], "2026-03-20T16:00:00.000Z");
    let change = derived.named("azure:example/platform/service!12").unwrap();
    assert_eq!(
        (change.uid.as_str(), change.native_kind.as_str()),
        ("dev.azure.com/change/12", "pull request")
    );
    // the source keeps the link between the two, and a parent link is not one.
    let links = derived
        .relations
        .iter()
        .filter(|link| link.kind == relation::REFERS_TO)
        .collect::<Vec<_>>();
    assert_eq!(links.len(), 1);
    assert_eq!(
        (
            links[0].from.as_str(),
            links[0].to.as_str(),
            links[0].basis.as_str()
        ),
        (change.uid.as_str(), ticket.uid.as_str(), relation::LINK)
    );
    // two comments on the work item, and one on the pull request: a system
    // comment and a deleted one are not comments.
    let kinds = |parent: &str, kind: &str| {
        derived
            .entities
            .iter()
            .filter(|entity| entity.parent.as_deref() == Some(parent) && entity.kind == kind)
            .count()
    };
    assert_eq!(kinds(&ticket.uid, "comment"), 2);
    assert_eq!(kinds(&ticket.uid, "closed"), 1);
    assert_eq!(kinds(&change.uid, "comment"), 1);
    assert_eq!(kinds(&change.uid, "approval"), 1);
    assert_eq!(kinds(&change.uid, "merge"), 1);
    let about = derived.statement(&change.uid, aspect::CHANGE).unwrap();
    let value = about.reading.value().unwrap();
    assert_eq!(value["target_branch"], "main");
    assert_eq!(value["targets_default_branch"], true);
    // the build policy is a check, the reviewer policy is not.
    assert_eq!(kinds(&change.uid, "check passed"), 1);
    assert_eq!(
        state("azure:example/platform", aspect::MERGED_CHANGES),
        "1 change"
    );
    // one push completed the pull request and one went around it.
    let branch = derived
        .named("azure:example/platform/service@main")
        .unwrap();
    assert_eq!(kinds(&branch.uid, "merge"), 1);
    assert_eq!(kinds(&branch.uid, "push"), 1);

    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    verify::verify(state.path()).unwrap();
}

#[test]
fn the_definition_written_for_github_checks_an_azure_devops_project() {
    assert_eq!(outcomes(&collect(&project(3)).0), ["kept", "kept", "kept"]);
    // the pull request's own author approving it does not count.
    assert_eq!(
        outcomes(&collect(&project(2)).0),
        ["kept", "kept", "broken"]
    );
}

#[test]
fn azure_devops_does_not_say_who_is_a_person() {
    let definition = load(&DEFINITION.replace("someone else", "another person"));
    let reviewed = |approver: u64| {
        let (collection, _) = collect(&project(approver));
        let report = process::check(&definition, &collection, &[]).unwrap();
        report.rows[0].outcomes[2].label()
    };
    assert_eq!(reviewed(3), "cannot tell");
    // whatever the author is, they are not another person.
    assert_eq!(reviewed(2), "broken");
}

#[test]
fn no_request_is_built_from_a_repository_id_that_is_not_a_uuid() {
    let id = "../other?x=";
    let responses = project(3)
        .into_iter()
        .map(|(url, (status, body))| (url, (status, body.replace(REPOSITORY_ID, id))))
        .collect::<Responses>();
    let asked = std::cell::RefCell::new(Vec::new());
    common::collect(
        "azure:example/platform",
        "2026-01-01T00:00:00Z",
        NOW,
        |url| {
            asked.borrow_mut().push(url.to_owned());
            common::answer(responses.get(url), url)
        },
    );
    let asked = asked.into_inner();
    assert!(asked.iter().any(|url| url.contains("/git/pullrequests?")));
    assert!(asked.iter().all(|url| !url.contains("other")), "{asked:#?}");
}

#[test]
fn what_could_not_be_read_leaves_the_steps_unknown() {
    let denied = (
        401,
        r#"{"message":"TF400813: The user is not authorized to access this resource."}"#.to_owned(),
    );
    // without the threads, the pull request's review cannot be told.
    let mut responses = project(3);
    responses.insert(
        format!("{BASE}/git/repositories/{REPOSITORY_ID}/pullRequests/12/threads?api-version=7.1"),
        denied.clone(),
    );
    assert_eq!(
        outcomes(&collect(&responses).0),
        ["kept", "kept", "cannot tell"]
    );
    // without the policy evaluations, the review still stands and only the
    // checks cannot be told.
    let mut responses = project(3);
    responses.insert(format!("{BASE}/{EVALUATIONS}"), denied.clone());
    let (collection, _) = collect(&responses);
    assert_eq!(outcomes(&collection), ["kept", "kept", "kept"]);
    let validated = process::check(
        &load("process: p\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: validated\n    event: check passed\n    before: merge\n"),
        &collection,
        &[],
    )
    .unwrap();
    assert_eq!(validated.rows[0].outcomes[0].label(), "cannot tell");
    // without the states of its type, a work item cannot be said to be closed.
    let mut responses = project(3);
    responses.insert(
        format!("{BASE}/wit/workitemtypes/Bug/states?api-version=7.1"),
        denied.clone(),
    );
    let (collection, _) = collect(&responses);
    assert_eq!(outcomes(&collection), ["cannot tell", "cannot tell", "n/a"]);
    let ticket = collection
        .contents
        .derived
        .named("azure:example/platform#34")
        .unwrap();
    let about = collection
        .contents
        .derived
        .statement(&ticket.uid, aspect::TICKET)
        .unwrap();
    assert_eq!(about.reading.value().unwrap()["state"], "unknown");
    // without the work items, there is nothing to check, and the record says why.
    let mut responses = project(3);
    responses.insert(format!("{BASE}/{REVISIONS}"), denied);
    let (collection, _) = collect(&responses);
    let tickets = collection
        .statement_about("azure:example/platform", aspect::TICKETS)
        .unwrap();
    assert!(summary(tickets).starts_with("gap: not authenticated"));
}

#[test]
fn a_revision_listing_that_starts_late_is_not_the_whole_history() {
    let mut responses = project(3);
    let late = [
        revision(3, "Active", 2, "2026-03-03T10:00:00.5Z", 3),
        revision(4, "Closed", 2, "2026-03-20T16:00:00Z", 2),
    ]
    .join(",");
    responses.insert(
        format!("{BASE}/{REVISIONS}"),
        (200, format!(r#"{{"values":[{late}],"isLastBatch":true}}"#)),
    );
    assert_eq!(
        outcomes(&collect(&responses).0),
        ["cannot tell", "cannot tell", "n/a"]
    );
}

#[test]
fn an_organisation_is_read_project_by_project() {
    let responses = BTreeMap::from([
        (
            format!("{ROOT}/_apis/connectionData?api-version=7.1-preview.1"),
            (
                200,
                r#"{"instanceId":"b55de4ed-4b5a-4215-a8e4-0a0a5f71e7d8"}"#.to_owned(),
            ),
        ),
        (
            format!("{ROOT}/_apis/projects?%24top=100&api-version=7.1"),
            (
                200,
                format!(
                    r#"{{"count":2,"value":[{{"id":"{PROJECT_ID}","name":"platform","state":"wellFormed","visibility":"private"}},{{"id":"9ee6d478-d288-47f7-aacc-f6e6d082ae6d","name":"Open Source","state":"wellFormed","visibility":"public"}}]}}"#
                ),
            ),
        ),
        (
            format!("{BASE}/git/repositories?api-version=7.1"),
            (200, r#"{"value":[],"count":0}"#.to_owned()),
        ),
        (
            format!("{ROOT}/Open%20Source/_apis/git/repositories?api-version=7.1"),
            (
                403,
                r#"{"message":"TF401019: you do not have permissions"}"#.to_owned(),
            ),
        ),
    ]);
    let (collection, _) = common::collect("azure:example", "2026-01-01T00:00:00Z", NOW, |url| {
        common::answer(responses.get(url), url)
    });
    let state =
        |name: &str, aspect: &str| summary(collection.statement_about(name, aspect).unwrap());
    assert_eq!(state("azure:example", aspect::PROJECTS), "2 projects");
    assert_eq!(
        state("azure:example/platform", aspect::REPOSITORIES),
        "no repositories"
    );
    assert_eq!(
        state("azure:example/Open Source", aspect::PROJECT),
        "public"
    );
    assert!(state("azure:example/Open Source", aspect::REPOSITORIES)
        .starts_with("gap: permission denied"));
}

#[test]
fn a_branch_is_checked_for_its_settings_on_azure_devops() {
    let mut responses = project(3);
    let policies = format!("{BASE}/git/policy/configurations?repositoryId={REPOSITORY_ID}&refName=refs%2Fheads%2Fmain&%24top=100&api-version=7.1");
    let main = |responses: &Responses| {
        let definition = load(
            "process: p\nbranches:\n  - name: fresh\n    setting: stale approvals dismissed\n  - name: admins\n    setting: admins included\n  - name: history\n    setting: force pushes blocked\n",
        );
        let report = process::check(&definition, &collect(responses).0, &[]).unwrap();
        assert_eq!(
            report.branches[0].item,
            "azure:example/platform/service@main"
        );
        report.branches[0].outcomes.clone()
    };
    let reviewers = |reset: &str| {
        (
            200,
            format!(
                r#"{{"count":1,"value":[{{"id":7,"isEnabled":true,"isBlocking":true,"isDeleted":false,"type":{{"id":"fa4e907d-c16b-4a4c-9dfa-4906e5d171dd","displayName":"Minimum number of reviewers"}},"settings":{{"minimumApproverCount":1,"creatorVoteCounts":false{reset}}}}}]}}"#
            ),
        )
    };
    // the policy does not say what happens to votes on a push.
    assert_eq!(
        main(&responses),
        [
            Outcome::CannotTell(
                "the review policy did not say whether stale approvals are dismissed".into()
            ),
            Outcome::CannotTell(
                "azure devops records nothing about whether its rules apply to admins".into()
            ),
            Outcome::CannotTell(
                "azure devops records nothing about whether force pushes are allowed".into()
            ),
        ]
    );
    responses.insert(policies.clone(), reviewers(r#","resetOnSourcePush":true"#));
    assert_eq!(main(&responses)[0], Outcome::Kept);
    responses.insert(policies.clone(), reviewers(r#","resetOnSourcePush":false"#));
    assert_eq!(
        main(&responses)[0],
        Outcome::Broken("approvals stay after a push".into())
    );
    responses.insert(policies, (200, r#"{"count":0,"value":[]}"#.to_owned()));
    assert_eq!(
        main(&responses)[0],
        Outcome::Broken("no review is required".into())
    );
}

const NO_BYPASS: &str = "process: p\nbranches:\n  - name: r\n    without: bypass\n";
const DIRECT: &str = "1 of its updates came without a pull request, and azure devops lists pushes without saying whether one went around its policies";
const UNKNOWN: &str =
    "whether 1 of the pull requests completed into it went around its policies is not known";
const REFUSED: &str = "not authenticated: HTTP 401: TF400813";

type Change = fn(&mut Responses);

fn refused() -> (u16, String) {
    (401, r#"{"message":"TF400813"}"#.to_owned())
}

/// change the json one address answers with.
fn edit(responses: &mut Responses, url: &str, change: impl FnOnce(&mut Value)) {
    let (_, body) = responses.get_mut(&format!("{BASE}/{url}")).unwrap();
    let mut value = serde_json::from_str(body).unwrap();
    change(&mut value);
    *body = value.to_string();
}

/// have the completion of pull request 12 say whether it bypassed the policies.
fn say(responses: &mut Responses, bypassed: &str) {
    edit(responses, THREADS, |threads| {
        threads["value"][1]["properties"]["BypassPolicy"]["$value"] = bypassed.into();
    });
}

/// add another change of status to pull request 12, a second after its completion.
fn say_again(responses: &mut Responses, status: &str, bypassed: &str) {
    edit(responses, THREADS, |threads| {
        let mut thread = threads["value"][1].clone();
        thread["publishedDate"] = "2026-03-19T12:00:01Z".into();
        thread["properties"]["CodeReviewStatus"]["$value"] = status.into();
        thread["properties"]["BypassPolicy"]["$value"] = bypassed.into();
        threads["value"].as_array_mut().unwrap().push(thread);
    });
}

fn drop_first(listing: &mut Value) {
    listing["value"].as_array_mut().unwrap().remove(0);
}

fn drop_second(listing: &mut Value) {
    listing["value"].as_array_mut().unwrap().remove(1);
}

fn without_property(threads: &mut Value) {
    let properties = threads["value"][1]["properties"].as_object_mut().unwrap();
    properties.remove("BypassPolicy").unwrap();
}

/// the outcomes for main, when its one update is the completion of pull request 12.
fn on_main(rules: &str, change: Change) -> Vec<Outcome> {
    let mut responses = project(3);
    edit(&mut responses, PUSHES, drop_second);
    change(&mut responses);
    let report = process::check(&load(rules), &collect(&responses).0, &[]).unwrap();
    report.branches[0].outcomes.clone()
}

#[test]
fn no_bypass_is_told_only_when_every_update_is_known_not_to_be_one() {
    let cannot_tell = |reason: &str| Outcome::CannotTell(reason.to_owned());
    let bypass = "1 of them, the first a bypass at 2026-03-19T12:00:00.657Z";
    let cases: [(&str, Change, Outcome); 15] = [
        ("false", |_| {}, Outcome::Kept),
        (
            "true",
            |found| say(found, "True"),
            Outcome::Broken(bypass.into()),
        ),
        (
            "true, completed as the period ended",
            |found| {
                say(found, "True");
                edit(found, COMPLETED, |listing| {
                    listing["value"][0]["closedDate"] = NOW.into();
                });
            },
            Outcome::Kept,
        ),
        (
            "true, then false",
            |found| {
                say(found, "True");
                say_again(found, "Completed", "False");
            },
            Outcome::Broken(bypass.into()),
        ),
        (
            "false, then true",
            |found| say_again(found, "Completed", "True"),
            Outcome::Broken(bypass.replace("00.657", "01.000")),
        ),
        (
            "false, another value, then false",
            |found| {
                say_again(found, "Completed", "");
                say_again(found, "Completed", "False");
            },
            cannot_tell(UNKNOWN),
        ),
        (
            "false, and abandoned once",
            |found| say_again(found, "Abandoned", ""),
            Outcome::Kept,
        ),
        (
            "no property",
            |found| edit(found, THREADS, without_property),
            cannot_tell(UNKNOWN),
        ),
        (
            "a property with another value",
            |found| say(found, ""),
            cannot_tell(UNKNOWN),
        ),
        (
            "no completion thread",
            |found| edit(found, THREADS, drop_second),
            cannot_tell(UNKNOWN),
        ),
        (
            "threads refused after the first page",
            |found| {
                found.insert(format!("{BASE}/{THREADS}&continuationToken=2"), refused());
            },
            cannot_tell(UNKNOWN),
        ),
        (
            "a push without a pull request",
            |found| *found = project(3),
            cannot_tell(DIRECT),
        ),
        (
            "a push without a pull request, and no property",
            |found| {
                *found = project(3);
                edit(found, THREADS, without_property);
            },
            cannot_tell(&format!("{UNKNOWN}; {DIRECT}")),
        ),
        (
            "pushes refused",
            |found| {
                found.insert(format!("{BASE}/{PUSHES}"), refused());
            },
            cannot_tell(&format!(
                "its pushes could not be read ({REFUSED}), and one may have gone around its policies"
            )),
        ),
        (
            "completed pull requests refused",
            |found| {
                found.insert(format!("{BASE}/{COMPLETED}"), refused());
            },
            cannot_tell(&format!("its bypasses could not be read ({REFUSED})")),
        ),
    ];
    for (case, change, expected) in cases {
        assert_eq!(on_main(NO_BYPASS, change), [expected], "{case}");
    }
}

#[test]
fn only_the_push_that_completed_a_pull_request_is_its_merge() {
    let at = "2026-03-19T12:00:00.100Z";
    let cases: [(&str, Change, &str, &str); 4] = [
        (
            "the merge of a pull request into another branch",
            |found| {
                into_release(found, 13, refused());
                edit(found, COMPLETED, drop_first);
            },
            "1",
            at,
        ),
        (
            "the merge of a bypass in another repository",
            |found| {
                say(found, "True");
                edit(found, COMPLETED, |listing| {
                    listing["value"][0]["repository"]["id"] = PROJECT_ID.into();
                });
            },
            "1",
            at,
        ),
        (
            "the merge of a pull request completed without a push",
            |found| {
                edit(found, COMPLETED, |listing| {
                    let pull = &mut listing["value"][0];
                    pull["lastMergeTargetCommit"] = pull["lastMergeCommit"].clone();
                });
            },
            "1",
            at,
        ),
        (
            "a merge taken back, then pushed again",
            |found| {
                edit(found, PUSHES, |listing| {
                    let pushes = listing["value"].as_array_mut().unwrap();
                    for (id, date) in [(40, "2026-03-20T09:00:00Z"), (41, "2026-03-21T09:00:00Z")] {
                        let mut push = pushes[0].clone();
                        push["pushId"] = id.into();
                        push["date"] = date.into();
                        let update = &mut push["refUpdates"][0];
                        let old = update["oldObjectId"].take();
                        update["oldObjectId"] = update["newObjectId"].take();
                        update["newObjectId"] = old;
                        pushes.insert(0, push);
                    }
                });
            },
            "2",
            "2026-03-20T09:00:00.000Z",
        ),
    ];
    let rules = format!("{NO_BYPASS}  - name: s\n    without: push\n");
    for (case, change, direct, first) in cases {
        let expected = [
            Outcome::CannotTell(DIRECT.replacen('1', direct, 1)),
            Outcome::Broken(format!("{direct} of them, the first a push at {first}")),
        ];
        assert_eq!(on_main(&rules, change), expected, "{case}");
    }
}

/// add a pull request completed into the branch `release`.
fn into_release(responses: &mut Responses, number: u64, threads: (u16, String)) {
    let release = |url: &str| format!("{BASE}/{url}").replace("Fmain&", "Frelease&");
    let none = || (200, r#"{"count":0,"value":[]}"#.to_owned());
    edit(responses, COMPLETED, |listing| {
        let mut pull = listing["value"][0].clone();
        pull["pullRequestId"] = number.into();
        pull["targetRefName"] = "refs/heads/release".into();
        listing["value"].as_array_mut().unwrap().push(pull);
    });
    responses.extend([
        (release(POLICIES), none()),
        (release(PUSHES), none()),
        (
            format!("{BASE}/{THREADS}").replace("/12/", &format!("/{number}/")),
            threads,
        ),
        (
            format!("{BASE}/{EVALUATIONS}").replace("F12&", &format!("F{number}&")),
            none(),
        ),
    ]);
}

#[test]
fn a_bypass_belongs_to_the_branch_its_pull_request_went_into() {
    let mut responses = project(3);
    say(&mut responses, "True");
    // someone other than its author completed it.
    edit(&mut responses, THREADS, |threads| {
        threads["value"][1]["identities"]["1"] = serde_json::from_str(&user(4)).unwrap();
    });
    let threads = responses[&format!("{BASE}/{THREADS}")].clone();
    say(&mut responses, "False");
    into_release(&mut responses, 13, threads);
    into_release(&mut responses, 14, refused());
    let (collection, transcripts) = collect(&responses);
    let derived = &collection.contents.derived;
    let bypasses = derived
        .entities
        .iter()
        .filter(|entity| entity.kind == event::BYPASS)
        .collect::<Vec<_>>();
    assert_eq!(bypasses.len(), 1);
    assert!(bypasses[0].uid.ends_with("/pull/13/bypass"));
    let release = "azure:example/platform/service@release";
    assert_eq!(
        (
            derived.name(bypasses[0].parent.as_deref().unwrap()),
            bypasses[0].occurred_at.as_deref()
        ),
        (release, Some("2026-03-19T12:00:00.657Z"))
    );
    let cited = |ids: &[String]| {
        ids.iter()
            .map(|id| {
                let read = transcripts.iter().find(|read| &read.id == id).unwrap();
                let about = ["number", "branch"].map(|name| read.parameter(name));
                (read.contents.resource.as_str(), about[0].or(about[1]))
            })
            .collect::<Vec<_>>()
    };
    let by = derived
        .relations
        .iter()
        .find(|link| link.from == bypasses[0].uid)
        .unwrap();
    assert_eq!(derived.name(&by.to), "azure:user4@example.org");
    assert_eq!(
        cited(&by.transcripts),
        [("azure/pull-request-threads/v1", Some("13"))]
    );
    // each statement cites every response it rests on, and no other.
    let about = |branch: &str| {
        let statement = collection.statement_about(branch, aspect::BYPASSES);
        let statement = statement.unwrap();
        let population = statement.population.as_ref().unwrap();
        assert_eq!(population.interval.as_ref().unwrap().until, NOW);
        (cited(&statement.transcripts), statement.note.as_deref())
    };
    assert_eq!(
        about("azure:example/platform/service@main"),
        (
            vec![
                ("azure/completed-pull-requests/v1", None),
                ("azure/pull-request-threads/v1", Some("12")),
                ("azure/pushes/v1", Some("main")),
            ],
            Some(DIRECT)
        )
    );
    assert_eq!(
        about(release),
        (
            vec![
                ("azure/completed-pull-requests/v1", None),
                ("azure/pull-request-threads/v1", Some("13")),
                ("azure/pull-request-threads/v1", Some("14")),
                ("azure/pushes/v1", Some("release")),
            ],
            Some(UNKNOWN)
        )
    );
    // one that was found is one, whatever is not known of the others.
    let report = process::check(&load(NO_BYPASS), &collection, &[]).unwrap();
    let labels = report
        .branches
        .iter()
        .map(|row| (row.item.as_str(), row.outcomes[0].label()))
        .collect::<Vec<_>>();
    assert_eq!(
        labels,
        [
            ("azure:example/platform/service@main", "cannot tell"),
            (release, "broken"),
        ]
    );
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}

#[test]
fn an_organisation_collection_says_nothing_of_bypasses_or_of_history() {
    let mut responses = under(&[vec![(LONG_AGO, reviewers(1)), (AFTER_MERGE, reviewers(2))]]);
    responses.insert(
        format!("{ROOT}/_apis/projects?%24top=100&api-version=7.1"),
        (
            200,
            format!(r#"{{"count":1,"value":[{{"id":"{PROJECT_ID}","name":"platform"}}]}}"#),
        ),
    );
    let (collection, transcripts) =
        common::collect("azure:example", "2026-01-01T00:00:00Z", NOW, |url| {
            common::answer(responses.get(url), url)
        });
    assert_eq!(revisions_read(&transcripts), [] as [&str; 0]);
    let main =
        |aspect: &str| collection.statement_about("azure:example/platform/service@main", aspect);
    assert!(main(aspect::BRANCH_RULES).is_some());
    assert!(main(aspect::BYPASSES).is_none());
    assert!(main(aspect::RULES_HISTORY).is_none());
}

const AS_REQUIRED: &str = "process: p\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: reviewed\n    event: approval\n    at least: required\n    before: merge\n  - name: validated\n    event: check passed\n    of: required checks\n    before: merge\n";
const MAIN: &str = "azure:example/platform/service@main";
const START: &str = "2026-01-01T00:00:00Z";
const LONG_AGO: &str = "2025-06-01T08:00:00.1234567Z";
const BEFORE_MERGE: &str = "2026-03-19T11:59:59.5Z";
const AFTER_MERGE: &str = NOW;
const AFTER_PERIOD: &str = "2026-03-28T00:00:00Z";

/// the revisions of one policy, oldest first: when each was made, and what
/// the policy was from then on.
type Revisions = Vec<(&'static str, Value)>;

/// an enabled, blocking policy on main.
fn policy(kind: &str, setting: &str, value: Value) -> Value {
    let mut policy = json!({
        "isEnabled": true,
        "isBlocking": true,
        "isDeleted": false,
        "type": {"id": kind},
        "settings": {"scope": [{"refName": "refs/heads/main", "matchKind": "Exact", "repositoryId": REPOSITORY_ID}]},
        "createdBy": serde_json::from_str::<Value>(&user(5)).unwrap(),
    });
    policy["settings"][setting] = value;
    policy
}

fn reviewers(count: u64) -> Value {
    let kind = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd";
    policy(kind, "minimumApproverCount", count.into())
}

fn build(name: &str) -> Value {
    let kind = "0609b952-1397-4640-95ec-e00a01b2c241";
    policy(kind, "displayName", name.into())
}

fn with(mut policy: Value, field: &str, value: bool) -> Value {
    policy[field] = value.into();
    policy
}

fn elsewhere(mut policy: Value) -> Value {
    policy["settings"]["scope"][0]["refName"] = "refs/heads/x".into();
    policy
}

fn revisions_of(id: u64, skip: usize) -> String {
    format!("policy/configurations/{id}/revisions?%24top=100&%24skip={skip}&api-version=7.1")
}

/// `project` with these policies on main, numbered from 7. revisions are
/// listed newest first, 100 to a page.
fn under(policies: &[Revisions]) -> Responses {
    let mut responses = project(3);
    let page = |listed: &[Value]| (200, json!({ "value": listed }).to_string());
    let mut current = Vec::new();
    for (id, made) in (7..).zip(policies) {
        let mut revisions = Vec::new();
        for (number, (at, policy)) in (1..).zip(made) {
            let mut revision = policy.clone();
            revision["id"] = id.into();
            revision["revision"] = number.into();
            revision["createdDate"] = (*at).into();
            revisions.insert(0, revision);
        }
        current.push(revisions[0].clone());
        for (listed, skip) in revisions.chunks(100).zip((0..).step_by(100)) {
            responses.insert(format!("{BASE}/{}", revisions_of(id, skip)), page(listed));
        }
    }
    responses.insert(format!("{BASE}/{POLICIES}"), page(&current));
    responses
}

/// the policy of each request for revisions.
fn revisions_read(transcripts: &[Transcript]) -> Vec<&str> {
    transcripts
        .iter()
        .filter(|read| read.contents.resource == "azure/policy-revisions/v1")
        .flat_map(|read| vec![read.parameter("policy").unwrap(); read.contents.exchanges.len()])
        .collect()
}

/// leave one revision of policy 7 out of its list.
fn without(responses: &mut Responses, number: u64) {
    edit(responses, &revisions_of(7, 0), |listing| {
        let listed = listing["value"].as_array_mut().unwrap();
        listed.retain(|revision| revision["revision"] != number);
    });
}

/// what comes of these policies: the policy of each request for revisions, the
/// row `rules history`, and the outcomes.
fn held(policies: &[Revisions], change: Change) -> String {
    let mut responses = under(policies);
    change(&mut responses);
    let (collection, transcripts) = collect(&responses);
    let history = collection.statement_about(MAIN, aspect::RULES_HISTORY);
    let report = process::check(&load(AS_REQUIRED), &collection, &[]).unwrap();
    let outcomes = report.rows[0].outcomes.iter().map(Outcome::label);
    format!(
        "[{}] {}: {}",
        revisions_read(&transcripts).join(", "),
        summary(history.unwrap()),
        outcomes.collect::<Vec<_>>().join(", ")
    )
}

/// a policy that asked for one approval until after the merge, and now for two.
fn raised() -> Revisions {
    vec![(LONG_AGO, reviewers(1)), (AFTER_MERGE, reviewers(2))]
}

fn lowered() -> Revisions {
    vec![(LONG_AGO, reviewers(2)), (AFTER_MERGE, reviewers(1))]
}

fn renamed() -> Revisions {
    vec![(LONG_AGO, build("ci")), (AFTER_MERGE, build("tests"))]
}

/// a policy that asked for one approval, for two at the merge, and now for one.
fn raised_for_a_while() -> Revisions {
    vec![
        (LONG_AGO, reviewers(1)),
        (BEFORE_MERGE, reviewers(2)),
        (AFTER_MERGE, reviewers(1)),
    ]
}

#[test]
fn a_pull_request_is_held_to_each_policy_as_it_was_at_its_merge() {
    let since = |then: Value| vec![vec![(LONG_AGO, then), (AFTER_MERGE, reviewers(2))]];
    let until = |now: Value| vec![vec![(LONG_AGO, reviewers(2)), (AFTER_MERGE, now)]];
    for (case, policies, expected) in [
        (
            "raised since",
            vec![raised()],
            "[7] policy 7 changed once: kept, n/a",
        ),
        (
            "lowered since",
            vec![lowered()],
            "[7] policy 7 changed once: broken, n/a",
        ),
        (
            "raised before the merge, lowered since",
            vec![raised_for_a_while()],
            "[7] policy 7 changed 2 times: broken, n/a",
        ),
        (
            "switched off since",
            until(with(reviewers(2), "isEnabled", false)),
            "[7] policy 7 changed once: broken, n/a",
        ),
        (
            "deleted since, and still listed",
            until(with(reviewers(2), "isDeleted", true)),
            "[7] policy 7 changed once: broken, n/a",
        ),
        (
            "optional then",
            since(with(reviewers(2), "isBlocking", false)),
            "[7] policy 7 changed once: kept, n/a",
        ),
        (
            "deleted then",
            since(with(reviewers(2), "isDeleted", true)),
            "[7] policy 7 changed once: kept, n/a",
        ),
        (
            "approvals for other branches then",
            since(elsewhere(reviewers(2))),
            "[7] policy 7 changed once: cannot tell, n/a",
        ),
        (
            "a build for other branches then",
            since(elsewhere(build("ci"))),
            "[7] policy 7 changed once: kept, cannot tell",
        ),
        (
            "two policies, one lowered since",
            vec![lowered(), vec![(LONG_AGO, reviewers(1))]],
            "[7] policy 7 changed once; policy 8 unchanged: broken, n/a",
        ),
        (
            "a build renamed since",
            vec![renamed()],
            "[7] policy 7 changed once: kept, kept",
        ),
    ] {
        assert_eq!(held(&policies, |_| {}), expected, "{case}");
    }
}

#[test]
fn revisions_are_read_only_when_a_policy_was_changed_after_the_start() {
    for (case, policies, expected) in [
        (
            "no policies",
            vec![],
            "[] no rules with a history: kept, n/a",
        ),
        (
            "changed as the period starts",
            vec![vec![(LONG_AGO, reviewers(2)), (START, reviewers(1))]],
            "[] policy 7 unchanged: kept, n/a",
        ),
        (
            "made after the merge",
            vec![vec![(AFTER_MERGE, reviewers(2))]],
            "[] policy 7 made after the start, 1 version listed: kept, n/a",
        ),
        (
            "made after the period",
            vec![vec![(AFTER_PERIOD, reviewers(2))]],
            "[] policy 7 made after the start, no versions listed: kept, n/a",
        ),
        (
            "raised after the period",
            vec![vec![(LONG_AGO, reviewers(1)), (AFTER_PERIOD, reviewers(2))]],
            "[7] policy 7 unchanged: kept, n/a",
        ),
        (
            "two pages of revisions",
            vec![[raised(), vec![(AFTER_MERGE, reviewers(2)); 100]].concat()],
            "[7, 7] policy 7 changed 101 times: kept, n/a",
        ),
    ] {
        assert_eq!(held(&policies, |_| {}), expected, "{case}");
    }
}

#[test]
fn a_policy_whose_history_is_not_known_counts_as_it_is_now() {
    let refuse: Change = |found| {
        found.insert(format!("{BASE}/{}", revisions_of(7, 0)), refused());
    };
    let cases: [(&str, Vec<Revisions>, Change, &str); 8] = [
        (
            "its revisions refused",
            vec![raised()],
            refuse,
            "[7] gap: policy 7: not authenticated: HTTP 401: TF400813: broken, n/a",
        ),
        (
            "the revisions of one of two refused",
            vec![raised(), renamed()],
            refuse,
            "[7, 8] policy 7 not read; policy 8 changed once: broken, kept",
        ),
        (
            "a revision of the period missing",
            vec![raised_for_a_while()],
            |found| without(found, 2),
            "[7] gap: policy 7: revision 2 was not read: kept, n/a",
        ),
        (
            "a revision missing before one made after the period",
            vec![[raised(), vec![(AFTER_PERIOD, reviewers(1))]].concat()],
            |found| without(found, 2),
            "[7] gap: policy 7: revision 2 was not read: kept, n/a",
        ),
        (
            "no revision by the start",
            vec![raised_for_a_while()],
            |found| without(found, 1),
            "[7] gap: policy 7: its revisions do not reach the start of the period: kept, n/a",
        ),
        (
            "missing revisions that were replaced by the start",
            vec![[vec![(LONG_AGO, reviewers(2)); 3], raised()].concat()],
            |found| {
                without(found, 1);
                without(found, 3);
            },
            "[7] policy 7 changed once: kept, n/a",
        ),
        (
            "a revision without a time",
            vec![raised()],
            |found| {
                edit(found, &revisions_of(7, 0), |listing| {
                    listing["value"][1]["createdDate"] = LONG_AGO.trim_end_matches('Z').into();
                });
            },
            "[7] gap: policy 7: a revision does not say when it was made: broken, n/a",
        ),
        (
            "the list of policies refused",
            vec![raised()],
            |found| {
                found.insert(format!("{BASE}/{POLICIES}"), refused());
            },
            "[] gap: not authenticated: HTTP 401: TF400813: cannot tell, cannot tell",
        ),
    ];
    for (case, policies, change, expected) in cases {
        assert_eq!(held(&policies, change), expected, "{case}");
    }
}

#[test]
fn a_policy_on_two_branches_has_its_revisions_read_once() {
    let mut responses = under(&[
        vec![
            (LONG_AGO, build("ci")),
            (BEFORE_MERGE, elsewhere(build("tests"))),
        ],
        raised(),
        vec![(LONG_AGO, build("a")), (LONG_AGO, build("lint"))],
    ]);
    into_release(&mut responses, 13, refused());
    let release = |url: &str| format!("{BASE}/{url}").replace("Fmain&", "Frelease&");
    let policies = responses[&format!("{BASE}/{POLICIES}")].clone();
    responses.insert(release(POLICIES), policies);
    edit(&mut responses, POLICIES, drop_second);
    let (collection, transcripts) = collect(&responses);
    assert_eq!(revisions_read(&transcripts), ["7", "8"]);
    let about = |branch: &str| {
        let branch = format!("azure:example/platform/service@{branch}");
        let statement = collection.statement_about(&branch, aspect::RULES_HISTORY);
        statement.unwrap()
    };
    for (branch, policies) in [("main", vec!["7"]), ("release", vec!["7", "8"])] {
        let cited = about(branch).transcripts.iter().map(|id| {
            let read = transcripts.iter().find(|read| &read.id == id).unwrap();
            let about = read.parameter("policy").or(read.parameter("branch"));
            (read.contents.resource.as_str(), about.unwrap())
        });
        let mut expected = vec![("azure/branch-policies/v1", branch)];
        expected.extend(policies.iter().map(|id| ("azure/policy-revisions/v1", *id)));
        assert_eq!(cited.collect::<Vec<_>>(), expected);
    }
    let version = |governs: Value, number: u64, at: &str, policy: &Value| {
        json!({
            "governs": governs,
            "required_approvals": null,
            "required_checks": [policy["settings"]["displayName"]],
            "version": number,
            "updated_at": at,
            "actor": {"id": "00000000-0000-0000-0000-000000000005", "name": "user5@example.org"},
            "enabled": true,
            "blocking": true,
            "deleted": false,
            "settings": policy["settings"],
        })
    };
    // only release has policy 8, and the first revision of policy 9 isn't read.
    let (made, changed) = ("2025-06-01T08:00:00.123Z", "2026-03-19T11:59:59.500Z");
    assert_eq!(
        about("main").reading.value().unwrap(),
        &json!({"branch": "main", "rulesets": [
            {
                "source": "policy 7",
                "ruleset": 7,
                "history": {
                    "from": START,
                    "until": NOW,
                    "created_at": made,
                    "updated_at": changed,
                    "before": version(Value::Null, 1, made, &build("ci")),
                    "changes": [version(true.into(), 2, changed, &elsewhere(build("tests")))],
                },
            },
            {
                "source": "policy 9",
                "ruleset": 9,
                "history": {
                    "from": START,
                    "until": NOW,
                    "created_at": null,
                    "updated_at": made,
                    "before": version(true.into(), 2, made, &build("lint")),
                    "changes": [],
                },
            },
        ]})
    );
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}

const FILES: &str = "azure/pull-request-files/v1";
const ONTO: &str = "2adc745e20d7a07fb7f177853d3e78a95b007aef";
const NEWEST: &str = "044a2801dcc30386ca82435603e8d814d66b2e2a";

/// the comparison of a pull request's newest commit with the one it goes onto.
fn comparison(newest: &str, skip: usize) -> String {
    format!("{BASE}/git/repositories/{REPOSITORY_ID}/diffs/commits?baseVersionType=commit&baseVersion={ONTO}&targetVersionType=commit&targetVersion={newest}&diffCommonCommit=true&%24top=1000&%24skip={skip}&api-version=7.1")
}

/// `project` with one value of pull request 12 set in the lists it belongs in.
fn at_commit(name: &str, value: &Value) -> Responses {
    let mut responses = project(3);
    let opened = COMPLETED.replace("=completed&", "=all&");
    for listing in [COMPLETED, &opened.replace("=closed&", "=created&")] {
        edit(&mut responses, listing, |listing| {
            let pull = &mut listing["value"][0];
            pull["lastMergeSourceCommit"] = json!({ "commitId": NEWEST });
            *pull.pointer_mut(name).unwrap() = value.clone();
        });
    }
    edit(&mut responses, COMPLETED, |listing| {
        let pulls = listing["value"].as_array_mut().unwrap();
        pulls.retain(|pull| pull["status"] == "completed");
    });
    responses
}

/// the files of a repository at one commit: the mode of each, and a digit that
/// stands for what is in it.
type Files<'a> = &'a [(&'a str, &'a str, char)];

const PLAIN: &str = "100644";
const EXECUTABLE: &str = "100755";
const SUBMODULE: &str = "160000";

/// git's id of a folder that holds `entries`, from git itself.
fn folder_id(entries: &BTreeMap<String, (String, String)>) -> String {
    static GIT: LazyLock<tempfile::TempDir> = LazyLock::new(|| {
        let directory = tempfile::tempdir().unwrap();
        let mut git = Command::new("git");
        let made = git
            .args(["init", "--quiet", "--bare"])
            .arg(directory.path());
        assert!(made.status().unwrap().success());
        directory
    });
    let mut git = Command::new("git")
        .arg("--git-dir")
        .arg(GIT.path())
        .args(["mktree", "--missing"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = git.stdin.take().unwrap();
    for (name, (mode, id)) in entries {
        writeln!(input, "{mode} {} {id}\t{name}", kind_of(mode)).unwrap();
    }
    drop(input);
    let output = git.wait_with_output().unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn kind_of(mode: &str) -> &'static str {
    match mode {
        "40000" => "tree",
        SUBMODULE => "commit",
        _ => "blob",
    }
}

/// everything in a repository at one commit by its path, and the answers for
/// each of its folders: what is in it, and the same with modes.
fn at(commit: &str, files: Files) -> (BTreeMap<String, (String, String)>, Responses) {
    let mut folders = BTreeSet::from([String::new()]);
    for (path, ..) in files {
        for (end, _) in path.match_indices('/') {
            folders.insert(path[..end].to_owned());
        }
    }
    let mut all = BTreeMap::new();
    let mut entries = files
        .iter()
        .map(|(path, mode, what)| {
            let id = what.to_string().repeat(40);
            ((*path).to_owned(), ((*mode).to_owned(), id))
        })
        .collect::<BTreeMap<_, _>>();
    let mut responses = Responses::new();
    // a folder comes after the ones in it.
    while let Some(folder) = folders.pop_last() {
        let within = |path: &String| match path.rsplit_once('/') {
            Some((parent, _)) => parent == folder,
            None => folder.is_empty(),
        };
        let (held, others) = entries.into_iter().partition(|(path, _)| within(path));
        entries = others;
        let held: BTreeMap<String, (String, String)> = held;
        let named = held.iter().map(|(path, entry)| {
            let name = path.rsplit('/').next().unwrap();
            (name.to_owned(), entry.clone())
        });
        let named = named.collect();
        let id = folder_id(&named);
        let path = format!("/{folder}");
        let mut items =
            vec![json!({"objectId": id, "gitObjectType": "tree", "path": path, "isFolder": true})];
        for (path, (mode, id)) in &held {
            items.push(
                json!({"objectId": id, "gitObjectType": kind_of(mode), "path": format!("/{path}")}),
            );
        }
        let items = json!({"count": items.len(), "value": items}).to_string();
        responses.insert(listing(&path, commit), (200, items));
        let modes = named.iter().map(|(name, (mode, id))| {
            json!({"objectId": id, "relativePath": name, "mode": mode, "gitObjectType": kind_of(mode)})
        });
        let modes = json!({"objectId": id, "treeEntries": modes.collect::<Vec<_>>()});
        responses.insert(with_modes(&id), (200, modes.to_string()));
        all.extend(held);
        if !folder.is_empty() {
            entries.insert(folder, ("40000".into(), id));
        }
    }
    (all, responses)
}

fn listing(folder: &str, commit: &str) -> String {
    let folder = folder.replace('/', "%2F").replace(' ', "%20");
    format!("{BASE}/git/repositories/{REPOSITORY_ID}/items?scopePath={folder}&recursionLevel=OneLevel&versionDescriptor.version={commit}&versionDescriptor.versionType=commit&api-version=7.1")
}

fn with_modes(id: &str) -> String {
    format!("{BASE}/git/repositories/{REPOSITORY_ID}/trees/{id}?api-version=7.1")
}

/// what azure devops lists between two commits, and its answers for their
/// folders. it leaves out what has the same path and the same id.
fn between(old: (&str, Files), new: (&str, Files)) -> (Vec<Value>, Responses) {
    let (before, mut responses) = at(old.0, old.1);
    let (after, others) = at(new.0, new.1);
    responses.extend(others);
    let paths = before.keys().chain(after.keys()).collect::<BTreeSet<_>>();
    let mut changes = Vec::new();
    for path in paths {
        let (mut old, new) = (before.get(path), after.get(path));
        if old.map(|(_, id)| id) == new.map(|(_, id)| id) {
            continue;
        }
        let kind = kind_of(&new.or(old).unwrap().0);
        // a submodule that made way for a folder isn't listed.
        old = old.filter(|(mode, _)| kind_of(mode) == kind);
        let mut item = json!({"gitObjectType": kind, "path": format!("/{path}")});
        if let Some((_, id)) = new {
            item["objectId"] = id.as_str().into();
        }
        if let Some((_, id)) = old {
            item["originalObjectId"] = id.as_str().into();
        }
        if kind == "tree" {
            item["isFolder"] = true.into();
        }
        let change = match (old, new) {
            (None, _) => "add",
            (_, None) => "delete",
            _ => "edit",
        };
        changes.push(json!({"item": item, "changeType": change}));
    }
    (changes, responses)
}

/// say that something was renamed, the way azure devops does.
fn rename(changes: &mut [Value], kind: &str, from: &str, to: &str) {
    let position = |path: &str| {
        let mut changes = changes.iter();
        changes.position(|change| change["item"]["path"] == path)
    };
    let (old, new) = (position(from).unwrap(), position(to).unwrap());
    let id = changes[old]["item"]["originalObjectId"].clone();
    changes[old]["changeType"] = "delete, sourceRename".into();
    changes[new]["changeType"] = kind.into();
    changes[new]["sourceServerItem"] = from.into();
    changes[new]["item"]["originalObjectId"] = id;
}

/// one page of a comparison of pull request 12's commits.
fn page(changes: &[Value], last: bool) -> (u16, String) {
    let mut page = json!({"commonCommit": ONTO, "targetCommit": NEWEST, "changes": changes});
    if last {
        page["allChangesIncluded"] = true.into();
    }
    (200, page.to_string())
}

/// `project` with a pull request 12 that takes its files from `old` to `new`.
fn changing(old: Files, new: Files) -> Responses {
    let mut responses = at_commit("/lastMergeSourceCommit/commitId", &NEWEST.into());
    let (changes, folders) = between((ONTO, old), (NEWEST, new));
    responses.extend(folders);
    responses.insert(comparison(NEWEST, 0), page(&changes, true));
    responses
}

/// how many requests a collection made for what is in folders, and for the modes.
fn folder_requests((_, transcripts): &(Collection, Vec<Transcript>)) -> [usize; 2] {
    ["azure/folder/v1", "azure/folder-modes/v1"].map(|resource| {
        let read = transcripts.iter();
        let read = read.filter(|read| read.contents.resource == resource);
        read.map(|read| read.contents.exchanges.len()).sum()
    })
}

/// check that a stored collection can be derived again from its transcripts.
fn verified((collection, transcripts): &(Collection, Vec<Transcript>)) {
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), collection, transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}

/// the paths recorded for a pull request, and how many requests they took.
fn files(number: u64, (collection, transcripts): &(Collection, Vec<Transcript>)) -> (Value, usize) {
    let name = format!("azure:example/platform/service!{number}");
    let about = collection.statement_about(&name, aspect::CHANGE).unwrap();
    let read = transcripts
        .iter()
        .find(|read| read.contents.resource == FILES && read.contents.subject == name);
    assert!(read.is_none_or(|read| about.transcripts.contains(&read.id)));
    let paths = about.reading.value().unwrap().get("paths").unwrap();
    (
        paths.clone(),
        read.map_or(0, |read| read.contents.exchanges.len()),
    )
}

#[test]
fn a_pull_request_has_every_kind_of_change() {
    let old = [
        (".idea/workspace.xml", PLAIN, 'a'),
        ("ConnectionManagement", SUBMODULE, 'a'),
        ("Contract/ILog.cs", PLAIN, 'b'),
        ("Contract/Old.cs", PLAIN, 'a'),
        ("Log.cs", PLAIN, 'c'),
        ("README.md", PLAIN, 'a'),
        ("external/kept.txt", PLAIN, 'a'),
        ("external/mavlink", SUBMODULE, 'a'),
        ("src/main.rs", PLAIN, 'a'),
    ];
    let new = [
        ("ConnectionManagement", SUBMODULE, 'd'),
        ("Insights/Contract/ILog.cs", PLAIN, 'b'),
        ("Insights/Log/Log.cs", PLAIN, 'd'),
        ("README.md", PLAIN, 'd'),
        ("external/kept.txt", PLAIN, 'a'),
        ("src/a b/c.rs", PLAIN, 'd'),
        ("src/main.rs", PLAIN, 'a'),
    ];
    let mut responses = changing(&old, &new);
    let (mut changes, _) = between((ONTO, &old), (NEWEST, &new));
    let folder = "/Insights/Contract";
    rename(&mut changes, "edit, rename", "/Contract", folder);
    let file = "/Insights/Contract/ILog.cs";
    rename(&mut changes, "rename", "/Contract/ILog.cs", file);
    rename(
        &mut changes,
        "edit, rename",
        "/Log.cs",
        "/Insights/Log/Log.cs",
    );
    responses.insert(comparison(NEWEST, 0), page(&changes, true));
    let read = collect(&responses);
    let named = json!([
        ".idea/workspace.xml",
        "ConnectionManagement",
        "Contract/ILog.cs",
        "Contract/Old.cs",
        "Insights/Contract/ILog.cs",
        "Insights/Log/Log.cs",
        "Log.cs",
        "README.md",
        "external/mavlink",
        "src/a b/c.rs",
    ]);
    assert_eq!(files(12, &read), (named, 1));
    verified(&read);
}

#[test]
fn a_pull_request_has_the_files_of_a_comparison_that_was_read_to_the_end() {
    let old = [("a", PLAIN, 'a'), ("b", PLAIN, 'a'), ("src/c", PLAIN, 'a')];
    let new = [("a", PLAIN, 'b'), ("b", PLAIN, 'b'), ("src/c", PLAIN, 'b')];
    // the two files, the folder, and the file in it.
    let (changes, folders) = between((ONTO, &old), (NEWEST, &new));
    let whole = page(&changes, true).1;
    let some = || page(&changes[..2], false);
    let unchanged = page(&[], true).1.replace(ONTO, NEWEST);
    let unlisted = || (200, whole.replace("changes", "files"));
    let bare = json!({"item": {"path": "/bin", "isFolder": true, "gitObjectType": "tree", "objectId": NEWEST}, "changeType": "add"});
    let bare = [changes.clone(), vec![bare]].concat();
    let named = || json!(["a", "b", "src/c"]);
    for (case, pages, expected) in [
        ("one page", vec![(200, whole.clone())], named()),
        (
            "no commit of its own",
            vec![(200, unchanged.clone())],
            json!([]),
        ),
        (
            "a list that names no commits",
            vec![(200, whole.replace("Commit", ""))],
            Value::Null,
        ),
        (
            "a list that names something else",
            vec![(200, whole.replace(ONTO, "main"))],
            Value::Null,
        ),
        (
            "two pages",
            vec![some(), page(&changes[2..], true)],
            named(),
        ),
        (
            "two pages of different commits",
            vec![
                some(),
                (200, page(&changes[2..], true).1.replace(ONTO, NEWEST)),
            ],
            Value::Null,
        ),
        (
            "a new folder with nothing in it",
            vec![page(&bare, true)],
            Value::Null,
        ),
        (
            "a folder without its old id",
            vec![(200, whole.replace("originalObjectId", "id"))],
            Value::Null,
        ),
        ("refused", vec![refused()], Value::Null),
        (
            "a list with the status of a sign-in page",
            vec![(203, whole.clone())],
            Value::Null,
        ),
        (
            "the second page refused",
            vec![some(), refused()],
            Value::Null,
        ),
        (
            "no page that says it is the last",
            vec![some(), page(&[], false)],
            Value::Null,
        ),
        ("no list", vec![unlisted()], Value::Null),
        (
            "no list on the last page",
            vec![some(), unlisted()],
            Value::Null,
        ),
        (
            "a file without a path",
            vec![(200, whole.replacen("path", "name", 1))],
            Value::Null,
        ),
    ] {
        let mut responses = at_commit("/lastMergeSourceCommit/commitId", &NEWEST.into());
        responses.extend(folders.clone());
        let requests = pages.len();
        for (skip, page) in [0, 2].into_iter().zip(pages) {
            responses.insert(comparison(NEWEST, skip), page);
        }
        let read = files(12, &collect(&responses));
        assert_eq!(read, (expected, requests), "{case}");
    }
}

#[test]
fn a_file_of_which_only_the_mode_changed_is_found() {
    // what the pull request does besides, and what it changes in all.
    let script = |mode| ("deploy/run.sh", mode, 'a');
    let guide = |what| ("deploy/README.md", PLAIN, what);
    let below = |what| ("deploy/eu/hosts", PLAIN, what);
    let vendored = |what| ("deploy/vendor", SUBMODULE, what);
    let top = |mode| ("run.sh", mode, 'a');
    let (off, on) = (PLAIN, EXECUTABLE);
    let cases: [(&str, Files, Files, Value); 11] = [
        (
            "beside another edit",
            &[script(off), guide('a')],
            &[script(on), guide('b')],
            json!(["deploy/README.md", "deploy/run.sh"]),
        ),
        (
            "not executable any more",
            &[script(on), guide('a')],
            &[script(off), guide('b')],
            json!(["deploy/README.md", "deploy/run.sh"]),
        ),
        (
            "beside an edit in a folder below",
            &[script(off), below('a')],
            &[script(on), below('b')],
            json!(["deploy/eu/hosts", "deploy/run.sh"]),
        ),
        (
            "at the top",
            &[top(off), guide('a')],
            &[top(on), guide('b')],
            json!(["deploy/README.md", "run.sh"]),
        ),
        (
            "alone",
            &[script(off)],
            &[script(on)],
            json!(["deploy/run.sh"]),
        ),
        (
            "alone at the top",
            &[top(off)],
            &[top(on)],
            json!(["run.sh"]),
        ),
        (
            "beside a submodule",
            &[script(off), vendored('a')],
            &[script(on), vendored('b')],
            json!(["deploy/run.sh", "deploy/vendor"]),
        ),
        (
            "beside a renamed folder",
            &[script(off), ("deploy/old/a", PLAIN, 'c')],
            &[script(on), ("deploy/new/a", PLAIN, 'c')],
            json!(["deploy/new/a", "deploy/old/a", "deploy/run.sh"]),
        ),
        (
            "beside a submodule that made way for a folder",
            &[script(off), ("deploy/eu", SUBMODULE, 'c')],
            &[script(on), below('b')],
            json!(["deploy/eu", "deploy/eu/hosts", "deploy/run.sh"]),
        ),
        (
            "beside other executable files",
            &[script(off), ("deploy/a", on, 'a'), ("deploy/b", on, 'a')],
            &[script(on), ("deploy/a", on, 'b'), ("deploy/b", on, 'a')],
            json!(["deploy/a", "deploy/run.sh"]),
        ),
        (
            "nothing, as the commits undo each other",
            &[script(off)],
            &[script(off)],
            json!([]),
        ),
    ];
    let definition = load("process: p\nitems:\n  kind: change\n  when: merged\n  paths: '**/run.sh'\nsteps:\n  - name: reviewed\n    event: approval\n    before: merge\n");
    for (case, old, new, expected) in cases {
        let mut responses = changing(old, new);
        let (mut changes, _) = between((ONTO, old), (NEWEST, new));
        let mut listed = changes.iter().map(|change| &change["item"]["path"]);
        assert!(listed.all(|path| !path.as_str().unwrap().ends_with("run.sh")));
        if case == "beside a renamed folder" {
            rename(&mut changes, "rename", "/deploy/old", "/deploy/new");
            rename(&mut changes, "rename", "/deploy/old/a", "/deploy/new/a");
            responses.insert(comparison(NEWEST, 0), page(&changes, true));
        }
        let read = collect(&responses);
        let found = expected != json!([]);
        assert_eq!(files(12, &read), (expected, 1), "{case}");
        let report = process::check(&definition, &read.0, &[]).unwrap();
        let outcomes = report.rows.into_iter().flat_map(|row| row.outcomes);
        let kept = found.then_some(Outcome::Kept);
        assert_eq!(outcomes.collect::<Vec<_>>(), Vec::from_iter(kept), "{case}");
        verified(&read);
    }
}

#[test]
fn a_folder_that_one_pull_request_showed_is_not_read_for_the_next() {
    let run = |mode| ("deploy/run.sh", mode, 'a');
    let guide = |what| ("deploy/README.md", PLAIN, what);
    let first = [run(PLAIN), guide('a')];
    let second = [run(PLAIN), guide('b')];
    let third = [run(EXECUTABLE), guide('c')];
    let mut responses = changing(&first, &second);
    let newest = "13".repeat(20);
    into_release(&mut responses, 13, refused());
    edit(&mut responses, COMPLETED, |listing| {
        let pull = &mut listing["value"][1];
        pull["lastMergeTargetCommit"]["commitId"] = NEWEST.into();
        pull["lastMergeSourceCommit"]["commitId"] = newest.as_str().into();
    });
    let (changes, folders) = between((NEWEST, &second), (&newest, &third));
    responses.extend(folders);
    let compared = page(&changes, true).1.replace(NEWEST, &newest);
    let url = comparison(&newest, 0).replace(ONTO, NEWEST);
    responses.insert(url, (200, compared.replace(ONTO, NEWEST)));
    let read = collect(&responses);
    assert_eq!(files(12, &read), (json!(["deploy/README.md"]), 1));
    let both = json!(["deploy/README.md", "deploy/run.sh"]);
    assert_eq!(files(13, &read), (both, 1));
    // the top of each of the three commits, and the folder once.
    assert_eq!(folder_requests(&read), [4, 0]);
    // what the second says also comes from what was read for the first.
    let name = "azure:example/platform/service!13";
    let about = read.0.statement_about(name, aspect::CHANGE).unwrap();
    let folder = read.1.iter().find(|read| {
        let folder = read.contents.parameters.get("folder");
        folder.is_some_and(|folder| folder == "/deploy")
    });
    assert!(about.transcripts.contains(&folder.unwrap().id));
    verified(&read);
}

#[test]
fn the_modes_are_not_asked_for_again_after_azure_devops_refused_them() {
    // git wrote this mode long ago, and a list without modes doesn't tell.
    let both = |what| [("a/b", "100664", what), ("c/d", "100664", what)];
    let mut responses = changing(&both('a'), &both('b'));
    for (url, answer) in &mut responses {
        if url.contains("/trees/") {
            *answer = (401, r#"{"message":"TF400813"}"#.into());
        }
    }
    let read = collect(&responses);
    assert_eq!(files(12, &read), (Value::Null, 1));
    // the top of both commits and the two folders, and one try at the modes.
    assert_eq!(folder_requests(&read), [4, 1]);
}

#[test]
fn files_are_unknown_when_a_folder_is() {
    // git wrote this mode long ago, and a list without modes doesn't tell.
    const OLD: &str = "100664";
    let guide = |what| ("deploy/README.md", PLAIN, what);
    let common = [
        ("deploy/a", OLD, 'a'),
        ("deploy/run.sh", PLAIN, 'a'),
        guide('a'),
    ];
    let newest = [
        ("deploy/a", OLD, 'a'),
        ("deploy/run.sh", EXECUTABLE, 'a'),
        guide('b'),
    ];
    let ids = [(ONTO, &common), (NEWEST, &newest)].map(|(commit, files)| {
        let (all, _) = at(commit, files);
        all["deploy"].1.clone()
    });
    let [old, new] = ids.each_ref().map(|id| with_modes(id));
    let (top, folder) = (listing("/", NEWEST), listing("/deploy", NEWEST));
    let whole = || json!(["deploy/README.md", "deploy/run.sh"]);
    let nonsense = || (200, r#"{"value":[]}"#.to_owned());
    let unauthorized = || (401, r#"{"message":"TF400813"}"#.to_owned());
    let swapped = changing(&common, &newest)[&old].clone();
    for (case, answers, expected, requests) in [
        ("nothing refused", vec![], whole(), [3, 1]),
        (
            "the top refused",
            vec![(&top, refused())],
            Value::Null,
            [3, 1],
        ),
        (
            "the folder refused",
            vec![(&folder, refused())],
            Value::Null,
            [3, 0],
        ),
        (
            "an empty list",
            vec![(&folder, nonsense())],
            Value::Null,
            [3, 0],
        ),
        (
            "the modes refused",
            vec![(&new, unauthorized())],
            Value::Null,
            [3, 1],
        ),
        ("no modes", vec![(&new, nonsense())], Value::Null, [3, 1]),
        (
            "the modes of another folder",
            vec![(&new, swapped)],
            Value::Null,
            [3, 1],
        ),
    ] {
        let mut responses = changing(&common, &newest);
        for (url, answer) in answers {
            assert!(responses.insert(url.clone(), answer).is_some());
        }
        let read = collect(&responses);
        assert_eq!(files(12, &read), (expected, 1), "{case}");
        assert_eq!(folder_requests(&read), requests, "{case}");
        verified(&read);
    }
}

#[test]
fn files_are_only_asked_for_between_two_commits_and_when_they_are_wanted() {
    let newest = "/lastMergeSourceCommit/commitId";
    let onto = "/lastMergeTargetCommit/commitId";
    for (case, name, value, wanted, expected) in [
        ("both", newest, NEWEST.into(), true, (json!(["a"]), 1)),
        ("open", "/status", "active".into(), true, (json!(["a"]), 1)),
        ("--no-files", newest, NEWEST.into(), false, (Value::Null, 0)),
        ("no newest", newest, Value::Null, true, (Value::Null, 0)),
        ("no target", onto, Value::Null, true, (Value::Null, 0)),
        ("a branch", newest, "main".into(), true, (Value::Null, 0)),
        ("a url", onto, "../x?y=".into(), true, (Value::Null, 0)),
    ] {
        let mut responses = at_commit(name, &value);
        let (changes, folders) = between((ONTO, &[]), (NEWEST, &[("a", PLAIN, 'a')]));
        responses.insert(comparison(NEWEST, 0), page(&changes, true));
        responses.extend(folders);
        let read = common::collect_with("azure:example/platform", START, NOW, wanted, |url| {
            common::answer(responses.get(url), url)
        });
        let folders = if expected.1 == 0 { 0 } else { 2 };
        assert_eq!(files(12, &read), expected, "{case}");
        assert_eq!(folder_requests(&read), [folders, 0], "{case}");
    }
}

#[test]
fn a_definition_with_paths_picks_the_pull_requests_that_change_them() {
    let mut responses = changing(&[], &[("src/auth/login.rs", PLAIN, 'a')]);
    let guide = [("docs/src/auth/a.md", PLAIN, 'a')];
    for number in [13, 14] {
        let newest = number.to_string().repeat(20);
        into_release(&mut responses, number, refused());
        edit(&mut responses, COMPLETED, |listing| {
            let pull = listing["value"].as_array_mut().unwrap().last_mut();
            pull.unwrap()["lastMergeSourceCommit"]["commitId"] = newest.as_str().into();
        });
        let (changes, folders) = between((ONTO, &[]), (&newest, &guide));
        responses.extend(folders);
        let (status, body) = page(&changes, true);
        let answer = (status, body.replace(NEWEST, &newest));
        let answer = if number == 13 { answer } else { refused() };
        responses.insert(comparison(&newest, 0), answer);
    }
    let (collection, transcripts) = collect(&responses);
    let definition = load("process: p\nitems:\n  kind: change\n  when: merged\n  paths: src/auth/**\nsteps:\n  - name: reviewed\n    event: approval\n    before: merge\n");
    let report = process::check(&definition, &collection, &[]).unwrap();
    let rows = report
        .rows
        .iter()
        .map(|row| (row.item.as_str(), row.outcomes.clone()))
        .collect::<Vec<_>>();
    let unread = "azure:example/platform/service!14";
    let reason = format!("not all files {unread} touches were read");
    assert_eq!(
        rows,
        [
            ("azure:example/platform/service!12", vec![Outcome::Kept]),
            (unread, vec![Outcome::CannotTell(reason)]),
        ]
    );
    let state = tempfile::tempdir().unwrap();
    record::store(state.path(), &collection, &transcripts).unwrap();
    assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
}

#[test]
fn files_are_unknown_when_the_two_lists_name_different_commits() {
    let opened = COMPLETED.replace("=completed&", "=all&");
    let opened = opened.replace("=closed&", "=created&");
    let newest = "/value/0/lastMergeSourceCommit/commitId";
    let onto = "/value/0/lastMergeTargetCommit/commitId";
    let definition = load("process: p\nitems:\n  kind: change\n  when: merged\n  paths: src/**\nsteps:\n  - name: reviewed\n    event: approval\n    before: merge\n");
    let later = || Value::from("b".repeat(40));
    let none = || json!([]);
    let unread = "not all files azure:example/platform/service!12 touches were read";
    let unread = || (Value::Null, vec![Outcome::CannotTell(unread.into())]);
    let read = || (json!(["README.md"]), vec![]);
    for (case, list, name, value, expected) in [
        ("the same", COMPLETED, newest, NEWEST.into(), read()),
        ("a push", COMPLETED, newest, later(), unread()),
        ("a new target", COMPLETED, onto, later(), unread()),
        ("no newest", COMPLETED, newest, Value::Null, unread()),
        ("only opened", COMPLETED, "/value", none(), read()),
        ("only completed", &opened, "/value", none(), read()),
    ] {
        let mut responses = at_commit("/lastMergeSourceCommit/commitId", &NEWEST.into());
        // it was completed after the first of the two was read.
        edit(&mut responses, &opened, |listing| {
            listing["value"][0]["status"] = "active".into();
        });
        edit(&mut responses, list, |listing| {
            *listing.pointer_mut(name).unwrap() = value;
        });
        let guide = |what| [("README.md", PLAIN, what)];
        let (changes, folders) = between((ONTO, &guide('a')), (NEWEST, &guide('b')));
        responses.insert(comparison(NEWEST, 0), page(&changes, true));
        responses.extend(folders);
        let read = collect(&responses);
        let (paths, requests) = files(12, &read);
        let (collection, transcripts) = read;
        let report = process::check(&definition, &collection, &[]).unwrap();
        let outcomes = report.rows.into_iter().flat_map(|row| row.outcomes);
        assert_eq!((paths, outcomes.collect::<Vec<_>>()), expected, "{case}");
        assert_eq!(requests, 1, "{case}");
        let state = tempfile::tempdir().unwrap();
        record::store(state.path(), &collection, &transcripts).unwrap();
        assert_eq!(verify::verify(state.path()).unwrap().not_recomputed, []);
    }
}

/// a page of a list.
fn listed(items: &[Value]) -> (u16, String) {
    let page = json!({ "count": items.len(), "value": items });
    (200, page.to_string())
}

/// someone of this kind, as azure devops marks them.
fn identity(id: u64, kind: &str) -> Value {
    let mut identity = serde_json::from_str::<Value>(&user(id)).unwrap();
    identity["descriptor"] = format!("{kind}.NmYwNDMxYzk").into();
    identity
}

fn person(id: u64) -> Value {
    identity(id, "aad")
}

/// who starts a stage after the one before it, and turns down an approval
/// nobody gave in time.
fn service() -> Value {
    json!({
        "id": "0000000d-0000-8888-8000-000000000000",
        "displayName": "Microsoft.VisualStudio.Services.ReleaseManagement",
        "uniqueName": null,
        "descriptor": "s2s.MDAwMDAwMGQ",
    })
}

/// the entry azure devops writes where nobody has to approve.
fn automated() -> Value {
    json!({
        "id": 1, "status": "approved", "isAutomated": true, "comments": "",
        "createdOn": "2026-03-10T11:55:02.633Z", "modifiedOn": "2026-03-10T11:55:02.64Z",
    })
}

/// an approval a team was asked for, and who answered.
fn asked(id: u64, status: &str, by: &Value) -> Value {
    let mut approval = json!({
        "id": id, "status": status, "isAutomated": false, "comments": "",
        "approver": {"id": "9", "displayName": "release team", "uniqueName": null, "isContainer": true},
        "createdOn": "2026-03-10T11:55:02.633Z", "modifiedOn": "2026-03-10T19:43:19.257Z",
    });
    if !by.is_null() {
        approval["approvedBy"] = by.clone();
    }
    approval
}

/// a deployment for user 2 that ran without anybody having to approve it.
fn deployment(id: u64) -> Value {
    json!({
        "id": id, "attempt": 1, "reason": "automated",
        "deploymentStatus": "succeeded", "operationStatus": "Approved",
        "requestedBy": service(), "requestedFor": person(2),
        "queuedOn": "2026-03-10T11:55:02.05Z",
        "startedOn": "2026-03-10T19:43:28.183Z",
        "completedOn": "2026-03-10T19:44:02.56Z",
        "releaseDefinition": {"id": 3, "name": "deploy the service"},
        "releaseEnvironment": {"id": 360, "name": "Production"},
        "release": {"id": 208, "name": "Release-38", "artifacts": [{
            "type": "Build", "alias": "_service",
            "definitionReference": {
                "repository": {"id": REPOSITORY_ID, "name": "service"},
                "repository.provider": {"id": "TfsGit", "name": null},
                "branch": {"id": "refs/heads/main", "name": "refs/heads/main"},
                "sourceVersion": {"id": ONTO, "name": null},
                "version": {"id": "28651", "name": "20260310.1"},
            },
        }]},
        "preDeployApprovals": [automated()],
        "postDeployApprovals": [automated()],
    })
}

/// the same, asked about before it could run.
fn gated(id: u64, approvals: &[Value]) -> Value {
    let mut deployment = deployment(id);
    deployment["preDeployApprovals"] = approvals.into();
    deployment
}

/// the same, when it had not started and azure devops gave it this status.
fn unstarted(status: &str, approvals: &[Value]) -> Value {
    let mut deployment = gated(20, approvals);
    for (field, value) in [
        ("deploymentStatus", "notDeployed"),
        ("operationStatus", status),
        ("startedOn", "0001-01-01T00:00:00"),
        ("completedOn", "0001-01-01T00:00:00"),
    ] {
        deployment[field] = value.into();
    }
    deployment
}

/// a project with these deployments.
fn deploying(deployments: &[Value]) -> (Collection, Vec<Transcript>) {
    let mut responses = project(3);
    responses.insert(DEPLOYMENTS.to_owned(), listed(deployments));
    collect(&responses)
}

const DEPLOYMENT: &str = "azure:example/platform deployment 20 of Release-38 to Production";
const APPROVED: &str = "process: p\nitems:\n  kind: deployment\n  label: Production\nsteps:\n  - name: approved\n    event: approval\n  - name: by someone else\n    event: approval\n    by: someone else\n";

/// what each deployment is called and what comes of `definition`.
fn judged(definition: &str, collection: &Collection) -> Vec<(String, Vec<Outcome>)> {
    let report = process::check(&load(definition), collection, &[]).unwrap();
    let rows = report.rows.into_iter();
    rows.map(|row| (row.item, row.outcomes)).collect()
}

#[test]
fn a_deployment_is_approved_by_someone_else_than_the_one_it_was_requested_for() {
    let broken = |by: &str| Outcome::Broken(format!("deployed without approval{by}"));
    let unapproved = || [broken(""), broken(" by someone else")];
    let both = |outcome: Outcome| [outcome.clone(), outcome];
    let nobody = Value::Null;
    let approved = |by: u64| asked(5, "approved", &person(by));
    let with = |field: &str, value: Value| {
        let mut deployment = deployment(20);
        deployment[field] = value;
        deployment
    };
    for (case, deployment, expected) in [
        (
            "someone else approved it",
            gated(20, &[approved(3)]),
            both(Outcome::Kept),
        ),
        (
            "the one it was requested for approved it",
            gated(20, &[approved(2)]),
            [Outcome::Kept, broken(" by someone else")],
        ),
        (
            "one of the two people asked approved it",
            gated(20, &[asked(6, "skipped", &nobody), approved(3)]),
            both(Outcome::Kept),
        ),
        ("nobody had to approve it", deployment(20), unapproved()),
        (
            "azure devops skipped its approval",
            gated(20, &[asked(5, "skipped", &nobody)]),
            unapproved(),
        ),
        (
            "it was approved only after it ran",
            with("postDeployApprovals", json!([approved(3)])),
            unapproved(),
        ),
        (
            "azure devops doesn't list its approvals",
            with("preDeployApprovals", nobody.clone()),
            both(Outcome::CannotTell(format!(
                "whether {DEPLOYMENT} had a approval could not be read (azure devops' answer lists no approvals)"
            ))),
        ),
    ] {
        let found = judged(APPROVED, &deploying(&[deployment]).0);
        assert_eq!(found, [(DEPLOYMENT.to_owned(), expected.to_vec())], "{case}");
    }
}

/// a deployment requested for one account and approved by others.
fn made_for(creator: &Value, approvers: &[&Value]) -> (Collection, Vec<Transcript>) {
    let approvals = (5..).zip(approvers);
    let approvals = approvals.map(|(id, by)| asked(id, "approved", by));
    let mut deployment = gated(20, &approvals.collect::<Vec<_>>());
    deployment["requestedFor"] = creator.clone();
    deploying(&[deployment])
}

#[test]
fn an_approval_is_not_known_to_be_someone_elses_when_a_service_is_named() {
    let [creator, alice, bob, carol] = [2, 3, 4, 5].map(person);
    let (github, repeated) = (identity(8, "svc"), service());
    let unnamed =
        |whom: &str| Outcome::CannotTell(format!("the source does not name {whom} {DEPLOYMENT}"));
    let who_created = || unnamed("the person who created");
    let who_approved = || unnamed("a person for every approval of");
    let without = |what: &str| Outcome::Broken(format!("deployed without {what}"));
    let says = |step: &str, creator: &Value, approvers: &[&Value]| {
        let step =
            format!("process: p\nitems: {{kind: deployment}}\nsteps: [{{name: s, {step}}}]\n");
        judged(&step, &made_for(creator, approvers).0)[0].1[0].clone()
    };
    let someone = "event: approval, by: someone else";
    let two = "event: approval, by: someone else, at least: 2";
    let listed = "event: approval, by: [user3@example.org]";
    let person = "event: approval, by: another person";
    let any_two = "event: approval, at least: 2";
    for (step, creator, approvers, expected) in [
        ("event: approval", &github, vec![&alice], Outcome::Kept),
        (someone, &github, vec![&alice], who_created()),
        (
            someone,
            &github,
            vec![],
            without("approval by someone else"),
        ),
        (
            two,
            &github,
            vec![&alice],
            without("approval by someone else (2 needed)"),
        ),
        (someone, &github, vec![&alice, &bob], Outcome::Kept),
        (someone, &github, vec![&alice, &repeated], who_created()),
        (two, &github, vec![&alice, &bob], who_created()),
        (two, &github, vec![&alice, &bob, &carol], Outcome::Kept),
        (listed, &github, vec![&alice], who_created()),
        (listed, &github, vec![&alice, &bob], who_created()),
        (
            listed,
            &github,
            vec![&bob],
            without("approval by user3@example.org"),
        ),
        (person, &github, vec![&alice], who_created()),
        ("event: deployed", &github, vec![&alice], Outcome::Kept),
        (
            "event: deployed, by: someone else",
            &github,
            vec![&alice],
            without("deployed by someone else"),
        ),
        (any_two, &github, vec![&alice, &bob], Outcome::Kept),
        (someone, &github, vec![&repeated], who_approved()),
        ("event: approval", &creator, vec![&repeated], Outcome::Kept),
        (any_two, &creator, vec![&repeated, &alice], who_approved()),
        (
            any_two,
            &creator,
            vec![&repeated, &repeated],
            who_approved(),
        ),
        (someone, &creator, vec![&repeated], who_approved()),
        (someone, &creator, vec![&repeated, &creator], who_approved()),
        (someone, &creator, vec![&repeated, &alice], Outcome::Kept),
        (
            two,
            &creator,
            vec![&repeated],
            without("approval by someone else (2 needed)"),
        ),
        (two, &creator, vec![&repeated, &alice], who_approved()),
        (listed, &creator, vec![&repeated], who_approved()),
        (person, &creator, vec![&repeated], who_approved()),
    ] {
        let found = says(step, creator, &approvers);
        assert_eq!(found, expected, "{step} for {creator} by {approvers:?}");
    }

    let undescribed = serde_json::from_str(&user(8)).unwrap();
    for creator in [
        service(),
        identity(8, "aadsp"),
        identity(8, "vssgp"),
        undescribed,
        Value::Null,
    ] {
        assert_eq!(
            says(someone, &creator, &[&alice]),
            who_created(),
            "{creator}"
        );
    }
    for creator in [identity(8, "msa"), identity(8, "bnd")] {
        assert_eq!(
            says(someone, &creator, &[&alice]),
            Outcome::Kept,
            "{creator}"
        );
    }
}

#[test]
fn a_service_is_recorded_by_its_name_and_not_as_who_acted() {
    let made = made_for(&identity(8, "svc"), &[&service()]);
    let derived = &made.0.contents.derived;
    let uid = format!("dev.azure.com/deployment/{PROJECT_ID}/20");
    let statement = derived.statement(&uid, aspect::DEPLOYMENT).unwrap();
    let value = statement.reading.value().unwrap();
    assert_eq!(value["creator"], "user8@example.org");
    assert_eq!(value["reviews"][0]["user"], service()["displayName"]);
    let mut acted = derived.relations.iter();
    assert!(!acted.any(|link| link.kind == relation::BY && link.from.contains("deploy")));
    verified(&made);
}

#[test]
fn a_deployment_that_did_not_start_is_judged_by_its_status() {
    let waiting = || Outcome::Pending("it was still waiting to run when it was read".into());
    let ended =
        |status: &str| Outcome::NotApplicable(format!("it never ran: its status is {status}"));
    let unknown = |status: &str| {
        Outcome::CannotTell(format!(
            "whether it ran is not known (its status is notDeployed and {status})"
        ))
    };
    for (status, expected) in [
        ("Pending", waiting()),
        ("queuedForAgent", waiting()),
        ("QueuedForPipeline", waiting()),
        ("Queued", waiting()),
        ("Scheduled", waiting()),
        ("Deferred", waiting()),
        ("EvaluatingGates", waiting()),
        ("ManualInterventionPending", waiting()),
        ("Rejected", ended("Rejected")),
        ("Canceled", ended("Canceled")),
        ("gateFailed", ended("gateFailed")),
        ("PhaseFailed", ended("PhaseFailed")),
        ("PhaseCanceled", ended("PhaseCanceled")),
        ("Approved", unknown("Approved")),
        ("Undefined", unknown("Undefined")),
        ("Frozen", unknown("Frozen")),
    ] {
        // neither an approval nor a start changes what `notDeployed` says.
        let approved = unstarted(status, &[asked(5, "approved", &person(3))]);
        let mut started = approved.clone();
        started["startedOn"] = "2026-03-10T19:43:28.183Z".into();
        let asked = unstarted(status, &[asked(5, "pending", &Value::Null)]);
        for deployment in [asked, approved, started] {
            let found = judged(APPROVED, &deploying(&[deployment]).0);
            let expected = vec![expected.clone(), expected.clone()];
            assert_eq!(found, [(DEPLOYMENT.to_owned(), expected)], "{status}");
        }
    }
}

#[test]
fn the_deployments_of_the_period_are_listed_with_their_own_approvals() {
    let made = |id: u64, at: &str, attempt: u64, approvals: &[Value]| {
        let mut deployment = gated(id, approvals);
        deployment["queuedOn"] = at.into();
        deployment["attempt"] = attempt.into();
        deployment
    };
    let approved = [asked(5, "approved", &person(3))];
    let mut responses = project(3);
    responses.insert(
        DEPLOYMENTS.to_owned(),
        listed(&[
            made(19, "2025-12-31T23:59:59.9Z", 1, &approved),
            made(21, "2026-03-11T10:00:00Z", 2, &[automated()]),
            made(20, "2026-03-10T10:00:00Z", 1, &approved),
        ]),
    );
    let last = [
        made(22, "2026-01-01T00:00:00Z", 1, &approved),
        made(23, NOW, 1, &approved),
    ];
    let second = format!("{DEPLOYMENTS}&continuationToken=2");
    responses.insert(second.clone(), listed(&last));
    let (collection, transcripts) = collect(&responses);
    let found = judged(APPROVED, &collection);
    let found = found.iter().map(|(name, outcomes)| {
        let id = name.split(' ').nth(2).unwrap();
        (id, outcomes[0].label())
    });
    assert_eq!(
        found.collect::<Vec<_>>(),
        [("20", "kept"), ("21", "broken"), ("22", "kept")]
    );
    verified(&(collection, transcripts));

    // the deployments of a list that wasn't read to its end are not all there are.
    responses.insert(second, refused());
    let (collection, _) = collect(&responses);
    let report = process::check(&load(APPROVED), &collection, &[]).unwrap();
    assert_eq!(
        report.selected.unwrap_err(),
        format!("the deployments could not be read ({REFUSED})")
    );
}

#[test]
fn a_deployment_is_recorded_with_its_release_approvals_and_commit() {
    let approvals = [
        asked(5, "skipped", &Value::Null),
        asked(6, "approved", &person(3)),
    ];
    let made = deploying(&[gated(20, &approvals)]);
    let derived = &made.0.contents.derived;
    let uid = format!("dev.azure.com/deployment/{PROJECT_ID}/20");
    let uid = uid.as_str();
    let value = |aspect: &str| {
        let statement = derived.statement(uid, aspect).unwrap();
        statement.reading.value().unwrap().clone()
    };
    let review = |state: &str, user: Value| {
        json!({
            "state": state, "user": user, "comment": "", "asked": "release team",
            "asked_at": "2026-03-10T11:55:02.633Z", "changed_at": "2026-03-10T19:43:19.257Z",
        })
    };
    assert_eq!(
        value(aspect::DEPLOYMENT),
        json!({
            "id": 20, "environment": "Production", "labels": ["Production"],
            "release": {"id": 208, "name": "Release-38", "definition": "deploy the service"},
            "attempt": 1,
            "artifacts": [{
                "type": "Build", "alias": "_service", "repository": "service",
                "ref": "refs/heads/main", "sha": ONTO, "build": "28651",
            }],
            "created_at": "2026-03-10T11:55:02.050Z",
            "creator": "user2@example.org",
            "requested_by": "Microsoft.VisualStudio.Services.ReleaseManagement",
            "reason": "automated",
            "started_at": "2026-03-10T19:43:28.183Z",
            "completed_at": "2026-03-10T19:44:02.560Z",
            "deployment_status": "succeeded", "operation_status": "Approved",
            "held_back": null,
            "reviews": [review("skipped", Value::Null), review("approved", "user3@example.org".into())],
        })
    );
    let happened = derived.entities.iter().filter(|entity| {
        entity.parent.as_deref() == Some(uid) && entity.class == divinate::model::Class::Event
    });
    let happened = happened.map(|event| {
        let who = derived.relations.iter().find(|link| link.from == event.uid);
        (
            event.kind.as_str(),
            event.occurred_at.as_deref().unwrap(),
            derived.name(&who.unwrap().to),
        )
    });
    assert_eq!(
        happened.collect::<BTreeSet<_>>(),
        BTreeSet::from([
            (
                event::DEPLOYED,
                "2026-03-10T11:55:02.050Z",
                "azure:user2@example.org"
            ),
            (
                event::APPROVAL,
                "2026-03-10T19:43:19.257Z",
                "azure:user3@example.org"
            ),
        ])
    );
    verified(&made);
}

#[test]
fn the_commit_of_a_deployment_is_the_one_its_release_names() {
    let made_of = |artifacts: Value| {
        let mut deployment = deployment(20);
        deployment["release"]["artifacts"] = artifacts;
        deployment
    };
    let build = |sha: &str| {
        let mut artifact = deployment(20)["release"]["artifacts"][0].clone();
        artifact["definitionReference"]["sourceVersion"]["id"] = sha.into();
        artifact
    };
    let of = |kind: &str| {
        json!({"type": kind, "alias": "_config", "definitionReference": {
            "definition": {"id": REPOSITORY_ID, "name": "service"},
            "version": {"id": ONTO, "name": "0123456"},
        }})
    };
    let uncompared = format!("no protected branch is known to hold commit {ONTO}, and a branch may be missing (it was not compared with any branch)");
    let unknown = |why: &str| format!("its commit is not known ({why})");
    for (case, artifacts, expected) in [
        ("a build", json!([build(ONTO)]), uncompared.clone()),
        ("a repository", json!([of("Git")]), uncompared.clone()),
        (
            "two artifacts of one commit",
            json!([build(ONTO), of("Git")]),
            uncompared,
        ),
        (
            "two artifacts of two commits",
            json!([build(ONTO), build(&"9".repeat(40))]),
            unknown("the artifacts of its release name more than one commit"),
        ),
        (
            "an artifact without a commit",
            json!([build(ONTO), build("1.2.3")]),
            unknown("an artifact of its release names no commit"),
        ),
        (
            "no artifact",
            json!([]),
            unknown("its release has no artifact"),
        ),
    ] {
        let (collection, _) = deploying(&[made_of(artifacts)]);
        let found = judged(
            "process: p\nitems:\n  kind: deployment\nsteps:\n  - name: c\n    commit: on a protected branch\n",
            &collection,
        );
        assert_eq!(found[0].1, [Outcome::CannotTell(expected)], "{case}");
        // none of these is something that could not be read.
        assert_eq!(collection.gaps(), 0, "{case}");
    }
}

#[test]
fn a_list_of_deployments_says_what_it_leaves_out() {
    let about = |made: &(Collection, Vec<Transcript>)| {
        let statement = made
            .0
            .statement_about("azure:example/platform", aspect::DEPLOYMENTS);
        let statement = statement.unwrap();
        (
            summary(statement),
            statement.note.clone().unwrap_or_default(),
        )
    };
    let made = deploying(&[deployment(20)]);
    let (listed, note) = about(&made);
    assert_eq!(listed, "1 deployment");
    assert!(note.contains("not those of yaml pipelines"), "{note}");
    assert!(note.contains("a release it has deleted"), "{note}");
    let report = process::check(&load(APPROVED), &made.0, &[]).unwrap();
    assert!(process::render(&report).contains(&format!("note: deployments: {note}")));

    // a project without classic releases may deploy with yaml pipelines.
    let mut before = deployment(20);
    before["queuedOn"] = "2025-12-31T23:59:59Z".into();
    for deployments in [vec![], vec![before]] {
        let made = deploying(&deployments);
        let unlisted = "azure devops lists no deployment of a classic release in the period, and those of yaml pipelines are not read";
        assert_eq!(about(&made), (format!("gap: {unlisted}"), String::new()));
        let report = process::check(&load(APPROVED), &made.0, &[]).unwrap();
        assert_eq!(
            report.selected.unwrap_err(),
            format!("the deployments could not be read ({unlisted})")
        );
        verified(&made);
    }

    // a token that may not read releases costs nothing else.
    let mut responses = project(3);
    responses.insert(DEPLOYMENTS.to_owned(), refused());
    let refused = collect(&responses);
    assert_eq!(about(&refused), (format!("gap: {REFUSED}"), String::new()));
    assert_eq!(refused.0.gaps(), 1);
    assert_eq!(outcomes(&refused.0), ["kept", "kept", "kept"]);
}
