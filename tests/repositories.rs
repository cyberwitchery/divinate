//! the repositories of an organisation, set against the collections made of them.

use std::collections::BTreeMap;
use std::fs;

use divinate::model::Derived;
use divinate::process::{self, Collected, Repositories, Repository};
use divinate::record::{self, Collection};
use divinate::transcript::Transcript;
use serde_json::{json, Value};

mod common;

const FROM: &str = "2026-01-01T00:00:00Z";
const NOW: &str = "2026-03-27T00:00:00Z";
const LIMITED: &str = r#"{"message":"API rate limit exceeded"}"#;

const DEFINITION: &str = "process: reviewed changes\nitems:\n  kind: change\n  when: merged\nsteps:\n  - name: reviewed\n    event: approval\n    by: someone else\n    before: merge\n";

type Made = (Collection, Vec<Transcript>);

/// a collection of `scope` from what `answer` says to each path below the api.
fn collect(scope: &str, at: &str, answer: impl Fn(&str) -> (u16, String)) -> Made {
    let api = match scope.split(':').next() {
        Some("github") => "https://api.github.com/",
        Some("gitlab") => "https://gitlab.com/api/v4/",
        _ => "https://dev.azure.com/",
    };
    common::collect(scope, FROM, at, |url| {
        // azure devops answers about classic releases on a host of its own.
        let url = url.replace("https://vsrm.dev.", "https://dev.");
        let (status, body) = answer(url.strip_prefix(api).unwrap());
        (status, BTreeMap::new(), body)
    })
}

/// a repository of the organisation with the id `owner`. `is` can say that it
/// is archived or a fork.
fn repository(owner: u64, id: u64, name: &str, is: &str) -> String {
    json!({
        "id": id,
        "name": name,
        "owner": {"id": owner, "login": "example", "type": "Organization"},
        "visibility": "public",
        "archived": is.contains("archived"),
        "fork": is.contains("fork"),
        "default_branch": null,
    })
    .to_string()
}

/// the collection of a github organisation that says how many repositories it
/// has.
fn organisation(name: &str, id: u64, at: &str, reported: usize, listed: &[String]) -> Made {
    collect(&format!("github:{name}"), at, |path| {
        let body = if path == format!("orgs/{name}") {
            json!({"id": id, "public_repos": reported, "total_private_repos": 0}).to_string()
        } else {
            assert!(path.starts_with(&format!("orgs/{name}/repos?")), "{path}");
            format!("[{}]", listed.join(","))
        };
        (200, body)
    })
}

/// the collection of one github repository in which nothing happened.
fn own(scope: &str, about: &str) -> Made {
    collect(scope, NOW, |path| {
        let alone = path.matches('/').count() == 2 && !path.contains('?');
        (200, if alone { about } else { "[]" }.to_owned())
    })
}

/// the same, cut off by a rate limit after `answered` requests.
fn cut_off(scope: &str, answered: usize, about: &str) -> Made {
    let asked = std::cell::Cell::new(0);
    collect(scope, NOW, |_| {
        asked.set(asked.get() + 1);
        if asked.get() > answered {
            (429, LIMITED.to_owned())
        } else {
            (200, about.to_owned())
        }
    })
}

/// the same collection, with another name for what it is of.
fn renamed(mut made: Made, from: &str, to: &str) -> Made {
    for entity in &mut made.0.contents.derived.entities {
        entity.name = entity.name.replace(from, to);
    }
    made
}

/// what each of these collections has as the list of an organisation.
fn against(made: &[&Made]) -> Vec<Option<Repositories>> {
    let latest = made
        .iter()
        .map(|(collection, _)| collection)
        .collect::<Vec<_>>();
    process::repositories(&latest)
}

/// the last part of each listed repository's name, with what is said of it.
fn said(found: &Repositories) -> Vec<(&str, &str)> {
    let listed = found.listed.as_ref().unwrap();
    listed
        .iter()
        .map(|listed| {
            let name = listed.name.rsplit('/').next().unwrap();
            let what = match &listed.collection {
                Collected::Read => "read",
                Collected::Unread(reason) => reason,
                Collected::Missing => "missing",
            };
            (name, what)
        })
        .collect()
}

fn names(repositories: &[Repository]) -> Vec<&str> {
    repositories
        .iter()
        .map(|repository| repository.name.as_str())
        .collect()
}

/// a state directory with these collections, and two definitions.
fn stored(made: &[&Made]) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    for (collection, transcripts) in made {
        record::store(directory.path(), collection, transcripts).unwrap();
    }
    for name in ["one.yaml", "two.yaml"] {
        fs::write(directory.path().join(name), DEFINITION).unwrap();
    }
    directory
}

fn check(directory: &tempfile::TempDir, arguments: &[&str]) -> String {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_divinate"))
        .current_dir(directory)
        .arg("check")
        .args(arguments)
        .args(["--state", "."])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// an organisation that reports nine repositories and lists eight: two that
/// were collected, one of them under two names, two that could not be read,
/// and four with no collection. one more was collected and is not listed, and
/// one is somebody else's.
fn acme() -> Vec<Made> {
    let listed = [
        repository(1, 10, "shop", ""),
        repository(1, 11, "tools", ""),
        repository(1, 12, "charts", "fork"),
        repository(1, 13, "attic", "archived"),
        repository(1, 14, "base-image", "archived fork"),
        repository(1, 15, "website", ""),
        repository(1, 16, "billing", ""),
        repository(1, 17, "payments", ""),
    ];
    vec![
        organisation("acme", 1, NOW, 9, &listed),
        own("github:acme/shop", &listed[0]),
        cut_off("github:acme/website", 0, ""),
        cut_off("github:acme/billing", 1, &listed[6]),
        own("github:acme/checkout", &listed[7]),
        own("github:acme/payments", &listed[7]),
        own(
            "github:acme/prototype",
            &repository(1, 18, "prototype", "archived"),
        ),
        own("github:other/thing", &repository(2, 20, "thing", "")),
    ]
}

/// the sample in docs/sources.md.
const ACME: &str = "
repositories of github:acme · as of 2026-03-27T00:00:00Z
  8 listed: 2 collected, 4 with no collection, 2 that could not be read
  note: 8 listed, but the organisation reports 9
  github:acme/billing     could not be read (rate limited: HTTP 429: API rate limit exceeded)
  github:acme/tools       no collection
  github:acme/website     could not be read (rate limited: HTTP 429: API rate limit exceeded)
  github:acme/charts      no collection, fork
  github:acme/attic       no collection, archived
  github:acme/base-image  no collection, archived, fork
  github:acme/prototype   collected, not on the list, archived
";

#[test]
fn all_names_the_listed_repositories_that_were_not_collected() {
    let made = acme();
    let state = stored(&made.iter().collect::<Vec<_>>());
    let printed = check(&state, &["one.yaml", "--all"]);
    // the summaries are what they are without it, the organisation's own too.
    let (summaries, part) = printed.split_at(printed.find("\nrepositories of").unwrap());
    assert_eq!(part, ACME);
    assert!(
        summaries.contains("\ngithub:acme · as of 2026-03-27T00:00:00Z\n  reviewed  cannot tell")
    );
    assert_eq!(summaries.matches(" · as of ").count(), made.len());
    // once, after the last definition.
    let both = check(&state, &["one.yaml", "two.yaml", "--all"]);
    assert_eq!(both, format!("{summaries}\n{summaries}{ACME}"));
}

#[test]
fn the_json_of_all_says_the_same_on_the_report_of_the_organisation() {
    let made = acme();
    let state = stored(&made.iter().collect::<Vec<_>>());
    let json =
        |arguments: &[&str]| -> Value { serde_json::from_str(&check(&state, arguments)).unwrap() };
    let reports = json(&["one.yaml", "--all", "--json"]);
    let with = |reports: &Value| {
        let reports = reports.as_array().unwrap();
        assert_eq!(reports.len(), made.len());
        reports
            .iter()
            .filter(|report| report.get("repositories").is_some())
            .cloned()
            .collect::<Vec<_>>()
    };
    let [report] = &with(&reports)[..] else {
        panic!("{reports:#}")
    };
    assert_eq!(report["scope"], "github:acme");
    let found = &report["repositories"];
    let listed = found["listed"].as_array().unwrap();
    assert_eq!(listed.len(), 8);
    let named = |name: &str| listed.iter().find(|listed| listed["name"] == name);
    assert_eq!(
        named("github:acme/charts"),
        Some(
            &json!({"id": "github.com/repository/12", "name": "github:acme/charts", "archived": false, "fork": true, "collection": "missing"})
        )
    );
    assert_eq!(named("github:acme/shop").unwrap()["collection"], "read");
    let website = named("github:acme/website").unwrap();
    assert_eq!(website["collection"], "unread");
    assert!(website["reason"]
        .as_str()
        .unwrap()
        .starts_with("rate limited"));
    assert_eq!(
        found["unlisted"],
        json!([{"id": "github.com/repository/18", "name": "github:acme/prototype", "archived": true, "fork": false, "collection": "read"}])
    );
    assert_eq!(found["gaps"], json!([]));
    assert_eq!(
        found["notes"],
        json!(["8 listed, but the organisation reports 9"])
    );

    // several definitions are a list of lists, as before.
    let both = json(&["one.yaml", "two.yaml", "--all", "--json"]);
    assert_eq!(both, json!([reports, reports]));
    // one collection, or several of one scope, are not all of them.
    for arguments in [
        &[
            "one.yaml",
            "--json",
            "--last",
            "2",
            "--scope",
            "github:acme",
        ][..],
        &["one.yaml", "--json", "--collection", &made[0].0.id],
    ] {
        assert!(!check(&state, arguments).contains("repositories\""));
    }
}

#[test]
fn a_repository_is_known_by_its_id_and_not_by_its_name() {
    let listed = [repository(1, 10, "service", "")];
    let organisation = organisation("example", 1, NOW, 1, &listed);
    // under another name it is the same one.
    let former = own("github:example/former", &listed[0]);
    let found = against(&[&former, &organisation]);
    assert_eq!(found[0], None);
    let found = found[1].as_ref().unwrap();
    assert_eq!(said(found), [("service", "read")]);
    assert!(found.unlisted.is_empty() && found.notes.is_empty());
    // another one that had its name is not.
    let earlier = own("github:example/service", &repository(1, 9, "service", ""));
    let found = against(&[&organisation, &earlier]);
    let found = found[0].as_ref().unwrap();
    assert_eq!(said(found), [("service", "missing")]);
    assert_eq!(found.unlisted[0].id, "github.com/repository/9");
}

#[test]
fn a_collection_that_read_a_repository_outweighs_one_that_could_not() {
    let listed = [repository(1, 10, "service", "")];
    let organisation = organisation("example", 1, NOW, 1, &listed);
    // what is newer does not win here.
    let mut former = own("github:example/former", &listed[0]);
    former.0.contents.started_at = "2026-02-01T00:00:00Z".into();
    for unread in [
        cut_off("github:example/service", 0, ""),
        cut_off("github:example/service", 1, &listed[0]),
    ] {
        let found = against(&[&organisation, &former, &unread]);
        assert_eq!(said(found[0].as_ref().unwrap()), [("service", "read")]);
        // the platform does not tell upper from lower case in a name.
        let shouted = renamed(unread, "example", "Example");
        let found = against(&[&organisation, &shouted]);
        let found = said(found[0].as_ref().unwrap())[0].1.to_owned();
        assert!(found.starts_with("rate limited"), "{found}");
    }
}

#[test]
fn a_repository_off_the_list_is_only_collected_when_something_was_read() {
    let listed = [repository(1, 10, "service", "")];
    let organisation = organisation("example", 1, NOW, 2, &listed);
    let hidden = repository(1, 11, "hidden", "");
    let unread = cut_off("github:example/hidden", 1, &hidden);
    let printed = check(&stored(&[&organisation, &unread]), &["one.yaml", "--all"]);
    assert!(
        printed.ends_with("\n  github:example/service  no collection\n  github:example/hidden   could not be read, not on the list (rate limited: HTTP 429: API rate limit exceeded)\n"),
        "{printed}"
    );
    // an older collection that did read it outweighs this one, as on the list.
    let mut former = own("github:example/former", &hidden);
    former.0.contents.started_at = "2026-02-01T00:00:00Z".into();
    let found = against(&[&organisation, &former, &unread]);
    let found = &found[0].as_ref().unwrap().unlisted;
    assert_eq!(names(found), ["github:example/hidden"]);
    assert_eq!(found[0].collection, Collected::Read);
}

#[test]
fn a_list_that_could_not_be_read_says_nothing_about_what_is_missing() {
    let denied = collect("github:example", NOW, |path| {
        if path == "orgs/example" {
            return (200, r#"{"id":1}"#.into());
        }
        (403, r#"{"message":"Resource not accessible"}"#.into())
    });
    let service = own("github:example/service", &repository(1, 10, "service", ""));
    let found = against(&[&denied, &service]);
    let found = found[0].as_ref().unwrap();
    // the repository that was collected is not said to be off the list.
    assert_eq!((&found.listed, found.unlisted.len()), (&None, 0));
    let printed = check(&stored(&[&denied, &service]), &["one.yaml", "--all"]);
    assert!(
        printed.ends_with("\nrepositories of github:example · as of 2026-03-27T00:00:00Z\n  cannot tell: the repositories of github:example could not be read (permission denied: HTTP 403: Resource not accessible)\n"),
        "{printed}"
    );
}

#[test]
fn a_record_without_an_organisation_prints_no_list() {
    let service = own("github:example/service", &repository(1, 10, "service", ""));
    let project = project("platform", &["service"]);
    assert_eq!(against(&[&service, &project]), [None, None]);
    let printed = check(&stored(&[&service, &project]), &["one.yaml", "--all"]);
    assert!(!printed.contains("repositories of"), "{printed}");
}

#[test]
fn each_organisation_has_the_list_of_its_newest_collection() {
    let service = repository(1, 10, "service", "");
    let deleted = repository(1, 9, "deleted", "");
    let older = organisation(
        "example",
        1,
        "2026-02-01T00:00:00Z",
        2,
        &[service.clone(), deleted],
    );
    // the same organisation under a new name, and another one.
    let tools = repository(1, 11, "tools", "");
    let newer = organisation("renamed", 1, NOW, 2, &[service, tools]);
    let other = organisation("other", 2, NOW, 0, &[]);
    let found = against(&[&older, &newer, &other]);
    assert_eq!(found[0], None);
    assert_eq!(
        said(found[1].as_ref().unwrap()),
        [("service", "missing"), ("tools", "missing")]
    );
    assert_eq!(said(found[2].as_ref().unwrap()), []);
    let printed = check(&stored(&[&older, &newer, &other]), &["one.yaml", "--all"]);
    assert!(
        printed.ends_with("\nrepositories of github:other · as of 2026-03-27T00:00:00Z\n  0 listed: 0 collected\n\nrepositories of github:renamed · as of 2026-03-27T00:00:00Z\n  2 listed: 0 collected, 2 with no collection\n  github:renamed/service  no collection\n  github:renamed/tools    no collection\n"),
        "{printed}"
    );
}

/// a gitlab project in the group with the id `group`.
fn gitlab(id: u64, path: &str, group: u64) -> Value {
    let (above, _) = path.rsplit_once('/').unwrap();
    json!({
        "id": id,
        "path_with_namespace": path,
        "namespace": {"id": group, "kind": "group", "full_path": above},
        "visibility": "private",
        "archived": false,
        "default_branch": null,
    })
}

fn group(path: &str, id: u64, projects: &[&Value]) -> Made {
    collect(&format!("gitlab:{path}"), NOW, |asked| {
        let body = if asked.contains("/projects?") {
            json!(projects)
        } else {
            json!({"id": id, "full_path": path})
        };
        (200, body.to_string())
    })
}

fn gitlab_project(project: &Value) -> Made {
    let path = project["path_with_namespace"].as_str().unwrap();
    collect(&format!("gitlab:{path}"), NOW, |asked| {
        if asked.starts_with("groups/") {
            return (404, r#"{"message":"404 Group Not Found"}"#.into());
        }
        let about = asked == format!("projects/{}", path.replace('/', "%2F"));
        (
            200,
            if about {
                project.to_string()
            } else {
                "[]".into()
            },
        )
    })
}

#[test]
fn a_group_inside_another_has_a_list_of_its_own() {
    let service = gitlab(7, "example/platform/service", 3);
    let tools = gitlab(8, "example/platform/tools", 3);
    let site = gitlab(9, "example/site", 1);
    let outer = group("example", 1, &[&service, &tools, &site]);
    let inner = group("example/platform", 3, &[&service, &tools]);
    let found = against(&[&outer, &inner, &gitlab_project(&service)]);
    let [Some(outer), Some(inner), None] = &found[..] else {
        panic!("{found:#?}")
    };
    assert_eq!(
        said(outer),
        [
            ("service", "read"),
            ("tools", "missing"),
            ("site", "missing")
        ]
    );
    assert_eq!(said(inner), [("service", "read"), ("tools", "missing")]);
    assert!(outer.notes[0].contains("may be missing"));
}

#[test]
fn a_project_that_was_recorded_as_a_group_is_told_by_the_list_it_is_on() {
    // gitlab is asked for a group of that name first, and that is all it was.
    let service = gitlab(7, "example/service", 1);
    let limited = collect("gitlab:example/service", NOW, |_| (429, LIMITED.into()));
    let example = group("example", 1, &[&service]);
    let found = against(&[&example, &limited]);
    assert!(said(found[0].as_ref().unwrap())[0]
        .1
        .contains("rate limited"));
    assert_eq!(found[1], None);
    // with no list to tell, it stays what the record says.
    let alone = against(&[&limited]);
    let alone = alone[0].as_ref().unwrap();
    assert_eq!(alone.listed, None);
    assert!(alone.gaps[0].starts_with("the repositories of gitlab:example/service could not be"));
}

const EMPTY: &str = r#"{"value":[],"values":[],"count":0,"isLastBatch":true}"#;

fn project_id(name: &str) -> String {
    format!("cbb18261-c48f-4abb-8651-8cdcb547{:04x}", name.len())
}

/// the repositories of an azure devops project, as its listing has them.
fn azure(project: &str, repositories: &[&str]) -> String {
    let listed = repositories.iter().map(|name| {
        json!({
            "id": format!("{project}-{name}"),
            "name": name,
            "project": {"id": project_id(project), "visibility": "private"},
            "isDisabled": name.starts_with("disabled"),
        })
    });
    json!({"value": listed.collect::<Vec<_>>()}).to_string()
}

/// an azure devops organisation with these projects. the repositories of one
/// that has none here cannot be read.
fn azure_organisation(projects: &[(&str, &[&str])]) -> Made {
    collect("azure:example", NOW, |path| {
        if path.contains("connectionData") {
            return (200, r#"{"instanceId":"example-id"}"#.into());
        }
        if path.contains("_apis/projects") {
            let listed = projects
                .iter()
                .map(|(name, _)| json!({"id": project_id(name), "name": name}));
            let listed = listed.collect::<Vec<_>>();
            return (200, json!({"value": listed}).to_string());
        }
        let (name, repositories) = projects
            .iter()
            .find(|(name, _)| path.starts_with(&format!("example/{name}/")))
            .unwrap();
        if repositories.is_empty() {
            return (403, r#"{"message":"denied"}"#.into());
        }
        (200, azure(name, repositories))
    })
}

/// the collection of one azure devops project.
fn project(name: &str, repositories: &[&str]) -> Made {
    cut_off_project(name, repositories, usize::MAX)
}

/// the same, cut off by a rate limit after `answered` requests.
fn cut_off_project(name: &str, repositories: &[&str], answered: usize) -> Made {
    let asked = std::cell::Cell::new(0);
    collect(&format!("azure:example/{name}"), NOW, |path| {
        asked.set(asked.get() + 1);
        if asked.get() > answered {
            return (429, LIMITED.into());
        }
        let body = if path.contains("connectionData") {
            r#"{"instanceId":"example-id"}"#.into()
        } else if path.contains("_apis/projects/") {
            json!({"id": project_id(name), "name": name}).to_string()
        } else if path.contains("git/repositories?") {
            azure(name, repositories)
        } else {
            EMPTY.into()
        };
        (200, body)
    })
}

#[test]
fn the_collection_of_a_project_is_that_of_the_repositories_it_read() {
    let example = azure_organisation(&[
        ("platform", &["service", "later"]),
        ("website", &["site", "disabled-blog"]),
        ("secret", &[]),
    ]);
    let platform = project("platform", &["service", "gone"]);
    let secret = project("secret", &["vault"]);
    let found = against(&[&example, &platform, &secret]);
    let found = found[0].as_ref().unwrap();
    // `later` was not there when its project was read.
    assert_eq!(
        said(found),
        [
            ("later", "missing"),
            ("service", "read"),
            ("disabled-blog", "missing"),
            ("site", "missing")
        ]
    );
    assert_eq!(found.listed.as_ref().unwrap()[2].archived, Some(true));
    // which repositories `secret` lists is not known, so nor is what it lacks.
    assert_eq!(names(&found.unlisted), ["azure:example/platform/gone"]);
    assert_eq!(
        found.gaps,
        ["the repositories of azure:example/secret could not be read (permission denied: HTTP 403: denied)"]
    );
    // each list says that it may lack some, and that is said once.
    assert_eq!(found.notes.len(), 2, "{:?}", found.notes);
}

#[test]
fn a_project_that_could_not_be_read_leaves_its_repositories_unread() {
    let example = azure_organisation(&[("platform", &["service"]), ("website", &["site"])]);
    let unread = |limited: &Made| {
        let found = against(&[&example, limited]);
        let found = said(found[0].as_ref().unwrap());
        assert!(found[0].1.contains("rate limited"), "{found:?}");
        assert_eq!(found[1], ("site", "missing"));
    };
    for answered in 0..=3 {
        unread(&cut_off_project("platform", &["service"], answered));
    }
    // after two, the project is known by its id.
    let former = cut_off_project("platform", &["service"], 2);
    unread(&renamed(former, "platform", "former"));
    // a project list that could not be read is no list.
    let denied = collect("azure:example", NOW, |_| (203, "<html>sign in".into()));
    let found = against(&[&denied, &project("platform", &["service"])]);
    let found = found[0].as_ref().unwrap();
    assert_eq!((&found.listed, found.unlisted.len()), (&None, 0));
    assert!(found.gaps[0].starts_with("the projects of azure:example could not be read"));
}

/// a collection of a pack from what it says of its scopes.
fn told(scope: &str, entities: &Value, statements: &Value) -> Made {
    let derived = json!({"entities": entities, "statements": statements});
    let derived = serde_json::from_value::<Derived>(derived).unwrap();
    let made = record::seal_derived(scope, NOW.into(), NOW.into(), &[], derived, None);
    (made.unwrap(), Vec::new())
}

#[test]
fn a_pack_that_is_a_source_has_its_repositories_listed_too() {
    let scope = |uid: &str, kind: &str, parent: Option<&str>| json!({"uid": uid, "class": "scope", "kind": kind, "native_kind": kind, "name": format!("sample:{uid}\nforged"), "parent": parent});
    let lists = |about: &str, aspect: &str, of: &str, period: bool, members: &[&str]| {
        let interval = period.then(|| json!({"from": FROM, "until": NOW}));
        json!({"about": about, "aspect": aspect, "population": {"of": of, "interval": interval}, "reading": "recorded", "digest": "", "value": {"members": members}, "transcripts": []})
    };
    // `c` is listed and not described, and the parents and projects go in circles.
    let example = told(
        "sample:example",
        &json!([
            scope("o", "organisation", Some("p")),
            scope("p", "project", Some("o")),
            scope("a", "repository", Some("p")),
            scope("b", "repository", Some("p")),
        ]),
        &json!([
            lists("o", "projects", "project", false, &["p"]),
            lists("p", "projects", "project", false, &["p"]),
            lists("p", "repositories", "repository", false, &["a", "b", "c"]),
        ]),
    );
    // this pack reads findings, and no changes.
    let own = told(
        "sample:a",
        &json!([scope("a", "repository", Some("o"))]),
        &json!([lists("a", "findings", "finding", true, &[])]),
    );
    let found = against(&[&example, &own]);
    let found = found[0].as_ref().unwrap();
    assert_eq!(
        said(found),
        [
            ("c", "missing"),
            ("sample:a\nforged", "read"),
            ("sample:b\nforged", "missing")
        ]
    );
    let printed = check(&stored(&[&example, &own]), &["one.yaml", "--all"]);
    assert!(
        printed.contains("\n  sample:b\\nforged  no collection\n") && !printed.contains("\nforged"),
        "{printed}"
    );
}
