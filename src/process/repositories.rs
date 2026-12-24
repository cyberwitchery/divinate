//! the repositories an organisation lists, against the collections in the record.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;
use serde_json::Value;

use crate::model::{aspect, kind, Class, Entity, Reading, Statement};
use crate::record::Collection;

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
/// the repositories of one organisation, and which of them were collected.
pub struct Repositories {
    /// every repository its collection lists, by name, or nothing when no list
    /// could be read.
    pub listed: Option<Vec<Listed>>,
    /// the repositories of the organisation that were collected and are not on
    /// the list, by name.
    pub unlisted: Vec<Repository>,
    /// each list that could not be read, and why.
    pub gaps: Vec<String>,
    /// what the record notes about the lists, such as that repositories may be
    /// missing from them.
    pub notes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
/// one repository, as the record describes it.
pub struct Repository {
    pub id: String,
    pub name: String,
    /// nothing when its source does not say.
    pub archived: Option<bool>,
    /// nothing when its source does not say.
    pub fork: Option<bool>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
/// a repository on the list of its organisation.
pub struct Listed {
    #[serde(flatten)]
    pub repository: Repository,
    #[serde(flatten)]
    pub collection: Collected,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[serde(tag = "collection", content = "reason", rename_all = "snake_case")]
/// whether a repository was collected, on its own or with its project.
pub enum Collected {
    /// a collection lists what happened in it, such as its changes.
    Read,
    /// it has a collection, which could read none of that, and why.
    Unread(String),
    /// it has none. the collection of its organisation does not count.
    Missing,
}

/// set the repositories each organisation lists against the other collections.
///
/// `latest` is the latest collection of every scope. the answer has an entry
/// for each, which is empty unless the collection is the newest one of an
/// organisation.
#[must_use]
pub fn repositories(latest: &[&Collection]) -> Vec<Option<Repositories>> {
    let read = latest
        .iter()
        .map(|collection| Read::of(collection))
        .collect::<Vec<_>>();
    // oldest first, so that what is newer replaces what is older.
    let mut order = (0..latest.len()).collect::<Vec<_>>();
    order.sort_by_key(|&position| (&latest[position].contents.started_at, &latest[position].id));
    let mut lists = BTreeMap::new();
    for &position in &order {
        if let Some(list) = read[position].list() {
            lists.insert(list.of.clone(), (position, list));
        }
    }
    let made = Made::of(order.iter().map(|&position| &read[position]).collect());
    let listed = lists
        .values()
        .flat_map(|(position, list)| list.members.keys().map(|id| read[*position].name(id)))
        .map(str::to_ascii_lowercase)
        .collect::<BTreeSet<_>>();
    let mut found = vec![None; latest.len()];
    for (position, list) in lists.into_values() {
        let here = &read[position];
        // what can be a group or a project is recorded as a group when unread.
        let named = |of: &&str| listed.contains(&here.name(of).to_ascii_lowercase());
        if !(list.is_unread() && list.of.iter().any(named)) {
            found[position] = Some(made.against(here, list));
        }
    }
    found
}

/// what the collections of repositories and projects say together.
struct Made<'a> {
    /// oldest first.
    collections: Vec<&'a Read<'a>>,
    /// whether what happened in each repository was read, by its id.
    own: BTreeMap<&'a str, Collected>,
    /// what could not be read at all, and why.
    unread: Vec<(&'a Entity, &'a str)>,
}

impl<'a> Made<'a> {
    fn of(collections: Vec<&'a Read<'a>>) -> Self {
        let mut own = BTreeMap::new();
        let mut unread = Vec::new();
        for read in &collections {
            for id in read.repositories() {
                if let Some(found) = read.happened(id) {
                    if own.get(id) != Some(&Collected::Read) {
                        own.insert(id, found);
                    }
                }
            }
            unread.extend(read.unread());
        }
        Self {
            collections,
            own,
            unread,
        }
    }

    /// set the list of one organisation against these collections.
    fn against(&self, here: &Read<'a>, list: List<'a>) -> Repositories {
        let mut listed = list
            .members
            .iter()
            .map(|(id, under)| Listed {
                repository: here.repository(id),
                collection: self.collected(here, id, (!list.of.contains(under)).then_some(under)),
            })
            .collect::<Vec<_>>();
        listed.sort_by(|left, right| left.repository.by_name().cmp(&right.repository.by_name()));
        let unlisted = self.collections.iter().flat_map(|read| list.lacks(read));
        let unlisted = unlisted.collect::<BTreeMap<_, _>>();
        let mut unlisted = unlisted.into_values().collect::<Vec<_>>();
        unlisted.sort_by(|left, right| left.by_name().cmp(&right.by_name()));
        Repositories {
            listed: (!list.is_unread()).then_some(listed),
            unlisted,
            gaps: list.gaps,
            notes: list.notes,
        }
    }

    /// whether a repository that `here` lists, perhaps by project, was collected.
    fn collected(&self, here: &Read<'a>, id: &'a str, project: Option<&&'a str>) -> Collected {
        if let Some(found) = self.own.get(id) {
            return found.clone();
        }
        // the source gave no id for what it did not show, only its name is known.
        let unread = |id: &'a str| {
            let name = here.name(id);
            self.unread
                .iter()
                .rfind(|(scope, _)| scope.uid == id || scope.name.eq_ignore_ascii_case(name))
        };
        unread(id)
            .or_else(|| unread(project?))
            .map_or(Collected::Missing, |(_, reason)| {
                Collected::Unread((*reason).to_owned())
            })
    }
}

impl Repository {
    fn by_name(&self) -> (&str, &str) {
        (&self.name, &self.id)
    }
}

/// what the collection of an organisation lists.
#[derive(Default)]
struct List<'a> {
    /// the organisation, or several where a pack reads them together.
    of: BTreeSet<&'a str>,
    /// each repository, with the organisation or project that lists it.
    members: BTreeMap<&'a str, &'a str>,
    /// the organisations and projects whose list could not be read.
    unread: BTreeSet<&'a str>,
    gaps: Vec<String>,
    notes: Vec<String>,
}

impl List<'_> {
    /// whether nothing is listed because the list could not be read.
    fn is_unread(&self) -> bool {
        self.members.is_empty() && !self.gaps.is_empty()
    }

    /// the repositories of the organisation that a collection was made for and
    /// this list does not have, as far as it could be read.
    fn lacks<'a>(&self, read: &Read<'a>) -> Vec<(&'a str, Repository)> {
        read.repositories()
            .filter(|id| !self.members.contains_key(id) && read.happened(id).is_some())
            .filter(|id| {
                let within = read.within(id);
                within.iter().any(|scope| self.of.contains(scope))
                    && !within.iter().any(|scope| self.unread.contains(scope))
            })
            .map(|id| (id, read.repository(id)))
            .collect()
    }
}

/// what one collection says of its scopes.
struct Read<'a> {
    scopes: BTreeMap<&'a str, &'a Entity>,
    /// by what they are about, and their aspect.
    statements: BTreeMap<(&'a str, &'a str), &'a Statement>,
}

impl<'a> Read<'a> {
    fn of(collection: &'a Collection) -> Self {
        let derived = &collection.contents.derived;
        let scopes = derived
            .entities
            .iter()
            .filter(|entity| entity.class == Class::Scope)
            .map(|entity| (entity.uid.as_str(), entity))
            .collect::<BTreeMap<_, _>>();
        let statements = derived
            .statements
            .iter()
            .map(|statement| {
                (
                    (statement.about.as_str(), statement.aspect.as_str()),
                    statement,
                )
            })
            .filter(|((about, _), _)| scopes.contains_key(about))
            .collect();
        Self { scopes, statements }
    }

    fn about(&self, scope: &'a str) -> impl Iterator<Item = &'a Statement> + '_ {
        self.statements
            .range((scope, "")..)
            .take_while(move |((about, _), _)| *about == scope)
            .map(|(_, statement)| *statement)
    }

    fn name(&self, scope: &'a str) -> &'a str {
        self.scopes.get(scope).map_or(scope, |scope| &scope.name)
    }

    fn repositories(&self) -> impl Iterator<Item = &'a str> + '_ {
        self.scopes
            .values()
            .filter(|scope| scope.kind == kind::REPOSITORY)
            .map(|scope| scope.uid.as_str())
    }

    fn repository(&self, id: &'a str) -> Repository {
        let state = self
            .statements
            .get(&(id, aspect::REPOSITORY))
            .and_then(|statement| statement.reading.value());
        let flag = |name: &str| state.and_then(|state| state[name].as_bool());
        Repository {
            id: id.to_owned(),
            name: self.name(id).to_owned(),
            archived: flag("archived"),
            fork: flag("fork"),
        }
    }

    /// a scope and those it lies in, from the inside out.
    fn within(&self, scope: &'a str) -> Vec<&'a str> {
        let mut found = vec![scope];
        let mut next = scope;
        while let Some(above) = self
            .scopes
            .get(next)
            .and_then(|scope| scope.parent.as_deref())
            .filter(|above| !found.contains(above))
        {
            found.push(above);
            next = above;
        }
        found
    }

    /// whether this collection read what happened in a repository, or in its
    /// project. nothing when it does not say, as that of an organisation.
    fn happened(&self, repository: &'a str) -> Option<Collected> {
        self.within(repository).into_iter().find_map(|scope| {
            let lists = self
                .about(scope)
                .filter(|statement| {
                    let listed = statement.population.as_ref();
                    listed.is_some_and(|listed| listed.interval.is_some())
                })
                .collect::<Vec<_>>();
            if lists.iter().any(|list| list.reading.value().is_some()) {
                return Some(Collected::Read);
            }
            let reason = lists.first()?.reading.gap_reason()?;
            Some(Collected::Unread(reason.to_owned()))
        })
    }

    /// what this collection was made for and could not read, and why.
    fn unread(&self) -> Vec<(&'a Entity, &'a str)> {
        self.scopes
            .values()
            .filter(|scope| {
                let above = &self.within(&scope.uid)[1..];
                above.iter().all(|above| self.about(above).next().is_none())
            })
            .filter_map(|scope| {
                let gap = [scope.kind.as_str(), aspect::REPOSITORIES]
                    .into_iter()
                    .filter_map(|aspect| self.statements.get(&(scope.uid.as_str(), aspect)))
                    .find_map(|statement| statement.reading.gap_reason())?;
                Some((*scope, gap))
            })
            .collect()
    }

    /// the repositories an organisation in this collection lists, directly or
    /// by project. nothing when the collection is of something else.
    fn list(&self) -> Option<List<'a>> {
        const LISTS: [&str; 2] = [aspect::PROJECTS, aspect::REPOSITORIES];
        let of = self
            .scopes
            .values()
            .filter(|scope| scope.kind == kind::ORGANISATION)
            .map(|scope| scope.uid.as_str())
            .filter(|scope| {
                LISTS
                    .iter()
                    .any(|aspect| self.statements.contains_key(&(scope, aspect)))
            })
            .collect::<BTreeSet<_>>();
        if of.is_empty() {
            return None;
        }
        let mut next = of.iter().copied().collect::<Vec<_>>();
        let mut list = List {
            of,
            ..List::default()
        };
        let mut seen = BTreeSet::new();
        while let Some(scope) = next.pop() {
            if !seen.insert(scope) {
                continue;
            }
            for statement in LISTS
                .iter()
                .filter_map(|aspect| self.statements.get(&(scope, aspect)))
            {
                match &statement.reading {
                    Reading::Gap { reason } => {
                        list.unread.insert(scope);
                        list.gaps.push(format!(
                            "the {} of {} could not be read ({reason})",
                            statement.aspect,
                            self.name(scope)
                        ));
                    }
                    Reading::Recorded { value, .. } => {
                        let members = value["members"].as_array().into_iter().flatten();
                        let members = members.filter_map(Value::as_str);
                        if statement.aspect == aspect::PROJECTS {
                            next.extend(members);
                        } else {
                            list.members.extend(members.map(|member| (member, scope)));
                        }
                    }
                }
                list.notes.extend(statement.note.clone());
            }
        }
        list.gaps.sort();
        list.notes.sort();
        list.notes.dedup();
        Some(list)
    }
}
