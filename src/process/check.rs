//! one process against one collection.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use time::{Duration, OffsetDateTime};

use super::{
    duration, Attestation, Build, By, Commit, Contribution, Count, Covered, Found, Measure,
    Measured, Outcome, Patterns, Process, Report, Row, Rule, Selected, Selection, Setting, Step,
    Target, When,
};
use serde_json::{json, Value};

use crate::error::{Error, Result};
use crate::model::{
    account, aspect, event, kind, relation, Class, Derived, Entity, Interval, Statement,
};
use crate::pack::{Asked, NoPacks, Packs, Shape};
use crate::record::Collection;
use crate::source;
use crate::source::work::Held;
use crate::{format_time, parse_time};
/// check a process that uses no packs against one collection.
///
/// # Errors
///
/// returns an error when a time in the record or a duration in the process
/// cannot be parsed, or the process uses a pack.
pub fn check<'a>(
    process: &Process,
    collection: &'a Collection,
    earlier: &'a [Collection],
) -> Result<Report> {
    check_with(process, collection, earlier, &NoPacks)
}

/// check a process against one collection.
///
/// `earlier` are collections made before it. those of the same scope say
/// what a branch required at earlier times, so a change is held to the policy
/// read closest after its merge, and a policy that changed around the merge
/// is not guessed at. `packs` run the checks the process takes from packs.
///
/// # Errors
///
/// returns an error when a time in the record or a duration in the process
/// cannot be parsed, or a pack cannot be run or answers with something else
/// than it was asked for.
pub fn check_with<'a>(
    process: &Process,
    collection: &'a Collection,
    earlier: &'a [Collection],
    packs: &dyn Packs,
) -> Result<Report> {
    let derived = &collection.contents.derived;
    let mut index = Index::new(collection, earlier)?;
    let mut report = Report {
        process: process.process.clone(),
        scope: collection.contents.scope.clone(),
        as_of: collection.contents.completed_at.clone(),
        selected: Err("the process selects no work items".into()),
        steps: process.steps.iter().map(|step| step.name.clone()).collect(),
        rows: Vec::new(),
        rules: process
            .branches
            .iter()
            .map(|rule| rule.name.clone())
            .collect(),
        branches: Vec::new(),
        overall: Vec::new(),
        measures: Vec::new(),
        references: references(process),
        // a definition a pack ships is that pack's, whether or not the pack
        // also judges anything.
        packs: process.shipped_by.iter().cloned().collect(),
        frameworks: covered(process),
        repositories: None,
    };
    report.branches = branch_rows(process, derived, &index);
    let Some(items) = &process.items else {
        return Ok(report);
    };
    let Listed {
        members,
        interval,
        notes,
    } = match index.members(items)? {
        Ok(found) => found,
        Err(reason) => {
            report.selected = Err(reason);
            return Ok(report);
        }
    };
    let about = json!({
        "scope": report.scope,
        "as_of": report.as_of,
        "interval": interval,
    });
    report.selected = Ok(Selected {
        kind: items.kind.clone(),
        label: items.label.as_ref().map(|label| label.0.clone()),
        when: items.when,
        into: items.into.clone(),
        paths: items.paths.as_ref().map(|paths| paths.0.clone()),
        read: members.len(),
        interval,
        notes,
    });
    let chosen = index.chosen(items, &members);
    // what a pack is shown: the items of which something can be said.
    let shown = chosen
        .iter()
        .filter(|(_, unknown)| unknown.is_none())
        .map(|(item, _)| *item)
        .collect::<Vec<_>>();
    let mut asked = Asked::new(packs);
    for step in &process.steps {
        index.judge(step, &shown, &about, &mut asked)?;
    }
    for (item, unknown) in &chosen {
        let mut outcomes = Vec::new();
        for step in &process.steps {
            outcomes.push(match unknown {
                Some(reason) => Outcome::CannotTell(reason.clone()),
                None => index.step(step, item)?,
            });
        }
        report.rows.push(Row {
            item: item.name.clone(),
            outcomes,
        });
    }
    let all = chosen.iter().map(|(item, _)| *item).collect::<Vec<_>>();
    together(
        process,
        &index,
        &shown,
        &all,
        &about,
        &mut asked,
        &mut report,
    )?;
    report.packs.extend(asked.used());
    report.packs.sort();
    report.packs.dedup();
    Ok(report)
}

/// what the selected items show together: the outcomes of `overall`, and the
/// numbers of `measures`. packs are shown the items of which something can be
/// said, and the measures of this crate count all of them.
fn together(
    process: &Process,
    index: &Index,
    shown: &[&Entity],
    all: &[&Entity],
    about: &Value,
    asked: &mut Asked,
    report: &mut Report,
) -> Result<()> {
    let described = shown
        .iter()
        .map(|item| index.described(item, true))
        .collect::<Vec<_>>();
    for overall in &process.overall {
        let answer = asked.check(
            &overall.uses,
            Shape::AllItems,
            overall.with.as_ref(),
            about,
            &described,
        )?;
        report.overall.push(Found {
            name: overall.name.clone(),
            outcome: answered(&overall.uses, &answer)?,
        });
    }
    for measure in &process.measures {
        report.measures.push(match &measure.uses {
            None => index.measure(measure, report, all)?,
            Some(uses) => {
                let answer = asked.check(
                    uses,
                    Shape::Number,
                    measure.with.as_ref(),
                    about,
                    &described,
                )?;
                Measured {
                    name: measure.name.clone(),
                    value: answer["value"].as_f64(),
                    unit: answer["unit"].as_str().unwrap_or_default().to_owned(),
                    basis: answer["basis"].as_str().unwrap_or_default().to_owned(),
                }
            }
        });
    }
    Ok(())
}

/// the frameworks a process declares, with what its rules contribute to each
/// of their requirements.
fn covered(process: &Process) -> Vec<Covered> {
    process
        .frameworks
        .iter()
        .map(|(name, framework)| Covered {
            framework: name.clone(),
            title: framework.title.clone(),
            targets: framework
                .targets
                .iter()
                .map(|(id, title)| Target {
                    id: id.clone(),
                    title: title.clone(),
                    contributions: process
                        .mapped()
                        .flat_map(|(rule, maps)| maps.iter().map(move |mapping| (rule, mapping)))
                        .filter(|(_, mapping)| &mapping.framework == name && &mapping.target == id)
                        .map(|(rule, mapping)| Contribution {
                            rule: rule.to_owned(),
                            strength: mapping.strength,
                            limitation: mapping.limitation.clone(),
                        })
                        .collect(),
                })
                .collect(),
        })
        .collect()
}

/// where each part of a process comes from, by its name.
fn references(process: &Process) -> BTreeMap<String, String> {
    let steps = process
        .steps
        .iter()
        .map(|step| (&step.name, &step.reference));
    let rules = process
        .branches
        .iter()
        .map(|rule| (&rule.name, &rule.reference));
    let overall = process
        .overall
        .iter()
        .map(|overall| (&overall.name, &overall.reference));
    let measures = process
        .measures
        .iter()
        .map(|measure| (&measure.name, &measure.reference));
    steps
        .chain(rules)
        .chain(overall)
        .chain(measures)
        .filter_map(|(name, reference)| Some((name.clone(), reference.clone()?)))
        .collect()
}

/// the outcome a pack answered with.
fn answered(uses: &str, answer: &Value) -> Result<Outcome> {
    let reason = || {
        answer["reason"]
            .as_str()
            .unwrap_or("the pack gave no reason")
            .to_owned()
    };
    Ok(match answer["outcome"].as_str() {
        Some("kept") => Outcome::Kept,
        Some("broken") => Outcome::Broken(reason()),
        Some("pending") => Outcome::Pending(reason()),
        Some("cannot_tell") => Outcome::CannotTell(reason()),
        Some("not_applicable") => Outcome::NotApplicable(reason()),
        other => {
            return Err(Error::Pack(format!(
                "{uses} answered with the outcome {other:?}, which is none of kept, broken, pending, cannot_tell, and not_applicable"
            )))
        }
    })
}

/// the items a process is about, before its filters.
struct Listed<'a> {
    members: Vec<&'a str>,
    interval: Option<Interval>,
    /// what the record notes about the lists they come from.
    notes: Vec<String>,
}

/// the items a process is about: whatever the collection's populations of
/// that kind list, with the period they cover. if one of them could not be
/// read, nothing can be said about "every" item.
fn members<'a>(items: &Selection, derived: &'a Derived) -> std::result::Result<Listed<'a>, String> {
    // what was dismissed in the period was open in it until then.
    let listed = match items.when {
        When::Dismissed => When::Open,
        when => when,
    };
    let populations = derived
        .statements
        .iter()
        .filter_map(|statement| Some((statement, statement.population.as_ref()?)))
        .filter(|(statement, population)| {
            let lists = if statement.aspect == aspect::MERGED_CHANGES {
                When::Merged
            } else if statement.aspect.ends_with(aspect::BACKLOG) {
                When::Open
            } else {
                When::Opened
            };
            population.of == items.kind && lists == listed
        })
        .collect::<Vec<_>>();
    let mut members = Vec::new();
    let mut notes = Vec::new();
    for (statement, _) in &populations {
        if let Some(note) = &statement.note {
            notes.push(format!("{}: {note}", statement.aspect));
        }
        let Some(value) = statement.reading.value() else {
            let reason = statement.reading.gap_reason().unwrap_or_default();
            return Err(format!("the {}s could not be read ({reason})", items.kind));
        };
        members.extend(
            value["members"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(serde_json::Value::as_str),
        );
    }
    let Some((_, population)) = populations.first() else {
        return Err(if listed == When::Open {
            format!(
                "this collection does not say which {}s were open in its period",
                items.kind
            )
        } else {
            format!("this collection did not read {}s", items.kind)
        });
    };
    Ok(Listed {
        members,
        interval: population.interval.clone(),
        notes,
    })
}

/// one row per branch the collection read, with the outcome of each rule.
fn branch_rows(process: &Process, derived: &Derived, index: &Index) -> Vec<Row> {
    if process.branches.is_empty() {
        return Vec::new();
    }
    let mut branches = derived
        .entities
        .iter()
        .filter(|entity| entity.kind == kind::BRANCH)
        .collect::<Vec<_>>();
    branches.sort_by_key(|branch| &branch.name);
    branches
        .into_iter()
        .map(|branch| Row {
            item: branch.name.clone(),
            outcomes: process
                .branches
                .iter()
                .map(|rule| index.rule(rule, branch))
                .collect(),
        })
        .collect()
}

/// the record, arranged for the questions a step asks.
struct Index<'a> {
    derived: &'a Derived,
    now: OffsetDateTime,
    /// the events of each work item, in the order they happened.
    events: BTreeMap<&'a str, Vec<&'a Entity>>,
    /// who the source names for each event and work item.
    actors: BTreeMap<&'a str, &'a str>,
    /// whether an account recorded as a `user` is known to be a person's.
    accounts_as_said: bool,
    /// the items that close an item, or that the source links to it.
    closing: BTreeMap<&'a str, Vec<&'a str>>,
    /// the branch each change goes into, where the record has read the branch.
    into: BTreeMap<&'a str, &'a str>,
    /// every reading of this scope up to this collection, oldest first.
    samples: Vec<(OffsetDateTime, &'a Derived)>,
    /// what packs found, by the name of the step and the item it is about.
    judged: BTreeMap<(String, String), Outcome>,
}

impl<'a> Index<'a> {
    fn new(collection: &'a Collection, earlier: &'a [Collection]) -> Result<Self> {
        let derived = &collection.contents.derived;
        let now = parse_time(&collection.contents.completed_at)?;
        let mut samples = Vec::new();
        for sample in earlier
            .iter()
            .filter(|earlier| earlier.contents.scope == collection.contents.scope)
            .chain([collection])
        {
            let read_at = parse_time(&sample.contents.completed_at)?;
            samples.push((read_at, &sample.contents.derived));
        }
        samples.sort_by_key(|(read_at, _)| *read_at);
        let mut events = BTreeMap::<&str, Vec<&Entity>>::new();
        for entity in &derived.entities {
            if let (Class::Event, Some(parent)) = (entity.class, entity.parent.as_deref()) {
                events.entry(parent).or_default().push(entity);
            }
        }
        for events in events.values_mut() {
            events.sort_by_key(|event| event.occurred_at.clone());
        }
        let mut actors = BTreeMap::new();
        let mut closing = BTreeMap::<&str, Vec<&str>>::new();
        let mut into = BTreeMap::new();
        for link in &derived.relations {
            if link.kind == relation::BY {
                actors.insert(link.from.as_str(), link.to.as_str());
            } else if link.kind == relation::INTO {
                into.insert(link.from.as_str(), link.to.as_str());
            } else if link.kind == relation::REFERS_TO && relation::resolves(&link.basis) {
                closing.entry(&link.to).or_default().push(&link.from);
            }
        }
        Ok(Self {
            derived,
            now,
            events,
            actors,
            accounts_as_said: collection.accounts_as_said(),
            closing,
            into,
            samples,
            judged: BTreeMap::new(),
        })
    }

    /// the items a process selects, oldest first, each with the reason
    /// nothing can be said of it when the record does not hold what the
    /// selection asks about.
    fn chosen(&self, items: &Selection, members: &[&'a str]) -> Vec<(&'a Entity, Option<String>)> {
        let derived = self.derived;
        let mut selected = members
            .iter()
            .filter_map(|uid| derived.entity(uid))
            .filter(|item| {
                items.label.as_ref().is_none_or(|label| {
                    derived
                        .statement(&item.uid, &item.kind)
                        .and_then(|statement| statement.reading.value())
                        .and_then(|value| value["labels"].as_array())
                        .is_some_and(|labels| {
                            labels
                                .iter()
                                .filter_map(Value::as_str)
                                .any(|found| label.match_any(found, None))
                        })
                })
            })
            .collect::<Vec<_>>();
        selected.sort_by_key(|item| self.opened(item));
        let mut chosen = Vec::new();
        for item in selected {
            // a change into another branch is left out. one whose branch was
            // not read stays in, and nothing can be said of it.
            let targeted = items.into.as_deref().map(|into| self.goes_into(item, into));
            // so is a change that touches none of the paths. one whose files
            // were not read stays in as well.
            let touching = items.paths.as_ref().map(|paths| self.touches(item, paths));
            chosen.push(match (targeted, touching) {
                (Some(Some(false)), _) | (_, Some(Some(false))) => continue,
                (Some(None), _) => (
                    item,
                    Some(format!("the branch {} goes into was not read", item.name)),
                ),
                (_, Some(None)) => (
                    item,
                    Some(format!("not all files {} touches were read", item.name)),
                ),
                _ => (item, None),
            });
        }
        chosen
    }

    /// the items a step is about: the items themselves, or for a step with
    /// `linked` the items of that kind that close them.
    fn targets(&self, step: &Step, items: &[&'a Entity]) -> Vec<&'a Entity> {
        let Some(linked) = &step.linked else {
            return items.to_vec();
        };
        let mut seen = BTreeSet::new();
        items
            .iter()
            .flat_map(|item| self.closing.get(item.uid.as_str()).into_iter().flatten())
            .filter_map(|uid| self.derived.entity(uid))
            .filter(|target| &target.kind == linked && seen.insert(target.uid.as_str()))
            .collect()
    }

    /// let a pack judge the items of a step that uses one, and keep what it found.
    fn judge(
        &mut self,
        step: &Step,
        items: &[&'a Entity],
        about: &Value,
        asked: &mut Asked,
    ) -> Result<()> {
        let Some(uses) = &step.uses else {
            return Ok(());
        };
        let described = self
            .targets(step, items)
            .into_iter()
            .map(|target| self.described(target, true))
            .collect::<Vec<_>>();
        let answer = asked.check(uses, Shape::EachItem, step.with.as_ref(), about, &described)?;
        for result in answer["results"].as_array().into_iter().flatten() {
            if let Some(item) = result["item"].as_str() {
                self.judged.insert(
                    (step.name.clone(), item.to_owned()),
                    answered(uses, result)?,
                );
            }
        }
        Ok(())
    }

    /// what the record holds about one item, as a pack is shown it: what it
    /// is, what happened to it, and the items that close it.
    fn described(&self, item: &Entity, with_links: bool) -> Value {
        let name = |uid: &&str| self.derived.name(uid).to_owned();
        let state = self
            .derived
            .statement(&item.uid, &item.kind)
            .and_then(|statement| statement.reading.value());
        let read = self.derived.statement(&item.uid, aspect::EVENTS);
        let events = read.and_then(|read| read.reading.value()).map(|_| {
            self.events
                .get(item.uid.as_str())
                .into_iter()
                .flatten()
                .map(|event| {
                    json!({
                        "kind": event.kind,
                        "at": event.occurred_at,
                        // an event with no name of its own is named by its id.
                        "name": (event.name != event.uid).then_some(&event.name),
                        "by": self.actors.get(event.uid.as_str()).map(name),
                    })
                })
                .collect::<Vec<_>>()
        });
        let mut described = json!({
            "id": item.uid,
            "kind": item.kind,
            "name": item.name,
            "author": self.actors.get(item.uid.as_str()).map(name),
            "state": state,
            "events": events,
            // why the events, or some kinds of them, are not in the record.
            "unread": read.map(|read| match read.reading.gap_reason() {
                Some(reason) => json!({ "events": reason }),
                None => read.reading.value().map_or(Value::Null, |value| value["unread"].clone()),
            }),
        });
        if with_links {
            described["closed_by"] = self
                .closing
                .get(item.uid.as_str())
                .into_iter()
                .flatten()
                .filter_map(|uid| self.derived.entity(uid))
                .map(|closing| self.described(closing, false))
                .collect();
        }
        described
    }

    /// the items a process is about, before its filters.
    fn members(&self, items: &Selection) -> Result<std::result::Result<Listed<'a>, String>> {
        let mut listed = match members(items, self.derived) {
            Ok(found) => found,
            Err(reason) => return Ok(Err(reason)),
        };
        if items.when == When::Dismissed {
            let Some(period) = &listed.interval else {
                return Ok(Err("the period of the collection is not known".into()));
            };
            let (from, until) = (parse_time(&period.from)?, parse_time(&period.until)?);
            let mut dismissed = Vec::new();
            for uid in listed.members {
                if self.dismissed(uid, from, until)? {
                    dismissed.push(uid);
                }
            }
            listed.members = dismissed;
        }
        Ok(Ok(listed))
    }

    /// whether an item was dismissed in a period. one whose events could not
    /// be read may have been, and stays in.
    fn dismissed(&self, uid: &str, from: OffsetDateTime, until: OffsetDateTime) -> Result<bool> {
        let read = self.derived.statement(uid, aspect::EVENTS);
        if read.is_none_or(|read| read.reading.gap_reason().is_some()) {
            return Ok(true);
        }
        for event in self.events.get(uid).into_iter().flatten() {
            if event.kind == event::DISMISSED && (from..until).contains(&at(event)?) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn opened(&self, item: &Entity) -> Option<String> {
        self.events
            .get(item.uid.as_str())?
            .iter()
            .find(|event| event.kind == event::OPENED)?
            .occurred_at
            .clone()
    }

    /// whether a change goes into a branch: one with a name, or the default
    /// branch of its repository. `None` when the record does not say.
    fn goes_into(&self, item: &Entity, into: &str) -> Option<bool> {
        let value = self
            .derived
            .statement(&item.uid, &item.kind)?
            .reading
            .value()?;
        if into == "default branch" {
            value["targets_default_branch"].as_bool()
        } else {
            Some(value["target_branch"].as_str()? == into)
        }
    }

    /// whether a change touches a file whose path matches one of the
    /// patterns. `None` when the record does not hold its files.
    fn touches(&self, item: &Entity, paths: &Patterns) -> Option<bool> {
        let value = self
            .derived
            .statement(&item.uid, &item.kind)?
            .reading
            .value()?;
        Some(
            value["paths"]
                .as_array()?
                .iter()
                .filter_map(serde_json::Value::as_str)
                .any(|path| paths.match_any(path, Some('/'))),
        )
    }

    /// one number over the items the process selected.
    fn measure(&self, measure: &Measure, report: &Report, chosen: &[&Entity]) -> Result<Measured> {
        if let Some(step) = &measure.share {
            let position = report.steps.iter().position(|name| name == step);
            let outcomes = report
                .rows
                .iter()
                .filter_map(|row| row.outcomes.get(position?));
            let (mut kept, mut broken, mut other) = (0_u32, 0_u32, 0_u32);
            for outcome in outcomes {
                match outcome {
                    Outcome::Kept => kept += 1,
                    Outcome::Broken(_) => broken += 1,
                    _ => other += 1,
                }
            }
            let counted = kept + broken;
            return Ok(Measured {
                name: measure.name.clone(),
                value: (counted > 0).then(|| f64::from(kept) * 100.0 / f64::from(counted)),
                unit: "percent".into(),
                basis: format!(
                    "{kept} of {counted} kept; {other} pending, unknown, or not applicable left out"
                ),
            });
        }
        let (from, to) = (
            measure.from.as_deref().unwrap_or_default(),
            measure.to.as_deref().unwrap_or_default(),
        );
        let mut hours = Vec::new();
        for item in chosen {
            let events = self
                .events
                .get(item.uid.as_str())
                .map_or(&[][..], Vec::as_slice);
            let timed = |event: &&&Entity| event.occurred_at.is_some();
            let Some(start) = events.iter().filter(timed).find(|event| event.kind == from) else {
                continue;
            };
            let start = at(start)?;
            for event in events.iter().filter(timed).filter(|event| event.kind == to) {
                let end = at(event)?;
                if end >= start {
                    hours.push((end - start).as_seconds_f64() / 3600.0);
                    break;
                }
            }
        }
        hours.sort_by(f64::total_cmp);
        let middle = hours.len() / 2;
        let median = match hours.len() {
            0 => None,
            count if count % 2 == 1 => Some(hours[middle]),
            _ => Some(f64::midpoint(hours[middle - 1], hours[middle])),
        };
        Ok(Measured {
            name: measure.name.clone(),
            value: median,
            unit: "hours".into(),
            basis: format!(
                "median from {from} to {to} over {} of {} items",
                hours.len(),
                chosen.len()
            ),
        })
    }

    /// whether the item carries what a step asks for instead of an event: a
    /// label, or for a release an attached file.
    fn carries(&self, step: &Step, target: &Entity) -> Option<Outcome> {
        if let Some(attestation) = step.attestation {
            return Some(self.attested(attestation, step.asset.as_ref(), target));
        }
        if let Some(build) = step.build {
            return Some(self.built(build, step.asset.as_ref(), target));
        }
        if let Some(commit) = step.commit {
            return Some(self.made_from(commit, target));
        }
        let (wanted, field, what) = match (&step.label, &step.asset) {
            (Some(label), _) => (label, "labels", "label"),
            (None, Some(asset)) => (asset, "assets", "attached file"),
            (None, None) => return None,
        };
        let value = self
            .derived
            .statement(&target.uid, &target.kind)
            .and_then(|statement| statement.reading.value());
        let Some(value) = value else {
            return Some(Outcome::CannotTell(format!(
                "{} was not read in this collection",
                target.name
            )));
        };
        let Some(found) = value[field].as_array() else {
            return Some(Outcome::NotApplicable(format!(
                "a {} has no {what}s",
                target.kind
            )));
        };
        let carried = found
            .iter()
            .filter_map(|entry| entry.as_str().or_else(|| entry["name"].as_str()))
            .any(|name| wanted.match_any(name, None));
        let wanted = wanted.0.join(" or ");
        Some(if carried {
            Outcome::Kept
        } else if value["state"] == "open" {
            Outcome::Pending(format!("no {what} {wanted} yet"))
        } else {
            Outcome::Broken(format!("no {what} {wanted}"))
        })
    }

    /// whether a file attached to a release, of those matching `asset` when
    /// it is given, has an attestation of this kind.
    fn attested(
        &self,
        attestation: Attestation,
        asset: Option<&Patterns>,
        target: &Entity,
    ) -> Outcome {
        if target.kind != kind::RELEASE {
            return Outcome::NotApplicable(format!("a {} has no attached files", target.kind));
        }
        let Some(statement) = self.derived.statement(&target.uid, aspect::ATTESTATIONS) else {
            return Outcome::CannotTell(format!(
                "the attestations of {} were not read in this collection",
                target.name
            ));
        };
        let Some(value) = statement.reading.value() else {
            let reason = statement.reading.gap_reason().unwrap_or_default();
            return Outcome::CannotTell(format!("its attestations could not be read ({reason})"));
        };
        let files = value["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|file| {
                asset.is_none_or(|asset| {
                    file["name"]
                        .as_str()
                        .is_some_and(|name| asset.match_any(name, None))
                })
            })
            .collect::<Vec<_>>();
        let mut unread = Vec::new();
        for file in &files {
            match file["attestations"].as_array() {
                Some(found) if found.iter().any(|said| attestation.matches(said)) => {
                    return Outcome::Kept;
                }
                Some(_) => {}
                None => unread.push(format!(
                    "{} ({})",
                    file["name"].as_str().unwrap_or_default(),
                    file["gap"].as_str().unwrap_or_default()
                )),
            }
        }
        let named = asset.map_or_else(
            || "attached file".to_owned(),
            |asset| format!("attached file {}", asset.0.join(" or ")),
        );
        let wanted = attestation.words();
        if files.is_empty() {
            Outcome::Broken(format!("no {named}"))
        } else if unread.is_empty() {
            Outcome::Broken(format!("no {named} has a {wanted} attestation"))
        } else {
            Outcome::CannotTell(format!(
                "no {named} that was read has a {wanted} attestation, and the attestations of {} could not be read",
                unread.join(", ")
            ))
        }
    }

    /// whether every run that built the files attached to a release, of those
    /// matching `asset` when it is given, succeeded as a whole.
    fn built(&self, build: Build, asset: Option<&Patterns>, target: &Entity) -> Outcome {
        let Build::Succeeded = build;
        if target.kind != kind::RELEASE {
            return Outcome::NotApplicable(format!("a {} has no attached files", target.kind));
        }
        let Some(statement) = self.derived.statement(&target.uid, aspect::BUILD) else {
            return Outcome::CannotTell(format!(
                "the runs that built the files of {} were not read in this collection",
                target.name
            ));
        };
        let Some(value) = statement.reading.value() else {
            let reason = statement.reading.gap_reason().unwrap_or_default();
            return Outcome::CannotTell(format!("the runs could not be read ({reason})"));
        };
        let files = value["files"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|file| {
                asset.is_none_or(|asset| {
                    file["name"]
                        .as_str()
                        .is_some_and(|name| asset.match_any(name, None))
                })
            })
            .collect::<Vec<_>>();
        if files.is_empty() {
            let named = asset.map_or_else(
                || "attached file".to_owned(),
                |asset| format!("attached file {}", asset.0.join(" or ")),
            );
            return Outcome::Broken(format!("no {named}"));
        }
        let mut unknown = Vec::new();
        for file in files {
            let name = file["name"].as_str().unwrap_or_default();
            let Some(runs) = file["runs"].as_array() else {
                unknown.push(format!(
                    "{name} ({})",
                    file["gap"].as_str().unwrap_or_default()
                ));
                continue;
            };
            for run in runs {
                let status = run["status"].as_str();
                match (status, run["conclusion"].as_str()) {
                    (Some("completed"), Some("success")) => {}
                    (Some("completed"), Some(conclusion)) => {
                        return Outcome::Broken(format!(
                            "{name} was built by {}, and the run as a whole concluded {conclusion}",
                            run_name(run)
                        ));
                    }
                    (Some("completed"), None) => unknown.push(format!(
                        "{name} ({} completed with no conclusion)",
                        run_name(run)
                    )),
                    (Some(status), _) => unknown.push(format!(
                        "{name} ({} has not finished: {status})",
                        run_name(run)
                    )),
                    (None, _) => unknown.push(format!(
                        "{name} ({})",
                        run["gap"].as_str().unwrap_or_default()
                    )),
                }
            }
        }
        if unknown.is_empty() {
            Outcome::Kept
        } else {
            Outcome::CannotTell(format!(
                "whether {} came from a run that succeeded is not known",
                unknown.join(", ")
            ))
        }
    }

    /// whether the commit a release was made from is in the history of a
    /// protected branch, of the branches the collection read or found.
    fn made_from(&self, commit: Commit, target: &Entity) -> Outcome {
        let Commit::OnProtectedBranch = commit;
        if target.kind == kind::DEPLOYMENT {
            if let Some(outcome) = self.held_back(target) {
                return outcome;
            }
        } else if target.kind != kind::RELEASE {
            return Outcome::NotApplicable(format!("a {} is not made from a commit", target.kind));
        }
        let Some(statement) = self.derived.statement(&target.uid, aspect::COMMIT) else {
            return Outcome::CannotTell(format!(
                "the commit of {} was not read in this collection",
                target.name
            ));
        };
        let Some(value) = statement.reading.value() else {
            let reason = statement.reading.gap_reason().unwrap_or_default();
            return Outcome::CannotTell(format!("its commit could not be read ({reason})"));
        };
        if let Some(reason) = value["unknown"].as_str() {
            return Outcome::CannotTell(format!("its commit is not known ({reason})"));
        }
        let sha = value["commit"].as_str().unwrap_or_default();
        let (mut held, mut unknown) = (false, Vec::new());
        for branch in value["branches"].as_array().into_iter().flatten() {
            let name = branch["name"].as_str().unwrap_or_default();
            let protected = match branch["contains"].as_bool() {
                Some(false) => continue,
                Some(true) => {
                    held = true;
                    self.derived
                        .entity(branch["branch"].as_str().unwrap_or_default())
                        .map_or_else(
                            || Err(Outcome::CannotTell("it was not read".into())),
                            |branch| self.protected(branch),
                        )
                }
                None => Err(Outcome::CannotTell(format!(
                    "whether it holds the commit could not be read: {}",
                    branch["gap"].as_str().unwrap_or_default()
                ))),
            };
            match protected {
                Ok(true) => return Outcome::Kept,
                Ok(false) => {}
                Err(Outcome::CannotTell(why)) => unknown.push(format!("{name} ({why})")),
                Err(other) => unknown.push(format!("{name} ({})", other.label())),
            }
        }
        // the protected branches found to hold the commit, where they were looked for.
        let listed = value["protected_branches"].as_array();
        if listed.is_some_and(|names| !names.is_empty()) {
            Outcome::Kept
        } else if let Some(gap) = value["gap"].as_str() {
            Outcome::CannotTell(format!(
                "no protected branch is known to hold commit {sha}, and a branch may be missing ({gap})"
            ))
        } else if !unknown.is_empty() {
            Outcome::CannotTell(format!(
                "no protected branch read is known to hold commit {sha}, and {} could not be told",
                unknown.join(", ")
            ))
        } else if held {
            Outcome::Broken(format!(
                "no branch read that holds commit {sha} is protected"
            ))
        } else {
            Outcome::CannotTell(format!(
                "no branch read holds commit {sha}, and it may be on a branch the collection did not read"
            ))
        }
    }

    /// whether classic protection or a ruleset governs a branch: classic
    /// protection says it is protected, or the branch has at least one rule.
    /// gitlab has no rules beside its protected branches.
    fn protected(&self, branch: &Entity) -> std::result::Result<bool, Outcome> {
        let rules = self.branch_reading(branch, aspect::BRANCH_RULES);
        let protection = self.branch_reading(branch, aspect::BRANCH_PROTECTION);
        let governed = rules.as_ref().is_ok_and(|(rules, _)| {
            rules["rules"]
                .as_array()
                .is_some_and(|rules| !rules.is_empty())
        });
        let classic = protection
            .as_ref()
            .is_ok_and(|(protection, _)| protection["protected"] == Value::Bool(true));
        if governed || classic {
            return Ok(true);
        }
        if host(branch) != source::gitlab::HOST.id {
            rules?;
        }
        protection?;
        Ok(false)
    }

    /// one step for one item: on the item itself, or on each item that closes
    /// it or is linked to it.
    fn step(&self, step: &Step, item: &Entity) -> Result<Outcome> {
        let Some(linked) = &step.linked else {
            return self.on(step, item);
        };
        let mut outcome =
            Outcome::NotApplicable(format!("no {linked} closes it or is linked to it"));
        for uid in self.closing.get(item.uid.as_str()).into_iter().flatten() {
            let Some(target) = self
                .derived
                .entity(uid)
                .filter(|target| &target.kind == linked)
            else {
                continue;
            };
            let found = match self.on(step, target)? {
                Outcome::Kept => Outcome::Kept,
                Outcome::Broken(detail) => Outcome::Broken(format!("{}: {detail}", target.name)),
                Outcome::Pending(detail) => Outcome::Pending(format!("{}: {detail}", target.name)),
                Outcome::CannotTell(detail) => Outcome::CannotTell(detail),
                Outcome::NotApplicable(detail) => {
                    Outcome::NotApplicable(format!("{}: {detail}", target.name))
                }
            };
            if found.weight() >= outcome.weight() {
                outcome = found;
            }
        }
        Ok(outcome)
    }

    /// one rule for one branch: what its policy requires, or what happened to it.
    fn rule(&self, rule: &Rule, branch: &Entity) -> Outcome {
        if let Some(setting) = rule.setting {
            return self
                .setting(setting, branch)
                .unwrap_or_else(|unknown| unknown);
        }
        if let Some(unwanted) = &rule.without {
            return self.without(&unwanted.0, branch);
        }
        let (aspect, what) = if rule.approvals.is_some() {
            (aspect::REVIEW_POLICY, "review policy")
        } else {
            (aspect::REQUIRED_CHECKS, "required checks")
        };
        let Some(statement) = self.derived.statement(&branch.uid, aspect) else {
            return Outcome::CannotTell(format!("its {what} were not read in this collection"));
        };
        let Some(value) = statement.reading.value() else {
            let reason = statement.reading.gap_reason().unwrap_or_default();
            return Outcome::CannotTell(format!("its {what} could not be read ({reason})"));
        };
        let outcome = if let Some(needed) = rule.approvals {
            let required = value["requirements"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|requirement| requirement["required_approvals"].as_u64())
                .max()
                .unwrap_or(0);
            at_least(required, needed, "approval")
        } else {
            let needed = rule.checks.unwrap_or_default();
            let required = value["checks"].as_array().map_or(0, Vec::len);
            at_least(u64::try_from(required).unwrap_or(u64::MAX), needed, "check")
        };
        // too little in a policy that was only partly read is not known to be
        // too little.
        match (outcome, &statement.note) {
            (Outcome::Broken(_), Some(note)) => Outcome::CannotTell(note.clone()),
            (outcome, _) => outcome,
        }
    }

    /// whether none of these kinds of event happened on a branch. updates and
    /// bypasses are read apart, so each kind rests on its own reading.
    fn without(&self, unwanted: &[String], branch: &Entity) -> Outcome {
        let found = self
            .events
            .get(branch.uid.as_str())
            .into_iter()
            .flatten()
            .filter(|event| unwanted.contains(&event.kind))
            .collect::<Vec<_>>();
        if let Some(first) = found.first() {
            return Outcome::Broken(format!(
                "{} of them, the first a {} at {}",
                found.len(),
                first.kind,
                first.occurred_at.as_deref().unwrap_or("an unknown time")
            ));
        }
        let read = unwanted
            .iter()
            .map(|kind| match kind.as_str() {
                event::BYPASS => aspect::BYPASSES,
                _ => aspect::UPDATES,
            })
            .collect::<BTreeSet<_>>();
        for aspect in read {
            let Some(statement) = self.derived.statement(&branch.uid, aspect) else {
                return Outcome::CannotTell(format!(
                    "its {aspect} were not read in this collection"
                ));
            };
            if let Some(reason) = statement.reading.gap_reason() {
                return Outcome::CannotTell(format!("its {aspect} could not be read ({reason})"));
            }
            // nothing found in a reading that does not reach the whole period
            // is not a finding of nothing.
            if let Some(note) = &statement.note {
                return Outcome::CannotTell(note.clone());
            }
        }
        Outcome::Kept
    }

    /// whether a branch has a setting, from what the source recorded about
    /// its protection. the error is the outcome when that cannot be read.
    fn setting(&self, setting: Setting, branch: &Entity) -> Told {
        let host = host(branch);
        let github = host == source::github::HOST.id;
        let gitlab = host == source::gitlab::HOST.id;
        let unrecorded = |what: &str| {
            let source = if github {
                "github".to_owned()
            } else if gitlab {
                "gitlab".to_owned()
            } else if host == source::azure::HOST.id {
                "azure devops".to_owned()
            } else {
                format!("the pack {host}")
            };
            Err(Outcome::CannotTell(format!(
                "{source} records nothing about {what}"
            )))
        };
        match setting {
            Setting::StaleApprovalsDismissed => {
                let (review, note) = self.branch_reading(branch, aspect::REVIEW_POLICY)?;
                Ok(stale_dismissed(review, note))
            }
            Setting::AdminsIncluded if github => self.admins_included(branch),
            Setting::AdminsIncluded => unrecorded("whether its rules apply to admins"),
            Setting::ForcePushesBlocked if github => self.force_pushes_blocked(branch),
            Setting::ForcePushesBlocked if gitlab => {
                let (protection, _) = self.branch_reading(branch, aspect::BRANCH_PROTECTION)?;
                force_pushes_blocked_on_gitlab(protection)
            }
            Setting::ForcePushesBlocked => unrecorded("whether force pushes are allowed"),
            Setting::NobodyMayBypass if github => self.nobody_may_bypass(branch),
            Setting::NobodyMayBypass => unrecorded("who may bypass its rules"),
        }
    }

    /// on github, whether classic protection binds admins and no ruleset lets
    /// an admin role bypass it. either one letting admins through breaks it.
    fn admins_included(&self, branch: &Entity) -> Told {
        let mut unknown = None;
        let mut protected = false;
        match self.branch_reading(branch, aspect::BRANCH_PROTECTION) {
            Ok((protection, _)) if protection["protected"] == Value::Bool(true) => {
                protected = true;
                match protection["settings"]["enforce_admins"]["enabled"].as_bool() {
                    Some(true) => {}
                    Some(false) => {
                        return Ok(Outcome::Broken(
                            "branch protection does not apply to admins".into(),
                        ))
                    }
                    None => {
                        unknown = Some(Outcome::CannotTell(
                            "branch protection did not say whether it applies to admins".into(),
                        ));
                    }
                }
            }
            Ok(_) => {}
            Err(cannot) => unknown = Some(cannot),
        }
        let governed = match self.branch_reading(branch, aspect::BRANCH_RULES) {
            Ok((rules, _)) => rules["rules"]
                .as_array()
                .is_some_and(|rules| !rules.is_empty()),
            Err(cannot) => return Err(unknown.unwrap_or(cannot)),
        };
        if governed {
            let (bypass, _) = self
                .branch_reading(branch, aspect::BYPASS_LIST)
                .map_err(|cannot| unknown.clone().unwrap_or(cannot))?;
            for list in bypass["lists"].as_array().into_iter().flatten() {
                let source = list["source"].as_str().unwrap_or("a ruleset");
                if source == "branch protection" {
                    continue;
                }
                if let Some(reason) = list["gap"].as_str() {
                    unknown.get_or_insert_with(|| {
                        Outcome::CannotTell(format!(
                            "who may bypass {source} was not read ({reason})"
                        ))
                    });
                }
                for actor in list["actors"].as_array().into_iter().flatten() {
                    match actor["actor_type"].as_str() {
                        Some("OrganizationAdmin") => {
                            return Ok(Outcome::Broken(format!(
                                "{source} lets organisation admins bypass it"
                            )))
                        }
                        Some("Team" | "Integration" | "DeployKey" | "User") => {}
                        kind => {
                            let who = crate::facts::bypasser(actor);
                            let why = if kind == Some("RepositoryRole") {
                                "github does not say which role that is"
                            } else {
                                "divinate does not know that kind of actor"
                            };
                            unknown.get_or_insert_with(|| {
                                Outcome::CannotTell(format!(
                                    "{source} lets {who} bypass it, and {why}"
                                ))
                            });
                        }
                    }
                }
            }
        }
        match unknown {
            Some(unknown) => Err(unknown),
            None if governed || protected => Ok(Outcome::Kept),
            None => Ok(Outcome::Broken("the branch is not protected".into())),
        }
    }

    /// on github, whether neither classic protection nor a ruleset lets
    /// anyone go around the rules of a branch.
    fn nobody_may_bypass(&self, branch: &Entity) -> Told {
        let (bypass, _) = self.branch_reading(branch, aspect::BYPASS_LIST)?;
        let lists = bypass["lists"].as_array().map_or(&[][..], Vec::as_slice);
        let mut unknown = None;
        for list in lists {
            let source = list["source"].as_str().unwrap_or("a rule");
            if let Some(reason) = list["gap"].as_str() {
                unknown.get_or_insert_with(|| {
                    format!("who may bypass {source} was not read ({reason})")
                });
                continue;
            }
            let who = crate::facts::bypassers(list);
            if !who.is_empty() {
                return Ok(Outcome::Broken(format!(
                    "{source} may be bypassed by {}",
                    who.join(", ")
                )));
            }
            if list.get("admins") == Some(&Value::Null) {
                unknown.get_or_insert_with(|| {
                    format!("{source} did not say whether it applies to admins")
                });
            }
        }
        match unknown {
            Some(unknown) => Err(Outcome::CannotTell(unknown)),
            None if lists.is_empty() => Ok(Outcome::Broken("the branch is not protected".into())),
            None => Ok(Outcome::Kept),
        }
    }

    /// on github, whether classic protection or a ruleset blocks force
    /// pushes. github applies both, so either one blocking them is enough.
    fn force_pushes_blocked(&self, branch: &Entity) -> Told {
        let protection = self.branch_reading(branch, aspect::BRANCH_PROTECTION);
        let rules = self.branch_reading(branch, aspect::BRANCH_RULES);
        let classic = protection.as_ref().ok().map(|(protection, _)| {
            if protection["protected"] == Value::Bool(true) {
                protection["settings"]["allow_force_pushes"]["enabled"]
                    .as_bool()
                    .map(|allowed| !allowed)
            } else {
                Some(false)
            }
        });
        let ruleset = rules.as_ref().ok().map(|(rules, _)| {
            rules["rules"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|rule| rule["type"] == "non_fast_forward")
        });
        if classic == Some(Some(true)) || ruleset == Some(true) {
            return Ok(Outcome::Kept);
        }
        protection?;
        rules?;
        if classic == Some(None) {
            return Err(Outcome::CannotTell(
                "branch protection did not say whether force pushes are allowed".into(),
            ));
        }
        Ok(Outcome::Broken(
            "neither branch protection nor a ruleset blocks force pushes".into(),
        ))
    }

    /// what a branch statement holds and its note, or why that cannot be told.
    fn branch_reading(
        &self,
        branch: &Entity,
        aspect: &str,
    ) -> std::result::Result<(&'a Value, Option<&'a String>), Outcome> {
        let Some(statement) = self.derived.statement(&branch.uid, aspect) else {
            return Err(Outcome::CannotTell(format!(
                "its {aspect} was not read in this collection"
            )));
        };
        let Some(value) = statement.reading.value() else {
            let reason = statement.reading.gap_reason().unwrap_or_default();
            return Err(Outcome::CannotTell(format!(
                "its {aspect} could not be read ({reason})"
            )));
        };
        Ok((value, statement.note.as_ref()))
    }

    /// one step on the item the event must be on.
    fn on(&self, step: &Step, target: &Entity) -> Result<Outcome> {
        if let Some(outcome) = self.carries(step, target) {
            return Ok(outcome);
        }
        if step.uses.is_some() {
            let found = self.judged.get(&(step.name.clone(), target.uid.clone()));
            return Ok(found.cloned().unwrap_or_else(|| {
                Outcome::CannotTell(format!("the pack gave no result for {}", target.name))
            }));
        }
        let read = self.derived.statement(&target.uid, aspect::EVENTS);
        let Some(read) = read else {
            return Ok(Outcome::CannotTell(format!(
                "{} was not read in this collection",
                target.name
            )));
        };
        if let Some(reason) = read.reading.gap_reason() {
            return Ok(Outcome::CannotTell(format!(
                "what happened to {} could not be read ({reason})",
                target.name
            )));
        }
        if let Some(outcome) = self.held_back(target) {
            return Ok(outcome);
        }
        if let Some(outcome) = unread(step, read, target) {
            return Ok(outcome);
        }
        let events = self
            .events
            .get(target.uid.as_str())
            .map_or(&[][..], Vec::as_slice);
        // a dismissed finding is over as a closed one is. a deployment that was
        // not held back is over once it is made: what it lacks then, it lacks.
        let closed = [event::CLOSED, event::DISMISSED, event::DEPLOYED]
            .into_iter()
            .find(|kind| events.iter().any(|event| event.kind == *kind));
        if let Some(outcome) = untimed(step, target, events) {
            return Ok(outcome);
        }
        // with `before`, only what happened before that event counts.
        let bound = match &step.before {
            None => None,
            Some(before) => match events.iter().find(|event| &event.kind == before) {
                Some(bound) => Some(at(bound)?),
                None => {
                    return Ok(match closed {
                        Some(closed) => {
                            Outcome::NotApplicable(format!("{closed} without a {before}"))
                        }
                        None => Outcome::Pending(format!("no {before} yet")),
                    })
                }
            },
        };
        let matching = self.matching(step, target, events, bound, false)?;
        let outcome = self.decided(step, target, events, &matching, closed)?;
        if !matches!(outcome, Outcome::Broken(_) | Outcome::Pending(_)) {
            return Ok(outcome);
        }
        // if what only may count would change the answer, there is none.
        let possible = self.matching(step, target, events, bound, true)?;
        let Some(doubt) = self.doubt(step, target, events, &possible) else {
            return Ok(outcome);
        };
        Ok(
            match self.decided(step, target, events, &possible, closed)? {
                Outcome::Kept | Outcome::CannotTell(_) => Outcome::CannotTell(doubt),
                _ => outcome,
            },
        )
    }

    /// whom the source leaves unnamed, so that an approval may or may not count.
    fn unnamed(&self, step: &Step, target: &Entity, event: &Entity) -> Option<String> {
        let named = |entity: &Entity| self.actors.contains_key(entity.uid.as_str());
        if target.kind != kind::DEPLOYMENT || event.kind != event::APPROVAL {
            return None;
        }
        let whom = if !named(event) {
            "a person for every approval of"
        } else if step.by.is_some() && !named(target) {
            "the person who created"
        } else {
            return None;
        };
        Some(format!("the source does not name {whom} {}", target.name))
    }

    /// what is not known of the events that may count for a step, if anything.
    fn doubt(
        &self,
        step: &Step,
        target: &Entity,
        events: &[&Entity],
        possible: &[&Entity],
    ) -> Option<String> {
        let actor = |event: &Entity| self.actors.get(event.uid.as_str()).copied();
        let unclear = possible
            .iter()
            .find(|event| self.stood(step, events, event).is_none());
        if let Some(who) = unclear.and_then(|event| actor(event)) {
            return Some(if self.is_a_ghost(who) {
                "an approval is by an account that was deleted, and the source no longer says whether it stood".into()
            } else {
                format!(
                    "the source does not say when the approval by {} was taken back",
                    self.derived.name(who)
                )
            });
        }
        let unnamed = |event: &&Entity| self.unnamed(step, target, event);
        if let Some(unnamed) = possible.iter().find_map(unnamed) {
            return Some(unnamed);
        }
        // an account that may be a person's is not known to be a bot's either.
        let unsaid = possible
            .iter()
            .filter(|_| step.by == Some(By::AnotherPerson))
            .filter_map(|event| actor(event))
            .filter(|who| self.is_a_person(who).is_none())
            .map(|who| self.derived.name(who))
            .collect::<BTreeSet<_>>();
        (!unsaid.is_empty()).then(|| {
            format!(
                "{} whether {} is a person or a bot",
                if self.accounts_as_said {
                    "the source does not say"
                } else {
                    "the version of divinate that made this collection did not record"
                },
                unsaid.into_iter().collect::<Vec<_>>().join(" or ")
            )
        })
    }

    /// what the events that count for a step make of it.
    fn decided(
        &self,
        step: &Step,
        target: &Entity,
        events: &[&Entity],
        matching: &[&Entity],
        closed: Option<&str>,
    ) -> Result<Outcome> {
        let mut wanted = step.event.words();
        if let Some(by) = &step.by {
            wanted.push_str(&by.words());
        }
        if let Some(after) = &step.after {
            let _ = write!(wanted, " after the last {after}");
        }
        if step.of.is_some() {
            return Ok(self.each_required_check(step, target, matching));
        }
        if let Some(names) = &step.named {
            return Ok(each_named(names, step, matching, &wanted, closed));
        }
        let (needed, caveat) = match step.at_least {
            None => (1, None),
            Some(Count::Number(needed)) => (needed, None),
            Some(Count::Required) => match self.required_approvals(target) {
                Ok(required) => required,
                Err(outcome) => return Ok(outcome),
            },
        };
        if needed != 1 {
            let _ = write!(wanted, " ({needed} needed)");
        }
        let outcome = self.counted(step, target, events, matching, needed, &wanted, closed)?;
        // a count met against a policy that was only partly read is not known
        // to be enough.
        Ok(match (outcome, caveat) {
            (Outcome::Kept, Some(caveat)) => Outcome::CannotTell(caveat),
            (outcome, _) => outcome,
        })
    }

    /// why no step applies to a deployment that a gate held back: it still
    /// waits, or it ended without running. `None` for one that ran or never
    /// waited, and for every other item. an approval is given per run and
    /// environment, so it says nothing about a deployment that never ran.
    fn held_back(&self, target: &Entity) -> Option<Outcome> {
        let read = self.derived.statement(&target.uid, aspect::DEPLOYMENT)?;
        let value = read.reading.value()?;
        let held = match value.get("held_back") {
            Some(held) => held.clone(),
            // a collection from before `held_back` was recorded has github's statuses.
            None => Held::recorded(source::github::held_back(value["statuses"].as_array()?)),
        };
        if let Some(reason) = held["gap"].as_str() {
            return Some(Outcome::CannotTell(format!(
                "whether it ran is not known ({reason})"
            )));
        }
        Some(if held["waiting"].as_bool()? {
            Outcome::Pending("it was still waiting to run when it was read".into())
        } else {
            let ended = held["ended"].as_str().unwrap_or_default();
            Outcome::NotApplicable(format!("it never ran: {ended}"))
        })
    }

    /// whether enough of the events a step counts are there, and in time.
    #[allow(clippy::too_many_arguments)]
    fn counted(
        &self,
        step: &Step,
        target: &Entity,
        events: &[&Entity],
        matching: &[&Entity],
        needed: usize,
        wanted: &str,
        closed: Option<&str>,
    ) -> Result<Outcome> {
        Ok(if let Some(within) = &step.within {
            let Some((opened, deadline)) = time_given(step, events)? else {
                return Ok(Outcome::CannotTell(format!(
                    "{} has no recorded opening time",
                    target.name
                )));
            };
            // the event that completes the count is the one that must be in time.
            match needed.checked_sub(1).and_then(|last| matching.get(last)) {
                _ if needed == 0 => Outcome::Kept,
                Some(last) if at(last)? <= deadline => Outcome::Kept,
                Some(last) => {
                    Outcome::Broken(format!("{wanted} after {}", elapsed(at(last)? - opened)))
                }
                None if self.now < deadline => {
                    Outcome::Pending(format!("{wanted} due by {}", format_time(deadline)?))
                }
                None => Outcome::Broken(format!("no {wanted} within {within}")),
            }
        } else if matching.len() >= needed {
            Outcome::Kept
        } else if let Some(before) = &step.before {
            if matching.is_empty() {
                Outcome::Broken(format!("{before} without {wanted} before it"))
            } else {
                Outcome::Broken(format!(
                    "{before} with {} {wanted} before it",
                    matching.len()
                ))
            }
        } else if let Some(closed) = closed {
            let ended = |kind: &String| {
                [event::CLOSED, event::DISMISSED].contains(&kind.as_str())
                    && events.iter().any(|event| &event.kind == kind)
            };
            // it ended the way the step asks for, and still does not count.
            Outcome::Broken(if step.event.0.iter().any(ended) {
                format!("no {wanted}")
            } else {
                format!("{closed} without {wanted}")
            })
        } else {
            Outcome::Pending(format!("no {wanted} yet"))
        })
    }

    /// the events a step counts on one item: of its kinds, before the bound,
    /// after the last event the step names, by the actors it allows, still
    /// standing, and one per actor unless the step asks for them by name.
    /// `possible` is whether to count what is not known to count: an event that
    /// may not have stood, an approval that leaves someone unnamed, or an account
    /// that may not be a person's.
    fn matching(
        &self,
        step: &Step,
        target: &Entity,
        events: &[&'a Entity],
        bound: Option<OffsetDateTime>,
        possible: bool,
    ) -> Result<Vec<&'a Entity>> {
        let mut timed = Vec::new();
        for event in events {
            let time = match event.occurred_at {
                Some(_) => Some(at(event)?),
                None => None,
            };
            if bound.is_none_or(|bound| time.is_some_and(|time| time < bound)) {
                timed.push((time, *event));
            }
        }
        let floor = step.after.as_ref().and_then(|after| {
            timed
                .iter()
                .filter(|(_, event)| &event.kind == after)
                .filter_map(|(time, _)| *time)
                .max()
        });
        let author = self.actors.get(target.uid.as_str());
        let actor = |event: &Entity| self.actors.get(event.uid.as_str()).copied();
        let deadline = time_given(step, events)?.map(|(_, deadline)| deadline);
        let by_then = |time| deadline.is_none_or(|deadline| time <= deadline);
        // an actor takes an event back with a later one, such as a request
        // for changes after an approval, but not once the deadline has passed.
        let taken_back = |time: Option<OffsetDateTime>, event: &Entity| {
            let revoking = event::revoked_by(&event.kind);
            actor(event).is_some_and(|who| {
                timed.iter().any(|(later, other)| {
                    later.is_some_and(|later| {
                        time.is_some_and(|time| later > time) && by_then(later)
                    }) && revoking.contains(&other.kind.as_str())
                        && actor(other) == Some(who)
                })
            })
        };
        // one per name is asked for, and one actor can be behind several names.
        let by_name = step.named.is_some() || step.of.is_some();
        // a deleted account may have been anyone's, and another one's the next time.
        let anyones = |event: &Entity| {
            !event::revoked_by(&event.kind).is_empty()
                && actor(event).is_some_and(|who| self.is_a_ghost(who))
        };
        let mut seen = BTreeSet::new();
        let deployment = target.kind == kind::DEPLOYMENT;
        let by_nobody =
            |event: &Entity| deployment && event.kind == event::APPROVAL && actor(event).is_none();
        let mut counted = timed
            .iter()
            .filter(|(_, event)| step.event.0.contains(&event.kind))
            .filter(|(time, _)| floor.is_none_or(|floor| time.is_some_and(|time| time > floor)))
            // an event with no named actor cannot be shown to be someone else's.
            .filter(|(_, event)| {
                step.by.as_ref().is_none_or(|by| {
                    actor(event).map_or(by_nobody(event), |who| {
                        Some(&who) != author
                            && match by {
                                By::SomeoneElse => true,
                                By::AnotherPerson => self.is_a_person(who).unwrap_or(possible),
                                By::Accounts(accounts) => self.is_one_of(who, accounts),
                            }
                    }) || anyones(event)
                })
            })
            .filter(|(time, event)| anyones(event) || !taken_back(*time, event))
            .filter(|(_, event)| self.stood(step, events, event).unwrap_or(possible))
            // several events by one actor count once. a check has no actor,
            // and each one counts.
            .filter(|(_, event)| {
                by_name || anyones(event) || actor(event).is_none_or(|who| seen.insert(who))
            })
            .map(|(_, event)| *event)
            .collect::<Vec<_>>();
        if !possible {
            // somebody approved, and whoever made it can be only one of the named.
            let named = counted.iter().filter(|event| !by_nobody(event)).count();
            counted.truncate(match step.by {
                None => named.max(1),
                Some(_) => named.saturating_sub(usize::from(deployment && author.is_none())),
            });
        }
        Ok(counted)
    }

    /// whether an event still stood when a step looks at it, apart from what took
    /// it back at a known time. `None` when that is not known.
    fn stood(&self, step: &Step, events: &[&Entity], event: &Entity) -> Option<bool> {
        let revoking = event::revoked_by(&event.kind);
        let actor = |event: &Entity| self.actors.get(event.uid.as_str()).copied();
        let Some(who) = actor(event).filter(|_| !revoking.is_empty()) else {
            return Some(true);
        };
        if self.is_a_ghost(who) {
            return None;
        }
        // what has no time was taken back before the merge, or by now.
        let merge = events.iter().find(|event| event.kind == event::MERGE);
        let gone = merge.and_then(|merge| at(merge).ok()).unwrap_or(self.now);
        let withdrawn = events.iter().any(|other| {
            other.occurred_at.is_none()
                && revoking.contains(&other.kind.as_str())
                && actor(other) == Some(who)
        }) && !at(event).is_ok_and(|given| given >= gone);
        let deadline = time_given(step, events).ok().flatten();
        match step.before.as_deref() {
            _ if !withdrawn => Some(true),
            None if deadline.is_some_and(|(_, deadline)| deadline < gone) => None,
            None | Some(event::MERGE) => Some(false),
            Some(_) => None,
        }
    }

    /// whether an actor stands for every account its source has deleted.
    fn is_a_ghost(&self, actor: &str) -> bool {
        self.derived
            .entity(actor)
            .is_some_and(|actor| actor.native_kind == account::GHOST)
    }

    /// whether an actor's account is a person's and not a bot's. `None` when
    /// the record does not hold which.
    fn is_a_person(&self, actor: &str) -> Option<bool> {
        match self.derived.entity(actor)?.native_kind.as_str() {
            account::BOT => Some(false),
            account::USER if self.accounts_as_said => Some(true),
            _ => None,
        }
    }

    /// whether an actor is one of the accounts a step names. the record names
    /// an actor as `<source>:<account>`.
    fn is_one_of(&self, actor: &str, accounts: &[String]) -> bool {
        let name = self.derived.name(actor);
        let account = name.split_once(':').map_or(name, |(_, account)| account);
        accounts
            .iter()
            .any(|wanted| wanted.eq_ignore_ascii_case(account))
    }

    /// what one policy of the branch a change goes into asked for: the entries
    /// of its list, and what the reading leaves open. an outcome when the
    /// record has not read the branch or the policy.
    ///
    /// a merged change is held to the policy at its merge. a ruleset whose
    /// history was read counts as it was then, and everything else as in the
    /// reading closest after the merge.
    fn of_branch(
        &self,
        target: &Entity,
        aspect: &str,
    ) -> std::result::Result<(Vec<Value>, Option<String>), Outcome> {
        let list = if aspect == aspect::REVIEW_POLICY {
            "requirements"
        } else {
            "checks"
        };
        let unread = |what: &str| {
            Outcome::CannotTell(format!(
                "{what} of the branch {} goes into was not read",
                target.name
            ))
        };
        let branch = self
            .into
            .get(target.uid.as_str())
            .ok_or_else(|| unread("the policy"))?;
        let merged = self
            .events
            .get(target.uid.as_str())
            .into_iter()
            .flatten()
            .find(|event| event.kind == event::MERGE)
            .and_then(|merge| at(merge).ok());
        let position = merged.map_or(self.samples.len().saturating_sub(1), |merged| {
            self.samples
                .partition_point(|(read_at, _)| *read_at < merged)
                .min(self.samples.len().saturating_sub(1))
        });
        let read = |position: usize| {
            let (read_at, derived) = self.samples.get(position)?;
            Some((*read_at, derived.statement(branch, aspect)?))
        };
        let (read_at, statement) =
            read(position).ok_or_else(|| unread(&format!("the {aspect}")))?;
        if let Some(reason) = statement.reading.gap_reason() {
            return Err(Outcome::CannotTell(format!(
                "the {aspect} of the branch {} goes into could not be read ({reason})",
                target.name
            )));
        }
        let then = merged.map_or_else(
            || Ok(BTreeMap::new()),
            |merged| self.rulesets_at(target, branch, aspect, merged),
        )?;
        // the policy without the rulesets that are known by their history.
        let sampled = |statement: &Statement| {
            let mut value = statement.reading.value()?.clone();
            if let Some(entries) = value[list].as_array_mut() {
                entries.retain(|entry| {
                    entry["source"]
                        .as_str()
                        .is_none_or(|source| !then.contains_key(source))
                });
            }
            Some(value)
        };
        let value = sampled(statement);
        // the reading before the merge shows whether the policy changed around it.
        if let Some((earlier, before)) = position.checked_sub(1).and_then(read) {
            if sampled(before) != value {
                let time = |time| format_time(time).unwrap_or_default();
                return Err(Outcome::CannotTell(format!(
                    "the {aspect} changed between {} and {}, and {} was merged in between",
                    time(earlier),
                    time(read_at),
                    target.name
                )));
            }
        }
        let mut entries = value
            .as_ref()
            .and_then(|value| value[list].as_array())
            .cloned()
            .unwrap_or_default();
        for version in then.values().flatten() {
            if aspect == aspect::REVIEW_POLICY {
                entries.push(json!({ "required_approvals": version["required_approvals"] }));
            } else {
                let checks = version["required_checks"].as_array().into_iter().flatten();
                entries.extend(checks.map(|check| json!({ "context": check })));
            }
        }
        Ok((entries, statement.note.clone()))
    }

    /// the rulesets of a branch whose history covers a merge, by what the
    /// policies call them, each with the version that governed the branch then
    /// or `None` when it did not, or asked for nothing of this aspect. an
    /// outcome when a ruleset is known to have changed since, and not what it was.
    fn rulesets_at(
        &self,
        target: &Entity,
        branch: &str,
        aspect: &str,
        merged: OffsetDateTime,
    ) -> std::result::Result<BTreeMap<&'a str, Option<&'a Value>>, Outcome> {
        let mut found = BTreeMap::new();
        let rulesets = self
            .derived
            .statement(branch, aspect::RULES_HISTORY)
            .and_then(|statement| statement.reading.value())
            .and_then(|value| value["rulesets"].as_array());
        let time = |value: &Value| value.as_str().and_then(|time| parse_time(time).ok());
        let asks = |version: &Value| {
            if aspect == aspect::REVIEW_POLICY {
                version["required_approvals"].as_u64() > Some(0)
            } else {
                version["required_checks"] != json!([])
            }
        };
        for ruleset in rulesets.into_iter().flatten() {
            let history = &ruleset["history"];
            let (Some(source), Some(from), Some(until)) = (
                ruleset["source"].as_str(),
                time(&history["from"]),
                time(&history["until"]),
            ) else {
                continue;
            };
            if merged < from || merged > until {
                continue;
            }
            let version = history["changes"]
                .as_array()
                .into_iter()
                .flatten()
                .rev()
                .find(|version| time(&version["updated_at"]).is_some_and(|made| made <= merged))
                .or_else(|| Some(&history["before"]).filter(|before| before.is_object()));
            let governed = match version {
                None if time(&history["created_at"]).is_some_and(|created| created > merged) => {
                    None
                }
                Some(version) if version["governs"].as_bool() == Some(false) || !asks(version) => {
                    None
                }
                Some(version) if version["governs"].as_bool() == Some(true) => Some(version),
                _ => {
                    return Err(Outcome::CannotTell(format!(
                    "{source} changed after {} was merged, and what it asked for then is not known",
                    target.name
                )))
                }
            };
            found.insert(source, governed);
        }
        Ok(found)
    }

    /// how many approvals the branch a change goes into requires, and what
    /// the reading leaves open.
    fn required_approvals(
        &self,
        target: &Entity,
    ) -> std::result::Result<(usize, Option<String>), Outcome> {
        let (requirements, note) = self.of_branch(target, aspect::REVIEW_POLICY)?;
        let required = requirements
            .iter()
            .filter_map(|requirement| requirement["required_approvals"].as_u64())
            .max()
            .unwrap_or(0);
        Ok((usize::try_from(required).unwrap_or(usize::MAX), note))
    }

    /// whether each check the branch requires has an event of the step's
    /// kinds that carries its name.
    fn each_required_check(&self, step: &Step, target: &Entity, matching: &[&Entity]) -> Outcome {
        let (checks, note) = match self.of_branch(target, aspect::REQUIRED_CHECKS) {
            Ok(policy) => policy,
            Err(outcome) => return outcome,
        };
        let required = checks
            .iter()
            .filter_map(|check| check["context"].as_str())
            .collect::<BTreeSet<_>>();
        let missing = required
            .iter()
            .filter(|name| !matching.iter().any(|event| event.name == **name))
            .copied()
            .collect::<Vec<_>>();
        let when = step
            .before
            .as_ref()
            .map_or_else(String::new, |before| format!(" before the {before}"));
        match (missing.is_empty(), &note) {
            (false, _) => Outcome::Broken(format!(
                "no {} for {}{when}",
                step.event.words(),
                missing.join(", ")
            )),
            (true, Some(note)) => Outcome::CannotTell(note.clone()),
            (true, None) if required.is_empty() => {
                Outcome::NotApplicable("the branch requires no checks".into())
            }
            (true, None) => Outcome::Kept,
        }
    }
}

/// some kinds of event can be unread while the rest was read. a step that
/// asks about one of them cannot be answered.
fn unread(step: &Step, read: &Statement, target: &Entity) -> Option<Outcome> {
    let mut asked = step.event.0.iter().chain(&step.before).chain(&step.after);
    let unread = read.reading.value().map(|value| &value["unread"]);
    let (kind, reason) = asked.find_map(|kind| Some((kind, unread?[kind.as_str()].as_str()?)))?;
    Some(Outcome::CannotTell(format!(
        "whether {} had a {kind} could not be read ({reason})",
        target.name
    )))
}

/// `cannot tell` when a step puts in time an event the source keeps no time
/// for, such as the approval of a deployment.
fn untimed(step: &Step, target: &Entity, events: &[&Entity]) -> Option<Outcome> {
    if step.within.is_none() && step.before.is_none() && step.after.is_none() {
        return None;
    }
    let mut asked = step.event.0.iter().chain(&step.before).chain(&step.after);
    let kind = asked.find(|kind| {
        events
            .iter()
            .any(|event| &event.kind == *kind && event.occurred_at.is_none())
    })?;
    Some(Outcome::CannotTell(format!(
        "the source does not say when each {kind} of {} was given",
        target.name
    )))
}

/// whether each name a step lists has an event of the step's kinds that
/// carries it.
fn each_named(
    names: &Patterns,
    step: &Step,
    matching: &[&Entity],
    wanted: &str,
    closed: Option<&str>,
) -> Outcome {
    let missing = names
        .0
        .iter()
        .filter(|name| {
            !matching
                .iter()
                .any(|event| super::matches(name, &event.name, None))
        })
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if missing.is_empty() {
        Outcome::Kept
    } else if let Some(before) = &step.before {
        Outcome::Broken(format!(
            "{before} without {wanted} named {missing} before it"
        ))
    } else if let Some(closed) = closed {
        Outcome::Broken(format!("{closed} without {wanted} named {missing}"))
    } else {
        Outcome::Pending(format!("no {wanted} named {missing} yet"))
    }
}

/// a run as a reason names it.
fn run_name(run: &Value) -> String {
    let repository = run["repository"].as_str().unwrap_or_default();
    match run["attempt"].as_u64() {
        Some(attempt) => format!("run {} attempt {attempt} of {repository}", run["id"]),
        None => format!("run {} of {repository}", run["id"]),
    }
}

/// the source an entity belongs to, as its id names it.
fn host(entity: &Entity) -> &str {
    entity.uid.split('/').next().unwrap_or_default()
}

fn at(event: &Entity) -> Result<OffsetDateTime> {
    parse_time(event.occurred_at.as_deref().unwrap_or_default())
}

/// when an item was opened, and when the time a step gives with `within` is over.
/// `None` when the step gives none or the record does not say when it was opened.
fn time_given(step: &Step, events: &[&Entity]) -> Result<Option<(OffsetDateTime, OffsetDateTime)>> {
    let opened = events.iter().find(|event| event.kind == event::OPENED);
    let (Some(within), Some(opened)) = (&step.within, opened) else {
        return Ok(None);
    };
    let opened = at(opened)?;
    Ok(Some((opened, opened + duration(within)?)))
}

/// an outcome, or why it cannot be told.
type Told = std::result::Result<Outcome, Outcome>;

/// on gitlab, whether the protected branch rules that match a branch block
/// force pushes. gitlab allows them when any one of those rules does.
fn force_pushes_blocked_on_gitlab(protection: &Value) -> Told {
    let allowed = protection["rules"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|rule| rule["allow_force_push"].as_bool())
        .collect::<Vec<_>>();
    if allowed.is_empty() {
        return Ok(Outcome::Broken("the branch is not protected".into()));
    }
    if allowed.contains(&Some(true)) {
        return Ok(Outcome::Broken(
            "a protected branch rule allows force pushes".into(),
        ));
    }
    if allowed.contains(&None) {
        return Err(Outcome::CannotTell(
            "a protected branch rule did not say whether force pushes are allowed".into(),
        ));
    }
    Ok(Outcome::Kept)
}

/// whether a review policy has stale approvals dismissed: on gitlab by a
/// project setting when a review is required, elsewhere by any requirement,
/// since dismissing an approval takes it away from every requirement.
fn stale_dismissed(review: &Value, note: Option<&String>) -> Outcome {
    let requirements = review["requirements"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let found = match review.get("settings") {
        // a project setting means nothing on a branch that requires no review.
        Some(_) if requirements.is_empty() => Vec::new(),
        Some(settings) => vec![settings["reset_approvals_on_push"].as_bool()],
        None => requirements
            .iter()
            .map(|requirement| {
                requirement
                    .get("dismiss_stale_reviews")
                    .or_else(|| requirement.get("reset_approvals_on_push"))
                    .and_then(Value::as_bool)
            })
            .collect(),
    };
    if found.contains(&Some(true)) {
        return Outcome::Kept;
    }
    if found.contains(&None) {
        return Outcome::CannotTell(
            "the review policy did not say whether stale approvals are dismissed".into(),
        );
    }
    // nothing found where more may be required is not a finding of nothing.
    if let Some(note) = note {
        return Outcome::CannotTell(note.clone());
    }
    Outcome::Broken(if found.is_empty() {
        "no review is required".into()
    } else {
        "approvals stay after a push".into()
    })
}

fn at_least(required: u64, needed: u64, what: &str) -> Outcome {
    if required >= needed {
        Outcome::Kept
    } else if required == 0 {
        Outcome::Broken(format!("no {what} is required"))
    } else {
        Outcome::Broken(format!("{required} {what}s required, not {needed}"))
    }
}

fn elapsed(duration: Duration) -> String {
    if duration.whole_days() >= 1 {
        format!("{} days", duration.whole_days())
    } else {
        format!("{} hours", duration.whole_hours())
    }
}
