//! a checked process, in words.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{Collected, Measured, Report, Row, Strength, When};
use crate::terminal::line;

const LABELS: [&str; 5] = ["kept", "broken", "pending", "cannot tell", "n/a"];

/// render a report: the items against the steps and the branches against the
/// rules, a count per column, and the reason for everything that is not kept.
#[must_use]
pub fn render(report: &Report) -> String {
    let mut out = format!(
        "{} · {} · as of {}\n",
        report.process, report.scope, report.as_of
    );
    if !report.steps.is_empty() || !report.measures.is_empty() || !report.overall.is_empty() {
        match &report.selected {
            Err(reason) => {
                let _ = writeln!(out, "cannot tell: {reason}");
            }
            Ok(selected) => {
                let when = match selected.when {
                    When::Opened if selected.kind == "release" => "published",
                    When::Opened if selected.kind == "deployment" => "created",
                    When::Opened => "opened",
                    When::Merged => "merged",
                    When::Open => "open at some time from",
                    When::Dismissed => "dismissed",
                };
                let period = selected
                    .interval
                    .as_ref()
                    .map_or_else(String::new, |interval| {
                        format!(" {when} {} to {}", interval.from, interval.until)
                    });
                // what is left was counted after all filters, so the number is
                // given once for all of them.
                let mut filters = Vec::new();
                if let Some(label) = &selected.label {
                    let label = label
                        .iter()
                        .map(|label| format!("{label:?}"))
                        .collect::<Vec<_>>()
                        .join(" or ");
                    filters.push(format!("labelled {label}"));
                }
                if let Some(into) = &selected.into {
                    filters.push(format!("into {into}"));
                }
                if let Some(paths) = &selected.paths {
                    filters.push(format!("touching {}", paths.join(" or ")));
                }
                let chosen = if filters.is_empty() {
                    String::new()
                } else {
                    format!(", {} {}", report.rows.len(), filters.join(" and "))
                };
                let _ = writeln!(
                    out,
                    "{}s{period}: {} read{chosen}",
                    selected.kind, selected.read
                );
                for note in &selected.notes {
                    let _ = writeln!(out, "  note: {}", line(note));
                }
                if !report.steps.is_empty() {
                    table(&mut out, "item", &report.steps, &report.rows);
                }
            }
        }
    }
    if !report.rules.is_empty() {
        table(&mut out, "branch", &report.rules, &report.branches);
    }
    together(&mut out, report);
    let reasons = reasons(report);
    if !reasons.is_empty() {
        let _ = write!(out, "\nnot kept\n{reasons}");
    }
    if !report.references.is_empty() {
        out.push_str("\nreferences\n");
        let width = report.references.keys().map(String::len).max().unwrap_or(0);
        for (name, reference) in &report.references {
            let _ = writeln!(out, "  {name:<width$}  {reference}");
        }
    }
    if !report.packs.is_empty() {
        let _ = writeln!(out, "\npacks: {}", report.packs.join(", "));
    }
    out
}

/// why each outcome that is not kept is what it is, one to a line.
fn reasons(report: &Report) -> String {
    let mut reasons = String::new();
    for (columns, rows) in [
        (&report.steps, &report.rows),
        (&report.rules, &report.branches),
    ] {
        for row in rows {
            for (column, outcome) in columns.iter().zip(&row.outcomes) {
                if let Some(detail) = outcome.detail() {
                    let _ = writeln!(
                        reasons,
                        "  {} · {column}: {}, {}",
                        line(&row.item),
                        outcome.label(),
                        line(detail)
                    );
                }
            }
        }
    }
    for found in &report.overall {
        if let Some(detail) = found.outcome.detail() {
            let _ = writeln!(
                reasons,
                "  {}: {}, {}",
                found.name,
                found.outcome.label(),
                line(detail)
            );
        }
    }
    reasons
}

/// what the selected items show together: outcomes, then numbers.
fn together(out: &mut String, report: &Report) {
    if !report.overall.is_empty() {
        out.push('\n');
        let width = report
            .overall
            .iter()
            .map(|found| found.name.len())
            .max()
            .unwrap_or(0);
        for found in &report.overall {
            let _ = writeln!(out, "{:<width$}  {}", found.name, found.outcome.label());
        }
    }
    if !report.measures.is_empty() {
        out.push('\n');
        let width = report
            .measures
            .iter()
            .map(|measure| measure.name.len())
            .max()
            .unwrap_or(0);
        for measure in &report.measures {
            let _ = writeln!(out, "{:<width$}  {}", measure.name, measured(measure));
        }
    }
}

/// a number in words: `75% (30 of 40 kept; ...)`, `2.5 days (...)`.
fn measured(measure: &Measured) -> String {
    let value = match (measure.value, measure.unit.as_str()) {
        (None, _) => "nothing to count".to_owned(),
        (Some(value), "percent") => format!("{value:.0}%"),
        (Some(value), _) if value >= 48.0 => format!("{:.1} days", value / 24.0),
        (Some(value), _) => format!("{value:.1} hours"),
    };
    format!("{value} ({})", measure.basis)
}

/// one table: a row per item or branch, a column per step or rule, and a
/// count per column.
fn table(out: &mut String, what: &str, columns: &[String], rows: &[Row]) {
    out.push('\n');
    if rows.is_empty() {
        let _ = writeln!(out, "no {what} to check");
        return;
    }
    let first = rows
        .iter()
        .map(|row| line(&row.item).len())
        .max()
        .unwrap_or(0)
        .max(what.len());
    let widths = columns
        .iter()
        .map(|column| column.len().max("cannot tell".len()))
        .collect::<Vec<_>>();
    let _ = write!(out, "{what:<first$}");
    for (column, width) in columns.iter().zip(&widths) {
        let _ = write!(out, "  {column:<width$}");
    }
    out.push('\n');
    for row in rows {
        let _ = write!(out, "{:<first$}", line(&row.item));
        for (outcome, width) in row.outcomes.iter().zip(&widths) {
            let _ = write!(out, "  {:<width$}", outcome.label());
        }
        out.push('\n');
    }
    out.push('\n');
    let width = columns.iter().map(String::len).max().unwrap_or(0);
    for (position, column) in columns.iter().enumerate() {
        let _ = writeln!(out, "{column:<width$}  {}", counted(rows, position));
    }
}

/// how often each outcome occurs in one column: `5 kept, 1 broken`.
fn counted(rows: &[Row], position: usize) -> String {
    let mut counts = BTreeMap::<&str, usize>::new();
    for row in rows {
        *counts.entry(row.outcomes[position].label()).or_default() += 1;
    }
    let counted = LABELS
        .iter()
        .filter_map(|label| Some(format!("{} {label}", counts.get(label)?)))
        .collect::<Vec<_>>();
    if counted.is_empty() {
        "nothing to check".into()
    } else {
        counted.join(", ")
    }
}

/// render several reports of one process as one table: a row per collection,
/// a column per step and rule, each cell the counts of its outcomes. the
/// reports may be of one scope over time, or of several scopes.
#[must_use]
pub fn summary(reports: &[Report]) -> String {
    let Some(first) = reports.first() else {
        return "no collection to check\n".into();
    };
    let names = first
        .measures
        .iter()
        .map(|measure| &measure.name)
        .collect::<Vec<_>>();
    let overall = first
        .overall
        .iter()
        .map(|found| &found.name)
        .collect::<Vec<_>>();
    let columns = first
        .steps
        .iter()
        .chain(&first.rules)
        .chain(overall)
        .chain(names)
        .collect::<Vec<_>>();
    let cells = reports
        .iter()
        .map(|report| {
            let mut cells = Vec::new();
            for position in 0..report.steps.len() {
                cells.push(match &report.selected {
                    Err(reason) => format!("cannot tell: {reason}"),
                    Ok(_) => counted(&report.rows, position),
                });
            }
            for position in 0..report.rules.len() {
                cells.push(counted(&report.branches, position));
            }
            cells.extend(
                report
                    .overall
                    .iter()
                    .map(|found| found.outcome.label().to_owned()),
            );
            cells.extend(report.measures.iter().map(measured));
            cells
        })
        .collect::<Vec<_>>();
    let mut out = format!("{}\n", first.process);
    for (report, cells) in reports.iter().zip(&cells) {
        let _ = writeln!(out, "\n{} · as of {}", report.scope, report.as_of);
        let width = columns.iter().map(|column| column.len()).max().unwrap_or(0);
        for (column, cell) in columns.iter().zip(cells) {
            let _ = writeln!(out, "  {column:<width$}  {cell}");
        }
    }
    if !first.packs.is_empty() {
        let _ = writeln!(out, "\npacks: {}", first.packs.join(", "));
    }
    out
}

/// render, for each organisation among the reports, which of the repositories
/// it lists were collected, with a line for each of the others.
///
/// the reports are of one process. nothing is rendered without an organisation.
#[must_use]
pub fn population(reports: &[Report]) -> String {
    let mut out = String::new();
    for report in reports {
        let Some(found) = &report.repositories else {
            continue;
        };
        let _ = writeln!(
            out,
            "\nrepositories of {} · as of {}",
            line(&report.scope),
            report.as_of
        );
        let mut rows = Vec::new();
        if let Some(listed) = &found.listed {
            let mut unread = 0;
            for listed in listed {
                match &listed.collection {
                    Collected::Read => {}
                    Collected::Unread(reason) => {
                        unread += 1;
                        rows.push((listed, "could not be read", Some(reason)));
                    }
                    Collected::Missing => rows.push((listed, "no collection", None)),
                }
            }
            let _ = write!(
                out,
                "  {} listed: {} collected",
                listed.len(),
                listed.len() - rows.len()
            );
            for (count, what) in [
                (rows.len() - unread, "with no collection"),
                (unread, "that could not be read"),
            ] {
                if count > 0 {
                    let _ = write!(out, ", {count} {what}");
                }
            }
            out.push('\n');
        }
        for gap in &found.gaps {
            let _ = writeln!(out, "  cannot tell: {}", line(gap));
        }
        for note in &found.notes {
            let _ = writeln!(out, "  note: {}", line(note));
        }
        // the ones that are neither archived nor a fork need attention first.
        rows.sort_by_key(|(repository, ..)| {
            (
                repository.archived == Some(true),
                repository.fork == Some(true),
            )
        });
        for unlisted in &found.unlisted {
            let (what, reason) = match &unlisted.collection {
                Collected::Read => ("collected, not on the list", None),
                Collected::Unread(reason) => ("could not be read, not on the list", Some(reason)),
                Collected::Missing => ("no collection, not on the list", None),
            };
            rows.push((unlisted, what, reason));
        }
        let width = rows
            .iter()
            .map(|(repository, ..)| line(&repository.name).chars().count())
            .max()
            .unwrap_or(0);
        for (repository, what, reason) in rows {
            let _ = write!(out, "  {:<width$}  {what}", line(&repository.name));
            for (flag, set) in [("archived", repository.archived), ("fork", repository.fork)] {
                if set == Some(true) {
                    let _ = write!(out, ", {flag}");
                }
            }
            if let Some(reason) = reason {
                let _ = write!(out, " ({})", line(reason));
            }
            out.push('\n');
        }
    }
    out
}

/// render what several checked processes contribute to the frameworks they
/// map to: for every requirement the rules that speak to it, with what the
/// check found for each, and the requirements no rule speaks to.
///
/// the reports are of one collection each. a framework that several of them
/// name is shown once, with the contributions of all of them.
#[must_use]
pub fn coverage(reports: &[Report]) -> String {
    let mut frameworks =
        BTreeMap::<&str, (Option<&str>, BTreeMap<&str, (&str, Vec<String>)>)>::new();
    for report in reports {
        for covered in &report.frameworks {
            let (title, targets) = frameworks.entry(&covered.framework).or_default();
            *title = title.or(covered.title.as_deref());
            for target in &covered.targets {
                let (_, lines) = targets
                    .entry(&target.id)
                    .or_insert((&target.title, Vec::new()));
                for contribution in &target.contributions {
                    let strength = match contribution.strength {
                        Strength::Full => "full",
                        Strength::Partial => "partial",
                    };
                    lines.push(format!(
                        "    {} ({strength}): {}",
                        contribution.rule,
                        found(report, &contribution.rule)
                    ));
                    if let Some(limitation) = &contribution.limitation {
                        lines.push(format!("      does not establish: {limitation}"));
                    }
                }
            }
        }
    }
    let mut out = String::new();
    for (name, (title, targets)) in frameworks {
        let _ = writeln!(out, "\n{}", title.unwrap_or(name));
        let mut targets = targets.into_iter().collect::<Vec<_>>();
        targets.sort_by_key(|(id, _)| natural(id));
        for (id, (title, lines)) in targets {
            if lines.is_empty() {
                let _ = writeln!(out, "  {id} {title}: no rule");
            } else {
                let _ = writeln!(out, "  {id} {title}\n{}", lines.join("\n"));
            }
        }
    }
    out
}

/// a key that sorts ids the way people number them: `a.8.4` before `a.8.32`.
fn natural(id: &str) -> Vec<(u64, String)> {
    let mut parts = Vec::new();
    let mut rest = id;
    while !rest.is_empty() {
        let digits = rest.len() - rest.trim_start_matches(|c: char| c.is_ascii_digit()).len();
        if digits > 0 {
            parts.push((rest[..digits].parse().unwrap_or(u64::MAX), String::new()));
            rest = &rest[digits..];
        } else {
            let text = rest.len() - rest.trim_start_matches(|c: char| !c.is_ascii_digit()).len();
            parts.push((0, rest[..text].to_owned()));
            rest = &rest[text..];
        }
    }
    parts
}

/// what a check found for one step, rule, or measure, by its name.
fn found(report: &Report, name: &str) -> String {
    if let Some(position) = report.steps.iter().position(|step| step == name) {
        return match &report.selected {
            Err(reason) => format!("cannot tell: {reason}"),
            Ok(_) => counted(&report.rows, position),
        };
    }
    if let Some(position) = report.rules.iter().position(|rule| rule == name) {
        return counted(&report.branches, position);
    }
    if let Some(found) = report.overall.iter().find(|found| found.name == name) {
        return found.outcome.label().to_owned();
    }
    report
        .measures
        .iter()
        .find(|measure| measure.name == name)
        .map_or_else(|| "not checked".to_owned(), measured)
}
