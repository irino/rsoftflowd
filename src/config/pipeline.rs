// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The path from an Observation Point to an Exporting Process (RFC 6728 section 3).
//!
//! rsoftflowd has one input, one Selection Process and one flow cache, so it can follow one
//! path only up to the Cache, which can have several Exporting Processes.  A configuration that
//! asks for more is refused, and nothing is merged or chained to make it fit.

use super::generated::Ipfix;

/// The path that the references of a configuration make.
#[derive(Debug, PartialEq)]
pub struct Path {
    /// The name of the Selection Process that the Observation Point refers to.
    pub selection_process: String,
    /// The name of the Cache of the Selection Process.
    pub cache: String,
    /// The names of the Exporting Processes of the Cache, at least one.
    pub exporting_processes: Vec<String>,
    /// What is configured and is not on the path, for the warnings.
    pub unused: Vec<String>,
}

/// The one item of `items`, or an error that says how many there are.
fn only<'a, T>(items: &'a [T], what: &str, errors: &mut Vec<String>) -> Option<&'a T> {
    if items.len() != 1 {
        errors.push(format!(
            "{what}: {} given, exactly 1 is supported",
            items.len()
        ));
        return None;
    }
    items.first()
}

/// Follows the references of `config`, which `validate()` has checked.
pub fn resolve(config: &Ipfix) -> Result<Path, Vec<String>> {
    let mut errors = Vec::new();
    let path = follow(config, &mut errors);
    path.ok_or(errors)
}

fn follow(config: &Ipfix, errors: &mut Vec<String>) -> Option<Path> {
    let point = only(&config.observation_point, "observationPoint", errors)?;
    let name = only(
        &point.selection_process,
        "selectionProcess of the observationPoint",
        errors,
    )?;
    let process = config
        .selection_process
        .iter()
        .find(|p| p.name.as_ref() == Some(name))?;
    let Some(cache_name) = &process.cache else {
        errors.push(format!(
            "selectionProcess \"{name}\": a Selection Process without cache is not supported"
        ));
        return None;
    };
    let cache = config
        .cache
        .iter()
        .find(|c| c.name.as_ref() == Some(cache_name))?;
    let exporter_names = &cache.exporting_process;
    if exporter_names.is_empty() {
        errors.push(format!(
            "cache \"{cache_name}\": a Cache without exportingProcess is not supported"
        ));
        return None;
    }

    let mut unused = Vec::new();
    let mut note = |kind: &str, names: Vec<&Option<String>>, used: &[String]| {
        for other in names.into_iter().flatten().filter(|n| !used.contains(n)) {
            unused.push(format!("{kind} \"{other}\""));
        }
    };
    note(
        "selectionProcess",
        config.selection_process.iter().map(|p| &p.name).collect(),
        std::slice::from_ref(name),
    );
    note(
        "cache",
        config.cache.iter().map(|c| &c.name).collect(),
        std::slice::from_ref(cache_name),
    );
    note(
        "exportingProcess",
        config.exporting_process.iter().map(|e| &e.name).collect(),
        exporter_names,
    );
    Some(Path {
        selection_process: name.clone(),
        cache: cache_name.clone(),
        exporting_processes: exporter_names.clone(),
        unused,
    })
}
