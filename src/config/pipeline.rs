// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The paths from an Observation Point to the Exporting Processes (RFC 6728 section 3).
//!
//! rsoftflowd has one input.  Its Observation Point can refer to several Selection Processes,
//! each of which feeds at most one Cache; a Cache can be fed by several of them and can have
//! several Exporting Processes.  A Selection Process without cache and a Cache without
//! Exporting Process are allowed (RFC 6728 sections 3 and 4).  A second Observation Point is
//! refused.

use super::generated::Ipfix;

/// What the references of a configuration make.
#[derive(Debug, PartialEq)]
pub struct Path {
    /// The Caches that are fed, in the order in which the Observation Point reaches them; at
    /// least one.
    pub caches: Vec<CachePath>,
    /// What is configured and is not on a path, for the warnings.
    pub unused: Vec<String>,
}

/// One Cache with what feeds it and what it feeds.
#[derive(Debug, PartialEq)]
pub struct CachePath {
    pub name: String,
    /// The Selection Processes whose output enters the Cache, at least one.
    pub selection_processes: Vec<String>,
    /// The Exporting Processes of the Cache; none when what it measures is discarded.
    pub exporting_processes: Vec<String>,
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
    if point.selection_process.is_empty() {
        errors.push(
            "selectionProcess of the observationPoint: 0 given, at least 1 is needed".to_string(),
        );
        return None;
    }
    let mut caches: Vec<CachePath> = Vec::new();
    for name in &point.selection_process {
        let process = config
            .selection_process
            .iter()
            .find(|p| p.name.as_ref() == Some(name))?;
        let Some(cache_name) = &process.cache else {
            continue;
        };
        if let Some(path) = caches.iter_mut().find(|c| &c.name == cache_name) {
            path.selection_processes.push(name.clone());
            continue;
        }
        let cache = config
            .cache
            .iter()
            .find(|c| c.name.as_ref() == Some(cache_name))?;
        caches.push(CachePath {
            name: cache_name.clone(),
            selection_processes: vec![name.clone()],
            exporting_processes: cache.exporting_process.clone(),
        });
    }
    if caches.is_empty() {
        errors.push(
            "no selectionProcess of the observationPoint has a cache: nothing would be measured"
                .to_string(),
        );
        return None;
    }

    let used_processes: Vec<String> = caches
        .iter()
        .flat_map(|c| c.selection_processes.clone())
        .collect();
    let used_caches: Vec<String> = caches.iter().map(|c| c.name.clone()).collect();
    let used_exporters: Vec<String> = caches
        .iter()
        .flat_map(|c| c.exporting_processes.clone())
        .collect();
    let mut unused = Vec::new();
    let mut note = |kind: &str, names: Vec<&Option<String>>, used: &[String]| {
        for other in names.into_iter().flatten().filter(|n| !used.contains(n)) {
            unused.push(format!("{kind} \"{other}\""));
        }
    };
    note(
        "selectionProcess",
        config.selection_process.iter().map(|p| &p.name).collect(),
        &used_processes,
    );
    note(
        "cache",
        config.cache.iter().map(|c| &c.name).collect(),
        &used_caches,
    );
    note(
        "exportingProcess",
        config.exporting_process.iter().map(|e| &e.name).collect(),
        &used_exporters,
    );
    Some(Path { caches, unused })
}
