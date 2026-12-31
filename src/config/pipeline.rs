// SPDX-License-Identifier: BSD-2-Clause
// Copyright 2026 Hitoshi Irino <irino@sfc.wide.ad.jp>

//! The paths from the Observation Points to the Exporting Processes (RFC 6728 section 3).
//!
//! An Observation Point can refer to several Selection Processes, and a Selection Process can
//! be referred to by several Observation Points.  Each Selection Process feeds at most one
//! Cache; a Cache can be fed by several of them and can have several Exporting Processes.  A
//! Selection Process without cache and a Cache without Exporting Process are allowed
//! (RFC 6728 sections 3 and 4).

use super::generated::Ipfix;

/// What the references of a configuration make.
#[derive(Debug, PartialEq)]
pub struct Path {
    /// The Caches that are fed, in the order in which the Observation Point reaches them; at
    /// least one.
    pub caches: Vec<CachePath>,
    /// The Observation Points that feed a Cache, at least one.
    pub points: Vec<PointPath>,
    /// What is configured and is not on a path, for the warnings.
    pub unused: Vec<String>,
}

/// One Observation Point that feeds at least one Cache.
#[derive(Debug, PartialEq)]
pub struct PointPath {
    pub name: String,
    /// `observationDomainId`; 0 when it is not given.
    pub observation_domain_id: u32,
    /// Its Selection Processes that have a Cache.  Each of them is one Selection Sequence.
    pub selection_processes: Vec<String>,
}

impl Path {
    /// The pairs of a Cache (its index in `caches`) and an Observation Domain that feeds it.
    /// Each pair has its own flow table: packets of different Observation Domains are never
    /// in the same Flow (RFC 6728 section 3.1).
    pub fn units(&self) -> Vec<(usize, u32)> {
        let mut units: Vec<(usize, u32)> = Vec::new();
        for (index, cache) in self.caches.iter().enumerate() {
            for point in &self.points {
                let unit = (index, point.observation_domain_id);
                let feeds = point
                    .selection_processes
                    .iter()
                    .any(|name| cache.selection_processes.contains(name));
                if feeds && !units.contains(&unit) {
                    units.push(unit);
                }
            }
        }
        units
    }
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

/// Follows the references of `config`, which `validate()` has checked.
pub fn resolve(config: &Ipfix) -> Result<Path, Vec<String>> {
    let mut errors = Vec::new();
    let path = follow(config, &mut errors);
    path.ok_or(errors)
}

fn follow(config: &Ipfix, errors: &mut Vec<String>) -> Option<Path> {
    if config.observation_point.is_empty() {
        errors.push("observationPoint: 0 given, at least 1 is needed".to_string());
        return None;
    }
    if config
        .observation_point
        .iter()
        .all(|point| point.selection_process.is_empty())
    {
        errors.push(
            "selectionProcess of the observationPoint: 0 given, at least 1 is needed".to_string(),
        );
        return None;
    }
    let mut caches: Vec<CachePath> = Vec::new();
    let mut points: Vec<PointPath> = Vec::new();
    for point in &config.observation_point {
        let mut fed = Vec::new();
        for name in &point.selection_process {
            let process = config
                .selection_process
                .iter()
                .find(|p| p.name.as_ref() == Some(name))?;
            let Some(cache_name) = &process.cache else {
                continue;
            };
            fed.push(name.clone());
            if let Some(path) = caches.iter_mut().find(|c| &c.name == cache_name) {
                if !path.selection_processes.contains(name) {
                    path.selection_processes.push(name.clone());
                }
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
        if !fed.is_empty() {
            points.push(PointPath {
                name: point.name.clone().unwrap_or_default(),
                observation_domain_id: point.observation_domain_id.unwrap_or(0),
                selection_processes: fed,
            });
        }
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
    let used_points: Vec<String> = points.iter().map(|p| p.name.clone()).collect();
    note(
        "observationPoint",
        config.observation_point.iter().map(|p| &p.name).collect(),
        &used_points,
    );
    Some(Path {
        caches,
        points,
        unused,
    })
}
