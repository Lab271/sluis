//! A project's dependency graph from its lockfiles (ADR-0009): each locked
//! component with the components it pulls in. Cargo.lock and
//! package-lock.json carry the edges; the other lockfiles give a flat list
//! (no edges, so no transitive weight).

use crate::audit::lockfiles::Found;
use crate::json::{self, Value};
use crate::model::{LockSource, LockfileEntry};
use crate::registry::Registry;
use std::collections::{HashMap, HashSet};
use std::fs;

/// One locked component.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Component {
    pub registry: Registry,
    pub name: String,
    pub version: String,
    /// Comes from outside the registry (git, path): not a public package.
    pub non_registry: bool,
    /// Declared by the project itself.
    pub direct: bool,
    /// Indexes of the components it depends on.
    pub deps: Vec<usize>,
}

/// The components of a project and whether their edges are known.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Graph {
    pub components: Vec<Component>,
    /// False when some lockfile gave a flat list only.
    pub complete: bool,
}

impl Graph {
    /// How many other components `index` pulls in, directly or not.
    #[mvl::partial]
    pub fn transitive(&self, index: usize) -> usize {
        let mut seen: HashSet<usize> = HashSet::new();
        let mut todo = vec![index];
        while let Some(next) = todo.pop() {
            let Some(component) = self.components.get(next) else {
                continue;
            };
            for dep in &component.deps {
                if *dep != index && seen.insert(*dep) {
                    todo.push(*dep);
                }
            }
        }
        seen.len()
    }

    /// How many components depend on `index` directly.
    #[mvl::total]
    pub fn dependents(&self, index: usize) -> usize {
        self.components
            .iter()
            .filter(|c| c.deps.contains(&index))
            .count()
    }
}

/// The graph of the lockfiles in `found`.
#[mvl::partial]
pub fn build(found: &[Found], flat: &[(Registry, LockfileEntry)]) -> Result<Graph, String> {
    let mut graph = Graph {
        components: Vec::new(),
        complete: true,
    };
    let mut with_edges: HashSet<Registry> = HashSet::new();
    for file in found {
        let name = file.path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let parsed = match name {
            "Cargo.lock" => Some(cargo(&read(&file.path)?)),
            "package-lock.json" => Some(npm(&read(&file.path)?)?),
            _ => None,
        };
        if let Some(components) = parsed {
            with_edges.insert(file.registry);
            append(&mut graph, components);
        }
    }
    for (registry, entry) in flat {
        if with_edges.contains(registry) {
            continue;
        }
        graph.complete = false;
        let component = Component {
            registry: *registry,
            name: entry.name.clone(),
            version: entry.version.clone(),
            non_registry: matches!(entry.source, LockSource::NonRegistry { .. }),
            direct: false,
            deps: Vec::new(),
        };
        append(&mut graph, vec![component]);
    }
    Ok(graph)
}

/// Add `components`, their edges shifted past what is already there.
#[mvl::total]
fn append(graph: &mut Graph, components: Vec<Component>) {
    let base = graph.components.len();
    for mut component in components {
        component.deps = component
            .deps
            .iter()
            .map(|d| d.saturating_add(base))
            .collect();
        graph.components.push(component);
    }
}

#[mvl::partial]
fn read(path: &std::path::Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// One `[[package]]` of a Cargo.lock.
#[derive(Default)]
struct CargoPackage {
    name: String,
    version: String,
    source: bool,
    deps: Vec<String>,
}

/// Cargo.lock: packages without a `source` are the workspace's own and are
/// the project, not components; what they depend on is direct.
#[mvl::partial]
fn cargo(text: &str) -> Vec<Component> {
    link(&cargo_packages(text))
}

/// The `[[package]]` tables of a Cargo.lock.
#[mvl::partial]
fn cargo_packages(text: &str) -> Vec<CargoPackage> {
    let mut packages: Vec<CargoPackage> = Vec::new();
    let mut in_deps = false;
    for raw in text.lines() {
        let line = raw.trim();
        if line == "[[package]]" {
            packages.push(CargoPackage::default());
            in_deps = false;
            continue;
        }
        let Some(package) = packages.last_mut() else {
            continue;
        };
        in_deps = if in_deps {
            dependency_line(package, line)
        } else {
            package_field(package, line)
        };
    }
    packages
}

/// One line inside `dependencies = [`: whether the list goes on.
#[mvl::partial]
fn dependency_line(package: &mut CargoPackage, line: &str) -> bool {
    if line.starts_with(']') {
        return false;
    }
    if let Some(dep) = quoted(line.trim_end_matches(',')) {
        package.deps.push(dep);
    }
    true
}

/// One `key = value` line of a package: whether a `dependencies` list opens.
#[mvl::partial]
fn package_field(package: &mut CargoPackage, line: &str) -> bool {
    let Some((key, value)) = line.split_once('=') else {
        return false;
    };
    let value = value.trim();
    match key.trim() {
        "name" => package.name = quoted(value).unwrap_or_default(),
        "version" => package.version = quoted(value).unwrap_or_default(),
        "source" => package.source = true,
        "dependencies" if value.starts_with('[') => {
            if let Some(inline) = value.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
                package
                    .deps
                    .extend(inline.split(',').filter_map(|d| quoted(d.trim())));
                return false;
            }
            return true;
        }
        _ => {}
    }
    false
}

/// The components among `packages`, with their edges; what the workspace's
/// own packages depend on is marked direct.
#[mvl::partial]
fn link(packages: &[CargoPackage]) -> Vec<Component> {
    let mut index: HashMap<(String, String), usize> = HashMap::new();
    let mut by_name: HashMap<String, Vec<usize>> = HashMap::new();
    let mut components: Vec<Component> = Vec::new();
    let mut slot: Vec<Option<usize>> = Vec::new();
    for package in packages.iter() {
        if !package.source {
            slot.push(None);
            continue;
        }
        let at = components.len();
        index.insert((package.name.clone(), package.version.clone()), at);
        by_name.entry(package.name.clone()).or_default().push(at);
        components.push(Component {
            registry: Registry::Cargo,
            name: package.name.clone(),
            version: package.version.clone(),
            non_registry: false,
            direct: false,
            deps: Vec::new(),
        });
        slot.push(Some(at));
    }
    let resolve = |dep: &str| -> Option<usize> {
        let mut parts = dep.split(' ');
        let name = parts.next()?;
        match parts.next() {
            Some(version) => index.get(&(name.to_string(), version.to_string())).copied(),
            None => by_name.get(name).and_then(|v| v.first()).copied(),
        }
    };
    for (package, at) in packages.iter().zip(&slot) {
        let targets: Vec<usize> = package.deps.iter().filter_map(|d| resolve(d)).collect();
        match at {
            Some(at) => {
                if let Some(component) = components.get_mut(*at) {
                    component.deps = targets;
                }
            }
            None => {
                for target in targets {
                    if let Some(component) = components.get_mut(target) {
                        component.direct = true;
                    }
                }
            }
        }
    }
    components
}

/// `"text"` as `text`.
#[mvl::total]
fn quoted(value: &str) -> Option<String> {
    value
        .trim()
        .strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .map(str::to_string)
}

/// package-lock.json (v2 and v3): `packages` is keyed by install path, and a
/// dependency resolves to the nearest `node_modules/NAME` going up.
#[mvl::partial]
fn npm(text: &str) -> Result<Vec<Component>, String> {
    let doc = json::parse(text.as_bytes()).map_err(|e| format!("package-lock.json: {e:?}"))?;
    let Some(Value::Object(packages)) = doc.get("packages") else {
        return Ok(Vec::new());
    };
    let paths: Vec<&str> = packages
        .iter()
        .map(|(p, _)| p.as_str())
        .filter(|p| !p.is_empty())
        .collect();
    let at: HashMap<&str, usize> = paths.iter().enumerate().map(|(i, p)| (*p, i)).collect();
    let mut components = Vec::new();
    for path in &paths {
        let entry = packages.iter().find(|(p, _)| p == path).map(|(_, v)| v);
        let Some(entry) = entry else { continue };
        let mut component = npm_component(path, entry);
        component.deps = npm_deps(entry)
            .iter()
            .filter_map(|d| npm_resolve(&at, path, d))
            .collect();
        components.push(component);
    }
    if let Some((_, root)) = packages.iter().find(|(p, _)| p.is_empty()) {
        let mut names = npm_deps(root);
        if let Some(Value::Object(dev)) = root.get("devDependencies") {
            names.extend(dev.iter().map(|(n, _)| n.clone()));
        }
        for i in names.iter().filter_map(|n| npm_resolve(&at, "", n)) {
            if let Some(c) = components.get_mut(i) {
                c.direct = true;
            }
        }
    }
    Ok(components)
}

/// The component `entry` of `packages`, installed at `path`, without edges.
#[mvl::partial]
fn npm_component(path: &str, entry: &Value) -> Component {
    let name = entry
        .get("name")
        .and_then(Value::as_str)
        .map(str::to_string)
        .or_else(|| path.rsplit("node_modules/").next().map(str::to_string))
        .unwrap_or_default();
    Component {
        registry: Registry::Npm,
        name,
        version: entry
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        non_registry: entry.get("link").is_some() || entry.get("resolved").is_none(),
        direct: false,
        deps: Vec::new(),
    }
}

/// The names `entry` depends on at install time.
#[mvl::partial]
fn npm_deps(entry: &Value) -> Vec<String> {
    let mut names = Vec::new();
    for field in ["dependencies", "optionalDependencies"] {
        if let Some(Value::Object(map)) = entry.get(field) {
            names.extend(map.iter().map(|(n, _)| n.clone()));
        }
    }
    names
}

/// The package `name` as seen from install path `from`: the nearest
/// `node_modules/NAME` going up.
#[mvl::partial]
fn npm_resolve(at: &HashMap<&str, usize>, from: &str, name: &str) -> Option<usize> {
    let mut base = from.to_string();
    for _ in 0..64 {
        let candidate = if base.is_empty() {
            format!("node_modules/{name}")
        } else {
            format!("{base}/node_modules/{name}")
        };
        if let Some(i) = at.get(candidate.as_str()) {
            return Some(*i);
        }
        if base.is_empty() {
            return None;
        }
        base = match base.rfind("/node_modules/") {
            Some(cut) => base.get(..cut).unwrap_or("").to_string(),
            None => String::new(),
        };
    }
    None
}
