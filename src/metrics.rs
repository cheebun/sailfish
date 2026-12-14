//! Prometheus metrics, text exposition format 0.0.4 (SPEC O7, M1–M4).
//!
//! Labels stay low-cardinality on purpose: registry keys come from the
//! configuration, categories and outcomes are fixed sets, and repository names
//! never appear (M4).

use std::collections::BTreeMap;
use std::fmt::Write;
use std::sync::Mutex;

struct Family {
    help: &'static str,
    kind: &'static str,
    values: BTreeMap<String, f64>,
}

#[derive(Default)]
pub struct Metrics {
    families: Mutex<BTreeMap<&'static str, Family>>,
}

fn escape(v: &str) -> String {
    v.replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}

pub fn labels(pairs: &[(&str, &str)]) -> String {
    let mut sorted: Vec<_> = pairs.to_vec();
    sorted.sort();
    sorted
        .iter()
        .map(|(k, v)| format!("{k}=\"{}\"", escape(v)))
        .collect::<Vec<_>>()
        .join(",")
}

/// A gauge computed at scrape time: (name, help, [(labels, value)]).
pub type Gauge = (&'static str, &'static str, Vec<(String, f64)>);

impl Metrics {
    /// Add to a counter (names without the `sailfish_` prefix).
    pub fn inc(&self, name: &'static str, help: &'static str, pairs: &[(&str, &str)], by: f64) {
        let mut f = self.families.lock().unwrap();
        let fam = f.entry(name).or_insert_with(|| Family {
            help,
            kind: "counter",
            values: BTreeMap::new(),
        });
        *fam.values.entry(labels(pairs)).or_insert(0.0) += by;
    }

    /// Current value of a counter (tests).
    pub fn get(&self, name: &str, pairs: &[(&str, &str)]) -> f64 {
        let f = self.families.lock().unwrap();
        f.get(name)
            .and_then(|fam| fam.values.get(&labels(pairs)).copied())
            .unwrap_or(0.0)
    }

    pub fn render(&self, gauges: Vec<Gauge>) -> String {
        let mut out = String::new();
        let line = |out: &mut String, name: &str, ls: &str, v: f64| {
            let v = if v.is_finite() { v } else { 0.0 };
            if ls.is_empty() {
                let _ = writeln!(out, "sailfish_{name} {v}");
            } else {
                let _ = writeln!(out, "sailfish_{name}{{{ls}}} {v}");
            }
        };
        for (name, fam) in self.families.lock().unwrap().iter() {
            let _ = writeln!(
                out,
                "# HELP sailfish_{name} {}\n# TYPE sailfish_{name} {}",
                fam.help, fam.kind
            );
            for (ls, v) in &fam.values {
                line(&mut out, name, ls, *v);
            }
        }
        for (name, help, rows) in gauges {
            let _ = writeln!(
                out,
                "# HELP sailfish_{name} {help}\n# TYPE sailfish_{name} gauge"
            );
            for (ls, v) in rows {
                line(&mut out, name, &ls, v);
            }
        }
        out
    }
}
