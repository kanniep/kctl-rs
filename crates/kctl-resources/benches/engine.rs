//! Criterion microbenches: resource normalization + fleet planning + NAT math.
//! Run: cargo bench -p kctl-resources --bench engine

use std::collections::BTreeMap;

use criterion::{Criterion, criterion_group, criterion_main};
use kctl_core::scope::{ProjectNode, ScopeTree};
use kctl_resources::CaiAdapter;
use kctl_resources::cloudrun::{self, RunMutation};
use kctl_resources::maintenance::{self, MaMutation, ServiceKind};
use serde_json::{Value, json};

fn cai_asset(i: usize) -> Value {
    json!({"name": format!("//run.googleapis.com/projects/app-pro/locations/asia-southeast1/services/svc{i}"),
           "assetType": "run.googleapis.com/Service", "state": "ACTIVE",
           "displayName": format!("svc{i}"), "labels": {"env": "pro", "team": "platform"}})
}
fn sql_raw(i: usize) -> Value {
    json!({"name": format!("db{i}"), "region": "asia-southeast1", "state": "RUNNABLE",
           "maintenanceVersion": "PG_16_1", "availableMaintenanceVersions": ["PG_16_1", "PG_16_2"],
           "settings": {"maintenanceWindow": {"day": 1, "hour": 1, "updateTrack": "canary"}}})
}
fn run_raw(i: usize) -> Value {
    json!({"name": format!("projects/app-pro/locations/asia-southeast1/services/svc{i}"),
           "uri": "https://x.a.run.app", "ingress": "INGRESS_TRAFFIC_ALL", "etag": "e1",
           "labels": {"env": "pro"}, "template": {"scaling": {"minInstanceCount": 2, "maxInstanceCount": 10}}})
}

fn bench_normalize(c: &mut Criterion) {
    let asset = cai_asset(0);
    c.bench_function("cai/normalize_one", |b| {
        b.iter(|| CaiAdapter::normalize(std::hint::black_box(&asset)))
    });
    let sql = sql_raw(0);
    c.bench_function("sql/parse_one", |b| {
        b.iter(|| maintenance::parse_sql_instance("app-pro", std::hint::black_box(&sql)))
    });
    let run = run_raw(0);
    c.bench_function("run/parse_one", |b| {
        b.iter(|| cloudrun::parse_run_service("app-pro", std::hint::black_box(&run)))
    });
}

fn bench_plan_fleet(c: &mut Criterion) {
    let targets: Vec<_> = (0..1000)
        .map(|i| maintenance::parse_sql_instance("app-pro", &sql_raw(i)))
        .collect();
    c.bench_function("sql/plan_1000_apply_latest", |b| {
        b.iter(|| {
            std::hint::black_box(maintenance::plan(
                ServiceKind::Sql,
                std::hint::black_box(&targets),
                &MaMutation::ApplyLatest,
            ))
        })
    });
    let rtargets: Vec<_> = (0..1000)
        .map(|i| cloudrun::parse_run_service("app-pro", &run_raw(i)))
        .collect();
    c.bench_function("run/plan_1000_scale", |b| {
        b.iter(|| {
            cloudrun::plan(
                std::hint::black_box(&rtargets),
                &RunMutation::Scale {
                    min: Some(0),
                    max: Some(20),
                },
            )
            .unwrap()
        })
    });
}

fn bench_nat(c: &mut Criterion) {
    let assets: Vec<Value> = (0..1000)
        .map(|i| {
            json!({"name": format!("//run.googleapis.com/projects/app-pro/locations/l/services/svc{i}"),
                   "assetType": "run.googleapis.com/Service",
                   "versionedResources": [{"resource": {"template": {"scaling": {"minInstanceCount": (i % 5) as i64}}}}]})
        })
        .collect();
    let mut mm = BTreeMap::new();
    mm.insert("pro".to_string(), "pro".to_string());
    c.bench_function("run/nat_summary_1000", |b| {
        b.iter(|| {
            cloudrun::nat_summary_from_assets("org/1", std::hint::black_box(&assets), &mm, true)
        })
    });
}

fn bench_project_lookup(c: &mut Criterion) {
    let projects: Vec<ProjectNode> = (0..1000)
        .map(|i| ProjectNode {
            project_id: format!("svc-proj-{i:04}"),
            project_number: format!("{}", 100_000_000_000u64 + i as u64),
            display_name: format!("Service {i}"),
            parent: None,
            ancestry_path: vec![],
            ancestry_ids: vec![],
            labels: BTreeMap::new(),
            inferred_mode: None,
        })
        .collect();
    let tree = ScopeTree {
        projects,
        ..Default::default()
    };
    let index = tree.project_index();
    let probes: Vec<String> = (0..1000)
        .map(|i| format!("{}", 100_000_000_000u64 + i as u64))
        .collect();

    c.bench_function("scope/linear_project_id_for_1000x1000", |b| {
        b.iter(|| {
            let mut count = 0usize;
            for p in std::hint::black_box(&probes) {
                count += tree.project_id_for(p).len();
            }
            std::hint::black_box(count)
        })
    });
    c.bench_function("scope/index_project_id_for_1000x1000", |b| {
        b.iter(|| {
            let mut count = 0usize;
            for p in std::hint::black_box(&probes) {
                count += index.project_id_for(p).len();
            }
            std::hint::black_box(count)
        })
    });
    c.bench_function("scope/index_build_and_resolve_1000x1000", |b| {
        b.iter(|| {
            let idx = std::hint::black_box(&tree).project_index();
            let mut count = 0usize;
            for p in std::hint::black_box(&probes) {
                count += idx.resolve(p).len();
            }
            std::hint::black_box(count)
        })
    });
}

criterion_group!(
    benches,
    bench_normalize,
    bench_plan_fleet,
    bench_nat,
    bench_project_lookup
);
criterion_main!(benches);
