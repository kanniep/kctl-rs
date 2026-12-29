//! Criterion microbenches: TUI filter recompute + frame render over large fleets.
//! Run: cargo bench -p kctl-tui --bench tui

use std::borrow::Cow;
use std::sync::Arc;

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use kctl_cloud::{
    BoxFuture, CloudError, CloudProvider, CloudScopeQuery, CloudScopeTree, ColumnSpec, ColumnWidth,
    ProviderBackend, ResourceId, TabularRow, ViewCapabilities, ViewDiscoveryBatch, ViewSpec,
};
use kctl_core::config::default_mode_map;
use kctl_core::scope::ScopeSpec;
use kctl_resources::CaiAdapter;
use kctl_tui::app::{App, AppEvent, Row, SortKey, ViewKind};
use serde_json::{Value, json};

fn rows(n: usize) -> Vec<Row> {
    (0..n)
        .map(|i| {
            let v = json!({"name": format!("//run.googleapis.com/projects/app-pro/locations/asia-southeast1/services/svc{i}"),
                           "assetType": "run.googleapis.com/Service", "state": "ACTIVE",
                           "displayName": format!("svc{i}"), "labels": {"env": "pro"}});
            Row::Cai(CaiAdapter::normalize(&v))
        })
        .collect()
}

fn app_with(n: usize, filter: &str) -> App {
    let mut app = App::new(
        "acme".into(),
        "ops".into(),
        default_mode_map(),
        ViewKind::Cai,
    );
    app.set_scope(ScopeSpec {
        org: Some("1".into()),
        recursive: true,
        ..Default::default()
    });
    let g = app.generation;
    app.apply(AppEvent::DiscoveryDone {
        generation: g,
        rows: rows(n),
        warnings: vec![],
    });
    app.filter_text = filter.to_string();
    app
}

fn bench_filter(c: &mut Criterion) {
    for n in [1000usize, 10000] {
        c.bench_function(&format!("tui/recompute_filtered_{n}"), |b| {
            b.iter_batched(
                || app_with(n, "svc"),
                |mut app| {
                    app.recompute_filtered();
                    std::hint::black_box(app.filtered.len())
                },
                BatchSize::SmallInput,
            );
        });
    }
}

fn bench_render(c: &mut Criterion) {
    for n in [1000usize, 10000] {
        // Build the fleet ONCE outside the timed loop so we measure only the
        // per-frame draw (windowed render), not app construction/filtering.
        let mut app = app_with(n, "");
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
        c.bench_function(&format!("tui/render_frame_{n}"), |b| {
            b.iter(|| {
                term.draw(|f| kctl_tui::ui::render(f, &mut app)).unwrap();
            });
        });
    }
}

fn bench_filter_narrow(c: &mut Criterion) {
    // Base "svc1" already matches ~1111 of 10000 rows; narrowing to "svc12"
    // re-filters only that match set (O(matches)) instead of all 10000 rows.
    c.bench_function("tui/filter_narrow_10000", |b| {
        b.iter_batched_ref(
            || {
                let mut app = app_with(10000, "svc1");
                app.recompute_filtered(); // establish base = "svc1"
                app
            },
            |app| {
                app.filter_text = "svc12".into();
                app.recompute_filtered();
                std::hint::black_box(app.filtered.len())
            },
            BatchSize::LargeInput,
        );
    });
}

fn bench_detail_render(c: &mut Criterion) {
    let mut app = app_with(10, "");
    app.welcome = false;
    app.open_inspector();
    let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
    // Prime the detail line cache once, then measure per-frame cached redraw/scroll.
    term.draw(|f| kctl_tui::ui::render(f, &mut app)).unwrap();
    c.bench_function("tui/render_detail_cached", |b| {
        b.iter(|| {
            term.draw(|f| kctl_tui::ui::render(f, &mut app)).unwrap();
        });
    });
}

const BENCH_CLOUD_COLS: &[ColumnSpec] = &[
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(16), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(12), false),
    ColumnSpec::col("state", "STATE", ColumnWidth::Fixed(10), false),
];

const BENCH_CLOUD_VIEWS: &[ViewSpec] = &[ViewSpec {
    provider: CloudProvider::Aws,
    key: "ec2",
    label: "EC2 Instances",
    aliases: &["instances"],
    columns: BENCH_CLOUD_COLS,
    capabilities: ViewCapabilities::read_only(),
}];

#[derive(Debug)]
struct BenchCloudRow {
    name: String,
    region: &'static str,
    state: &'static str,
    raw: Value,
}

impl TabularRow for BenchCloudRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Aws,
            "ec2",
            "111122223333",
            self.region,
            &self.name,
            &self.name,
        )
    }
    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "name" => Cow::Borrowed(&self.name),
            "region" => Cow::Borrowed(self.region),
            "state" => Cow::Borrowed(self.state),
            _ => Cow::Borrowed("-"),
        }
    }
    fn raw(&self) -> &Value {
        &self.raw
    }
}

struct BenchCloudBackend;
impl ProviderBackend for BenchCloudBackend {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Aws
    }
    fn views(&self) -> &'static [ViewSpec] {
        BENCH_CLOUD_VIEWS
    }
    fn default_view_key(&self) -> &'static str {
        "ec2"
    }
    fn resolve_scope<'a>(
        &'a self,
        _q: &'a CloudScopeQuery,
    ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>> {
        Box::pin(async { Ok(CloudScopeTree::default()) })
    }
    fn discover_view<'a>(
        &'a self,
        _view: &'a str,
        _scope: &'a CloudScopeTree,
    ) -> BoxFuture<'a, Result<ViewDiscoveryBatch, CloudError>> {
        Box::pin(async {
            Ok(ViewDiscoveryBatch {
                rows: Vec::new(),
                scanned_targets: Vec::new(),
                warnings: Vec::new(),
            })
        })
    }
    fn inspect_raw<'a>(&'a self, _id: &'a ResourceId) -> BoxFuture<'a, Result<Value, CloudError>> {
        Box::pin(async { Ok(Value::Null) })
    }
}

fn cloud_app_with(n: usize) -> App {
    let mut app = App::new(
        "demo".into(),
        "ops".into(),
        default_mode_map(),
        ViewKind::Cai,
    );
    app.cloud.register_backend(Arc::new(BenchCloudBackend));
    app.cloud.switch_cloud(CloudProvider::Aws);
    let rows: Vec<Box<dyn TabularRow>> = (0..n)
        .map(|i| {
            Box::new(BenchCloudRow {
                name: format!("inst-{:05}", (i * 7919) % n),
                region: if i % 2 == 0 { "us-east-1" } else { "eu-west-1" },
                state: if i % 3 == 0 { "stopped" } else { "running" },
                raw: Value::Null,
            }) as Box<dyn TabularRow>
        })
        .collect();
    app.cloud.set_rows(rows, vec![]);
    app.cloud.cursor = n / 2;
    app
}

fn bench_cloud_render(c: &mut Criterion) {
    for n in [1000usize, 10000] {
        let app = cloud_app_with(n);
        let mut term = ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 40)).unwrap();
        c.bench_function(&format!("tui/render_cloud_view_{n}"), |b| {
            b.iter(|| {
                term.draw(|f| kctl_tui::ui::render_cloud_view(f, f.area(), &app))
                    .unwrap();
            });
        });
    }
}

fn bench_apply_sort(c: &mut Criterion) {
    for n in [1000usize, 10000] {
        let mut app = app_with(n, "");
        app.sort = Some((SortKey::Name, false));
        // Deterministic scrambled order so every iteration sorts unsorted indices.
        let scrambled: Vec<usize> = (0..n).map(|i| (i * 7919) % n).collect();
        c.bench_function(&format!("tui/apply_sort_{n}"), |b| {
            b.iter_batched(
                || scrambled.clone(),
                |indices| {
                    app.filtered = indices;
                    app.apply_sort();
                    std::hint::black_box(app.filtered.first().copied())
                },
                BatchSize::SmallInput,
            );
        });
    }
}

criterion_group!(
    benches,
    bench_filter,
    bench_filter_narrow,
    bench_render,
    bench_detail_render,
    bench_cloud_render,
    bench_apply_sort
);
criterion_main!(benches);
