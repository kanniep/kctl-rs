//! Criterion microbenches: TUI filter recompute + frame render over large fleets.
//! Run: cargo bench -p kctl-tui --bench tui

use criterion::{BatchSize, Criterion, criterion_group, criterion_main};
use kctl_core::config::default_mode_map;
use kctl_core::scope::ScopeSpec;
use kctl_resources::CaiAdapter;
use kctl_tui::app::{App, AppEvent, Row, ViewKind};
use serde_json::json;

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

criterion_group!(
    benches,
    bench_filter,
    bench_filter_narrow,
    bench_render,
    bench_detail_render
);
criterion_main!(benches);
