//! Criterion async bench: GcpClient loopback throughput (HTTP/2 + JSON + paging).
//! Run: cargo bench -p kctl-gcp --bench transport

use std::sync::Arc;

use criterion::{Criterion, criterion_group, criterion_main};
use kctl_gcp::{GcpClient, TokenProvider};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

fn page(n: usize) -> Value {
    let results: Vec<_> = (0..n)
        .map(|i| json!({"name": format!("//run.googleapis.com/projects/app-pro/locations/l/services/svc{i}"), "assetType": "run.googleapis.com/Service"}))
        .collect();
    json!({"results": results})
}

fn bench_list(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let server = rt.block_on(MockServer::start());
    rt.block_on(async {
        Mock::given(method("GET"))
            .and(path("/v1/organizations/1:searchAllResources"))
            .respond_with(ResponseTemplate::new(200).set_body_json(page(500)))
            .mount(&server)
            .await;
    });
    let client = rt
        .block_on(GcpClient::new(
            Arc::new(TokenProvider::static_token("t")),
            None,
        ))
        .unwrap();
    let url = format!("{}/v1/organizations/1:searchAllResources", server.uri());
    c.bench_function("gcp/list_all_500_loopback", |b| {
        b.to_async(&rt).iter(|| async {
            let items = client
                .list_all(&url, "results", vec![], 500, false)
                .await
                .unwrap();
            std::hint::black_box(items.len())
        });
    });
}

criterion_group!(benches, bench_list);
criterion_main!(benches);
