//! Criterion benches: self-update SHA-256 streaming + tar extraction.
//! Run: cargo bench -p kctl-cli --bench update

use criterion::{Criterion, criterion_group, criterion_main};
use kctl_cli::commands::update::{extract_kctl_bytes, parse_sha256sums, sha256_file};

fn make_tar_gz(payload: &[u8]) -> Vec<u8> {
    let mut buf = Vec::new();
    {
        let gz = flate2::write::GzEncoder::new(&mut buf, flate2::Compression::default());
        let mut ar = tar::Builder::new(gz);
        let mut hdr = tar::Header::new_gnu();
        hdr.set_size(payload.len() as u64);
        hdr.set_mode(0o755);
        hdr.set_entry_type(tar::EntryType::Regular);
        ar.append_data(&mut hdr, "kctl", payload).unwrap();
        ar.into_inner().unwrap().finish().unwrap();
    }
    buf
}

fn bench_extract(c: &mut Criterion) {
    let payload = vec![0u8; 8 * 1024 * 1024];
    let gz = make_tar_gz(&payload);
    c.bench_function("update/extract_8mb", |b| {
        b.iter(|| extract_kctl_bytes(std::hint::black_box(&gz)).unwrap())
    });
}

fn bench_sha(c: &mut Criterion) {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("bin");
    rt.block_on(tokio::fs::write(&p, vec![0u8; 8 * 1024 * 1024]))
        .unwrap();
    c.bench_function("update/sha256_8mb", |b| {
        b.to_async(&rt)
            .iter(|| async { sha256_file(&p).await.unwrap() })
    });
}

fn bench_sums(c: &mut Criterion) {
    let text = "abcd  kctl-linux-amd64.tar.gz\n".repeat(1000);
    c.bench_function("update/parse_sums_1000", |b| {
        b.iter(|| parse_sha256sums(std::hint::black_box(&text), "kctl-linux-amd64.tar.gz"))
    });
}

criterion_group!(benches, bench_extract, bench_sha, bench_sums);
criterion_main!(benches);
