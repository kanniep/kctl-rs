//! AWS service adapters and [AwsBackend] implementing [kctl_cloud::ProviderBackend].

pub mod ec2;
pub mod rds;
pub mod s3;

use std::borrow::Cow;
use std::sync::Arc;

use kctl_cloud::discover_2d::{Discover2dOptions, two_stage_discover_2d};
use kctl_cloud::{
    BoxFuture, CloudError, CloudProvider, CloudScopeQuery, CloudScopeTree, ColumnSpec, ColumnWidth,
    FleetFilter, FleetIndex, ProviderBackend, ResourceId, ResourceLocator, TabularRow,
    ViewCapabilities, ViewDiscoveryBatch, ViewSpec,
};
use serde_json::Value;

use crate::client::AwsClient;
use crate::index::ResourceExplorer2Index;
use crate::scope::{AwsScopeOptions, resolve_aws_scope};

pub const RE2_COLUMNS: &[ColumnSpec] = &[
    ColumnSpec::col("account", "ACCOUNT", ColumnWidth::Fixed(14), false),
    ColumnSpec::col("region", "REGION", ColumnWidth::Fixed(16), false),
    ColumnSpec::col("type", "TYPE", ColumnWidth::Fixed(24), false),
    ColumnSpec::col("name", "NAME", ColumnWidth::Min(20), false),
    ColumnSpec::extra("id", "ARN", ColumnWidth::Min(30)),
];

pub const RE2_VIEW: ViewSpec = ViewSpec {
    provider: CloudProvider::Aws,
    key: "re2",
    label: "Resource Explorer",
    aliases: &["resources", "inventory"],
    columns: RE2_COLUMNS,
    capabilities: ViewCapabilities::read_only(),
};

pub const AWS_VIEWS: &[ViewSpec] = &[RE2_VIEW, ec2::EC2_VIEW, rds::RDS_VIEW, s3::S3_VIEW];

#[derive(Debug, Clone)]
pub struct AwsFleetRow(pub ResourceLocator);

impl TabularRow for AwsFleetRow {
    fn resource_id(&self) -> ResourceId {
        ResourceId::for_provider(
            CloudProvider::Aws,
            &self.0.resource_type,
            &self.0.account,
            &self.0.region,
            &self.0.name,
            &self.0.id,
        )
    }

    fn cell(&self, col_key: &str) -> Cow<'_, str> {
        match col_key {
            "account" => Cow::Borrowed(&self.0.account),
            "region" => Cow::Borrowed(&self.0.region),
            "type" => Cow::Borrowed(&self.0.resource_type),
            "name" => Cow::Borrowed(&self.0.name),
            "id" => Cow::Borrowed(&self.0.id),
            _ => Cow::Borrowed("-"),
        }
    }

    fn raw(&self) -> &Value {
        &self.0.provider_data
    }
}

/// Object-safe AWS backend registered with `kctl-tui` and `kctl-cli`.
pub struct AwsBackend {
    client: Arc<AwsClient>,
    aggregator_region: String,
    default_regions: Vec<String>,
}

impl AwsBackend {
    pub fn new(
        client: Arc<AwsClient>,
        aggregator_region: impl Into<String>,
        default_regions: Vec<String>,
    ) -> Self {
        let regions = if default_regions.is_empty() {
            vec!["us-east-1".to_string()]
        } else {
            default_regions
        };
        Self {
            client,
            aggregator_region: aggregator_region.into(),
            default_regions: regions,
        }
    }

    pub fn client(&self) -> &Arc<AwsClient> {
        &self.client
    }
}

impl ProviderBackend for AwsBackend {
    fn provider(&self) -> CloudProvider {
        CloudProvider::Aws
    }

    fn views(&self) -> &'static [ViewSpec] {
        AWS_VIEWS
    }

    fn default_view_key(&self) -> &'static str {
        "ec2"
    }

    fn resolve_scope<'a>(
        &'a self,
        query: &'a CloudScopeQuery,
    ) -> BoxFuture<'a, Result<CloudScopeTree, CloudError>> {
        Box::pin(async move {
            resolve_aws_scope(
                &self.client,
                query,
                &AwsScopeOptions {
                    aggregator_region: Some(self.aggregator_region.clone()),
                },
            )
            .await
        })
    }

    fn discover_view<'a>(
        &'a self,
        view_key: &'a str,
        scope: &'a CloudScopeTree,
    ) -> BoxFuture<'a, Result<ViewDiscoveryBatch, CloudError>> {
        Box::pin(async move {
            let idx =
                ResourceExplorer2Index::new(Arc::clone(&self.client), &self.aggregator_region);
            let opts = Discover2dOptions {
                regions: self.default_regions.clone(),
                regional: true,
                concurrency: 16,
            };

            match view_key {
                "re2" | "resources" | "inventory" => {
                    let batch = idx
                        .search(&scope.fleet_roots, &FleetFilter::default())
                        .await?;
                    let rows: Vec<Box<dyn TabularRow>> = batch
                        .items
                        .into_iter()
                        .map(|loc| Box::new(AwsFleetRow(loc)) as Box<dyn TabularRow>)
                        .collect();
                    let warnings = batch
                        .warnings
                        .into_iter()
                        .map(|w| format!("{}: {}", w.scope, w.message))
                        .collect();
                    Ok(ViewDiscoveryBatch {
                        rows,
                        scanned_targets: scope.scan_targets(&self.default_regions),
                        warnings,
                    })
                }
                "ec2" | "instances" | "vm" => {
                    let filter = FleetFilter {
                        resource_types: vec!["ec2:instance".into()],
                        ..FleetFilter::default()
                    };
                    let res =
                        two_stage_discover_2d(scope, Some(&idx), &filter, &opts, None, |target| {
                            let c = Arc::clone(&self.client);
                            async move { ec2::list_instances(&c, &target).await }
                        })
                        .await?;
                    Ok(ViewDiscoveryBatch {
                        rows: res
                            .items
                            .into_iter()
                            .map(|r| Box::new(r) as Box<dyn TabularRow>)
                            .collect(),
                        scanned_targets: res.scanned_targets,
                        warnings: res
                            .warnings
                            .into_iter()
                            .map(|w| format!("{}: {}", w.scope, w.message))
                            .collect(),
                    })
                }
                "rds" | "db" | "sql" => {
                    let filter = FleetFilter {
                        resource_types: vec!["rds:db".into()],
                        ..FleetFilter::default()
                    };
                    let res =
                        two_stage_discover_2d(scope, Some(&idx), &filter, &opts, None, |target| {
                            let c = Arc::clone(&self.client);
                            async move { rds::list_db_instances(&c, &target).await }
                        })
                        .await?;
                    Ok(ViewDiscoveryBatch {
                        rows: res
                            .items
                            .into_iter()
                            .map(|r| Box::new(r) as Box<dyn TabularRow>)
                            .collect(),
                        scanned_targets: res.scanned_targets,
                        warnings: res
                            .warnings
                            .into_iter()
                            .map(|w| format!("{}: {}", w.scope, w.message))
                            .collect(),
                    })
                }
                "s3" | "buckets" | "storage" => {
                    let adapter = s3::S3StorageAdapter::new(
                        Arc::clone(&self.client),
                        self.default_regions
                            .first()
                            .map(String::as_str)
                            .unwrap_or("us-east-1"),
                    );
                    let res = adapter.discover_buckets(scope).await?;
                    Ok(ViewDiscoveryBatch {
                        rows: res
                            .rows
                            .into_iter()
                            .map(|r| Box::new(r) as Box<dyn TabularRow>)
                            .collect(),
                        scanned_targets: res.scanned_targets,
                        warnings: res.warnings,
                    })
                }
                other => Err(CloudError::transport(
                    CloudProvider::Aws,
                    format!("unknown AWS view {other:?}"),
                )),
            }
        })
    }

    fn inspect_raw<'a>(&'a self, id: &'a ResourceId) -> BoxFuture<'a, Result<Value, CloudError>> {
        Box::pin(async move {
            Ok(serde_json::json!({
                "provider": "aws",
                "service": id.service,
                "account": id.project,
                "region": id.location,
                "name": id.name,
                "arn": id.full_name,
            }))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AwsAuthConfig, AwsCredentialProvider, AwsCredentials};
    use kctl_cloud::retry::RetrySchedule;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn test_backend(uri: &str) -> AwsBackend {
        kctl_cloud::http_pool::ensure_crypto_provider();
        let http = reqwest::Client::new();
        let auth = Arc::new(AwsCredentialProvider::new(
            http.clone(),
            AwsAuthConfig {
                static_creds: Some(AwsCredentials {
                    access_key_id: "AKIAIOSFODNN7EXAMPLE".into(),
                    secret_access_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".into(),
                    session_token: None,
                }),
                ..AwsAuthConfig::default()
            },
        ));
        let client = Arc::new(
            AwsClient::from_parts(http, auth)
                .with_retry_schedule(RetrySchedule::fast_for_tests(1))
                .with_endpoint_override("ec2", uri)
                .with_endpoint_override("rds", uri)
                .with_endpoint_override("s3", uri),
        );
        AwsBackend::new(client, "us-east-1", vec!["us-east-1".into()])
    }

    #[tokio::test]
    async fn aws_backend_metadata_scope_discover_and_inspect() {
        let server = MockServer::start().await;
        let ec2_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<DescribeInstancesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/">
  <reservationSet>
    <item>
      <instancesSet>
        <item>
          <instanceId>i-0abc123</instanceId>
          <instanceType>t3.small</instanceType>
          <instanceState><name>running</name></instanceState>
          <placement><availabilityZone>us-east-1a</availabilityZone></placement>
          <tagSet><item><key>Name</key><value>web-1</value></item></tagSet>
        </item>
      </instancesSet>
    </item>
  </reservationSet>
</DescribeInstancesResponse>"#;
        let rds_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<DescribeDBInstancesResponse xmlns="http://rds.amazonaws.com/doc/2014-10-31/">
  <DescribeDBInstancesResult>
    <DBInstances>
      <DBInstance>
        <DBInstanceIdentifier>db-1</DBInstanceIdentifier>
        <Engine>postgres</Engine>
        <EngineVersion>16.2</EngineVersion>
        <DBInstanceClass>db.t4g.medium</DBInstanceClass>
        <DBInstanceStatus>available</DBInstanceStatus>
        <MultiAZ>true</MultiAZ>
        <StorageEncrypted>true</StorageEncrypted>
      </DBInstance>
    </DBInstances>
  </DescribeDBInstancesResult>
</DescribeDBInstancesResponse>"#;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(ec2_xml))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(rds_xml))
            .mount(&server)
            .await;

        let backend = test_backend(&server.uri());
        assert_eq!(backend.provider(), CloudProvider::Aws);
        assert_eq!(backend.default_view_key(), "ec2");
        assert_eq!(backend.views().len(), 4);
        let _ = backend.client();

        let tree = backend
            .resolve_scope(&CloudScopeQuery {
                provider: Some(CloudProvider::Aws),
                roots: vec![kctl_cloud::ScopeRoot::Unit("111122223333".into())],
                regions: vec!["us-east-1".into()],
                env_mode: None,
                recursive: false,
                accessible: false,
            })
            .await
            .unwrap();
        assert_eq!(tree.accounts.len(), 1);

        let ec2_batch = backend.discover_view("ec2", &tree).await.unwrap();
        assert_eq!(ec2_batch.rows.len(), 1);
        assert_eq!(ec2_batch.scanned_targets.len(), 1);

        let rds_batch = backend.discover_view("rds", &tree).await.unwrap();
        assert_eq!(rds_batch.rows.len(), 1);

        Mock::given(method("GET"))
            .and(path("/"))
            .respond_with(ResponseTemplate::new(200).set_body_string(
                r#"<ListAllMyBucketsResult><Buckets><Bucket><Name>demo-s3</Name><CreationDate>2026-01-01T00:00:00Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>"#,
            ))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/demo-s3"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        let s3_batch = backend.discover_view("s3", &tree).await.unwrap();
        assert_eq!(s3_batch.rows.len(), 1);

        let unknown = backend.discover_view("unknown-view", &tree).await;
        assert!(unknown.is_err());

        let id = ResourceId::for_provider(
            CloudProvider::Aws,
            "ec2",
            "111122223333",
            "us-east-1",
            "i-0abc123",
            "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc123",
        );
        let raw = backend.inspect_raw(&id).await.unwrap();
        assert_eq!(raw["provider"], "aws");
        assert_eq!(raw["name"], "i-0abc123");
    }
}
