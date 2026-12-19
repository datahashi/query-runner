//! AWS SDK configuration and credentials, the Secrets Manager fetcher and the S3 client adapter.

use crate::BoxFuture;
use std::fmt;
use std::time::Duration;

use aws_config::BehaviorVersion;
use aws_config::meta::region::RegionProviderChain;
use aws_config::timeout::TimeoutConfig;
use aws_credential_types::Credentials;
use aws_credential_types::provider::SharedCredentialsProvider;
use aws_sdk_secretsmanager::types::{Filter, FilterNameStringType};
use aws_smithy_http_client::tls::{self, rustls_provider::CryptoMode};
use aws_types::region::Region;

use super::SyncError;
use super::files::{ListPage, S3Api, S3ByteReader, S3Object};
use super::secrets::{Listed, SecretFetcher};

/// Environment variable naming the AWS region (required for hosted sync).
pub const REGION_ENV: &str = "AWS_REGION";

/// Environment variable naming the IAM role ARN to assume.
pub const ROLE_ARN_ENV: &str = "AWS_ROLE_ARN";

/// Environment variable naming the file a platform writes its web identity token to.
pub const WEB_IDENTITY_TOKEN_FILE_ENV: &str = "AWS_WEB_IDENTITY_TOKEN_FILE";

/// Shared AWS endpoint URL override.
pub const ENDPOINT_URL_ENV: &str = "AWS_ENDPOINT_URL";

/// STS-specific endpoint URL override.
pub const STS_ENDPOINT_URL_ENV: &str = "AWS_ENDPOINT_URL_STS";

/// Secrets Manager-specific endpoint URL override.
pub const SECRETSMANAGER_ENDPOINT_URL_ENV: &str = "AWS_ENDPOINT_URL_SECRETSMANAGER";

/// S3-specific endpoint URL override.
pub const S3_ENDPOINT_URL_ENV: &str = "AWS_ENDPOINT_URL_S3";

/// Discovered AWS environment and endpoint setup.
#[derive(Clone, PartialEq, Eq)]
pub struct AwsSetup {
    pub region: String,
    pub role_arn: Option<String>,
    /// Whether the platform hands the process a web identity token.
    pub web_identity: bool,
    pub endpoint_url: Option<String>,
    pub sts_endpoint_url: Option<String>,
    pub secretsmanager_endpoint_url: Option<String>,
    pub s3_endpoint_url: Option<String>,
    static_credentials: Option<StaticCredentials>,
}

#[derive(Clone, PartialEq, Eq)]
struct StaticCredentials {
    access_key_id: String,
    secret_access_key: String,
    session_token: Option<String>,
}

impl fmt::Debug for AwsSetup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSetup")
            .field("region", &self.region)
            .field("role_arn", &self.role_arn)
            .field("web_identity", &self.web_identity)
            .field("endpoint_url", &self.endpoint_url)
            .field("sts_endpoint_url", &self.sts_endpoint_url)
            .field(
                "secretsmanager_endpoint_url",
                &self.secretsmanager_endpoint_url,
            )
            .field("s3_endpoint_url", &self.s3_endpoint_url)
            .field(
                "static_credentials",
                &self.static_credentials.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Credential acquisition strategy selected from [`AwsSetup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CredentialPlan {
    /// Standard AWS SDK credential chain (environment, profile, web identity token,
    /// container, instance).
    DefaultChain,
    /// Standard credential chain assuming the configured IAM role via STS.
    AssumeRole(String),
}

impl AwsSetup {
    /// Discovers AWS settings from the process environment.
    pub fn from_env() -> Self {
        let mut setup = Self::discover(|key| std::env::var(key).ok());
        // WHY: in production, let aws_config::defaults run its full credential chain unmodified.
        setup.static_credentials = None;
        setup
    }

    /// Discovers AWS settings from `read`.
    pub fn discover(read: impl Fn(&str) -> Option<String>) -> Self {
        let non_empty = |key: &str| {
            read(key)
                .map(|value| value.trim().to_owned())
                .filter(|value| !value.is_empty())
        };
        let shared_endpoint = non_empty(ENDPOINT_URL_ENV);
        let static_credentials = match (
            non_empty("AWS_ACCESS_KEY_ID"),
            non_empty("AWS_SECRET_ACCESS_KEY"),
        ) {
            (Some(access_key_id), Some(secret_access_key)) => Some(StaticCredentials {
                access_key_id,
                secret_access_key,
                session_token: non_empty("AWS_SESSION_TOKEN"),
            }),
            _ => None,
        };

        Self {
            region: non_empty(REGION_ENV).unwrap_or_default(),
            role_arn: non_empty(ROLE_ARN_ENV),
            web_identity: non_empty(WEB_IDENTITY_TOKEN_FILE_ENV).is_some(),
            sts_endpoint_url: non_empty(STS_ENDPOINT_URL_ENV).or_else(|| shared_endpoint.clone()),
            secretsmanager_endpoint_url: non_empty(SECRETSMANAGER_ENDPOINT_URL_ENV)
                .or_else(|| shared_endpoint.clone()),
            s3_endpoint_url: non_empty(S3_ENDPOINT_URL_ENV).or_else(|| shared_endpoint.clone()),
            endpoint_url: shared_endpoint,
            static_credentials,
        }
    }

    /// Resolves the credential strategy for this setup, rejecting missing required variables.
    pub fn plan(&self) -> Result<CredentialPlan, SyncError> {
        if self.region.is_empty() {
            return Err(SyncError::MissingRegion);
        }
        // WHY: with a web identity token the default chain assumes `AWS_ROLE_ARN` itself;
        // assuming it a second time on top would fail.
        match &self.role_arn {
            Some(role_arn) if !self.web_identity => {
                Ok(CredentialPlan::AssumeRole(role_arn.clone()))
            }
            _ => Ok(CredentialPlan::DefaultChain),
        }
    }

    /// Builds an [`aws_types::SdkConfig`] for this setup without performing network calls yet.
    pub async fn build_sdk_config(&self) -> Result<aws_types::SdkConfig, SyncError> {
        let plan = self.plan()?;
        let _ = (*crate::tls::crypto_provider()).clone().install_default();
        let http_client = aws_smithy_http_client::Builder::new()
            .tls_provider(tls::Provider::Rustls(CryptoMode::Ring))
            .build_https();

        let mut loader = aws_config::defaults(BehaviorVersion::latest())
            .region(RegionProviderChain::first_try(Region::new(
                self.region.clone(),
            )))
            .http_client(http_client)
            .timeout_config(sdk_timeouts());
        if let Some(endpoint) = &self.endpoint_url {
            loader = loader.endpoint_url(endpoint);
        }
        if let Some(creds) = &self.static_credentials {
            loader = loader.credentials_provider(Credentials::new(
                creds.access_key_id.clone(),
                creds.secret_access_key.clone(),
                creds.session_token.clone(),
                None,
                "env-override",
            ));
        }
        let base = loader.load().await;

        let credentials = match plan {
            CredentialPlan::DefaultChain => return Ok(base),
            CredentialPlan::AssumeRole(role_arn) => {
                let sts_base = match &self.sts_endpoint_url {
                    Some(endpoint) => base.to_builder().endpoint_url(endpoint).build(),
                    None => base.clone(),
                };
                SharedCredentialsProvider::new(
                    aws_config::sts::AssumeRoleProvider::builder(role_arn)
                        .configure(&sts_base)
                        .build()
                        .await,
                )
            }
        };

        Ok(base.to_builder().credentials_provider(credentials).build())
    }
}

/// Deadlines for every AWS call. The SDK sets none by default, and a pooled socket that slept
/// through a VM suspend hangs its call until TCP gives up; with an attempt deadline the call
/// fails over to a fresh connection on retry instead.
fn sdk_timeouts() -> TimeoutConfig {
    TimeoutConfig::builder()
        .connect_timeout(Duration::from_secs(5))
        .operation_attempt_timeout(Duration::from_secs(10))
        .operation_timeout(Duration::from_secs(30))
        .build()
}

/// Loads the shared AWS SDK configuration from process environment variables.
pub async fn load_aws_config() -> Result<aws_types::SdkConfig, SyncError> {
    AwsSetup::from_env().build_sdk_config().await
}

/// Secrets Manager client implementing [`SecretFetcher`].
pub struct AwsSecretFetcher {
    client: aws_sdk_secretsmanager::Client,
}

impl fmt::Debug for AwsSecretFetcher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsSecretFetcher").finish_non_exhaustive()
    }
}

impl AwsSecretFetcher {
    /// Builds a fetcher from a pre-built [`aws_types::SdkConfig`].
    pub fn new(config: &aws_types::SdkConfig) -> Self {
        Self {
            client: aws_sdk_secretsmanager::Client::new(config),
        }
    }

    /// Builds a fetcher from an [`AwsSetup`], applying `AWS_ENDPOINT_URL_SECRETSMANAGER` or
    /// `AWS_ENDPOINT_URL` when configured.
    pub async fn from_setup(setup: &AwsSetup) -> Result<Self, SyncError> {
        let sdk = setup.build_sdk_config().await?;
        let mut builder = aws_sdk_secretsmanager::config::Builder::from(&sdk);
        if let Some(endpoint) = &setup.secretsmanager_endpoint_url {
            builder = builder.endpoint_url(endpoint);
        }
        Ok(Self {
            client: aws_sdk_secretsmanager::Client::from_conf(builder.build()),
        })
    }

    /// Builds a fetcher from the process environment.
    pub async fn from_env() -> Result<Self, SyncError> {
        Self::from_setup(&AwsSetup::from_env()).await
    }
}

impl SecretFetcher for AwsSecretFetcher {
    fn fetch_secret<'a>(&'a self, secret_id: &'a str) -> BoxFuture<'a, Result<String, SyncError>> {
        Box::pin(async move {
            let out = self
                .client
                .get_secret_value()
                .secret_id(secret_id)
                .send()
                .await
                .map_err(|err| {
                    SyncError::Aws(
                        aws_sdk_secretsmanager::error::DisplayErrorContext(err).to_string(),
                    )
                })?;
            match out.secret_string {
                Some(secret) if !secret.is_empty() => Ok(secret),
                _ => Err(SyncError::EmptySecret {
                    secret_id: secret_id.to_owned(),
                }),
            }
        })
    }

    fn list_secrets<'a>(
        &'a self,
        prefix: &'a str,
    ) -> BoxFuture<'a, Result<Vec<Listed>, SyncError>> {
        Box::pin(async move {
            let filter = Filter::builder()
                .key(FilterNameStringType::Name)
                .values(prefix)
                .build();
            let mut listed = Vec::new();
            let mut pages = self
                .client
                .list_secrets()
                .filters(filter)
                .into_paginator()
                .send();
            while let Some(page) = pages.next().await {
                let page = page.map_err(|err| {
                    SyncError::Aws(
                        aws_sdk_secretsmanager::error::DisplayErrorContext(err).to_string(),
                    )
                })?;
                for secret in page.secret_list() {
                    let Some(name) = secret.name() else {
                        continue;
                    };
                    listed.push(Listed {
                        id: name.to_owned(),
                        changed: secret
                            .last_changed_date()
                            .map(|date| format!("{}.{}", date.secs(), date.subsec_nanos()))
                            .unwrap_or_default(),
                    });
                }
            }
            Ok(listed)
        })
    }
}

/// AWS S3 client implementing [`S3Api`].
pub struct AwsS3Client {
    client: aws_sdk_s3::Client,
}

impl fmt::Debug for AwsS3Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AwsS3Client").finish_non_exhaustive()
    }
}

impl AwsS3Client {
    /// Wraps a pre-built [`aws_sdk_s3::Client`].
    pub fn new(client: aws_sdk_s3::Client) -> Self {
        Self { client }
    }

    /// Builds an S3 client from an [`AwsSetup`].
    ///
    /// When `AWS_ENDPOINT_URL_S3` or `AWS_ENDPOINT_URL` is set, path-style addressing is enabled
    /// so custom S3-compatible endpoints and local stubs work without virtual-host DNS.
    pub async fn from_setup(setup: &AwsSetup) -> Result<Self, SyncError> {
        let sdk = setup.build_sdk_config().await?;
        let mut builder = aws_sdk_s3::config::Builder::from(&sdk);
        if let Some(endpoint) = &setup.s3_endpoint_url {
            builder = builder.endpoint_url(endpoint).force_path_style(true);
        }
        Ok(Self {
            client: aws_sdk_s3::Client::from_conf(builder.build()),
        })
    }

    /// Builds an S3 client from the process environment.
    pub async fn from_env() -> Result<Self, SyncError> {
        Self::from_setup(&AwsSetup::from_env()).await
    }
}

impl S3Api for AwsS3Client {
    fn list_objects<'a>(
        &'a self,
        bucket: &'a str,
        prefix: &'a str,
        continuation_token: Option<&'a str>,
    ) -> BoxFuture<'a, Result<ListPage, SyncError>> {
        Box::pin(async move {
            let out = self
                .client
                .list_objects_v2()
                .bucket(bucket)
                .prefix(prefix)
                .set_continuation_token(continuation_token.map(str::to_owned))
                .send()
                .await
                .map_err(|err| {
                    SyncError::S3List(aws_sdk_s3::error::DisplayErrorContext(err).to_string())
                })?;
            let objects = out
                .contents()
                .iter()
                .map(|obj| S3Object {
                    key: obj.key().unwrap_or_default().to_owned(),
                    size: obj.size().unwrap_or(0),
                    etag: obj.e_tag().map(str::to_owned),
                })
                .collect();
            let next_continuation_token = if out.is_truncated() == Some(true) {
                out.next_continuation_token().map(str::to_owned)
            } else {
                None
            };
            Ok(ListPage {
                objects,
                next_continuation_token,
            })
        })
    }

    fn get_object<'a>(
        &'a self,
        bucket: &'a str,
        key: &'a str,
    ) -> BoxFuture<'a, Result<S3ByteReader, SyncError>> {
        Box::pin(async move {
            let out = self
                .client
                .get_object()
                .bucket(bucket)
                .key(key)
                .send()
                .await
                .map_err(|err| {
                    SyncError::Aws(aws_sdk_s3::error::DisplayErrorContext(err).to_string())
                })?;
            Ok(Box::new(out.body.into_async_read()) as S3ByteReader)
        })
    }
}
