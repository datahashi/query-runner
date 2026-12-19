//! Hosted deployment synchronization: AWS Secrets Manager tenant config,
//! S3 DuckDB file mirroring, and the AWS credentials both use.

pub mod aws;
pub mod files;
pub mod secrets;

pub use aws::{
    AwsS3Client, AwsSecretFetcher, AwsSetup, CredentialPlan, ENDPOINT_URL_ENV, REGION_ENV,
    ROLE_ARN_ENV, S3_ENDPOINT_URL_ENV, SECRETSMANAGER_ENDPOINT_URL_ENV, STS_ENDPOINT_URL_ENV,
    WEB_IDENTITY_TOKEN_FILE_ENV, load_aws_config,
};
pub use files::{
    FILES_BUCKET_ENV, FILES_ROOT_ENV, FileSyncer, ListPage, S3Api, S3ByteReader, S3Object,
};
pub use secrets::{Listed, SecretFetcher, Syncer};

/// Errors returned by hosted sync operations.
///
/// Every variant omits secret values, DSNs, bearer keys, and OIDC tokens.
#[derive(Debug, thiserror::Error)]
pub enum SyncError {
    #[error("fetch hosted runner config: {0}")]
    FetchSecret(String),

    #[error("parse hosted runner config: {0}")]
    ParseSecret(String),

    #[error("hosted runner config: warehouse \"{warehouse}\" has no engine")]
    MissingEngine { warehouse: String },

    #[error("hosted runner config: invalid {kind} name \"{name}\"")]
    InvalidTenantName { kind: &'static str, name: String },

    #[error("marshal {kind} \"{name}\": {message}")]
    MarshalYaml {
        kind: &'static str,
        name: String,
        message: String,
    },

    #[error("sync {section}: {message}")]
    SyncDirectory {
        section: &'static str,
        message: String,
    },

    #[error("sync source {source_name}: {source}")]
    SyncSource {
        source_name: String,
        #[source]
        source: Box<SyncError>,
    },

    #[error("list s3 objects: {0}")]
    S3List(String),

    #[error("download {name}: {message}")]
    S3Download { name: String, message: String },

    #[error("path traversal rejected in s3 key {key:?}")]
    PathTraversal { key: String },

    #[error("{0}")]
    Io(String),

    #[error("AWS_REGION is required")]
    MissingRegion,

    #[error("secret {secret_id:?} has an empty SecretString")]
    EmptySecret { secret_id: String },

    #[error("aws client error: {0}")]
    Aws(String),
}
