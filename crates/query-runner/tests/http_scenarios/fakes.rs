//! A scripted executor, the factories that hand it out, and catalog introspectors.

use query_runner::BoxFuture;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use query_runner::config::{Engine, Warehouse};
use query_runner::http::{CatalogIntrospector, ExecutorFactory};
use query_runner::run::{
    Column, Executor, QueryResult, RowControl, RowSink, RunError, StreamResult,
};
use query_runner::schema;
use query_runner::schema::SchemaError;
use serde_json::{Value, json};
use tokio::sync::Notify;

#[derive(Default)]
pub(super) struct FakeExecutor {
    state: Mutex<FakeState>,
    block: Option<Arc<Notify>>,
    entered: Option<Arc<Notify>>,
}

impl FakeExecutor {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub(super) fn with_result(result: QueryResult) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeState {
                result: Some(result),
                ..FakeState::default()
            }),
            block: None,
            entered: None,
        })
    }

    pub(super) fn with_result_and_stream_err(result: QueryResult, err: FakeQueryErr) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeState {
                result: Some(result),
                stream_err: Some(err),
                ..FakeState::default()
            }),
            block: None,
            entered: None,
        })
    }

    pub(super) fn with_query_err(err: FakeQueryErr) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(FakeState {
                query_err: Some(err),
                ..FakeState::default()
            }),
            block: None,
            entered: None,
        })
    }

    pub(super) fn blocking() -> (Arc<Self>, Arc<Notify>, Arc<Notify>) {
        let block = Arc::new(Notify::new());
        let entered = Arc::new(Notify::new());
        let exec = Arc::new(Self {
            state: Mutex::new(FakeState::default()),
            block: Some(Arc::clone(&block)),
            entered: Some(Arc::clone(&entered)),
        });
        (exec, block, entered)
    }

    pub(super) fn last_sql(&self) -> String {
        self.state.lock().last_sql.clone()
    }

    pub(super) fn last_args(&self) -> Vec<Value> {
        self.state.lock().last_args.clone()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.state.lock().closed
    }
}

impl Executor for FakeExecutor {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        _timeout: Option<Duration>,
    ) -> BoxFuture<'a, Result<QueryResult, RunError>> {
        Box::pin(async move {
            if let Some(entered) = &self.entered {
                entered.notify_one();
            }
            if let Some(block) = &self.block {
                block.notified().await;
            }
            let (query_err, result) = {
                let mut guard = self.state.lock();
                guard.last_sql = sql.to_owned();
                guard.last_args = args.to_vec();
                (guard.query_err.clone(), guard.result.clone())
            };
            if let Some(err) = query_err {
                return Err(err.into_run_error());
            }
            let mut res = result.unwrap_or_else(|| QueryResult {
                columns: vec![Column {
                    name: "id".to_owned(),
                    type_name: "int4".to_owned(),
                }],
                rows: vec![vec![json!(1)]],
                row_count: 1,
                truncated: false,
                bytes_scanned: 0,
            });
            if res.row_count > max_rows {
                res.rows.truncate(max_rows);
                res.row_count = max_rows;
                res.truncated = true;
            }
            Ok(res)
        })
    }

    fn stream<'a>(
        &'a self,
        sql: &'a str,
        args: &'a [Value],
        max_rows: usize,
        timeout: Option<Duration>,
        sink: &'a mut dyn RowSink,
    ) -> BoxFuture<'a, Result<StreamResult, RunError>> {
        Box::pin(async move {
            let res = self.query(sql, args, usize::MAX, timeout).await?;
            sink.columns(res.columns).await.map_err(RunError::Sink)?;
            let stream_err = self.state.lock().stream_err.clone();
            let mut out = StreamResult {
                row_count: 0,
                truncated: false,
                bytes_scanned: res.bytes_scanned,
            };
            for row in res.rows {
                if out.row_count >= max_rows {
                    out.truncated = true;
                    break;
                }
                if matches!(
                    sink.row(row).await.map_err(RunError::Sink)?,
                    RowControl::Stop
                ) {
                    out.truncated = true;
                    break;
                }
                out.row_count += 1;
                if let Some(err) = stream_err.clone() {
                    return Err(err.into_run_error());
                }
            }
            Ok(out)
        })
    }

    fn ping<'a>(&'a self, _timeout: Option<Duration>) -> BoxFuture<'a, Result<(), RunError>> {
        Box::pin(async move {
            let err = self.state.lock().ping_err.clone();
            match err {
                Some(detail) => Err(RunError::Unreachable {
                    detail: Some(detail),
                }),
                None => Ok(()),
            }
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.state.lock().closed = true;
        })
    }
}

#[derive(Default)]
struct FakeState {
    last_sql: String,
    last_args: Vec<Value>,
    result: Option<QueryResult>,
    ping_err: Option<String>,
    query_err: Option<FakeQueryErr>,
    stream_err: Option<FakeQueryErr>,
    closed: bool,
}

#[derive(Clone)]
pub(super) enum FakeQueryErr {
    Timeout,
    QueryFailed { class: String, detail: String },
    Unreachable(String),
}

impl FakeQueryErr {
    fn into_run_error(self) -> RunError {
        match self {
            Self::Timeout => RunError::Timeout,
            Self::QueryFailed { class, detail } => RunError::query_failed(class, detail),
            Self::Unreachable(detail) => RunError::Unreachable {
                detail: Some(detail),
            },
        }
    }
}

pub(super) struct StaticFactory {
    pub(super) exec: Arc<dyn Executor>,
}

impl ExecutorFactory for StaticFactory {
    fn open<'a>(
        &'a self,
        _warehouse: &'a Warehouse,
        _concurrency: usize,
    ) -> BoxFuture<'a, Result<Arc<dyn Executor>, RunError>> {
        Box::pin(async move { Ok(Arc::clone(&self.exec)) })
    }
}

pub(super) struct EngineFactory {
    pub(super) postgres: Arc<dyn Executor>,
    pub(super) mysql: Arc<dyn Executor>,
}

impl ExecutorFactory for EngineFactory {
    fn open<'a>(
        &'a self,
        warehouse: &'a Warehouse,
        _concurrency: usize,
    ) -> BoxFuture<'a, Result<Arc<dyn Executor>, RunError>> {
        Box::pin(async move {
            if warehouse.engine == Engine::Mysql {
                Ok(Arc::clone(&self.mysql))
            } else {
                Ok(Arc::clone(&self.postgres))
            }
        })
    }
}

pub(super) struct BaselineIntrospector;

impl CatalogIntrospector for BaselineIntrospector {
    fn introspect<'a>(
        &'a self,
        _exec: Arc<dyn Executor>,
        _engine: Engine,
        _schemas: &'a [String],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<schema::Catalog, SchemaError>> {
        Box::pin(async move {
            Ok(schema::Catalog {
                tables: vec![
                    schema::Table {
                        schema: "public".to_owned(),
                        name: "orders".to_owned(),
                        error: None,
                    },
                    schema::Table {
                        schema: "public".to_owned(),
                        name: "employees".to_owned(),
                        error: None,
                    },
                ],
                columns: vec![
                    schema::Column {
                        schema: "public".to_owned(),
                        table: "orders".to_owned(),
                        name: "id".to_owned(),
                        type_name: "bigint".to_owned(),
                        nullable: false,
                    },
                    schema::Column {
                        schema: "public".to_owned(),
                        table: "orders".to_owned(),
                        name: "amount".to_owned(),
                        type_name: "numeric".to_owned(),
                        nullable: false,
                    },
                    schema::Column {
                        schema: "public".to_owned(),
                        table: "orders".to_owned(),
                        name: "internal_cost".to_owned(),
                        type_name: "numeric".to_owned(),
                        nullable: false,
                    },
                    schema::Column {
                        schema: "public".to_owned(),
                        table: "employees".to_owned(),
                        name: "id".to_owned(),
                        type_name: "bigint".to_owned(),
                        nullable: false,
                    },
                ],
                errors: BTreeMap::new(),
            })
        })
    }
}

pub(super) struct UnsupportedIntrospector;

impl CatalogIntrospector for UnsupportedIntrospector {
    fn introspect<'a>(
        &'a self,
        _exec: Arc<dyn Executor>,
        _engine: Engine,
        _schemas: &'a [String],
        _timeout: Duration,
    ) -> BoxFuture<'a, Result<schema::Catalog, SchemaError>> {
        Box::pin(async move {
            Err(SchemaError::UnsupportedEngine {
                engine: String::new(),
            })
        })
    }
}
