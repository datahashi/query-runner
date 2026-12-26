//! NDJSON streaming execution for `POST /v1/sql` with `"stream": true`.

use crate::BoxFuture;
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::response::{IntoResponse, Response};
use futures_util::Stream;
use serde::Serialize;
use serde_json::Value;
use tokio::sync::{mpsc, oneshot};

use crate::run::{self, Executor, RowControl, RowSink, RunError, SinkError};

use super::InFlightGuard;
use super::error::{ApiError, NDJSON_CONTENT_TYPE};
use super::public::{RequestContext, is_not_positive};

/// Number of NDJSON row lines buffered before flushing a chunk to the client.
const STREAM_FLUSH_ROWS: usize = 1000;

/// Capacity of the bounded chunk channel between the streaming task and HTTP body.
const STREAM_CHANNEL_CAPACITY: usize = 4;

#[derive(Serialize)]
struct StreamHeader<'a> {
    #[serde(skip_serializing_if = "str::is_empty")]
    request_id: &'a str,
    columns: Vec<run::Column>,
}

#[derive(Serialize)]
struct StreamTrailer {
    row_count: usize,
    truncated: bool,
    duration_ms: i64,
    #[serde(skip_serializing_if = "is_not_positive")]
    bytes_scanned: i64,
}

struct NdjsonSink {
    request_id: String,
    header_tx: Option<oneshot::Sender<Result<Bytes, RunError>>>,
    chunk_tx: mpsc::Sender<Result<Bytes, Infallible>>,
    started: bool,
    rows_sent: usize,
    buffer: Vec<u8>,
}

impl NdjsonSink {
    fn new(
        request_id: String,
        header_tx: oneshot::Sender<Result<Bytes, RunError>>,
        chunk_tx: mpsc::Sender<Result<Bytes, Infallible>>,
    ) -> Self {
        Self {
            request_id,
            header_tx: Some(header_tx),
            chunk_tx,
            started: false,
            rows_sent: 0,
            buffer: Vec::new(),
        }
    }

    async fn flush_buffer(&mut self) -> Result<(), SinkError> {
        if self.buffer.is_empty() {
            return Ok(());
        }
        let chunk = Bytes::from(std::mem::take(&mut self.buffer));
        self.chunk_tx
            .send(Ok(chunk))
            .await
            .map_err(|_| SinkError::from("client disconnected"))
    }
}

impl RowSink for NdjsonSink {
    fn columns<'a>(
        &'a mut self,
        columns: Vec<run::Column>,
    ) -> BoxFuture<'a, Result<(), SinkError>> {
        Box::pin(async move {
            let mut line = serde_json::to_vec(&StreamHeader {
                request_id: &self.request_id,
                columns,
            })
            .map_err(SinkError::from)?;
            line.push(b'\n');
            self.started = true;
            if let Some(tx) = self.header_tx.take() {
                tx.send(Ok(Bytes::from(line)))
                    .map_err(|_| SinkError::from("client disconnected"))?;
            }
            Ok(())
        })
    }

    fn row<'a>(&'a mut self, row: Vec<Value>) -> BoxFuture<'a, Result<RowControl, SinkError>> {
        Box::pin(async move {
            serde_json::to_writer(&mut self.buffer, &row).map_err(SinkError::from)?;
            self.buffer.push(b'\n');
            self.rows_sent += 1;
            if self.rows_sent.is_multiple_of(STREAM_FLUSH_ROWS) {
                self.flush_buffer().await?;
            }
            Ok(RowControl::Continue)
        })
    }
}

struct NdjsonBodyStream {
    header: Option<Bytes>,
    chunks: mpsc::Receiver<Result<Bytes, Infallible>>,
    // WHY: keeping the sender inside the response body guarantees that dropping
    // the body on client disconnect immediately signals the query task to cancel.
    _cancel: oneshot::Sender<()>,
}

impl Stream for NdjsonBodyStream {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if let Some(header) = self.header.take() {
            return Poll::Ready(Some(Ok(header)));
        }
        Pin::new(&mut self.chunks).poll_recv(cx)
    }
}

/// Executes `allow_sql` in NDJSON streaming mode.
///
/// Errors occurring before the header line produce a standard JSON error response;
/// errors occurring after the header line append a trailing JSON error line.
/// Dropping the response body (or this future before headers) cancels the running query.
pub(crate) async fn stream_sql(
    ctx: RequestContext,
    exec: Arc<dyn Executor>,
    allow_sql: String,
    allow_args: Vec<Value>,
    max_rows: usize,
    timeout: Duration,
    in_flight_guard: InFlightGuard,
) -> Response {
    let (header_tx, header_rx) = oneshot::channel::<Result<Bytes, RunError>>();
    let (chunk_tx, chunk_rx) = mpsc::channel::<Result<Bytes, Infallible>>(STREAM_CHANNEL_CAPACITY);
    let (cancel_tx, mut cancel_rx) = oneshot::channel::<()>();

    let ctx_for_pre_header = ctx.clone_meta_only();
    let request_id = ctx.request_id.clone();

    tokio::spawn(async move {
        let _in_flight = in_flight_guard;
        let mut sink = NdjsonSink::new(request_id, header_tx, chunk_tx);

        let outcome = tokio::select! {
            biased;
            _ = &mut cancel_rx => None,
            res = tokio::time::timeout(
                timeout,
                exec.stream(&allow_sql, &allow_args, max_rows, Some(timeout), &mut sink),
            ) => Some(match res {
                Ok(inner) => inner,
                Err(_) => Err(RunError::Timeout),
            }),
        };

        let Some(result) = outcome else {
            // WHY: client disconnected; record the cancellation if headers already went out.
            if sink.started {
                let err = ApiError::simple(
                    StatusCode::GATEWAY_TIMEOUT,
                    "timeout",
                    "statement timed out",
                );
                ctx.record(err.status, Some(err.code), sink.rows_sent, Some(&err));
            }
            return;
        };

        match result {
            Ok(stream_res) => {
                if !sink.started
                    && let Some(tx) = sink.header_tx.take()
                {
                    let mut line = serde_json::to_vec(&StreamHeader {
                        request_id: &ctx.request_id,
                        columns: Vec::new(),
                    })
                    .unwrap_or_default();
                    line.push(b'\n');
                    let _ = tx.send(Ok(Bytes::from(line)));
                }
                // WHY: record the audit entry before sending the trailer so callers
                // reading the body to EOF immediately see the completed audit line.
                ctx.ok(stream_res.row_count);
                let duration_ms = ctx
                    .server
                    .now()
                    .duration_since(ctx.start)
                    .unwrap_or_default()
                    .as_millis() as i64;
                let trailer = StreamTrailer {
                    row_count: stream_res.row_count,
                    truncated: stream_res.truncated,
                    duration_ms,
                    bytes_scanned: stream_res.bytes_scanned,
                };
                if serde_json::to_writer(&mut sink.buffer, &trailer).is_ok() {
                    sink.buffer.push(b'\n');
                }
                let _ = sink.flush_buffer().await;
            }
            Err(run_err) => {
                if !sink.started {
                    if let Some(tx) = sink.header_tx.take() {
                        let _ = tx.send(Err(run_err));
                    }
                    return;
                }
                let (api_err, warning) = ApiError::from_run_error(
                    &run_err,
                    &ctx.request_id,
                    &ctx.tenant_id,
                    &ctx.source,
                );
                if let Some(event) = warning {
                    ctx.server.warn(&event);
                }
                ctx.record(
                    api_err.status,
                    Some(api_err.code),
                    sink.rows_sent,
                    Some(&api_err),
                );
                let err_line = api_err.problem(ctx.effective_request_id());
                if serde_json::to_writer(&mut sink.buffer, &err_line).is_ok() {
                    sink.buffer.push(b'\n');
                }
                let _ = sink.flush_buffer().await;
            }
        }
    });

    match header_rx.await {
        Ok(Ok(header_bytes)) => {
            let body = Body::from_stream(NdjsonBodyStream {
                header: Some(header_bytes),
                chunks: chunk_rx,
                _cancel: cancel_tx,
            });
            let mut response = (StatusCode::OK, body).into_response();
            response
                .headers_mut()
                .insert(CONTENT_TYPE, NDJSON_CONTENT_TYPE);
            response
        }
        Ok(Err(run_err)) => {
            let (api_err, warning) = ApiError::from_run_error(
                &run_err,
                &ctx_for_pre_header.request_id,
                &ctx_for_pre_header.tenant_id,
                &ctx_for_pre_header.source,
            );
            if let Some(event) = warning {
                ctx_for_pre_header.server.warn(&event);
            }
            ctx_for_pre_header.fail(api_err)
        }
        Err(_) => ctx_for_pre_header.fail(ApiError::simple(
            StatusCode::SERVICE_UNAVAILABLE,
            "warehouse_unreachable",
            "warehouse is unreachable",
        )),
    }
}
