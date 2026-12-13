//! The Tiberius-backed session: pooled connections, running a query and converting its cells.

use crate::BoxFuture;
use std::time::Duration;

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::TryStreamExt;
use tiberius::{Client, ColumnData, ColumnType, Config, FromSql, Query, QueryItem};
use tokio::net::TcpStream;
use tokio::sync::{Mutex, Semaphore};
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

use crate::egress::Guard;

use super::{
    SqlServerCell, SqlServerColumnDesc, SqlServerParam, SqlServerRowSet, SqlServerSession,
    SqlServerSessionError,
};

/// Pooled live `tiberius` TDS session implementing [`SqlServerSession`].
pub(super) struct TiberiusPoolSession {
    config: Config,
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) connect_timeout: Duration,
    guard: Guard,
    idle: Mutex<Vec<Client<Compat<TcpStream>>>>,
    permits: Semaphore,
}

impl TiberiusPoolSession {
    pub(super) fn new(
        config: Config,
        host: String,
        port: u16,
        connect_timeout: Duration,
        guard: Guard,
        max_conns: usize,
    ) -> Self {
        Self {
            config,
            host,
            port,
            connect_timeout,
            guard,
            idle: Mutex::new(Vec::new()),
            permits: Semaphore::new(max_conns.max(1)),
        }
    }

    async fn checkout(&self) -> Result<Client<Compat<TcpStream>>, SqlServerSessionError> {
        if let Some(client) = self.idle.lock().await.pop() {
            return Ok(client);
        }
        let stream = self
            .guard
            .connect(&self.host, self.port, self.connect_timeout)
            .await
            .map_err(|err| SqlServerSessionError::Transport(err.to_string()))?;
        let _ = stream.set_nodelay(true);
        Client::connect(self.config.clone(), stream.compat_write())
            .await
            .map_err(map_tiberius_error)
    }

    async fn checkin(&self, client: Client<Compat<TcpStream>>) {
        self.idle.lock().await.push(client);
    }
}

impl SqlServerSession for TiberiusPoolSession {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [SqlServerParam],
        max_rows: usize,
    ) -> BoxFuture<'a, Result<(SqlServerRowSet, bool), SqlServerSessionError>> {
        Box::pin(async move {
            let _permit = self
                .permits
                .acquire()
                .await
                .map_err(|_| SqlServerSessionError::Transport("pool closed".into()))?;
            let mut client = self.checkout().await?;

            let mut query = Query::new(sql);
            for param in params {
                match param {
                    SqlServerParam::Null => query.bind(Option::<i64>::None),
                    SqlServerParam::Bool(b) => query.bind(*b),
                    SqlServerParam::I64(i) => query.bind(*i),
                    SqlServerParam::F64(f) => query.bind(*f),
                    SqlServerParam::String(s) => query.bind(s.as_str()),
                }
            }

            let res = run_tiberius_query(&mut client, query, max_rows).await;
            match res {
                Ok((row_set, truncated)) => {
                    // WHY: If we stopped early before draining the TDS stream, drop the
                    // connection instead of returning a mid-stream socket to the pool.
                    if !truncated {
                        self.checkin(client).await;
                    }
                    Ok((row_set, truncated))
                }
                Err(err) => Err(err),
            }
        })
    }

    fn ping<'a>(&'a self) -> BoxFuture<'a, Result<(), SqlServerSessionError>> {
        Box::pin(async move {
            let _permit = self
                .permits
                .acquire()
                .await
                .map_err(|_| SqlServerSessionError::Transport("pool closed".into()))?;
            let mut client = self.checkout().await?;
            {
                let mut stream = client
                    .simple_query("SELECT 1")
                    .await
                    .map_err(map_tiberius_error)?;
                while stream
                    .try_next()
                    .await
                    .map_err(map_tiberius_error)?
                    .is_some()
                {}
            }
            self.checkin(client).await;
            Ok(())
        })
    }

    fn close<'a>(&'a self) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.permits.close();
            let clients: Vec<_> = self.idle.lock().await.drain(..).collect();
            for client in clients {
                let _ = client.close().await;
            }
        })
    }
}

async fn run_tiberius_query(
    client: &mut Client<Compat<TcpStream>>,
    query: Query<'_>,
    max_rows: usize,
) -> Result<(SqlServerRowSet, bool), SqlServerSessionError> {
    let mut stream = query.query(client).await.map_err(map_tiberius_error)?;
    let mut columns: Vec<SqlServerColumnDesc> = Vec::new();
    let mut rows: Vec<Vec<SqlServerCell>> = Vec::new();
    let mut truncated = false;

    while let Some(item) = stream.try_next().await.map_err(map_tiberius_error)? {
        match item {
            QueryItem::Metadata(meta) => {
                if columns.is_empty() {
                    columns = meta
                        .columns()
                        .iter()
                        .map(|c| SqlServerColumnDesc {
                            name: c.name().to_owned(),
                            type_name: tiberius_column_type_name(c.column_type()).to_owned(),
                        })
                        .collect();
                }
            }
            QueryItem::Row(row) => {
                if columns.is_empty() {
                    columns = row
                        .columns()
                        .iter()
                        .map(|c| SqlServerColumnDesc {
                            name: c.name().to_owned(),
                            type_name: tiberius_column_type_name(c.column_type()).to_owned(),
                        })
                        .collect();
                }
                if rows.len() >= max_rows {
                    truncated = true;
                    break;
                }
                let mut cells = Vec::with_capacity(row.len());
                for (_col, data) in row.cells() {
                    cells.push(convert_tiberius_cell(data)?);
                }
                rows.push(cells);
            }
        }
    }

    Ok((SqlServerRowSet { columns, rows }, truncated))
}

fn map_tiberius_error(err: tiberius::error::Error) -> SqlServerSessionError {
    match err {
        tiberius::error::Error::Server(token) => SqlServerSessionError::Server {
            code: token.code(),
            class: token.class(),
            message: token.message().to_owned(),
        },
        other => SqlServerSessionError::Transport(other.to_string()),
    }
}

fn tiberius_column_type_name(ct: ColumnType) -> &'static str {
    match ct {
        ColumnType::Null => "NULL",
        ColumnType::Bit | ColumnType::Bitn => "BIT",
        ColumnType::Int1 => "TINYINT",
        ColumnType::Int2 => "SMALLINT",
        ColumnType::Int4 | ColumnType::Intn => "INT",
        ColumnType::Int8 => "BIGINT",
        ColumnType::Float4 => "REAL",
        ColumnType::Float8 | ColumnType::Floatn => "FLOAT",
        ColumnType::Money => "MONEY",
        ColumnType::Money4 => "SMALLMONEY",
        ColumnType::Decimaln => "DECIMAL",
        ColumnType::Numericn => "NUMERIC",
        ColumnType::Guid => "UNIQUEIDENTIFIER",
        ColumnType::Datetime | ColumnType::Datetimen => "DATETIME",
        ColumnType::Datetime4 => "SMALLDATETIME",
        ColumnType::Daten => "DATE",
        ColumnType::Timen => "TIME",
        ColumnType::Datetime2 => "DATETIME2",
        ColumnType::DatetimeOffsetn => "DATETIMEOFFSET",
        ColumnType::BigBinary => "BINARY",
        ColumnType::BigVarBin => "VARBINARY",
        ColumnType::Image => "IMAGE",
        ColumnType::BigChar => "CHAR",
        ColumnType::BigVarChar => "VARCHAR",
        ColumnType::NChar => "NCHAR",
        ColumnType::NVarchar => "NVARCHAR",
        ColumnType::Text => "TEXT",
        ColumnType::NText => "NTEXT",
        ColumnType::Xml => "XML",
        ColumnType::Udt => "UDT",
        ColumnType::SSVariant => "SQL_VARIANT",
    }
}

fn convert_tiberius_cell(
    data: &ColumnData<'static>,
) -> Result<SqlServerCell, SqlServerSessionError> {
    match data {
        ColumnData::U8(v) => Ok(v.map_or(SqlServerCell::Null, SqlServerCell::U8)),
        ColumnData::I16(v) => Ok(v.map_or(SqlServerCell::Null, SqlServerCell::I16)),
        ColumnData::I32(v) => Ok(v.map_or(SqlServerCell::Null, SqlServerCell::I32)),
        ColumnData::I64(v) => Ok(v.map_or(SqlServerCell::Null, SqlServerCell::I64)),
        ColumnData::F32(v) => Ok(v.map_or(SqlServerCell::Null, SqlServerCell::F32)),
        ColumnData::F64(v) => Ok(v.map_or(SqlServerCell::Null, SqlServerCell::F64)),
        ColumnData::Bit(v) => Ok(v.map_or(SqlServerCell::Null, SqlServerCell::Bool)),
        ColumnData::String(v) => Ok(v.as_ref().map_or(SqlServerCell::Null, |s| {
            SqlServerCell::String(s.to_string())
        })),
        ColumnData::Guid(v) => {
            Ok(v.map_or(SqlServerCell::Null, |u| SqlServerCell::Uuid(*u.as_bytes())))
        }
        ColumnData::Binary(v) => Ok(v
            .as_ref()
            .map_or(SqlServerCell::Null, |b| SqlServerCell::Bytes(b.to_vec()))),
        ColumnData::Numeric(v) => Ok(v.map_or(SqlServerCell::Null, |n| SqlServerCell::Decimal {
            value: n.value(),
            scale: n.scale(),
        })),
        ColumnData::Xml(v) => Ok(v.as_ref().map_or(SqlServerCell::Null, |x| {
            SqlServerCell::String(x.to_string())
        })),
        ColumnData::Date(_) => {
            let parsed = NaiveDate::from_sql(data).map_err(map_tiberius_error)?;
            Ok(parsed.map_or(SqlServerCell::Null, SqlServerCell::Date))
        }
        ColumnData::Time(_) => {
            let parsed = NaiveTime::from_sql(data).map_err(map_tiberius_error)?;
            Ok(parsed.map_or(SqlServerCell::Null, SqlServerCell::Time))
        }
        ColumnData::DateTime(_) | ColumnData::SmallDateTime(_) | ColumnData::DateTime2(_) => {
            let parsed = NaiveDateTime::from_sql(data).map_err(map_tiberius_error)?;
            Ok(parsed.map_or(SqlServerCell::Null, SqlServerCell::DateTime))
        }
        ColumnData::DateTimeOffset(_) => {
            let parsed = DateTime::<Utc>::from_sql(data).map_err(map_tiberius_error)?;
            Ok(parsed.map_or(SqlServerCell::Null, SqlServerCell::DateTimeOffset))
        }
    }
}
