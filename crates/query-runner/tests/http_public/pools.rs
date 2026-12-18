//! The warehouse pool cache: sizes, swaps, concurrent opens, eviction and wake from suspend.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime};

use axum::http::{Method, StatusCode};
use parking_lot::Mutex;
use query_runner::config::{Engine, SharedConfig, Warehouse};
use query_runner::http::{Server, ServerOptions, warehouse_pool_size};
use query_runner::policy::Raw;
use query_runner::resume::{Detector, SUSPEND_THRESHOLD};
use query_runner::run::Executor;
use query_runner::{egress, policy};
use serde_json::json;
use tokio::sync::Notify;

use super::{FnFactory, StubExecutor, TEST_KEY, build_server, send_request, test_snapshot};

#[test]
fn warehouse_pool_size_caps_connections_at_four() {
    let cases = [(0, 4), (1, 1), (2, 2), (4, 4), (8, 4), (16, 4)];
    for (concurrency, expected) in cases {
        assert_eq!(
            warehouse_pool_size(concurrency),
            expected,
            "concurrency {concurrency}"
        );
    }
}

#[tokio::test]
async fn swap_closes_stale_pool_and_keys_pool_by_warehouse_engine() {
    let pg = StubExecutor::new();
    let my = StubExecutor::new();
    let pg_ref = Arc::clone(&pg);
    let my_ref = Arc::clone(&my);
    let factory = Arc::new(FnFactory {
        func: move |wh: Warehouse, _concurrency: usize| {
            let pg = Arc::clone(&pg_ref);
            let my = Arc::clone(&my_ref);
            async move {
                if wh.engine == Engine::Mysql {
                    Ok(my as Arc<dyn Executor>)
                } else {
                    Ok(pg as Arc<dyn Executor>)
                }
            }
        },
    });
    let (server, _, _) = build_server(test_snapshot(), factory);
    let app = server.public_router();

    let (status, _, _) = send_request(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({"request_id": "req_pg", "tenant_id": "org", "source": "warehouse_main", "sql": "SELECT id FROM public.orders"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let mut next = test_snapshot();
    next.warehouses.get_mut("warehouse_main").unwrap().engine = Engine::Mysql;
    next.policies.insert(
        "analytics".to_owned(),
        policy::compile(
            "open",
            Raw {
                default: Some("deny".to_owned()),
                allow_unpoliced_backends: true,
                ..Raw::default()
            },
        )
        .unwrap(),
    );
    server.swap(next).await;
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(
        pg.is_closed(),
        "stale postgres pool must close after engine change"
    );

    let (status, _, _) = send_request(
        &app,
        Method::POST,
        "/v1/sql",
        Some(TEST_KEY),
        None,
        Some(json!({"request_id": "req_my", "tenant_id": "org", "source": "warehouse_main", "sql": "SELECT id FROM orders"})),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(my.last_sql(), "SELECT id FROM orders");
}

#[tokio::test]
async fn executor_deduplicates_concurrent_opens_for_the_same_warehouse() {
    let opens = Arc::new(AtomicUsize::new(0));
    let opens_clone = Arc::clone(&opens);
    let block = Arc::new(Notify::new());
    let block_clone = Arc::clone(&block);
    let entered = Arc::new(Notify::new());
    let entered_clone = Arc::clone(&entered);

    let factory = Arc::new(FnFactory {
        func: move |_wh: Warehouse, _concurrency: usize| {
            let opens = Arc::clone(&opens_clone);
            let block = Arc::clone(&block_clone);
            let entered = Arc::clone(&entered_clone);
            async move {
                opens.fetch_add(1, Ordering::SeqCst);
                entered.notify_one();
                block.notified().await;
                Ok(StubExecutor::new() as Arc<dyn Executor>)
            }
        },
    });
    let (server, _, _) = build_server(test_snapshot(), factory);
    let warehouse = Warehouse {
        enabled: true,
        name: "wh1".to_owned(),
        engine: Engine::Postgresql,
        dsn: "postgres://localhost/db".to_owned(),
        schemas: vec!["public".to_owned()],
        memory_limit: None,
        threads: None,
        egress: egress::Mode::Any,
    };

    let mut handles = Vec::new();
    for _ in 0..5 {
        let srv = server.clone();
        let wh = warehouse.clone();
        handles.push(tokio::spawn(async move { srv.executor_for(&wh).await }));
    }
    entered.notified().await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    block.notify_waiters();

    for handle in handles {
        assert!(handle.await.unwrap().is_ok());
    }
    assert_eq!(opens.load(Ordering::SeqCst), 1);
    server.close();
}

#[tokio::test]
async fn a_wake_from_suspend_closes_and_reopens_warehouse_pools() {
    let opens = Arc::new(AtomicUsize::new(0));
    let opened: Arc<Mutex<Vec<Arc<StubExecutor>>>> = Arc::new(Mutex::new(Vec::new()));
    let (opens_clone, opened_clone) = (Arc::clone(&opens), Arc::clone(&opened));
    let factory = Arc::new(FnFactory {
        func: move |_wh: Warehouse, _concurrency: usize| {
            let opens = Arc::clone(&opens_clone);
            let opened = Arc::clone(&opened_clone);
            async move {
                opens.fetch_add(1, Ordering::SeqCst);
                let exec = StubExecutor::new();
                opened.lock().push(Arc::clone(&exec));
                Ok(exec as Arc<dyn Executor>)
            }
        },
    });
    let detector: &'static Detector = Box::leak(Box::new(Detector::new(SUSPEND_THRESHOLD)));
    let server = Server::new(
        ServerOptions::new(SharedConfig::new(test_snapshot()))
            .with_executor_factory(factory)
            .with_wake_detector(detector),
    );
    let warehouse = Warehouse {
        enabled: true,
        name: "wh1".to_owned(),
        engine: Engine::Postgresql,
        dsn: "postgres://localhost/db".to_owned(),
        schemas: vec!["public".to_owned()],
        memory_limit: None,
        threads: None,
        egress: egress::Mode::Any,
    };

    server.executor_for(&warehouse).await.unwrap();
    server.executor_for(&warehouse).await.unwrap();
    assert_eq!(opens.load(Ordering::SeqCst), 1, "awake: the pool is reused");

    // The wall clock jumps an hour ahead of the monotonic clock, as after a suspend.
    detector.observe(
        SystemTime::now() + Duration::from_secs(3600),
        Instant::now(),
    );
    server.executor_for(&warehouse).await.unwrap();
    server.executor_for(&warehouse).await.unwrap();
    assert_eq!(
        opens.load(Ordering::SeqCst),
        2,
        "one wake reopens the pool once"
    );

    let first = Arc::clone(&opened.lock()[0]);
    for _ in 0..50 {
        if first.state.lock().closed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(first.state.lock().closed, "the pool that slept is closed");
    server.close();
}

#[tokio::test]
async fn executor_evicted_during_open_returns_error_and_closes_executor() {
    let entered = Arc::new(Notify::new());
    let entered_clone = Arc::clone(&entered);
    let unblock = Arc::new(Notify::new());
    let unblock_clone = Arc::clone(&unblock);
    let exec = StubExecutor::new();
    let exec_clone = Arc::clone(&exec);

    let factory = Arc::new(FnFactory {
        func: move |_wh: Warehouse, _concurrency: usize| {
            let entered = Arc::clone(&entered_clone);
            let unblock = Arc::clone(&unblock_clone);
            let exec = Arc::clone(&exec_clone);
            async move {
                entered.notify_one();
                unblock.notified().await;
                Ok(exec as Arc<dyn Executor>)
            }
        },
    });
    let (server, _, _) = build_server(test_snapshot(), factory);
    let warehouse = Warehouse {
        enabled: true,
        name: "wh1".to_owned(),
        engine: Engine::Postgresql,
        dsn: "postgres://localhost/db".to_owned(),
        schemas: vec!["public".to_owned()],
        memory_limit: None,
        threads: None,
        egress: egress::Mode::Any,
    };

    let srv = server.clone();
    let wh = warehouse.clone();
    let open_task = tokio::spawn(async move { srv.executor_for(&wh).await });
    entered.notified().await;

    let mut empty_snap = test_snapshot();
    empty_snap.warehouses.clear();
    server.swap(empty_snap).await;

    unblock.notify_one();
    let err = open_task
        .await
        .unwrap()
        .err()
        .expect("evicted open must return error");
    assert!(
        err.to_string().contains("evicted"),
        "expected evicted error, got {err}"
    );
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(exec.is_closed(), "evicted executor must be closed");
}
