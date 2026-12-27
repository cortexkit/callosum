use super::*;
use fed_runtime::restore_status::{RestoreService, ServiceError, StatusStream};
use futures_util::StreamExt;
use serde_json::json;
use subc_client_rs::{test_support::ModuleHarness, RouteBindRequest, RouteHandle};
use subc_protocol::{BindIdentity, FrameType, Principal, RouteTarget};
use tokio::time::timeout;

struct HeldRestore;

#[async_trait::async_trait]
impl RestoreService for HeldRestore {
    async fn restore_status(&self) -> Result<Value, ServiceError> {
        Ok(json!({"recent": []}))
    }

    async fn restore_watch(&self) -> Result<StatusStream, ServiceError> {
        Ok(Box::pin(
            futures_util::stream::iter([json!({"recent": []})])
                .chain(futures_util::stream::pending()),
        ))
    }

    async fn restore_todo(&self, _: &str, _: bool) -> Result<(), ServiceError> {
        panic!("the watch pool test does not write a task")
    }
}

#[tokio::test]
async fn management_watch_pool_leaves_room_for_a_query() {
    // The SDK's default pool holds 64 requests across the connection.
    const DEFAULT_POOL: u16 = 64;
    const HANG_GUARD: Duration = Duration::from_secs(30);

    let root = temp_dir("watch-pool");
    let handler = test_handler();
    let store = Arc::new(FedStore::open(&descriptor(&root)).unwrap());
    let open_store = Arc::downgrade(&store);
    *handler.state.store.lock().unwrap() = Some(store);
    assert!(handler
        .state
        .restore_service
        .set(Arc::new(HeldRestore))
        .is_ok());
    let state = handler.state;
    let mut module = ModuleHarness::start(
        move |_| FedModuleHandler {
            state: Arc::clone(&state),
        },
        vec![],
    )
    .await;
    let bind = |channel| {
        RouteBindRequest::new(
            RouteHandle::detached(channel, 1),
            RouteTarget::ManagementSurface {
                module_id: "callosum".into(),
            },
            BindIdentity::new("test", "watch-pool"),
        )
        .with_principal(Principal::Direct)
    };
    let request = |method| serde_json::to_vec(&json!({"method": method, "params": {}})).unwrap();

    for channel in 1..=DEFAULT_POOL {
        let route = module.bind_route(bind(channel)).await;
        let corr = module
            .send_request(route, request(restore_status::WATCH))
            .await;
        timeout(HANG_GUARD, async {
            loop {
                let frame = module.next_frame().await.expect("module still serving");
                if frame.header.channel == route.channel && frame.header.corr == corr {
                    assert_eq!(frame.header.ty, FrameType::StreamData);
                    break;
                }
            }
        })
        .await
        .expect("watch begins before using another slot");
    }

    let route = module.bind_route(bind(DEFAULT_POOL + 1)).await;
    let corr = module
        .send_request(route, request(restore_status::READ))
        .await;
    let reply = timeout(HANG_GUARD, module.read_reply(route, corr))
        .await
        .expect("an ordinary query must finish while all watches stay open");
    assert_eq!(reply.header.ty, FrameType::Response);
    assert_eq!(
        serde_json::from_slice::<Value>(&reply.body).unwrap(),
        json!({"recent": []})
    );
    module.shutdown().await;
    drop(module);
    // The cancelled watches let go of the store a moment later, and Windows
    // doesn't delete a file that is still open.
    timeout(HANG_GUARD, async {
        while open_store.strong_count() > 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the ended watches still hold the store");
    std::fs::remove_dir_all(root).unwrap();
}
