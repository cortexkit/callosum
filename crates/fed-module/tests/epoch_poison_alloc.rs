use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
};

use cortexkit_store_types::{StorageBackend, StorageDescriptor};
use fed_module::store::FedStore;

thread_local! {
    static ALLOCATIONS: Cell<Option<usize>> = const { Cell::new(None) };
}

struct RecordingAllocator;

fn record_allocation() {
    let _ = ALLOCATIONS.try_with(|count| {
        if let Some(value) = count.get() {
            count.set(Some(value + 1));
        }
    });
}

unsafe impl GlobalAlloc for RecordingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            record_allocation();
        }
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        if !pointer.is_null() {
            record_allocation();
        }
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let pointer = unsafe { System.realloc(pointer, layout, size) };
        if !pointer.is_null() {
            record_allocation();
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: RecordingAllocator = RecordingAllocator;

fn allocations(operation: impl FnOnce()) -> usize {
    ALLOCATIONS.with(|count| count.set(Some(0)));
    operation();
    ALLOCATIONS.with(|count| count.replace(None).unwrap())
}

#[test]
fn epoch_poison_lookup_borrows_keys_without_allocating() {
    let dir = std::env::temp_dir().join(format!("poison-alloc-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let descriptor = StorageDescriptor {
        module_id: "callosum".into(),
        storage_namespace: "default".into(),
        isolation: cortexkit_store::Isolation::Module,
        backend: StorageBackend::Sqlite {
            path: dir.join("store.db").to_string_lossy().into_owned(),
        },
    };
    let store = FedStore::open(&descriptor).unwrap();
    store
        .poison_peer_epoch("peer-b", "epoch-2", "test")
        .unwrap();
    store
        .poison_peer_epoch("peer-a", "epoch-2", "test")
        .unwrap();
    store
        .poison_peer_epoch("peer-a", "epoch-1", "test")
        .unwrap();
    store
        .poison_peer_epoch("peer-a", "epoch-1", "replay")
        .unwrap();
    let expected = vec![
        ("peer-a".to_owned(), "epoch-1".to_owned()),
        ("peer-a".to_owned(), "epoch-2".to_owned()),
        ("peer-b".to_owned(), "epoch-2".to_owned()),
    ];
    assert_eq!(store.poisoned_peer_epochs().unwrap(), expected);
    let allocated = allocations(|| {
        for _ in 0..100 {
            assert!(store.is_peer_epoch_poisoned("peer-a", "epoch-1"));
            assert!(!store.is_peer_epoch_poisoned("peer-a", "fresh-epoch"));
            assert!(!store.is_peer_epoch_poisoned("unknown-peer", "epoch-1"));
        }
    });
    eprintln!("epoch poison cache allocations for 300 lookups: {allocated}");
    assert_eq!(allocated, 0, "epoch poison lookup must not allocate");
    drop(store);
    let reopened = FedStore::open(&descriptor).unwrap();
    assert_eq!(reopened.poisoned_peer_epochs().unwrap(), expected);
    assert!(reopened.is_peer_epoch_poisoned("peer-a", "epoch-2"));
    assert!(!reopened.is_peer_epoch_poisoned("peer-b", "epoch-1"));
    drop(reopened);
    std::fs::remove_dir_all(dir).unwrap();
}
