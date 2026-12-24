#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use proptest::prelude::*;
use vault_crypto::{AttachmentKey, BlockRef, ItemRef, SealedItem, VaultKey, blob_hash};
use vault_model::*;
use vault_state::cbor::Value;

fn text(value: &str) -> Value {
    Value::Text(value.into())
}

fn clock(millis: u64, device: u8) -> Clock {
    Clock {
        millis,
        counter: 0,
        device_id: [device; 16],
    }
}

#[test]
fn later_edit_wins_even_if_the_clock_is_behind() {
    let mut fast = ClockSource::new([1; 16]);
    let mut slow = ClockSource::new([2; 16]);
    let mut item = Item::new();
    item.set("password", text("first"), fast.tick(9_000_000).unwrap())
        .unwrap();

    item.observe(&mut slow, 1_000);
    item.set("password", text("second"), slow.tick(1_000).unwrap())
        .unwrap();
    assert_eq!(item.text("password"), Some("second"));
    let old: Vec<_> = item.history("password").map(|(_, v)| v.clone()).collect();
    assert_eq!(old, [text("first")]);
}

#[test]
fn writes_from_the_past_are_rejected() {
    let mut item = Item::new();
    item.set("title", text("a"), clock(5, 1)).unwrap();
    assert_eq!(item.set("title", text("b"), clock(5, 1)), Err(Error::Clock));
    assert_eq!(item.set("title", text("b"), clock(4, 9)), Err(Error::Clock));
}

#[test]
fn concurrent_edits_keep_both_values() {
    let mut base = Item::new();
    base.set("notes", text("base"), clock(1, 1)).unwrap();
    let (mut a, mut b) = (base.clone(), base);
    a.set("notes", text("from a"), clock(10, 1)).unwrap();
    a.set("title", text("title"), clock(11, 1)).unwrap();
    b.set("notes", text("from b"), clock(12, 2)).unwrap();
    a.merge(&b);
    assert_eq!(a.text("notes"), Some("from b"));
    assert_eq!(a.text("title"), Some("title"));
    assert_eq!(a.history("notes").count(), 2);
}

#[test]
fn passkeys_are_only_created_or_removed() {
    let mut item = Item::new();
    let name = "passkey.0a";
    item.set(name, text("key"), clock(1, 1)).unwrap();
    let result = item.set(name, text("other"), clock(2, 1));
    assert_eq!(result, Err(Error::PasskeyExists));
    item.remove(name, clock(3, 1)).unwrap();
    assert_eq!(item.get(name), None);
    let result = item.set(name, text("other"), clock(4, 1));
    assert_eq!(result, Err(Error::PasskeyExists));
}

#[test]
fn others_cannot_replace_passkeys_either() {
    let name = "passkey.0a";
    let write = |value: Value, millis| {
        let mut item = Item::new();
        item.set(name, value, clock(millis, 2)).unwrap();
        item
    };
    let original = write(text("key"), 5);
    let mut item = original.clone();
    item.merge(&write(text("other"), 9));
    assert_eq!(item, original);

    // Someone else may not have applied the rule before they sent the item.
    let mut raw = Item::new();
    raw.set("passkez.0a", text("key"), clock(5, 2)).unwrap();
    raw.set("passkez.0a", text("other"), clock(9, 2)).unwrap();
    let mut encoded = raw.encode();
    let position = encoded.windows(7).position(|w| w == b"passkez").unwrap();
    encoded[position + 6] = b'y';
    assert_eq!(Item::decode(&encoded), Ok(original));

    item.merge(&write(Value::Null, 7));
    item.merge(&write(text("other"), 9));
    assert_eq!(item.get(name), None);
    let old: Vec<_> = item.history(name).map(|(_, value)| value).collect();
    assert_eq!(old, [&text("key")]);
}

#[test]
fn history_is_limited() {
    let mut item = Item::new();
    for n in 0..50 {
        item.set("password", text(&n.to_string()), clock(n, 1))
            .unwrap();
    }
    assert_eq!(item.history("password").count(), HISTORY);
    assert_eq!(Item::decode(&item.encode()), Ok(item));
}

#[test]
fn clocks_in_the_far_future_block_nobody() {
    let last = Clock {
        millis: (1 << 48) - 1,
        counter: (1 << 32) - 1,
        device_id: [9; 16],
    };
    let (now, mut source) = (1_000_000, ClockSource::new([1; 16]));
    let mut item = Item::new();
    item.set("title", text("blocked"), last).unwrap();
    item.observe(&mut source, now);
    let next = source.tick(now).unwrap();
    assert_eq!((next.millis, next.counter), (now, 0));

    assert_eq!(item.set("title", text("mine"), next), Err(Error::Clock));
    item.repair_clocks("title", &mut source, now).unwrap();
    let next = source.tick(now).unwrap();
    item.set("title", text("mine"), next).unwrap();
    assert_eq!(item.text("title"), Some("mine"));
    let old: Vec<_> = item.history("title").map(|(_, value)| value).collect();
    assert_eq!(old, [&text("blocked")]);

    // The same with one that is still plausible.
    let near = Clock {
        millis: now + 1000,
        ..last
    };
    source.observe(&near, now);
    let next = source.tick(now).unwrap();
    assert!(next > near);
    assert!(source.tick(now).unwrap() > next);
}

#[test]
fn clocks_out_of_range_are_rejected() {
    let mut item = Item::new();
    item.set("title", text("x"), clock(1 << 48, 1)).unwrap();
    assert_eq!(Item::decode(&item.encode()), Err(Error::Clock));
}

#[test]
fn sealed_items_hide_their_length() {
    let key = VaultKey::generate().unwrap();
    let position = ItemRef {
        vault_id: [1; 32],
        item_id: [2; 16],
        revision: 1,
    };
    let seal = |password: &str| {
        let mut item = Item::new();
        item.set("password", text(password), clock(1, 1)).unwrap();
        let sealed = item.seal(&key, &position).unwrap();
        let blob = SealedItem::decode(&sealed.encode()).unwrap();
        assert_eq!(Item::open(&blob, &key, &position), Ok(item));
        sealed.encode().len()
    };
    assert_eq!(seal("short"), seal(&"long".repeat(50)));
}

fn entry(revision: u64, blob: u8, deleted_at: Option<u64>) -> Entry {
    Entry {
        revision,
        blob: [blob; 32],
        deleted_at,
    }
}

fn list(entry: Option<Entry>) -> ItemList {
    ItemList {
        entries: entry.map(|e| ([1; 16], e)).into_iter().collect(),
    }
}

#[test]
fn list_is_bound_to_vault_and_seq() {
    let key = VaultKey::generate().unwrap();
    let list = list(Some(entry(1, 1, Some(5))));
    let (sealed, root) = list.seal(&key, &[1; 32], 4).unwrap();
    assert_eq!(root, blob_hash(&sealed));
    assert_eq!(ItemList::open(&sealed, &root, &key, &[1; 32], 4), Ok(list));
    let error = |vault: &[u8; 32], seq| ItemList::open(&sealed, &root, &key, vault, seq).is_err();
    assert!(error(&[2; 32], 4));
    assert!(error(&[1; 32], 3));
    let result = ItemList::open(&sealed, &[0; 32], &key, &[1; 32], 4);
    assert_eq!(result, Err(Error::HashMismatch));
}

#[test]
fn resolution_table() {
    use Resolution::*;
    let old = entry(1, 1, None);
    let edit = entry(2, 2, None);
    let other_edit = entry(2, 3, None);
    let deleted = entry(2, 1, Some(9));
    let gone = None;

    let cases = [
        // base, ours, theirs, expected
        (Some(Some(old)), Some(old), Some(old), Keep(old)),
        (Some(Some(old)), Some(edit), Some(old), Keep(edit)),
        (Some(Some(old)), Some(old), Some(edit), Keep(edit)),
        (Some(Some(old)), Some(old), Some(deleted), Keep(deleted)),
        (Some(Some(old)), Some(old), gone, Remove),
        (Some(Some(old)), Some(edit), gone, Keep(edit)),
        (Some(Some(old)), Some(edit), Some(deleted), Keep(edit)),
        (Some(Some(old)), Some(deleted), Some(edit), Keep(edit)),
        (Some(None), Some(old), gone, Keep(old)),
        (None, Some(old), Some(deleted), Keep(old)),
        (None, gone, Some(old), Keep(old)),
        (
            Some(Some(old)),
            Some(edit),
            Some(other_edit),
            Merge {
                ours: edit,
                theirs: other_edit,
            },
        ),
    ];
    for (base, ours, theirs, expected) in cases {
        let base = base.map(list);
        let result = resolve(base.as_ref(), &list(ours), &list(theirs));
        assert_eq!(result[&[1; 16]], expected, "{base:?} {ours:?} {theirs:?}");
    }
}

#[test]
fn attachment_blocks_are_bound_to_their_position() {
    let key = AttachmentKey::generate().unwrap();
    let position = |number, last| BlockRef {
        vault_id: [1; 32],
        item_id: [2; 16],
        attachment_id: [3; 16],
        number,
        last,
    };
    let seal = |number, last, content: &[u8]| {
        Attachment::seal_block(&key, &position(number, last), content).unwrap()
    };
    let first = seal(0, false, &vec![7; Attachment::BLOCK]);
    let last = seal(1, true, b"end");
    let attachment = Attachment {
        id: [3; 16],
        name: "scan.pdf".into(),
        size: Attachment::BLOCK as u64 + 3,
        key: key.clone(),
        blocks: vec![blob_hash(&first), blob_hash(&last)],
    };
    let name = Attachment::field_name(&attachment.id);
    let read = Attachment::from_field(&name, &attachment.to_value()).unwrap();
    let open = |vault, item, number, block: &[u8]| read.open_block(vault, item, number, block);
    assert_eq!(*open([1; 32], [2; 16], 1, &last).unwrap(), b"end");
    assert!(open([1; 32], [2; 16], 0, &first).is_ok());
    assert!(open([1; 32], [2; 16], 0, &last).is_err());
    assert!(open([1; 32], [2; 16], 1, &first).is_err());
    assert!(open([9; 32], [2; 16], 1, &last).is_err());
    assert!(open([1; 32], [9; 16], 1, &last).is_err());
    assert!(open([1; 32], [2; 16], 1, &seal(1, true, b"longer")).is_err());

    // The number of blocks has to match the size.
    for size in [
        0,
        Attachment::BLOCK as u64,
        2 * Attachment::BLOCK as u64 + 1,
    ] {
        let changed = Attachment {
            size,
            ..attachment.clone()
        };
        assert!(Attachment::from_field(&name, &changed.to_value()).is_none());
    }
    assert!(Attachment::from_field("attachment.+3", &attachment.to_value()).is_none());
}

fn items() -> impl Strategy<Value = Item> {
    let names = prop::sample::select(vec!["f0", "f1", "passkey.0a"]);
    let write = (names, 0..40u64, 0..3u8, 0..4u8);
    prop::collection::vec(write, 0..60).prop_map(|writes| {
        let mut item = Item::new();
        for (name, millis, device, value) in writes {
            let mut single = Item::new();
            let value = if value == 0 {
                Value::Null
            } else {
                text(&value.to_string())
            };
            single.set(name, value, clock(millis, device)).unwrap();
            item.merge(&single);
        }
        item
    })
}

fn merged(a: &Item, b: &Item) -> Item {
    let mut result = a.clone();
    result.merge(b);
    result
}

proptest! {
    #[test]
    fn merge_converges(a in items(), b in items(), c in items()) {
        prop_assert_eq!(merged(&a, &a), a.clone());
        prop_assert_eq!(merged(&a, &b), merged(&b, &a));
        prop_assert_eq!(merged(&merged(&a, &b), &c), merged(&a, &merged(&b, &c)));
        prop_assert_eq!(Item::decode(&a.encode()), Ok(a));
    }

    #[test]
    fn decoders_do_not_panic(input in prop::collection::vec(any::<u8>(), 0..200)) {
        let _ = Item::decode(&input);
        let _ = ItemList::decode(&input);
        let _ = SealedItem::decode(&input);
        let _ = vault_state::Signed::decode(&input);
    }
}
