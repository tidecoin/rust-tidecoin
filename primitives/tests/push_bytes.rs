// SPDX-License-Identifier: CC0-1.0
#![cfg(feature = "alloc")]

use std::borrow::{Borrow, BorrowMut};
use tidecoin_primitives::script::{PushBytes, PushBytesBuf};

#[test]
fn borrowed_push_views_and_mutation_share_the_same_bytes() {
    assert!(PushBytes::empty().is_empty());
    assert_eq!(PushBytes::empty().len(), 0);
    let mut bytes = [3u8, 7, 11, 19];
    {
        let push: &mut PushBytes = bytes.as_mut_slice().try_into().unwrap();
        assert_eq!(push.len(), 4);
        assert!(!push.is_empty());
        assert_eq!(push.as_bytes(), [3, 7, 11, 19]);
        assert_eq!(AsRef::<[u8]>::as_ref(push), [3, 7, 11, 19]);
        push.as_mut_bytes()[1] = 23;
        AsMut::<[u8]>::as_mut(push)[2] = 31;
        push[0] = 2;
        assert_eq!(push[1..3].as_bytes(), [23, 31]);
        push[2..].as_mut_bytes()[1] = 41;
    }
    assert_eq!(bytes, [2, 23, 31, 41]);
    let push: &PushBytes = bytes.as_slice().try_into().unwrap();
    let mut owned = push.to_owned();
    owned.as_mut_push_bytes()[0] = 99;
    assert_eq!(push.as_bytes(), [2, 23, 31, 41]);
    assert_eq!(Vec::<u8>::from(owned), [99, 23, 31, 41]);
}

#[test]
fn owned_push_buffers_preserve_content_and_capacity_contracts() {
    let mut push = PushBytesBuf::with_capacity(32);
    assert!(push.is_empty());
    assert_eq!(push.len(), 0);
    assert!(push.capacity() >= 32);
    push.extend_from_slice(&[3, 7, 11]).unwrap();
    push.push(19).unwrap();
    assert_eq!(push.len(), 4);
    assert!(!push.is_empty());
    let additional = push.capacity() + 16;
    push.reserve(additional);
    assert!(push.capacity() >= 4 + additional);
    assert_eq!(AsRef::<[u8]>::as_ref(&push), [3, 7, 11, 19]);
    assert_eq!(Borrow::<PushBytes>::borrow(&push).as_bytes(), [3, 7, 11, 19]);
    BorrowMut::<PushBytes>::borrow_mut(&mut push)[0] = 23;
    AsMut::<PushBytes>::as_mut(&mut push)[1] = 29;
    assert_eq!(AsRef::<PushBytes>::as_ref(&push).as_bytes(), [23, 29, 11, 19]);
    assert_eq!(push.pop(), Some(19));
    assert_eq!(push.remove(1), 29);
    assert_eq!(push.as_bytes(), [23, 11]);
    push.truncate(1);
    assert_eq!(push.as_bytes(), [23]);
    push.truncate(10);
    assert_eq!(push.as_bytes(), [23]);
    push.clear();
    assert!(push.is_empty());
    assert_eq!(push.pop(), None);
    push.extend_from_slice(&[41, 43]).unwrap();
    assert_eq!(Vec::<u8>::from(push), [41, 43]);
}
