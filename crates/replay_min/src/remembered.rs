// SPDX-License-Identifier: Apache-2.0

//! What is found out once and then remembered as long as bhf runs.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{LazyLock, Mutex, PoisonError};

pub(crate) type Remembered<K, V> = LazyLock<Mutex<HashMap<K, V>>>;

/// What `known` has for `key`, else what `find` finds out, which it then keeps.
/// Two threads that ask at once may both find it out.
pub(crate) fn remembered<K: Eq + Hash, V: Clone>(
    known: &Mutex<HashMap<K, V>>,
    key: K,
    find: impl FnOnce(&K) -> V,
) -> V {
    let known = || known.lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(value) = known().get(&key) {
        return value.clone();
    }
    let value = find(&key);
    known().insert(key, value.clone());
    value
}
