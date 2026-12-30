//! The payload tail of an Ironwood JoinSplit output: the last 32 bytes of its payload.
//!
//! Consensus does not interpret the payload, and neither does the server. A wallet can put a
//! tag in the tail that the receiver knows in advance, and the receiver then finds its payments
//! without a download of each full transaction. The tail of any other output is random filler.
//!
//! The `ironwood-payload-tails` feature selects the storage. Without it, [`payload_tail`]
//! returns `None`, so the stored and the served records stay byte-identical to records from
//! before the feature.

use crate::Digest;

/// `true` when this build stores the payload tails.
pub const ENABLED: bool = cfg!(feature = "ironwood-payload-tails");

/// Returns the last 32 bytes of `payload`, or `None` when this build does not store them.
///
/// It also returns `None` for a payload of less than 32 bytes. A decoded transaction has none.
///
/// ```
/// use ztreamer_chain::payload_tail::{ENABLED, payload_tail};
///
/// let payload = [[1; 32], [2; 32]].concat();
/// assert_eq!(payload_tail(&payload), ENABLED.then_some([2; 32]));
/// ```
pub fn payload_tail(payload: &[u8]) -> Option<Digest> {
    payload.last_chunk().copied().filter(|_| ENABLED)
}
