//! The convesso driver for microcontrollers, on Embassy.
//!
//! A driver does only input and output (`DESIGN.md §5`): it hands
//! the no_std core what its sockets receive, sends what the core outputs on
//! the path the core names, opens and closes the relay link when the core says
//! so, and wakes the core at its deadlines. Every protocol decision is the
//! core's, so this driver and the tokio one behave alike.
//!
//! It allocates nothing: every buffer is the integrator's, and the node's
//! state is a [`Slot`] the integrator declares as a `static`, built at compile
//! time and filled in place by [`start`], so that it never crosses the stack
//! (`DESIGN.md §2`). It reaches the
//! network through the [`socket`] interface, implemented over `embassy-net`
//! (feature `embassy-net`, on by default), so that a network with its own
//! TCP/IP stack can be plugged in later. The device is given its identity and
//! its static ML-KEM key, as a [`record`]; its entropy is the chip's
//! generator, as a [`rng::SecureRng`]. The runner answers the upgrade's KEM
//! operations (`PROTOCOL.md §3`) itself, with mlkem-native ([`kem`]).

#![no_std]
#![forbid(unsafe_code)]

mod events;
pub mod kem;
#[cfg(feature = "embassy-net")]
pub mod net;
mod node;
pub mod record;
pub mod rng;
pub mod socket;

pub use events::{ContextEvent, ENTRIES, HELD, NODE_ENTRIES, NODE_HELD, NodeError, NodeEvent};
pub use kem::{KeyStore, KnownKeys, PeerKey, PqKey};
pub use node::{
    Access, Config, Context, ContextEvents, ContextOptions, ContextSlot, DIRECT_PATH_MAX, DROPPED,
    EVENTS_LEN, Events, Node, RelayLocation, Runner, Slot, StartError, Stats, start,
};
