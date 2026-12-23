//! Reliable messages over convesso sessions (`PROTOCOL.md §8`).
//!
//! One ordered channel per session (peer and context): messages arrive whole,
//! once and in order, beside the session's datagrams, which never wait for
//! them. The channel is carried by two inner types of the session's packets,
//! `0x06` (data) and `0x07` (acknowledgement), which the core carries without
//! reading.
//!
//! ```text
//!  application --> Channels --frames--> Endpoint (core) --packets--> network
//!                     ^                                      |
//!                     +------------ Event::Frame ------------+
//! ```
//!
//! Optional, sans-IO and `no_std`: time comes in, frames and deadlines go
//! out. Every buffer comes from a [`config::StreamConfig`]: fixed arrays on a
//! microcontroller, growable behind the `alloc` feature on a server. An
//! application that does not link this crate pays nothing for it.
//!
//! The algorithms are standard ones: the retransmission timeout of RFC 6298,
//! NewReno (RFC 5681, RFC 6582), loss detected at three later fragments
//! acknowledged (RFC 6675), the initial window of RFC 6928, serial-number
//! arithmetic (RFC 1982). Only the frames are this crate's own.
//!
//! A driver holds a [`Channels`] beside its endpoint:
//! - [`Channels::send_message`] for the application;
//! - every core `Event::Frame` to [`Channels::handle_frame`];
//! - [`Channels::poll`] until it says [`Poll::Wait`] or [`Poll::Idle`]: each
//!   [`Poll::SendFrame`] to the core's `Endpoint::send_frame`, and a refusal
//!   back to [`Channels::frame_refused`]; each [`Poll::Dial`] to the core's
//!   `Endpoint::connect`;
//! - the core's `Closed` and `ReopenFailed` to [`Channels::session_closed`] and
//!   [`Channels::reopen_failed`];
//! - each connection to [`Channels::session_opened`], with whether the
//!   session awaits the application's vouch, and each vouch taken to
//!   [`Channels::vouched`].
//!
//! A reader that takes different peers' messages at different speeds makes
//! its `Channels` [`Channels::with_credit`] and grants each channel the bytes
//! it can take with [`Channels::grant`] (`DESIGN.md §8`). A channel short of
//! credit keeps its message and its window closes, so only its own sender
//! waits.

#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

mod channel;
pub mod config;
pub mod frame;
mod index;

// For `config!`, so that a crate using it need not name the core.
#[doc(hidden)]
pub use convesso_core as __core;

use convesso_core::endpoint::FrameKind;
use convesso_core::handshake::{Context, DialError, Entropy};
use convesso_core::identity::{Address, PeerId};
use convesso_core::storage::{Maybe, Table};
use convesso_core::time::Instant;

pub use channel::{
    ACK_DELAY, ChannelState, ELEMENT_COST, INITIAL_PEER_WINDOW, INITIAL_RTO, INITIAL_WINDOW,
    KEYS_RETRY, KEYS_RETRY_MAX, MAX_RTO, MIN_RTO, NO_PROGRESS, RESET_ANSWER_EVERY, Reason,
    SendError, Sent, Stored,
};
use channel::{Channel, Emitted, Output};
use config::{Key, StreamConfig};
use index::Indexed;

/// Something the application should know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event<'a> {
    /// A whole message, in order. Delivered whether or not its session is
    /// vouched for: see [`Channels`] on a session that awaits a vouch.
    Message {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// Its bytes, valid until the next call.
        data: &'a [u8],
    },
    /// Room opened in a send buffer that refused a message.
    Writable {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
    },
    /// A channel was reset: everything it held is gone, both ways.
    Reset {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// Why.
        reason: Reason,
    },
}

/// What [`Channels::poll`] produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Poll<'a> {
    /// Send the first `len` bytes of the output buffer as a stream frame of
    /// `kind`, with the core's `Endpoint::send_frame`.
    SendFrame {
        /// The peer.
        peer: PeerId,
        /// The context.
        context: Context,
        /// Which frame.
        kind: FrameKind,
        /// How many bytes.
        len: usize,
    },
    /// Tell the application.
    Event(Event<'a>),
    /// Reopen the session, with the core's `Endpoint::connect`.
    Dial {
        /// The peer's address.
        address: Address,
        /// The context.
        context: Context,
    },
    /// Nothing until this instant, unless something arrives.
    Wait(Instant),
    /// Nothing until something arrives: no channel has anything to deliver
    /// or to acknowledge.
    Idle,
}

/// What one context's channels take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Limits {
    max_message: usize,
    credit: bool,
}

impl convesso_core::storage::Empty for Limits {
    const EMPTY: Self = Self {
        max_message: 0,
        credit: false,
    };
}

/// Every channel of an endpoint.
///
/// On a session opened under `VerifyUpperLayer` and not yet vouched for
/// (the core's `Endpoint::awaits_vouch`), the channels hold back what they
/// send from an earlier session until [`Channels::vouched`], but deliver
/// what they receive as it arrives: they do not hold received messages for
/// the vouch. Who sent a message received before the vouch is authenticated
/// only classically, and under threat B may be an impostor; the application
/// uses it only for its own verification, and treats none of it as the
/// peer's data until it has vouched (`PROTOCOL.md §5`, §8).
pub struct Channels<C: StreamConfig> {
    /// The channels, with the index of what is due among them.
    table: Indexed<C>,
    /// The contexts given limits of their own.
    contexts: C::Contexts<Limits>,
    /// The frame handed out by the last poll, until the next call.
    emitted: Maybe<(Key, Emitted)>,
    /// Where the last poll stopped, so that every channel gets its turn.
    cursor: Option<Key>,
    /// Whether delivery credit is on.
    credit: bool,
}

impl<C: StreamConfig> Default for Channels<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C: StreamConfig> Channels<C> {
    /// Sizes the tables of channels with none yet, for a configuration whose
    /// number of channels is given when they start ([`config::Boot`]): each
    /// table is allocated once, here, and never grown or freed. Reads
    /// `sizes.channels` and `sizes.contexts`; a configuration sized when it is
    /// built ignores it, and so do channels that hold any.
    pub fn reserve(&mut self, sizes: &config::Sizes) {
        if self.table.len() > 0 {
            return;
        }
        self.table.reserve(sizes.channels);
        self.contexts.reserve(sizes.contexts);
    }

    /// No channel yet; every message is handed out as soon as the driver can
    /// deliver it.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            table: Indexed::EMPTY,
            contexts: <C::Contexts<Limits> as Table<Context, Limits>>::EMPTY,
            emitted: Maybe::None,
            cursor: None,
            credit: false,
        }
    }

    /// No channel yet, with delivery credit on: a channel hands out a message
    /// only when its credit covers the message's length plus
    /// [`ELEMENT_COST`], and spends that. A channel starts with no credit,
    /// and returns to none when it is reset or its session closes.
    #[must_use]
    pub const fn with_credit() -> Self {
        Self {
            table: Indexed::EMPTY,
            contexts: <C::Contexts<Limits> as Table<Context, Limits>>::EMPTY,
            emitted: Maybe::None,
            cursor: None,
            credit: true,
        }
    }

    /// Gives `context` limits of its own: a largest message, at most the
    /// configuration's (`None`: the configuration's), and whether delivery
    /// credit is on in it. Its channels, those made from now on and those
    /// already there, advertise that largest message in their
    /// acknowledgements, refuse a larger one from the application, and reset
    /// a channel whose peer announces a larger one. A context given none takes
    /// the configuration's largest message and the credit mode these channels
    /// were made with.
    ///
    /// # Errors
    ///
    /// [`SendError::TooLarge`] for a largest message over the
    /// configuration's, [`SendError::TableFull`] when the configuration's
    /// contexts table is full, and [`SendError::ContextTooLong`].
    pub fn set_context(
        &mut self,
        context: &[u8],
        max_message: Option<usize>,
        credit: bool,
    ) -> Result<(), SendError> {
        self.confirm();
        let context = Context::new(context).map_err(|_| SendError::ContextTooLong)?;
        let max_message = max_message.unwrap_or(C::MAX_MESSAGE);
        if max_message > C::MAX_MESSAGE {
            return Err(SendError::TooLarge {
                size: max_message,
                max: C::MAX_MESSAGE,
            });
        }
        let limits = Limits {
            max_message,
            credit,
        };
        self.contexts
            .insert(context, limits)
            .map_err(|_| SendError::TableFull)?;
        self.table.retain(|(_, in_context), channel| {
            if *in_context == context {
                channel.set_limits(credit, max_message);
            }
            true
        });
        Ok(())
    }

    /// Forgets the limits of `context`: channels made in it from now on take
    /// the configuration's.
    pub fn forget_context(&mut self, context: Context) {
        let _ = self.contexts.remove(&context);
    }

    /// This side closed `context`, and with it every session in it: each of
    /// its channels is reset, as on a close of its session, and its limits
    /// are forgotten.
    pub fn context_closed(&mut self, context: Context, code: u16) {
        self.confirm();
        self.table.retain(|(_, in_context), channel| {
            if *in_context == context {
                channel.reset(Reason::SessionClosed { code });
            }
            true
        });
        self.forget_context(context);
    }

    /// The limits of `context`'s channels.
    fn limits(&self, context: &Context) -> Limits {
        self.contexts.get(context).copied().unwrap_or(Limits {
            max_message: C::MAX_MESSAGE,
            credit: self.credit,
        })
    }

    /// The frame handed out last left: its channel's session has keys.
    fn confirm(&mut self) {
        if let Some((key, _)) = self.emitted.take()
            && let Some(channel) = self.table.get_mut(&key)
        {
            channel.sent();
        }
    }

    /// The channel of `key`, made if there is none: in a free slot, or in
    /// the slot of a channel that holds nothing but a past reset. It is made
    /// empty where it is kept, and then given its context's limits: a
    /// channel's buffers never cross the stack.
    fn channel(&mut self, key: Key) -> Result<&mut Channel<C>, SendError> {
        let limits = self.limits(&key.1);
        if self.table.get(&key).is_none() {
            if self.table.insert_empty(key).is_err() {
                let mut spent = None;
                self.table.for_each(|k, channel| {
                    if spent.is_none() && channel.is_spent() {
                        spent = Some(*k);
                    }
                });
                let Some(spent) = spent else {
                    return Err(SendError::TableFull);
                };
                self.table.discard(&spent);
                self.table
                    .insert_empty(key)
                    .map_err(|_| SendError::TableFull)?;
            }
            if let Some(channel) = self.table.get_mut(&key) {
                channel.open(limits.credit, limits.max_message);
            }
        }
        self.table.get_mut(&key).ok_or(SendError::TableFull)
    }

    /// Accepts `message` for `peer` in `context`. With `address`, the channel
    /// can reopen the session when it falls dormant; without, it waits for
    /// the peer to reopen it, as the core does for datagrams.
    ///
    /// # Errors
    ///
    /// [`SendError::TooLarge`] for a message over this side's or the peer's
    /// maximum, [`SendError::Empty`], [`SendError::Full`] when the send
    /// buffer has no room ([`Event::Writable`] follows),
    /// [`SendError::TableFull`] when every channel slot is in use, and
    /// [`SendError::ContextTooLong`].
    #[allow(
        clippy::too_many_arguments,
        reason = "the sans-IO inputs: peer, address, context, message, time, entropy"
    )]
    pub fn send_message(
        &mut self,
        peer: PeerId,
        address: Option<&Address>,
        context: &[u8],
        message: &[u8],
        now: Instant,
        entropy: &mut impl Entropy,
    ) -> Result<(), SendError> {
        self.confirm();
        let context = Context::new(context).map_err(|_| SendError::ContextTooLong)?;
        let channel = self.channel((peer, context))?;
        if let Some(address) = address {
            channel.set_address(*address);
        }
        channel.send(message, now, entropy)
    }

    /// Adds `bytes` to the delivery credit of `peer`'s channel in `context`,
    /// making the channel if there is none. Nothing with credit off in that
    /// context.
    ///
    /// # Errors
    ///
    /// [`SendError::TableFull`] when no channel slot is free, and
    /// [`SendError::ContextTooLong`], as for [`Channels::send_message`].
    pub fn grant(&mut self, peer: PeerId, context: &[u8], bytes: usize) -> Result<(), SendError> {
        self.confirm();
        let context = Context::new(context).map_err(|_| SendError::ContextTooLong)?;
        if !self.limits(&context).credit {
            return Ok(());
        }
        self.channel((peer, context))?.grant(bytes);
        Ok(())
    }

    /// Takes a stream frame the core handed up. A malformed frame is ignored
    /// whole; outputs come from [`Channels::poll`].
    pub fn handle_frame(
        &mut self,
        peer: PeerId,
        context: Context,
        kind: FrameKind,
        frame: &[u8],
        now: Instant,
    ) {
        self.confirm();
        let key = (peer, context);
        match kind {
            FrameKind::Data => {
                let Ok(data) = frame::Data::decode(frame) else {
                    return;
                };
                if let Ok(channel) = self.channel(key) {
                    channel.handle_data(&data, now);
                }
            }
            FrameKind::Ack => {
                let Ok(ack) = frame::Ack::decode(frame) else {
                    return;
                };
                if let Some(channel) = self.table.get_mut(&key) {
                    channel.handle_ack(&ack, now);
                }
            }
        }
    }

    /// The core refused the frame of the last [`Poll::SendFrame`]: its
    /// session has no keys. The channel tries again shortly, and asks for a
    /// dial when it knows the peer's address.
    pub fn frame_refused(&mut self, now: Instant) {
        if let Some((key, emitted)) = self.emitted.take()
            && let Some(channel) = self.table.get_mut(&key)
        {
            channel.refused(emitted, now);
        }
    }

    /// How many channels are held.
    #[must_use]
    pub fn channel_count(&self) -> usize {
        self.table.len()
    }

    /// The bytes a channel holds, both ways, if it exists: what its
    /// configuration bounds.
    #[must_use]
    pub fn memory(&self, peer: PeerId, context: Context) -> Option<usize> {
        self.table
            .get(&(peer, context))
            .map(channel::Channel::memory)
    }

    /// A snapshot of a channel's state, if it exists: for tests and
    /// diagnostics.
    #[must_use]
    pub fn inspect(&self, peer: PeerId, context: Context) -> Option<ChannelState> {
        self.table
            .get(&(peer, context))
            .map(channel::Channel::state)
    }

    /// The session closed: its channel is reset.
    pub fn session_closed(&mut self, peer: PeerId, context: Context, code: u16) {
        self.confirm();
        if let Some(channel) = self.table.get_mut(&(peer, context)) {
            channel.reset(Reason::SessionClosed { code });
        }
    }

    /// `peer`'s session in `context` went idle: its channel retires the
    /// incarnations with nothing outstanding, and is forgotten if it then
    /// holds nothing (`PROTOCOL.md §8`). How many channels a server holds then
    /// follows the channels in use, not the peers it met.
    pub fn session_idle(&mut self, peer: PeerId, context: Context, entropy: &mut impl Entropy) {
        self.confirm();
        let key = (peer, context);
        let forget = self.table.get_mut(&key).is_some_and(|channel| {
            channel.session_ended(entropy);
            channel.is_idle()
        });
        if forget {
            self.table.discard(&key);
        }
    }

    /// A session with `peer` in `context` opened, or a new one replaced one
    /// that still had keys: its channel retires the incarnations with
    /// nothing outstanding, as at [`Self::session_idle`], and is kept, since
    /// old keys may still open packets in flight and their frames must
    /// change nothing.
    ///
    /// `awaits_vouch` is the core's `Endpoint::awaits_vouch` for the
    /// session: opened under `VerifyUpperLayer` and not vouched for yet.
    /// Then what the channel carries from an earlier session is not sent
    /// until [`Self::vouched`]: the peer of the new session may not be the
    /// one that data was meant for (`PROTOCOL.md §8`).
    pub fn session_opened(
        &mut self,
        peer: PeerId,
        context: Context,
        awaits_vouch: bool,
        entropy: &mut impl Entropy,
    ) {
        self.confirm();
        if let Some(channel) = self.table.get_mut(&(peer, context)) {
            channel.session_ended(entropy);
            if awaits_vouch {
                channel.await_vouch();
            }
        }
    }

    /// The application vouched for the session with `peer` in `context`
    /// (the core's `Endpoint::vouch` returned `true`): what its channel held
    /// back for the vouch is sent.
    pub fn vouched(&mut self, peer: PeerId, context: Context) {
        self.confirm();
        if let Some(channel) = self.table.get_mut(&(peer, context)) {
            channel.vouched();
        }
    }

    /// Resets `peer`'s channel in `context` on this side, as a reader that
    /// gives it up does: everything it holds is dropped, both ways, its
    /// credit returns to none, and no event is raised here. The peer, if it
    /// has sent on the channel, is told with an acknowledgement carrying
    /// RESET, sent again at most once a second while it goes on sending on
    /// that incarnation. Nothing if there is no channel.
    pub fn reset_here(&mut self, peer: PeerId, context: Context, now: Instant) {
        self.confirm();
        if let Some(channel) = self.table.get_mut(&(peer, context)) {
            channel.reset_here(now);
        }
    }

    /// A dial of the session failed. A channel waiting for the session's keys
    /// is reset; one whose session still has keys, its renewal having failed,
    /// is not.
    pub fn reopen_failed(&mut self, peer: PeerId, context: Context, error: DialError) {
        self.confirm();
        if let Some(channel) = self.table.get_mut(&(peer, context)) {
            channel.reopen_failed(error);
        }
    }

    /// The next thing to do at `now`: a frame written in `out` (at least
    /// [`frame::MAX_DATA_LEN`] bytes), an event, a dial, or how long to wait.
    ///
    /// Without `deliver`, no message is handed out: a driver whose event
    /// buffer has no room for one says so, and the messages wait here. The
    /// receive window closes and the sender waits, while acknowledgements,
    /// resets and every other output go on.
    pub fn poll(&mut self, now: Instant, deliver: bool, out: &mut [u8]) -> Poll<'_> {
        self.poll_with(now, |_| deliver, out)
    }

    /// As [`Channels::poll`], with whether the driver can deliver asked per
    /// context: a context whose reader has no room keeps its messages, and
    /// every other goes on.
    pub fn poll_with(
        &mut self,
        now: Instant,
        mut deliver: impl FnMut(&Context) -> bool,
        out: &mut [u8],
    ) -> Poll<'_> {
        self.confirm();
        self.table.refresh(now);
        let found = self.table.find(self.cursor, |key, channel| {
            let deliver = deliver(&key.1);
            match channel.output(now, deliver, out) {
                // A message the reader has no room for: the channel stays
                // ready, since only the reader's room changes that.
                Output::Nothing => Err(!deliver && channel.holds_message()),
                output => Ok(output),
            }
        });
        let Some(((peer, context), output)) = found else {
            #[cfg(test)]
            self.table
                .check(|key, channel| channel.output(now, deliver(&key.1), out) != Output::Nothing);
            return self.table.next_deadline().map_or(Poll::Idle, Poll::Wait);
        };
        self.cursor = Some((peer, context));
        match output {
            Output::Frame { kind, len, emitted } => {
                self.emitted = Maybe::Some(((peer, context), emitted));
                Poll::SendFrame {
                    peer,
                    context,
                    kind,
                    len,
                }
            }
            Output::Message(length) => {
                let data = self
                    .table
                    .get(&(peer, context))
                    .map_or(&[][..], |channel| channel.message(length));
                Poll::Event(Event::Message {
                    peer,
                    context,
                    data,
                })
            }
            Output::Writable => Poll::Event(Event::Writable { peer, context }),
            Output::Reset(reason) => Poll::Event(Event::Reset {
                peer,
                context,
                reason,
            }),
            Output::Dial(address) => Poll::Dial { address, context },
            Output::Nothing => Poll::Idle,
        }
    }
}
