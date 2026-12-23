// A `PeerId` does not convert into a `BoundPq`.
use convesso_core::identity::PeerId;
use convesso_core::pq::BoundPq;

fn bind(peer: PeerId) -> BoundPq {
    peer.into()
}

fn main() {}
