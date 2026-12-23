// A context cannot be bound to a `PeerId` alone.
use convesso_core::handshake::Access;
use convesso_core::identity::PeerId;

fn bind(peer: PeerId) -> Access {
    Access::Bound { peer }
}

fn main() {}
