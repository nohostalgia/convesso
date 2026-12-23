// An acceptance cannot leave out how the peer is authenticated.
use convesso_core::handshake::Decision;

fn accept() -> Decision {
    Decision::Accept { psk: None }
}

fn main() {}
