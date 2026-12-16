// ─────────────────────────────────────────────────────────────
// src/network/p2p_001_transport.rs
// ─────────────────────────────────────────────────────────────

use libp2p::{
    PeerId, Transport,
    core::{
        muxing::StreamMuxerBox,
        transport::{Boxed, timeout::TransportTimeout},
        upgrade,
    },
    identity::Keypair,
    noise, tcp, yamux,
};
use std::time::Duration;

/// Defensive, fail-fast limits for the transport layer.
const TRANSPORT_TIMEOUT: Duration = Duration::from_secs(20);

/// Maximum number of concurrent Yamux substreams per connection.
const YAMUX_MAX_NUM_STREAMS: usize = 1024;

/// Build a TCP ✕ Noise ✕ Yamux transport.
pub fn build_transport(keypair: Keypair) -> anyhow::Result<Boxed<(PeerId, StreamMuxerBox)>> {
    // Base TCP transport (Tokio)
    let base = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));

    // hard timeout to inbound/outbound connection setup.
    // This prevents connection attempts / upgrades from hanging and consuming resources indefinitely.
    let base = TransportTimeout::new(base, TRANSPORT_TIMEOUT);

    // Configure Yamux defensively (resource caps).
    // These are multiplexing-level limits only.
    let mut yamux_cfg = yamux::Config::default();
    yamux_cfg.set_max_num_streams(YAMUX_MAX_NUM_STREAMS);

    // Receive buffering and flow control use the current Yamux defaults.
    // The former per-substream buffer/window setters are no longer available.

    // Noise-handshake → Yamux-multiplexing → box the whole thing.
    let transport = base
        .upgrade(upgrade::Version::V1)
        .authenticate(noise::Config::new(&keypair)?)
        .multiplex(yamux_cfg)
        .boxed();

    Ok(transport)
}
