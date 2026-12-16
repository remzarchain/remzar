#![no_main]
use libfuzzer_sys::fuzz_target;
use libp2p::PeerId;
use remzar::network::p2p_019_inflight_limiter::{
    InflightDecision, InflightDrop, InflightLimiter, InflightPermit,
};

struct Request {
    peer: usize,
    _permit: InflightPermit,
}

fn expected(peer: usize, live: &[Option<Request>], per: usize, global: usize) -> Option<InflightDrop> {
    if live.iter().flatten().filter(|r| r.peer == peer).count() >= per {
        Some(InflightDrop::PeerCap)
    } else if live.iter().flatten().count() >= global {
        Some(InflightDrop::GlobalCap)
    } else {
        None
    }
}

fn acquire(limiter: &InflightLimiter, peer: PeerId, want: Option<InflightDrop>) -> Option<InflightPermit> {
    match (limiter.try_acquire(&peer), want) {
        (InflightDecision::Allow(permit), None) => Some(permit),
        (InflightDecision::Drop(actual), Some(reason)) => {
            assert_eq!(actual, reason, "wrong capacity rejection");
            None
        }
        _ => panic!("capacity differs from independent live-request model"),
    }
}

fuzz_target!(|data: &[u8]| {
    let per = usize::from(data.first().copied().unwrap_or(2)) % 5;
    let global = usize::from(data.get(1).copied().unwrap_or(4)) % 9;
    let peers: Vec<_> = (1..=3).map(|seed| PeerId::from_public_key(
        &libp2p::identity::Keypair::ed25519_from_bytes([seed; 32]).unwrap().public()
    )).collect();
    let limiter = InflightLimiter::new(per as u32, global as u32);
    let shared = limiter.clone();
    let mut live: Vec<Option<Request>> = (0..12).map(|_| None).collect();

    // Independent opcode, peer and slot bytes allow all ownership combinations.
    // The prefix creates pressure even for empty input, then releases one peer.
    let mut events: Vec<[u8; 3]> = (0..12).map(|slot| [slot % 2, slot % 3, slot]).collect();
    events.extend([[3, 0, 0], [0, 0, 0], [2, 0, 1], [4, 0, 2]]);
    events.extend(data.get(2..).unwrap_or_default().chunks(3).take(64).map(|chunk| [
        chunk[0], chunk.get(1).copied().unwrap_or(0), chunk.get(2).copied().unwrap_or(0)
    ]));
    for (step, [op, peer, slot]) in events.into_iter().enumerate() {
        let peer = usize::from(peer) % peers.len();
        let slot = usize::from(slot) % live.len();
        match op % 6 {
            0 | 1 => {
                if live[slot].is_none() {
                    let source = if op % 6 == 0 { &limiter } else { &shared };
                    if let Some(permit) = acquire(source, peers[peer], expected(peer, &live, per, global)) {
                        live[slot] = Some(Request { peer, _permit: permit });
                    }
                }
            }
            2 | 4 => { drop(live[slot].take()); } // completion or cancellation
            3 => { // Model disconnect ownership cleanup by dropping this peer's permits.
                for request in &mut live {
                    if request.as_ref().is_some_and(|r| r.peer == peer) {
                        drop(request.take());
                    }
                }
            }
            _ => { for request in &mut live { drop(request.take()); } }
        }
        assert!(live.iter().flatten().count() <= global, "global cap at event {step}");
        for peer in 0..peers.len() {
            assert!(live.iter().flatten().filter(|r| r.peer == peer).count() <= per);
            // Temporary permits must release immediately; probes cannot change the model.
            drop(acquire(&shared, peers[peer], expected(peer, &live, per, global)));
        }
    }
    drop(live);
    // Fill every available slot, verify rejection, drop all owners, and refill.
    for _ in 0..2 {
        let mut held: Vec<Option<Request>> = Vec::new();
        for peer in 0..peers.len() {
            for _ in 0..=per {
                if let Some(permit) = acquire(&limiter, peers[peer], expected(peer, &held, per, global)) {
                    held.push(Some(Request { peer, _permit: permit }));
                }
            }
        }
        assert_eq!(held.len(), global.min(per * peers.len()), "capacity leaked");
        drop(held);
    }
});
