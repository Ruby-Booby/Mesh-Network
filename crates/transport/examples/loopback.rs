//! Real sockets and real cryptography; ephemeral loopback demonstration only.
use tripath_identity::{LocalIdentity, VerifiedPeer};
use tripath_messaging::PendingConversation;
use tripath_scheduler::Track;
use tripath_transport::{unix_now, Credentials, DirectConsent, DirectEndpoint, RoutingMode};

fn advertise(
    id: &LocalIdentity,
    tls: &Credentials,
    pending: &PendingConversation,
) -> Result<VerifiedPeer, Box<dyn std::error::Error>> {
    let now = unix_now()?;
    Ok(id
        .advertise(tls.certificate(), pending.key_package(), now)?
        .verify(&id.id(), now)?)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--allow-direct"] {
        return Err("Run with --allow-direct to authorize this loopback-only Direct-mode demonstration. Direct mode exposes peer IP addresses. This is not privacy routing or durable messaging.".into());
    }
    let alice = LocalIdentity::generate();
    let bob = LocalIdentity::generate();
    let ap = PendingConversation::new(&alice)?;
    let bp = PendingConversation::new(&bob)?;
    let atls = Credentials::generate()?;
    let btls = Credentials::generate()?;
    // These synthetic identities are known locally. Real contacts require an
    // independently verified stable ID before trusting a received advertisement.
    let av = advertise(&alice, &atls, &ap)?;
    let bv = advertise(&bob, &btls, &bp)?;
    let mode = || RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure());
    let a = DirectEndpoint::bind("127.0.0.1:0".parse()?, mode(), &atls, bv.clone())?;
    let b = DirectEndpoint::bind("127.0.0.1:0".parse()?, mode(), &btls, av.clone())?;
    let (outgoing, incoming) = tokio::join!(a.connect(b.local_addr()?), b.accept());
    let mut outgoing = outgoing?;
    let mut incoming = incoming?;
    let (mut alice_dm, welcome) = ap.start(&bv, unix_now()?)?;
    outgoing.send_ciphertext(&welcome).await?;
    let mut bob_dm = bp.join(&av, unix_now()?, &incoming.receive().await?.ciphertext)?;
    for selected in [Track::A, Track::B, Track::C] {
        for track in [Track::A, Track::B, Track::C] {
            outgoing.set_track_enabled(track, track == selected);
        }
        outgoing
            .send_ciphertext(&alice_dm.encrypt_text("Synthetic loopback test message")?)
            .await?;
        let received = incoming.receive().await?;
        if received.track != selected
            || &*bob_dm.decrypt_text(&received.ciphertext)? != "Synthetic loopback test message"
        {
            return Err("loopback verification failed".into());
        }
        incoming
            .send_ciphertext(&bob_dm.encrypt_text("Synthetic reply")?)
            .await?;
        if &*alice_dm.decrypt_text(&outgoing.receive().await?.ciphertext)? != "Synthetic reply" {
            return Err("reply verification failed".into());
        }
        println!("Track {selected:?}: authenticated MLS text and reply verified over QUIC.");
    }
    a.close();
    b.close();
    println!("Completed. Ephemeral identities, no archive, no relays, no external service. Three logical tracks share one loopback connection.");
    Ok(())
}
