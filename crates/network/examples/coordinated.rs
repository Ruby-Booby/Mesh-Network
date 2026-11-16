//! Disposable local diagnostic. This is not a user client or agent daemon.
use tripath_identity::LocalIdentity;
use tripath_messaging::{durable::ReceiveEvent, PendingConversation};
use tripath_network::ConnectedConversation;
use tripath_transport::{unix_now, Credentials, DirectConsent, DirectEndpoint, RoutingMode};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args().skip(1).collect::<Vec<_>>() != ["--allow-direct"] {
        eprintln!(
            "Disposable loopback diagnostic. Direct connections expose endpoint IP addresses."
        );
        eprintln!("Run with --allow-direct to acknowledge this mode for the local test.");
        std::process::exit(2);
    }
    let alice = LocalIdentity::generate();
    let bob = LocalIdentity::generate();
    let ap = PendingConversation::new(&alice)?;
    let bp = PendingConversation::new(&bob)?;
    let atls = Credentials::generate()?;
    let btls = Credentials::generate()?;
    let now = unix_now()?;
    // Trust is established locally for these two disposable fixtures only.
    // Real users must independently verify each other's stable identity IDs.
    let av = alice
        .advertise(atls.certificate(), ap.key_package(), now)?
        .verify(&alice.id(), now)?;
    let bv = bob
        .advertise(btls.certificate(), bp.key_package(), now)?
        .verify(&bob.id(), now)?;
    let mode = || RoutingMode::Direct(DirectConsent::acknowledge_peer_ip_exposure());
    let a = DirectEndpoint::bind("127.0.0.1:0".parse()?, mode(), &atls, bv)?;
    let b = DirectEndpoint::bind("127.0.0.1:0".parse()?, mode(), &btls, av)?;
    let (outgoing, incoming) = tokio::join!(a.connect(b.local_addr()?), b.accept());
    let dir = tempfile::tempdir()?;
    let apath = dir.path().join("alice.db");
    let bpath = dir.path().join("bob.db");
    // Known fixture passphrase protects only disposable synthetic test data.
    // Never reuse it for accounts or user data. No fixture secrets are printed.
    let pass = "disposable coordinator diagnostic only";
    let (sender, recipient) = tokio::join!(
        ConnectedConversation::create(outgoing?, ap, &apath, pass, 3600),
        ConnectedConversation::create(incoming?, bp, &bpath, pass, 3600)
    );
    let mut sender = sender?;
    let mut recipient = recipient?;
    let id = sender
        .queue_text("Synthetic encrypted loopback message")
        .await?;
    sender.send_pending().await?;
    if recipient.receive().await? != ReceiveEvent::TextStored(id)
        || sender.receive().await? != ReceiveEvent::Acknowledged(id)
        || !sender.queued().await?.is_empty()
    {
        return Err("diagnostic delivery check failed".into());
    }
    sender.disconnect();
    recipient.disconnect();
    drop((sender, recipient, a, b));
    println!("PASS: fresh MLS session confirmed over mutually authenticated QUIC.");
    println!("PASS: encrypted text committed, authenticated ACK processed, queue cleared.");
    println!("Loopback only; no Internet, relay, offline-delivery or security-audit claim.");
    // TempDir removes only this diagnostic's synthetic local files.
    Ok(())
}
