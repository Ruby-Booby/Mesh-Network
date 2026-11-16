import { useEffect, useRef, useState, type FormEvent } from "react";
import { command, native, type Snapshot, type Status } from "./api";

const periods = [3600, 86400, 604800, 2592000];
const periodNames = ["1 hour", "1 day", "7 days", "30 days"];
const sections = [
  "Conversations",
  "Contacts",
  "Privacy",
  "Account",
  "Devices",
  "Volunteering",
  "Global chat",
  "Private groups",
  "File transfers",
  "Diagnostics",
];
const short = (id: string) => `${id.slice(4, 12)}…${id.slice(-8)}`;
const date = (seconds: number) => new Date(seconds * 1000).toLocaleString();

function Retention({
  value,
  onChange,
}: {
  value: number;
  onChange: (value: number) => void;
}) {
  return (
    <label className="retention">
      Local history retention{" "}
      <strong>{periodNames[periods.indexOf(value)]}</strong>
      <input
        aria-label="Local history retention"
        type="range"
        min="0"
        max="3"
        step="1"
        value={periods.indexOf(value)}
        onChange={(e) => onChange(periods[Number(e.target.value)])}
      />
      <span className="range-labels">
        <span>1 hour</span>
        <span>30 days</span>
      </span>
    </label>
  );
}

export default function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [view, setView] = useState<Snapshot | null>(null);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [section, setSection] = useState("Conversations");
  const [selected, setSelected] = useState("");
  const [username, setUsername] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [confirmation, setConfirmation] = useState("");
  const [retention, setRetention] = useState(604800);
  const [volunteer, setVolunteer] = useState<boolean | null>(null);
  const [card, setCard] = useState("");
  const [text, setText] = useState("");
  const [search, setSearch] = useState("");
  const epoch = useRef(0);
  const pending = useRef(false);
  const activity = useRef(Date.now());

  useEffect(() => {
    if (!native()) return;
    let active = true;
    command<Status>("status")
      .then(async (s) => {
        if (!active) return;
        setStatus(s);
        if (s.unlocked) {
          const snapshot = await command<Snapshot>("snapshot");
          if (active) setView(snapshot);
        }
      })
      .catch((e) => active && setError(String(e)));
    return () => {
      active = false;
    };
  }, []);

  async function lockVault() {
    epoch.current++;
    setView(null);
    setText("");
    setCard("");
    setSearch("");
    setUsername("");
    setSelected("");
    setPassphrase("");
    setConfirmation("");
    setError("");
    setStatus({ exists: true, unlocked: false });
    try {
      await command("lock");
    } catch (e) {
      setError(`Lock failed. Close the application. ${String(e)}`);
    }
  }

  useEffect(() => {
    if (!view) return;
    activity.current = Date.now();
    let lastHeartbeat = Date.now();
    const touch = () => {
      activity.current = Date.now();
      if (Date.now() - lastHeartbeat >= 15000) {
        lastHeartbeat = Date.now();
        const current = epoch.current;
        void command("touch_session").catch(async () => {
          if (current === epoch.current) await lockVault();
        });
      }
    };
    window.addEventListener("pointerdown", touch);
    window.addEventListener("keydown", touch);
    const timer = window.setInterval(async () => {
      if (Date.now() - activity.current >= 5 * 60 * 1000) {
        await lockVault();
        return;
      }
      if (pending.current) return;
      const current = epoch.current;
      try {
        const next = await command<Snapshot>("snapshot");
        if (current === epoch.current) setView(next);
      } catch {
        if (current === epoch.current) {
          await lockVault();
          setError("The vault was locked after a storage or session error.");
        }
      }
    }, 30000);
    return () => {
      clearInterval(timer);
      window.removeEventListener("pointerdown", touch);
      window.removeEventListener("keydown", touch);
    };
    // The timer belongs to the unlocked session, not each refreshed snapshot.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [view !== null]);

  async function act(
    name: string,
    args?: Record<string, unknown>,
  ): Promise<boolean> {
    if (pending.current) return false;
    pending.current = true;
    setBusy(true);
    setError("");
    const current = ++epoch.current;
    try {
      const next = await command<Snapshot>(name, args);
      if (current !== epoch.current) return false;
      setView(next);
      setStatus({ exists: true, unlocked: true });
      return true;
    } catch (e) {
      if (current === epoch.current) {
        if (view) {
          try {
            const nextStatus = await command<Status>("status");
            if (current !== epoch.current) return false;
            if (!nextStatus.unlocked) await lockVault();
          } catch {
            if (current !== epoch.current) return false;
            await lockVault();
          }
        }
        setError(String(e));
      }
      return false;
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  async function submitAccount(e: FormEvent) {
    e.preventDefault();
    if (!status?.exists && passphrase !== confirmation) {
      setError("Passphrases do not match.");
      return;
    }
    if (!status?.exists && volunteer === null) {
      setError("Choose Accept or Decline for future volunteering.");
      return;
    }
    const success = await act(
      status?.exists ? "unlock" : "create_account",
      status?.exists
        ? { passphrase }
        : { passphrase, username, retention, volunteer },
    );
    setPassphrase("");
    setConfirmation("");
    if (success) setUsername("");
  }

  if (!native())
    return (
      <main className="gate">
        <div className="brand-mark">△</div>
        <p className="eyebrow">TRI-PATH / PHASE 1</p>
        <h1>
          Your keys belong
          <br />
          on your device.
        </h1>
        <p>
          This browser build does not have access to the encrypted native vault.
          Run the Tri-Path desktop application to create an identity and save
          local conversations.
        </p>
        <div className="notice">
          Browser/PWA accounts, networking, and file transfers are not
          implemented in this milestone.
        </div>
      </main>
    );
  if (!status)
    return (
      <main className="gate">
        <h1>Tri-Path</h1>
        <p role="status">Opening local application…</p>
        {error && <p role="alert">{error}</p>}
      </main>
    );

  if (!view)
    return (
      <main className="onboarding">
        <section className="intro">
          <div className="brand">
            <span className="brand-mark">△</span> TRI-PATH
          </div>
          <p className="eyebrow">YOUR IDENTITY. YOUR DEVICE.</p>
          <h1>
            A quieter place
            <br />
            to connect.
          </h1>
          <p>
            A locally generated identity.
            <br />
            An encrypted space for your conversations.
            <br />
            No email. No phone number.
          </p>
          <div className="path-art" aria-hidden="true">
            <span>A</span>
            <span>B</span>
            <span>C</span>
          </div>
          <p className="small">
            Phase 1 · Local edition
            <br />
            Peer messaging arrives in a later phase.
          </p>
        </section>
        <section className="setup">
          <form onSubmit={submitAccount}>
            <p className="eyebrow">
              {status.exists ? "WELCOME BACK" : "START ON YOUR TERMS"}
            </p>
            <h2>
              {status.exists ? "Unlock your space" : "Create a local identity"}
            </h2>
            <p className="muted">
              {status.exists
                ? "Your passphrase decrypts this device’s vault."
                : "Your cryptographic ID stays yours even when your username changes."}
            </p>
            <fieldset disabled={busy}>
              {!status.exists && (
                <label>
                  Username
                  <input
                    required
                    minLength={3}
                    maxLength={32}
                    pattern="[A-Za-z0-9_]{3,32}"
                    value={username}
                    onChange={(e) => setUsername(e.target.value)}
                    autoComplete="off"
                    placeholder="choose_a_name"
                  />
                  <small>
                    Local signed claim only. Network availability is not
                    checked.
                  </small>
                </label>
              )}
              <label>
                Passphrase
                <input
                  type="password"
                  required
                  minLength={12}
                  maxLength={256}
                  value={passphrase}
                  onChange={(e) => setPassphrase(e.target.value)}
                  autoComplete={
                    status.exists ? "current-password" : "new-password"
                  }
                />
              </label>
              {!status.exists && (
                <>
                  <label>
                    Confirm passphrase
                    <input
                      type="password"
                      required
                      value={confirmation}
                      onChange={(e) => setConfirmation(e.target.value)}
                      autoComplete="new-password"
                    />
                  </label>
                  <p className="small warning">
                    Use a strong, unique passphrase. There is no password reset
                    or key recovery.
                  </p>
                  <Retention value={retention} onChange={setRetention} />
                  <div className="consent">
                    <h3>Help the network, later?</h3>
                    <p>
                      Future volunteering uses disk and bandwidth to store
                      encrypted messages or relay traffic. You cannot read other
                      people’s messages. This choice only saves your preference;
                      no service starts now.
                    </p>
                    <div className="button-row">
                      <button
                        type="button"
                        aria-pressed={volunteer === true}
                        onClick={() => setVolunteer(true)}
                      >
                        Accept
                      </button>
                      <button
                        type="button"
                        aria-pressed={volunteer === false}
                        onClick={() => setVolunteer(false)}
                      >
                        Decline
                      </button>
                    </div>
                  </div>
                </>
              )}
              <button className="primary wide" type="submit">
                {busy
                  ? "Unlocking cryptography…"
                  : status.exists
                    ? "Unlock vault"
                    : "Create identity"}
              </button>
            </fieldset>
            {error && (
              <p className="error" role="alert">
                {error}
              </p>
            )}
          </form>
          <p className="small">
            Encrypted locally · No central account service
          </p>
        </section>
      </main>
    );

  const contact = view.contacts.find((c) => c.identity_id === selected);
  const contacts = view.contacts.filter((c) =>
    `${c.display_name} ${c.identity_id}`
      .toLowerCase()
      .includes(search.toLowerCase()),
  );
  const drafts = view.drafts.filter((d) => d.contact_id === selected);
  const navigate = (next: string) => {
    setSection(next);
    setText("");
    setError("");
  };

  return (
    <div className="shell">
      <aside className="sidebar">
        <div className="brand">
          <span className="brand-mark">△</span> TRI-PATH
        </div>
        <div className="edition">
          <span className="dot amber" /> Local edition <span>01</span>
        </div>
        <nav aria-label="Main navigation">
          {sections.map((s, i) => (
            <button
              key={s}
              className={section === s ? "nav-item active" : "nav-item"}
              onClick={() => navigate(s)}
            >
              <span className="nav-icon">
                {["◫", "◎", "◇", "◉", "▣", "↗", "#", "◌", "↓", "≋"][i]}
              </span>
              {s}
              {i >= 6 && <span className="later">Later</span>}
            </button>
          ))}
        </nav>
        <div className="local-user">
          <div className="avatar">{view.display_name[0].toUpperCase()}</div>
          <div>
            <strong>{view.display_name}</strong>
            <small>Vault unlocked</small>
          </div>
          <button
            title="Lock vault"
            aria-label="Lock vault"
            onClick={lockVault}
          >
            ⏻
          </button>
        </div>
      </aside>
      <main className="workspace">
        <header className="topbar">
          <div>
            <p className="eyebrow">TRI-PATH WORKSPACE</p>
            <h1>{section}</h1>
          </div>
          <span className="pill">
            <span className="dot amber" /> Network unavailable
          </span>
        </header>
        <div className="phase-banner">
          <span>LOCAL FIRST</span> Drafts are encrypted on this device. Nothing
          is sent to peers.
        </div>
        {error && (
          <div role="alert" className="error global-error">
            {error}
          </div>
        )}
        <fieldset className="content-fieldset" disabled={busy}>
          {section === "Conversations" && (
            <div className="conversation-layout">
              <section className="contact-list">
                <div className="list-heading">
                  <h2>Direct messages</h2>
                  <button
                    title="Add contact"
                    onClick={() => navigate("Contacts")}
                  >
                    +
                  </button>
                </div>
                <input
                  aria-label="Search saved contacts"
                  placeholder="Search saved contacts"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                />
                {contacts.length === 0 && (
                  <p className="empty-small">
                    Your contacts will appear here.
                    <br />
                    Add a signed contact card to begin.
                  </p>
                )}
                {contacts.map((c) => (
                  <button
                    className={`contact-row ${selected === c.identity_id ? "selected" : ""}`}
                    key={c.identity_id}
                    onClick={() => {
                      setSelected(c.identity_id);
                      setText("");
                    }}
                  >
                    <span className="avatar">
                      {c.display_name[0].toUpperCase()}
                    </span>
                    <span>
                      <strong>{c.display_name}</strong>
                      <small>
                        {c.blocked ? "Blocked" : "Presence unavailable"}
                        {c.name_conflict ? " · Name conflict" : ""}
                      </small>
                      <small>{short(c.identity_id)}</small>
                    </span>
                  </button>
                ))}
              </section>
              <section className="conversation">
                {contact ? (
                  <>
                    <header className="chat-header">
                      <div>
                        <h2>{contact.display_name}</h2>
                        <span className="muted small">
                          Identity unverified · {short(contact.identity_id)}
                        </span>
                      </div>
                      <span className="pill">Local drafts</span>
                    </header>
                    <div className="drafts" aria-live="polite">
                      {drafts.length === 0 && (
                        <div className="empty">
                          <span className="empty-icon">◫</span>
                          <h2>Start with a thought.</h2>
                          <p>
                            Write a local draft for {contact.display_name}.
                            <br />
                            Peer delivery is not available yet.
                          </p>
                        </div>
                      )}
                      {drafts.map((d) => (
                        <article className="draft" key={d.id}>
                          <div className="draft-meta">
                            You <span>{date(d.created_at)}</span>
                          </div>
                          <p>{d.text}</p>
                          <div className="draft-footer">
                            <span>Local draft · Not sent</span>
                            <button
                              onClick={() => act("delete_draft", { id: d.id })}
                            >
                              Delete
                            </button>
                          </div>
                        </article>
                      ))}
                    </div>
                    <form
                      className="composer"
                      onSubmit={async (e) => {
                        e.preventDefault();
                        if (await act("save_draft", { id: selected, text }))
                          setText("");
                      }}
                    >
                      <label className="sr-only" htmlFor="draft">
                        Local draft
                      </label>
                      <textarea
                        id="draft"
                        disabled={contact.blocked}
                        maxLength={16384}
                        value={text}
                        onChange={(e) => setText(e.target.value)}
                        placeholder={
                          contact.blocked
                            ? "This contact is blocked."
                            : `Write a local draft for ${contact.display_name}…`
                        }
                      />
                      <div>
                        <small>
                          Retained for{" "}
                          {periodNames[periods.indexOf(view.retention_seconds)]}{" "}
                          · Never auto-sent
                        </small>
                        <button
                          className="primary"
                          disabled={!text.trim() || contact.blocked}
                          type="submit"
                        >
                          Save draft ↗
                        </button>
                      </div>
                    </form>
                  </>
                ) : (
                  <div className="empty">
                    <span className="empty-icon">△</span>
                    <p className="eyebrow">A SPACE OF YOUR OWN</p>
                    <h2>Your conversations start here.</h2>
                    <p>
                      Add a contact using their signed identity card,
                      <br />
                      then save encrypted local drafts.
                    </p>
                    <button
                      className="primary"
                      onClick={() => navigate("Contacts")}
                    >
                      Add your first contact
                    </button>
                  </div>
                )}
              </section>
            </div>
          )}
          {section === "Contacts" && (
            <div className="settings">
              <section className="panel">
                <p className="eyebrow">IDENTITIES BEFORE USERNAMES</p>
                <h2>Add a contact</h2>
                <p>
                  Paste their signed contact card. Verify the full cryptographic
                  ID through another trusted channel. A valid signature does not
                  prove who a person is.
                </p>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (await act("import_contact", { card })) setCard("");
                  }}
                >
                  <label>
                    Signed contact card
                    <textarea
                      rows={4}
                      value={card}
                      maxLength={8192}
                      onChange={(e) => setCard(e.target.value)}
                      required
                      placeholder='{"version":1,…}'
                    />
                  </label>
                  <button className="primary">Add or update contact</button>
                </form>
              </section>
              <section className="panel">
                <h2>
                  Saved contacts{" "}
                  <span className="muted">{view.contacts.length}</span>
                </h2>
                <p className="small">
                  Contact requests and network username search are not
                  available.
                </p>
                {view.contacts.map((c) => (
                  <article className="contact-detail" key={c.identity_id}>
                    <h3>
                      {c.display_name}{" "}
                      {c.name_conflict && (
                        <span className="warning">· Name conflict</span>
                      )}
                    </h3>
                    <code>{c.identity_id}</code>
                    <p className="small">
                      Unverified identity ·{" "}
                      {c.blocked ? "Blocked locally" : "Presence unavailable"}
                    </p>
                    <div className="button-row">
                      <button
                        onClick={() => {
                          setSelected(c.identity_id);
                          navigate("Conversations");
                        }}
                      >
                        Open drafts
                      </button>
                      <button
                        onClick={() =>
                          act("set_contact_blocked", {
                            id: c.identity_id,
                            blocked: !c.blocked,
                          })
                        }
                      >
                        {c.blocked ? "Unblock" : "Block"}
                      </button>
                      <button
                        className="danger"
                        onClick={() =>
                          act("remove_contact", { id: c.identity_id })
                        }
                      >
                        Remove contact and drafts
                      </button>
                    </div>
                  </article>
                ))}
              </section>
            </div>
          )}
          {section === "Privacy" && (
            <div className="settings">
              <section className="panel">
                <h2>Keep only what you need.</h2>
                <p>
                  Applies to local draft content and timestamps. Shortening the
                  period deletes older drafts immediately.
                </p>
                <Retention
                  value={view.retention_seconds}
                  onChange={(seconds) => act("set_retention", { seconds })}
                />
                <p className="small">
                  Expiration runs while unlocked and before displaying content
                  after unlock. Locked copies and backups may remain encrypted
                  on disk. This is separate from the future 24-hour volunteer
                  mailbox policy.
                </p>
              </section>
              <section className="panel">
                <h2>Privacy routing</h2>
                <span className="pill">Default · Not yet available</span>
                <p>
                  There is no network transport in Phase 1. Direct mode cannot
                  be enabled.
                </p>
                <h3>Lock your space</h3>
                <p>
                  The interface locks after five minutes without interaction.
                  Close the app when leaving a shared device.
                </p>
                <button onClick={lockVault}>Lock vault now</button>
              </section>
            </div>
          )}
          {section === "Account" && (
            <div className="settings">
              <section className="panel">
                <h2>{view.display_name}</h2>
                <details>
                  <summary>Previous usernames ({view.history.length})</summary>
                  <p className="small">
                    Local history only. Deleting cannot remove copies kept by
                    others.
                  </p>
                  {view.history.map((n) => (
                    <div className="history-row" key={n}>
                      <span>{n}</span>
                      <button
                        onClick={() =>
                          act("delete_name_history", { username: n })
                        }
                      >
                        Delete {n}
                      </button>
                    </div>
                  ))}
                </details>
                <form
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (await act("rename", { username })) setUsername("");
                  }}
                >
                  <label>
                    Claim or renew username
                    <input
                      required
                      minLength={3}
                      maxLength={32}
                      pattern="[A-Za-z0-9_]{3,32}"
                      value={username}
                      onChange={(e) => setUsername(e.target.value)}
                    />
                  </label>
                  <button className="primary">Sign local claim</button>
                </form>
                <p className="small">
                  Current claim expires {date(view.claim_expires_at)}. No
                  registry lookup is performed. Your stable identity never
                  changes with your name.
                </p>
              </section>
              <section className="panel">
                <h2>Your cryptographic identity</h2>
                <code>{view.identity_id}</code>
                <label>
                  Public contact card
                  <textarea
                    readOnly
                    rows={7}
                    value={view.contact_card}
                    onFocus={(e) => e.target.select()}
                  />
                </label>
                <p className="small">
                  Select and copy to share manually. This contains your public
                  identity, device key and current name claim. It contains no
                  private keys or previous names.
                </p>
              </section>
            </div>
          )}
          {section === "Devices" && (
            <div className="settings">
              <section className="panel">
                <h2>This device</h2>
                <span className="pill">Local signing key</span>
                <code>{view.device_key}</code>
                <p>
                  This key was generated separately from your account identity.
                  QR pairing, remote devices and revocation are not implemented
                  yet.
                </p>
              </section>
            </div>
          )}
          {section === "Volunteering" && (
            <div className="settings">
              <section className="panel">
                <h2>A network built by its participants.</h2>
                <p>
                  Future volunteer nodes store encrypted messages or relay
                  network traffic with explicit disk, bandwidth and battery
                  limits.
                </p>
                <label className="check">
                  <input
                    type="checkbox"
                    checked={view.volunteer}
                    onChange={(e) =>
                      act("set_volunteer", { volunteer: e.target.checked })
                    }
                  />{" "}
                  Save my interest in volunteering
                </label>
                <div className="notice">
                  Preference only. No storage or relay service is active, and no
                  network resources are being shared.
                </div>
                <p>Declining does not restrict local account features.</p>
              </section>
            </div>
          )}
          {[
            "Global chat",
            "Private groups",
            "File transfers",
            "Diagnostics",
          ].includes(section) && (
            <div className="empty">
              <span className="empty-icon">◇</span>
              <p className="eyebrow">A LATER MILESTONE</p>
              <h2>{section} is not available yet.</h2>
              <p>
                {section === "File transfers"
                  ? "No files are accepted, downloaded, opened, or executed in Phase 1."
                  : section === "Diagnostics"
                    ? "No network telemetry, monitoring, deception or emergency wipe is active."
                    : "This local milestone does not connect to peers or simulate live conversations."}
              </p>
              <button onClick={() => navigate("Conversations")}>
                Back to conversations
              </button>
            </div>
          )}
        </fieldset>
        <footer className="statusbar">
          <span>◇ Encrypted local vault</span>
          <span>No peer connections · Phase 1</span>
        </footer>
      </main>
    </div>
  );
}
