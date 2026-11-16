// Test-only mocked IPC. Native end-to-end tests separately exercise the real backend.
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { beforeEach, describe, expect, it, vi } from "vitest";
import App from "./App";
import { command, native, type Snapshot } from "./api";
vi.mock("./api", () => ({ command: vi.fn(), native: vi.fn() }));
const call = vi.mocked(command);
const snapshot: Snapshot = {
  identity_id: "tp1:" + "a".repeat(64),
  device_key: "b".repeat(64),
  display_name: "alice",
  claim_expires_at: 9999999999,
  contact_card: '{"testOnly":true}',
  history: [],
  contacts: [
    {
      identity_id: "tp1:" + "c".repeat(64),
      display_name: "bob",
      blocked: false,
      name_conflict: false,
    },
  ],
  drafts: [],
  retention_seconds: 604800,
  volunteer: false,
};
beforeEach(() => {
  vi.resetAllMocks();
  vi.mocked(native).mockReturnValue(true);
});
describe("local renderer with test-only IPC mock", () => {
  it("refuses to create a browser fallback vault", () => {
    vi.mocked(native).mockReturnValue(false);
    render(<App />);
    expect(
      screen.getByText(/browser build does not have access/),
    ).toBeInTheDocument();
    expect(call).not.toHaveBeenCalled();
  });
  it("requires explicit volunteer choice and matching passphrases", async () => {
    call.mockResolvedValueOnce({ exists: false, unlocked: false });
    const user = userEvent.setup();
    render(<App />);
    await user.type(await screen.findByLabelText(/^Username/), "alice");
    await user.type(
      screen.getByLabelText("Passphrase"),
      "long test passphrase",
    );
    await user.type(
      screen.getByLabelText("Confirm passphrase"),
      "different passphrase",
    );
    await user.click(screen.getByRole("button", { name: "Create identity" }));
    expect(screen.getByRole("alert")).toHaveTextContent("do not match");
    await user.clear(screen.getByLabelText("Confirm passphrase"));
    await user.type(
      screen.getByLabelText("Confirm passphrase"),
      "long test passphrase",
    );
    await user.click(screen.getByRole("button", { name: "Create identity" }));
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Choose Accept or Decline",
    );
    call.mockResolvedValueOnce(snapshot);
    await user.click(screen.getByRole("button", { name: "Decline" }));
    await user.click(screen.getByRole("button", { name: "Create identity" }));
    await screen.findByText("Network unavailable");
    expect(call).toHaveBeenLastCalledWith(
      "create_account",
      expect.objectContaining({ volunteer: false, retention: 604800 }),
    );
  });
  it("saves an escaped local draft and never claims delivery", async () => {
    call.mockImplementation(async (name) =>
      name === "status" ? { exists: true, unlocked: true } : snapshot,
    );
    const user = userEvent.setup();
    render(<App />);
    await user.click(
      await screen.findByRole("button", { name: /bob Presence unavailable/ }),
    );
    const content = "<img src=x onerror=alert(1)>";
    await user.type(screen.getByLabelText("Local draft"), content);
    call.mockResolvedValueOnce({
      ...snapshot,
      drafts: [
        {
          id: "draft-1",
          contact_id: snapshot.contacts[0].identity_id,
          text: content,
          created_at: 1000,
        },
      ],
    });
    await user.click(screen.getByRole("button", { name: "Save draft ↗" }));
    expect(await screen.findByText(content)).toBeInTheDocument();
    expect(screen.getByText("Local draft · Not sent")).toBeInTheDocument();
    expect(document.querySelector("img")).toBeNull();
    expect(screen.queryByText("Delivered")).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Lock vault" }));
    await screen.findByRole("heading", { name: "Unlock your space" });
    expect(screen.queryByText(content)).not.toBeInTheDocument();
  });
  it("shows authentication errors without opening the vault", async () => {
    call.mockResolvedValueOnce({ exists: true, unlocked: false });
    const user = userEvent.setup();
    render(<App />);
    await user.type(
      await screen.findByLabelText("Passphrase"),
      "incorrect passphrase",
    );
    call.mockRejectedValueOnce("Vault authentication failed");
    await user.click(screen.getByRole("button", { name: "Unlock vault" }));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        "authentication failed",
      ),
    );
    expect(screen.getByLabelText("Passphrase")).toHaveValue("");
    expect(screen.queryByText("Vault unlocked")).not.toBeInTheDocument();
  });
  it("clears plaintext when a write failure locks the backend", async () => {
    let locked = false;
    call.mockImplementation(async (name) => {
      if (name === "status") return { exists: true, unlocked: !locked };
      if (name === "save_draft") {
        locked = true;
        throw new Error("Storage integrity conflict");
      }
      return snapshot;
    });
    const user = userEvent.setup();
    render(<App />);
    await user.click(
      await screen.findByRole("button", { name: /bob Presence unavailable/ }),
    );
    await user.type(
      screen.getByLabelText("Local draft"),
      "sensitive unsaved content",
    );
    await user.click(screen.getByRole("button", { name: "Save draft ↗" }));
    await screen.findByRole("heading", { name: "Unlock your space" });
    expect(
      screen.queryByDisplayValue("sensitive unsaved content"),
    ).not.toBeInTheDocument();
    expect(screen.getByRole("alert")).toHaveTextContent(
      "Storage integrity conflict",
    );
  });
});
