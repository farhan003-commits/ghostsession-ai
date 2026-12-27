import React, { useEffect, useRef, useState } from "react";
import { QRCodeSVG } from "qrcode.react";

const API_BASE =
  window.location.port === "5173" ? "http://127.0.0.1:8000" : window.location.origin;

function randomPortalId() {
  const bytes = new Uint8Array(8);
  crypto.getRandomValues(bytes);
  return "labpc_" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export default function App() {
  const [portalId] = useState(() => randomPortalId());
  const [view, setView] = useState("QR"); // QR | ACTIVE | LOCKED
  const [qrData, setQrData] = useState(null);
  const [secondsLeft, setSecondsLeft] = useState(60);
  const [session, setSession] = useState(null); // RAM-only! Never saved to storage
  const [iframeReady, setIframeReady] = useState(false);
  const [iframeKey, setIframeKey] = useState(0);
  const [lockReason, setLockReason] = useState("");
  const [error, setError] = useState("");
  const [droppedText, setDroppedText] = useState("");
  const [copiedDrop, setCopiedDrop] = useState(false);
  const pollRef = useRef(null);
  const hbRef = useRef(null);

  const fetchNewQR = async () => {
    try {
      setError("");
      const res = await fetch(`${API_BASE}/api/v1/qr/create`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ portal_client_id: portalId }),
      });
      if (!res.ok) throw new Error("Could not reach GhostSession backend.");
      const data = await res.json();
      setQrData(data);
      setSecondsLeft(data.expires_in);
    } catch (err) {
      setError(err.message || "Backend offline.");
    }
  };

  useEffect(() => {
    if (view !== "QR") return;
    fetchNewQR();
  }, [view]);

  useEffect(() => {
    if (view !== "QR" || !qrData) return;
    const timer = setInterval(() => {
      setSecondsLeft((prev) => {
        if (prev <= 1) {
          fetchNewQR();
          return 60;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [view, qrData]);

  // Poll on BOTH QR and LOCKED views so Same-PC Resume & Teleport auto-unlock instantly!
  useEffect(() => {
    if (view === "ACTIVE") return;
    pollRef.current = setInterval(async () => {
      try {
        const res = await fetch(`${API_BASE}/api/v1/portal/poll/${portalId}`);
        if (!res.ok) return;
        const data = await res.json();
        if (data.paired) {
          const isResume = view === "LOCKED";
          setSession(data);
          setIframeReady(false);
          setIframeKey((k) => k + 1);
          setView("ACTIVE");
          setTimeout(() => setIframeReady(true), isResume ? 800 : 3500);
        }
      } catch {
        // Ignore transient blips while waiting
      }
    }, 1500);
    return () => clearInterval(pollRef.current);
  }, [view, portalId]);

  // Instant Auto-Pause when user closes tab/browser
  useEffect(() => {
    if (view !== "ACTIVE" || !session) return;
    let sent = false;
    const notifyClose = () => {
      if (sent) return;
      sent = true;
      const payload = JSON.stringify({
        session_id: session.session_id,
        viewer_token: session.viewer_token,
      });
      const blob = new Blob([payload], { type: "application/json" });
      navigator.sendBeacon(`${API_BASE}/api/v1/sessions/tab-closed`, blob);
    };
    window.addEventListener("pagehide", notifyClose);
    window.addEventListener("beforeunload", notifyClose);
    return () => {
      window.removeEventListener("pagehide", notifyClose);
      window.removeEventListener("beforeunload", notifyClose);
    };
  }, [view, session]);

  // 3-second Fail-Safe Heartbeat while ACTIVE
  useEffect(() => {
    if (view !== "ACTIVE" || !session) return;
    hbRef.current = setInterval(async () => {
      try {
        const res = await fetch(`${API_BASE}/api/v1/sessions/heartbeat`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            session_id: session.session_id,
            viewer_token: session.viewer_token,
          }),
        });
        if (!res.ok) {
          setSession(null);
          setIframeReady(false);
          setLockReason("Session paused, moved to another PC, or permanently wiped from your phone.");
          setDroppedText("");
          setView("LOCKED");
        } else {
          const hbData = await res.json();
          if (hbData && hbData.dropped_text) {
            setDroppedText(hbData.dropped_text);
            setCopiedDrop(false);
          }
        }
      } catch {
        setSession(null);
        setIframeReady(false);
        setLockReason("Connection lost — Fail-Safe Auto-Pause triggered.");
        setView("LOCKED");
      }
    }, 3000);
    return () => clearInterval(hbRef.current);
  }, [view, session]);

  const qrPayload = qrData
    ? JSON.stringify({
        v: 2,
        api: API_BASE,
        nonce: qrData.nonce,
        server_pub_b64: qrData.server_pub_b64,
      })
    : "";

  return (
    <div style={{ minHeight: "100vh", display: "flex", flexDirection: "column" }}>
      <header
        style={{
          height: 54,
          padding: "0 20px",
          background: "#0f172a",
          borderBottom: "1px solid #1e293b",
          display: "flex",
          justifyContent: "space-between",
          alignItems: "center",
          boxSizing: "border-box",
        }}
      >
        <div style={{ fontWeight: 700, fontSize: 17, color: "#38bdf8" }}>
          GhostSession{" "}
          <span style={{ fontSize: 12, color: "#94a3b8", fontWeight: 400 }}>
            Private Cloud Workspace
          </span>
        </div>

        <div style={{ display: "flex", alignItems: "center", gap: 14 }}>
          {view === "ACTIVE" && (
            <button
              onClick={() => setIframeKey((k) => k + 1)}
              style={{
                background: "#1e293b",
                color: "#38bdf8",
                border: "1px solid #334155",
                padding: "5px 12px",
                borderRadius: 6,
                fontSize: 12,
                cursor: "pointer",
              }}
            >
              Reload Stream
            </button>
          )}
          <div style={{ fontSize: 13, color: view === "ACTIVE" ? "#4ade80" : "#facc15" }}>
            {view === "ACTIVE"
              ? `ACTIVE • ${session?.session_id} • Zero-Disk`
              : view === "LOCKED"
              ? "LOCKED • Waiting for Mobile Resume"
              : `READY • Portal ID: ${portalId}`}
          </div>
        </div>
      </header>

            {view === "ACTIVE" && droppedText && (
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            gap: 12,
            padding: "10px 18px",
            background: "#0f172a",
            borderBottom: "1px solid #38bdf8",
            color: "#f8fafc",
            fontSize: 13,
          }}
        >
          <div style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", flex: 1 }}>
            <strong style={{ color: "#38bdf8", marginRight: 8 }}>From Phone:</strong>
            <span>{droppedText}</span>
          </div>
          <div style={{ display: "flex", gap: 8, flexShrink: 0 }}>
            <button
              onClick={() => {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                  navigator.clipboard.writeText(droppedText).catch(() => {});
                } else {
                  const ta = document.createElement("textarea");
                  ta.value = droppedText;
                  document.body.appendChild(ta);
                  ta.select();
                  document.execCommand("copy");
                  document.body.removeChild(ta);
                }
                setCopiedDrop(true);
              }}
              style={{
                background: copiedDrop ? "#22c55e" : "#0284c7",
                color: "#fff",
                border: "none",
                borderRadius: 8,
                padding: "6px 12px",
                fontWeight: 600,
                cursor: "pointer",
              }}
            >
              {copiedDrop ? "Copied!" : "Copy"}
            </button>
            <button
              onClick={() => setDroppedText("")}
              style={{
                background: "transparent",
                color: "#94a3b8",
                border: "1px solid #334155",
                borderRadius: 8,
                padding: "6px 10px",
                cursor: "pointer",
              }}
            >
              Dismiss
            </button>
          </div>
        </div>
      )}
      {view === "ACTIVE" && session?.stream_url ? (
        <main style={{ flex: 1, position: "relative", background: "#020617" }}>
          {!iframeReady ? (
            <div
              style={{
                height: "calc(100vh - 54px)",
                display: "flex",
                flexDirection: "column",
                alignItems: "center",
                justifyContent: "center",
                color: "#38bdf8",
              }}
            >
              <h3>Connecting to Private Cloud Browser...</h3>
              <p style={{ color: "#94a3b8", fontSize: 13 }}>
                RAM-only container active (zero files written to this PC)
              </p>
            </div>
          ) : (
            <iframe
              key={iframeKey}
              src={session.stream_url.replace("127.0.0.1", window.location.hostname)}
              title="GhostSession Isolated Workspace"
              allow="clipboard-read; clipboard-write"
              style={{
                width: "100%",
                height: "calc(100vh - 54px)",
                border: "none",
                display: "block",
              }}
            />
          )}
        </main>
      ) : (
        <main style={{ flex: 1, display: "flex", alignItems: "center", justifyContent: "center", padding: 24 }}>
          {view === "QR" && (
            <div
              style={{
                background: "#1e293b",
                padding: 32,
                borderRadius: 16,
                textAlign: "center",
                maxWidth: 420,
                width: "100%",
                boxShadow: "0 10px 30px rgba(0,0,0,0.4)",
              }}
            >
              <h2 style={{ marginTop: 0, marginBottom: 8 }}>Scan to Start Safe Session</h2>
              <p style={{ color: "#94a3b8", fontSize: 14, marginBottom: 24 }}>
                Zero files, cookies, or passwords touch this PC. Scan with the GhostSession Android app.
              </p>

              {error ? (
                <div style={{ color: "#f87171", marginBottom: 16 }}>{error}</div>
              ) : qrData ? (
                <div style={{ background: "#fff", padding: 16, borderRadius: 12, display: "inline-block" }}>
                  <QRCodeSVG value={qrPayload} size={220} level="M" />
                </div>
              ) : (
                <p>Generating secure QR code...</p>
              )}

              <div style={{ marginTop: 18, fontSize: 14, color: secondsLeft <= 10 ? "#f87171" : "#38bdf8" }}>
                Single-use QR expires in <b>{secondsLeft}s</b>
              </div>
            </div>
          )}

          {view === "LOCKED" && (
            <div
              style={{
                background: "#1e293b",
                padding: 36,
                borderRadius: 16,
                textAlign: "center",
                maxWidth: 440,
                border: "1px solid #ef4444",
              }}
            >
              <h2 style={{ color: "#f87171", marginTop: 0 }}>Session Locked</h2>
              <p style={{ color: "#cbd5e1", fontSize: 14 }}>{lockReason}</p>
              <p style={{ color: "#94a3b8", fontSize: 12, marginTop: 8 }}>
                Tap <b>Resume</b> on your phone to unlock this PC immediately, or generate a new QR below.
              </p>
              <button
                onClick={() => setView("QR")}
                style={{
                  marginTop: 16,
                  background: "#38bdf8",
                  color: "#0f172a",
                  border: "none",
                  padding: "10px 20px",
                  borderRadius: 8,
                  fontWeight: 700,
                  cursor: "pointer",
                }}
              >
                Generate New QR Code
              </button>
            </div>
          )}
        </main>
      )}
    </div>
  );
}