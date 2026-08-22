/**
 * SecureChat — application controller.
 * Handles UI state, API calls, and the crypto lifecycle.
 */
(function () {
  "use strict";

  // ---- state ----
  let myUsername = null;
  let myUserId = null;
  let myPublicKey = null;     // base64 SPKI
  let myPrivateKey = null;     // CryptoKey (non-extractable at rest, never sent)
  let activePeer = null;       // {id, username}
  let conversationVersion = 0;
  let peerPubKeyCache = {};    // username -> base64 public key
  let pollTimer = null;

  // ---- helpers ----
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => document.querySelectorAll(sel);

  function avatarColor(name) {
    const colors = [
      "linear-gradient(135deg,#4f8cff,#7c5cff)",
      "linear-gradient(135deg,#3ad29f,#4f8cff)",
      "linear-gradient(135deg,#ff8a5b,#ff5571)",
      "linear-gradient(135deg,#f5a623,#ff8a5b)",
      "linear-gradient(135deg,#7c5cff,#c75cff)",
      "linear-gradient(135deg,#22c1c3,#3ad29f)",
    ];
    let h = 0;
    for (let i = 0; i < name.length; i++) h = name.charCodeAt(i) + ((h << 5) - h);
    return colors[Math.abs(h) % colors.length];
  }
  function avatarLetter(name) { return (name || "?").charAt(0).toUpperCase(); }

  function toast(msg) {
    const t = document.createElement("div");
    t.className = "toast";
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 2400);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      headers: { "Content-Type": "application/json" },
      method: opts.body ? "POST" : (opts.method || "GET"),
      ...opts,
      body: opts.body ? JSON.stringify(opts.body) : undefined,
    });
    let data = {};
    try { data = await res.json(); } catch (e) { data = {}; }
    if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
    return data;
  }

  function fmtTime(ts) {
    if (!ts) return "";
    // ts is SQLite UTC "YYYY-MM-DD HH:MM:SS"
    const d = new Date(ts.replace(" ", "T") + "Z");
    if (isNaN(d)) return ts;
    return d.toLocaleString(undefined, {
      month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
    });
  }

  function escapeHtml(s) {
    return String(s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    }[c]));
  }

  // ============================================================
  // Auth
  // ============================================================
  function showAuth() {
    $("#auth-screen").classList.remove("hidden");
    $("#chat-screen").classList.add("hidden");
  }
  function showChat() {
    $("#auth-screen").classList.add("hidden");
    $("#chat-screen").classList.remove("hidden");
  }

  $$(".tab-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      $$(".tab-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      const tab = btn.dataset.tab;
      $$(".auth-form").forEach((f) => f.classList.remove("active"));
      $("#" + tab + "-form").classList.add("active");
      $("#login-error").textContent = "";
      $("#register-error").textContent = "";
    });
  });

  $("#login-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#login-error").textContent = "";
    const f = e.target;
    const btn = f.querySelector("button[type=submit]");
    btn.disabled = true;
    btn.textContent = "Unlocking…";
    try {
      // Login first; the private key is recovered from IndexedDB by username.
      const data = await api("/api/login", {
        body: { username: f.username.value, password: f.password.value },
      });
      await restorePrivateKey(data.username);
      myUsername = data.username;
      showChat();
      await initChat();
    } catch (err) {
      $("#login-error").textContent = err.message;
      btn.disabled = false;
      btn.textContent = "Sign In";
    }
  });

  $("#register-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    $("#register-error").textContent = "";
    const f = e.target;
    const btn = f.querySelector("button[type=submit]");
    btn.disabled = true;
    btn.textContent = "Generating keys…";
    try {
      const username = f.username.value;
      const password = f.password.value;
      // Generate RSA key pair in the browser.
      const kp = await SecureChatCrypto.generateKeyPair();
      await api("/api/register", {
        body: { username, password, publicKey: kp.publicKeyB64 },
      });
      // Store the private key locally (IndexedDB) keyed by username.
      await storePrivateKey(username, kp.privateKey);
      // Auto-login
      await restorePrivateKey(username);
      await api("/api/login", { body: { username, password } });
      myUsername = username;
      showChat();
      await initChat();
    } catch (err) {
      $("#register-error").textContent = err.message;
      btn.disabled = false;
      btn.textContent = "Create Account";
    }
  });

  // ============================================================
  // Private key storage (IndexedDB) — one key per username
  // ============================================================
  function openIdb() {
    return new Promise((resolve, reject) => {
      const req = indexedDB.open("securechat", 1);
      req.onupgradeneeded = () => {
        req.result.createObjectStore("keys");
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error);
    });
  }

  async function storePrivateKey(username, key) {
    const db = await openIdb();
    // CryptoKey objects are structured-cloneable, so we can store them directly.
    return new Promise((resolve, reject) => {
      const tx = db.transaction("keys", "readwrite");
      tx.objectStore("keys").put(key, username);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  async function restorePrivateKey(username) {
    const db = await openIdb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("keys", "readonly");
      const req = tx.objectStore("keys").get(username);
      req.onsuccess = () => {
        if (!req.result) {
          reject(new Error("No private key found for '" + username + "' on this device. Private keys are device-local; please register again here or use the device that has the key."));
          return;
        }
        myPrivateKey = req.result;
        resolve();
      };
      req.onerror = () => reject(req.error);
    });
  }

  async function clearLocalKeys() {
    try {
      const db = await openIdb();
      await new Promise((resolve) => {
        const tx = db.transaction("keys", "readwrite");
        tx.objectStore("keys").clear();
        tx.oncomplete = () => resolve();
        tx.onerror = () => resolve();
      });
    } catch (e) { /* ignore */ }
  }

  // ============================================================
  // Chat initialization
  // ============================================================
  async function initChat() {
    const me = await api("/api/me");
    myUserId = me.id;
    myUsername = me.username;

    $("#my-username").textContent = myUsername;
    const av = $("#my-avatar");
    av.textContent = avatarLetter(myUsername);
    av.style.background = avatarColor(myUsername);

    // Fetch our own public key for sender-wrapping.
    const pub = await api("/api/users/" + encodeURIComponent(myUsername) + "/pubkey");
    myPublicKey = pub.publicKey;

    await loadUserList();
    startPolling();
  }

  async function loadUserList() {
    try {
      const data = await api("/api/users");
      const list = $("#user-list");
      list.innerHTML = "";
      if (!data.users.length) {
        list.innerHTML = '<div class="loading">No other users yet. Register a second account in another browser/incognito to test E2EE.</div>';
        return;
      }
      data.users.forEach((u) => {
        const el = document.createElement("div");
        el.className = "user-item";
        el.dataset.id = u.id;
        el.dataset.username = u.username;
        if (activePeer && activePeer.id === u.id) el.classList.add("active");
        const unreadCount = Number(u.unreadCount || 0);
        el.innerHTML = `
          <div class="avatar" style="background:${avatarColor(u.username)}">${avatarLetter(u.username)}</div>
          <div class="user-details">
            <div class="name">${escapeHtml(u.username)}</div>
            <div class="sub">Encrypted</div>
          </div>
          ${unreadCount ? `<span class="unread-badge" aria-label="${unreadCount} unread message${unreadCount === 1 ? "" : "s"}">${unreadCount > 99 ? "99+" : unreadCount}</span>` : ""}`;
        el.addEventListener("click", () => selectPeer(u));
        list.appendChild(el);
      });
    } catch (err) {
      toast("Failed to load contacts: " + err.message);
    }
  }

  async function selectPeer(peer) {
    activePeer = peer;
    conversationVersion += 1;
    const version = conversationVersion;
    $("#messages").innerHTML = '<div class="loading">Loading encrypted messages…</div>';
    $$(".user-item").forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.id) === peer.id);
    });
    $("#peer-name").textContent = peer.username;
    $("#peer-sub").textContent = "Encrypted with RSA-OAEP + AES-GCM";
    const pav = $("#peer-avatar");
    pav.textContent = avatarLetter(peer.username);
    pav.style.background = avatarColor(peer.username);
    $("#clear-btn").classList.remove("hidden");
    $("#msg-input").disabled = false;
    $("#msg-input").focus();
    $(".btn-send").disabled = false;
    await markMessagesRead(peer.id);
    if (version !== conversationVersion || activePeer !== peer) return;
    await loadUserList();
    if (version !== conversationVersion || activePeer !== peer) return;
    await renderMessages(peer, version);
  }

  async function markMessagesRead(peerId) {
    try {
      await api("/api/messages/" + peerId + "/read", { method: "POST" });
    } catch (err) {
      toast("Failed to update message status: " + err.message);
    }
  }

  async function renderMessages(peer = activePeer, version = conversationVersion) {
    const box = $("#messages");
    if (!peer) return;
    try {
      await markMessagesRead(peer.id);
      if (version !== conversationVersion || activePeer !== peer) return;
      const data = await api("/api/messages/" + peer.id);
      if (version !== conversationVersion || activePeer !== peer) return;
      const msgs = data.messages || [];
      box.innerHTML = "";
      if (!msgs.length) {
        box.innerHTML = `
          <div class="empty-state">
            <div class="empty-icon">🔒</div>
            <p>No messages yet with ${escapeHtml(peer.username)}.</p>
            <p class="small">Your conversation is end-to-end encrypted.</p>
          </div>`;
        return;
      }
      for (const m of msgs) {
        const isSent = m.direction === "sent";
        let text;
        try {
          text = await SecureChatCrypto.decrypt(
            myPrivateKey, m.wrappedKey, m.ciphertext, m.iv
          );
        } catch (e) {
          text = "⚠ Unable to decrypt (wrong key/device?)";
        }
        const row = document.createElement("div");
        row.className = "msg-row " + (isSent ? "sent" : "received");
        if (version !== conversationVersion || activePeer !== peer) return;
        const who = isSent ? myUsername : peer.username;
        row.innerHTML = `
          <div class="avatar" style="background:${avatarColor(who)}">${avatarLetter(who)}</div>
          <div>
            <div class="msg-bubble">${escapeHtml(text)}</div>
            <div class="msg-meta">${fmtTime(m.createdAt)}</div>
          </div>`;
        box.appendChild(row);
      }
      box.scrollTop = box.scrollHeight;
    } catch (err) {
      toast("Failed to load messages: " + err.message);
    }
  }

  // ============================================================
  // Send message
  // ============================================================
  $("#composer").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("#msg-input");
    const text = input.value.trim();
    if (!text || !activePeer) return;

    input.disabled = true;
    $(".btn-send").disabled = true;
    try {
      // Cache the peer's public key.
      let peerPub = peerPubKeyCache[activePeer.username];
      if (!peerPub) {
        const d = await api("/api/users/" + encodeURIComponent(activePeer.username) + "/pubkey");
        peerPub = d.publicKey;
        peerPubKeyCache[activePeer.username] = peerPub;
      }

      const enc = await SecureChatCrypto.encrypt(
        text, peerPub, myPublicKey
      );
      await api("/api/messages", {
        body: {
          recipientId: activePeer.id,
          ciphertext: enc.ciphertext,
          iv: enc.iv,
          wrappedKey: enc.wrappedKey,
          senderWrappedKey: enc.senderWrappedKey,
        },
      });
      input.value = "";
      input.disabled = false;
      $(".btn-send").disabled = false;
      input.focus();
      await renderMessages();
    } catch (err) {
      toast("Send failed: " + err.message);
      input.disabled = false;
      $(".btn-send").disabled = false;
    }
  });

  // ============================================================
  // Clear thread
  // ============================================================
  $("#clear-btn").addEventListener("click", async () => {
    if (!activePeer) return;
    if (!confirm("Delete all encrypted messages in this thread?")) return;
    try {
      await api("/api/messages/" + activePeer.id, { method: "DELETE" });
      await renderMessages();
      toast("Thread deleted");
    } catch (err) {
      toast("Delete failed: " + err.message);
    }
  });

  // ============================================================
  // Logout
  // ============================================================
  $("#logout-btn").addEventListener("click", async () => {
    if (pollTimer) clearInterval(pollTimer);
    await api("/api/logout", { method: "POST" });
    myUsername = null;
    myPublicKey = null;
    myPrivateKey = null;
    activePeer = null;
    showAuth();
    $("#login-form").querySelector("button[type=submit]").disabled = false;
    $("#login-form").querySelector("button[type=submit]").textContent = "Sign In";
  });

  // ============================================================
  // Polling for new messages
  // ============================================================
  function startPolling() {
    if (pollTimer) clearInterval(pollTimer);
    pollTimer = setInterval(async () => {
      if (document.hidden) return;
      // Refresh contact badges and the active thread to pick up new messages.
      await loadUserList();
      if (activePeer) await renderMessages();
    }, 2000);
  }
})();
