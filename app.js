// portgas crew — the brothers' window on the desk, laid out as the phone app.
//
// Four tabs, as on the phone: Overview (with the pixel band), Models, Market
// and Devil Mode. Search and Settings open over them from every header, and
// so do a model, a bet, a match and the rank ladder. Everything is read from
// what the Mac publishes: the board (matches and prices, kept live by the
// cloud signer with the Mac off), the sealed desk, and the sealed model
// books. The one thing a brother can do is suggest a bet or a cash-out:
// each is signed with a key this browser makes and can't export, and the
// owner approves it before anything is placed.
//
// Joining: the owner makes a code for one named brother in the Mac app. The
// page sends the public half of its key with an HMAC of it keyed by that
// code. The cloud signer checks it and lets him in on the spot; when it
// can't (it hasn't heard of the code yet), the Mac does.

(() => {
  "use strict";

  const cfg = window.CREW_CONFIG || {};
  const API = (cfg.supabaseURL || "").replace(/\/$/, "") + "/rest/v1/";
  const KEY = cfg.anonKey || "";
  const CLOUD = (cfg.cloudURL || "https://portgas-signer.vercel.app").replace(/\/$/, "");

  const $ = (id) => document.getElementById(id);
  const page = $("page");

  const state = {
    me: loadMe(),            // { macID, name, publicKey }
    meRow: null,             // his pairing: limits and alert topic
    tab: pref("crew.tab", "overview"),
    layers: [],              // what's open over the tabs, bottom first
    board: null, boardAt: null, macAt: null,
    desk: null, deskAt: null, deskLocked: false,
    books: {},               // model id → ModelBook
    booksAt: 0,
    picks: [], lastStatus: {},
    sheet: null,
    charts: {},              // match id → { range, series, at, loading, error }
    events: {},              // slug → Polymarket event
    ui: { ahead: 3, sort: 0, market: null, league: null, modelShow: 0, query: "", rung: null, plan: null },
    theme: pref("crew.theme", "mac"),
  };

  // MARK: Storage

  function pref(name, fallback) {
    try { const v = localStorage.getItem(name); return v == null ? fallback : JSON.parse(v); } catch { return fallback; }
  }
  function setPref(name, value) {
    try { localStorage.setItem(name, JSON.stringify(value)); } catch {}
  }
  function loadMe() {
    try { return JSON.parse(localStorage.getItem("crew.me") || "null"); } catch { return null; }
  }
  function saveMe(me) {
    state.me = me;
    try { localStorage.setItem("crew.me", JSON.stringify(me)); } catch {}
    keyPut("profile", me).catch(() => {});
  }
  function clearMe() {
    state.me = null;
    try { localStorage.removeItem("crew.me"); localStorage.removeItem("crew.box"); } catch {}
  }

  function idb() {
    return new Promise((resolve, reject) => {
      const open = indexedDB.open("portgas-crew", 1);
      open.onupgradeneeded = () => open.result.createObjectStore("keys");
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
  }
  async function keyGet(name) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const r = db.transaction("keys").objectStore("keys").get(name);
      r.onsuccess = () => resolve(r.result || null);
      r.onerror = () => reject(r.error);
    });
  }
  async function keyPut(name, value) {
    const db = await idb();
    return new Promise((resolve, reject) => {
      const tx = db.transaction("keys", "readwrite");
      tx.objectStore("keys").put(value, name);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  // MARK: Crypto

  const utf8 = (s) => new TextEncoder().encode(s);
  const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));
  const b64d = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

  /// This browser's key: made once, kept in IndexedDB, never exportable.
  async function myKey() {
    let pair = await keyGet("me");
    if (!pair) {
      pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
      await keyPut("me", pair);
    }
    const raw = await crypto.subtle.exportKey("raw", pair.publicKey);
    return { pair, publicKey: b64(raw) };
  }

  /// HMAC of the public key, keyed by the code: proof it was read off the Mac.
  async function proof(code, publicKey) {
    const k = await crypto.subtle.importKey("raw", utf8(code.toUpperCase()), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    return b64(await crypto.subtle.sign("HMAC", k, utf8(publicKey)));
  }

  async function sign(text) {
    const { pair } = await myKey();
    return b64(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, utf8(text)));
  }

  /// The key the Mac wraps the desk key to, signed with the one above.
  async function myBox() {
    let pair = await keyGet("box");
    if (!pair) {
      pair = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
      await keyPut("box", pair);
    }
    const publicKey = b64(await crypto.subtle.exportKey("raw", pair.publicKey));
    return { pair, publicKey, sig: await sign(publicKey) };
  }

  async function aesOpen(key, sealed) {
    const d = b64d(sealed);
    return crypto.subtle.decrypt({ name: "AES-GCM", iv: d.slice(0, 12) }, key, d.slice(12));
  }

  /// The desk key from its wrapped copy: ECDH with the Mac's one-off key,
  /// HKDF-SHA256, then AES-GCM. The same steps as the Mac's DeskSeal.
  async function unwrapDeskKey(wrapped) {
    const { pair } = await myBox();
    const epk = await crypto.subtle.importKey("raw", b64d(wrapped.epk), { name: "ECDH", namedCurve: "P-256" }, false, []);
    const bits = await crypto.subtle.deriveBits({ name: "ECDH", public: epk }, pair.privateKey, 256);
    const hk = await crypto.subtle.importKey("raw", bits, "HKDF", false, ["deriveKey"]);
    const wrapping = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt: utf8("portgas desk v1"), info: new Uint8Array() },
      hk, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
    return crypto.subtle.importKey("raw", await aesOpen(wrapping, wrapped.box), "AES-GCM", false, ["decrypt"]);
  }

  let deskKey = null;
  async function ensureDeskKey() {
    if (deskKey) return deskKey;
    const row = await one("crew_keys?select=wrapped&reader=" + eq(state.me.publicKey));
    if (!row) return null;
    deskKey = await unwrapDeskKey(row.wrapped);
    return deskKey;
  }

  async function openDesk(doc) {
    if (!doc?.sealed) return doc || null;
    const read = async () => JSON.parse(new TextDecoder().decode(await aesOpen(deskKey, doc.sealed)));
    if (deskKey) { try { return await read(); } catch { deskKey = null; } }
    if (!(await ensureDeskKey())) return null;
    return read();
  }

  /// A model's whole book: sealed like the desk, and deflated first.
  async function openBook(doc) {
    if (!doc?.sealed) return doc || null;
    if (!(await ensureDeskKey())) return null;
    const packed = await aesOpen(deskKey, doc.sealed);
    const stream = new Blob([packed]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
    return JSON.parse(await new Response(stream).text());
  }

  /// Hands the Mac this browser's box key, once.
  async function registerBox(force = false) {
    const { publicKey, sig } = await myBox();
    if (!force && localStorage.getItem("crew.box") === publicKey) return;
    await api("crew_pairings?public_key=" + eq(state.me.publicKey), {
      method: "PATCH", headers: { Prefer: "return=minimal" },
      body: JSON.stringify({ box_key: publicKey, box_sig: sig }),
    });
    try { localStorage.setItem("crew.box", publicKey); } catch {}
  }

  // MARK: Supabase

  async function api(path, opts = {}) {
    const res = await fetch(API + path, {
      ...opts,
      headers: { apikey: KEY, Authorization: "Bearer " + KEY, "Content-Type": "application/json", ...(opts.headers || {}) },
    });
    if (!res.ok) throw new Error((await res.text()) || "HTTP " + res.status);
    const text = await res.text();
    return text ? JSON.parse(text) : null;
  }
  const eq = (v) => "eq." + encodeURIComponent(v);
  const one = async (path) => (await api(path))?.[0] || null;

  // MARK: Themes

  /// The phone's palettes: eight colours each, the greys mixed between the
  /// ground and the text.
  const PRESETS = {
    ink:     ["Ink", "Black, magenta, rust", "000000", "EDEDED", "FF71EB", "B2381C", "F2F2F2", "7EA6FF", "CECECE", "EDB82E"],
    signal:  ["Signal", "Lime on graphite", "05080A", "E6EDF3", "C6FF3D", "FF4D5E", "E6EDF3", "58A6FF", "6E7681", "F2CC60"],
    sodium:  ["Sodium", "Amber street light", "0A0705", "F4EBDD", "FFB020", "E5482D", "F4EBDD", "8FB8DE", "8C7B6B", "FFD27A"],
    paper:   ["Paper", "The light original", "F2F2F2", "111111", "D6249F", "B2381C", "111111", "2F6FEB", "9A9A9A", "B8860B"],
    velvet:  ["Velvet", "Plum velvet, hot rose", "0E0610", "F3E8F0", "FF4F9A", "D9472B", "F3E8F0", "A594FF", "7A6577", "F5C26B"],
    noir:    ["Noir", "Black tie, champagne, crimson", "000000", "F5F1E8", "E8C987", "D2283C", "F5F1E8", "9FB1C6", "6F6A62", "FFDF8A"],
    neon:    ["Neon", "Cyan and pink on midnight", "0B0618", "F2EEFF", "00F0FF", "FF2E88", "F2EEFF", "B26BFF", "5D5480", "FFD23F"],
    abyss:   ["Abyss", "Deep sea glow, coral", "020B10", "DDEFF2", "3DFFC2", "FF6B4A", "DDEFF2", "4FA8FF", "4E6A72", "FFC857"],
    emerald: ["Emerald", "Racing green, money green", "03100A", "E3F2E8", "2BFF88", "FF5470", "E3F2E8", "6FB5FF", "4F6B5B", "E9C46A"],
    rose:    ["Rosé", "Blush paper, raspberry", "F7EEEA", "2A1418", "C2185B", "B23A1C", "2A1418", "3B5BDB", "A58E92", "A8741A"],
  };
  const ROLES = ["bg", "text", "up", "down", "home", "away", "draw", "gold"];

  /// The Mac's own choice, when it's one this page can draw.
  function macPalette() {
    const t = state.desk?.themes;
    if (!t?.choice) return null;
    if (PRESETS[t.choice]) return PRESETS[t.choice].slice(2);
    if (t.choice.startsWith("custom:")) {
      const c = (t.themes || []).find((x) => x.id === t.choice.slice(7) && !x.deleted);
      if (c) return ROLES.map((r) => String(c[r] || "").replace("#", ""));
    }
    return null;
  }

  function palette() {
    if (state.theme !== "mac" && PRESETS[state.theme]) return PRESETS[state.theme].slice(2);
    return macPalette() || PRESETS.ink.slice(2);
  }

  const rgb = (hex) => [0, 2, 4].map((i) => parseInt(hex.slice(i, i + 2), 16) || 0);
  const mixHex = (a, b, t) => "#" + rgb(a).map((v, i) => Math.round(v + (rgb(b)[i] - v) * t).toString(16).padStart(2, "0")).join("");

  let themeSig = "";
  function applyTheme() {
    const p = palette();
    const sig = p.join("");
    if (sig === themeSig) return;
    themeSig = sig;
    const s = document.documentElement.style;
    ROLES.forEach((r, i) => s.setProperty("--" + r, "#" + p[i]));
    const m = (t) => mixHex(p[0], p[1], t);
    const shades = { panel: 0.046, raised: 0.084, line: 0.11, "line-strong": 0.16, field: 0.13, page: 0.021, tile: 0.118,
                     soft: 0.873, muted: 0.582, dim: 0.388, faint: 0.245 };
    for (const [k, t] of Object.entries(shades)) s.setProperty("--" + k, m(t));
    const light = rgb(p[0]).reduce((a, v) => a + v, 0) / 765 > 0.5;
    s.setProperty("color-scheme", light ? "light" : "dark");
    document.querySelector('meta[name="theme-color"]')?.setAttribute("content", m(0.021));
    shieldCache.clear();
    ditherColor = rgb(p[2]);
  }
  const cssVar = (name) => getComputedStyle(document.documentElement).getPropertyValue("--" + name).trim();

  // MARK: Joining

  function inviteFromLink() { return inviteFrom(location.hash); }

  /// Takes the invite out of the address bar once it's used. Some in-app
  /// browsers don't allow history changes; then the hash is just emptied.
  function clearLink() {
    try { if (typeof history?.replaceState === "function") { history.replaceState(null, "", location.pathname); return; } } catch {}
    try { if (location.hash) location.hash = ""; } catch {}
  }

  /// An invite from anything with `code=` in it: the link, or just its # part.
  function inviteFrom(text) {
    const hash = String(text || "").split("#").pop();
    const p = new URLSearchParams(hash);
    const code = cleanCode(p.get("code"));
    return code ? { code, mac: p.get("mac") || "", name: p.get("name") || "" } : null;
  }

  /// A code as people paste it: only letters and digits count.
  function cleanCode(text) { return String(text || "").toUpperCase().replace(/[^A-Z0-9]/g, ""); }

  function renderJoin(invite, message, isError) {
    $("tabbar").hidden = true;
    stopDither();
    const iosTab = /iPhone|iPad|iPod/.test(navigator.userAgent) && !navigator.standalone;
    page.innerHTML = `
      <div class="join">
        <img class="join-logo" src="icon-512.png?v=2" alt="portgas" width="88" height="88">
        <h1>${invite?.name ? "Hey " + esc(invite.name) + "." : "Join the desk."}</h1>
        <p>Type the code the owner gave you. It's yours: type it again on any phone, or if this one ever forgets you, and you're straight back in.</p>
        ${iosTab ? `<p class="note">On iPhone, first tap Share, then Add to Home Screen, and type your code in the app it adds. The app and Safari don't share a sign-in.</p>` : ""}
        ${invite?.code ? "" : `
          <label for="code">Invite code</label>
          <input id="code" class="code" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="Your code">`}
        <button class="go" id="joinBtn">${invite?.code ? "Join" : "Join with this code"}</button>
        <p class="note ${isError ? "err" : ""}" id="joinNote">${esc(message || "")}</p>
      </div>`;
    $("joinBtn").onclick = () => join(invite);
    const field = $("code");
    if (field) field.oninput = () => {
      const fromLink = inviteFrom(field.value);
      if (fromLink) { renderJoin(fromLink); join(fromLink); return; }
      const code = cleanCode(field.value);
      if (field.value !== code) field.value = code;
      if (code.length === 8) join(null);
    };
  }

  let joining = false;
  async function join(invite) {
    if (joining) return;
    const code = cleanCode(invite?.code || $("code")?.value);
    const note = (t, bad) => { const n = $("joinNote"); if (n) { n.textContent = t; n.classList.toggle("err", !!bad); } };
    if (code.length !== 8) return note("The code is eight characters.", true);
    if (!crypto?.subtle) return note("This browser can't make a key. Open the link in Safari or Chrome.", true);
    $("joinBtn").disabled = true;
    joining = true;
    try {
      const { publicKey } = await myKey();
      const box = await myBox();
      const proofText = await proof(code, publicKey);
      note("Checking your code…");
      let cloud = null;
      try {
        const res = await fetch(CLOUD, { method: "POST", headers: { "Content-Type": "text/plain" },
          body: JSON.stringify({ crewJoin: { mac: invite?.mac || "", publicKey, proof: proofText, box: box.publicKey, boxSig: box.sig } }) });
        cloud = { status: res.status, body: await res.json().catch(() => ({})) };
      } catch { cloud = null; }
      if (cloud?.status === 200 && cloud.body.ok) {
        saveMe({ macID: cloud.body.mac, name: cloud.body.name || invite?.name || "", publicKey });
        try { localStorage.setItem("crew.box", box.publicKey); } catch {}
        clearLink();
        start();
        toast(`You're in, ${cloud.body.name}.`);
        return;
      }
      // The cloud only knows the codes the Mac last sent it, so a code made
      // since (or one the cloud can't hear about) reads as wrong there. Ask
      // the Mac before saying so; it answers within seconds when it's on.
      const cloudSaid = cloud && cloud.status === 403 ? (cloud.body.error || "That code isn't right.") : null;
      let mac = invite?.mac;
      if (!mac) {
        const boards = await api("crew_boards?select=device_id&order=updated_at.desc&limit=10").catch(() => null);
        mac = (boards || []).map((r) => r.device_id).find((id) => !id.includes("."));
        if (!mac) mac = (await one("device_state?select=device_id&order=last_seen.desc&limit=1"))?.device_id;
      }
      if (!mac) throw new Error(cloudSaid || "Couldn't check the code just now. Try again in a minute.");
      await api("crew_pairings", {
        method: "POST",
        headers: { Prefer: "resolution=merge-duplicates,return=minimal" },
        body: JSON.stringify({ public_key: publicKey, device_id: mac, proof: proofText, approved: false,
                               box_key: box.publicKey, box_sig: box.sig }),
      });
      note(cloudSaid ? "Asking the Mac…" : "Checking your code…");
      for (let i = 0; i < (cloudSaid ? 15 : 60); i++) {
        await sleep(2000);
        const row = await one("crew_pairings?select=approved,member_name&public_key=" + eq(publicKey));
        if (row?.approved) {
          saveMe({ macID: mac, name: row.member_name || invite?.name || "", publicKey });
          try { localStorage.setItem("crew.box", box.publicKey); } catch {}
          clearLink();
          start();
          toast(`You're in${row.member_name ? ", " + row.member_name : ""}.`);
          return;
        }
      }
      throw new Error(cloudSaid
        ? "That code didn't go through. Check it with the owner; if it's right, his Mac may be off: try again when it's on."
        : "That code didn't go through. Check it with the owner and try again.");
    } catch (e) {
      note(e.message || String(e), true);
      $("joinBtn").disabled = false;
    } finally {
      joining = false;
    }
  }

  function signedOut(message = "The owner signed this browser out. Type your code to come back in.") {
    clearInterval(timer);
    clearMe();
    deskKey = null;
    state.layers = [];
    $("layers").innerHTML = "";
    renderJoin(null, message, true);
  }

  // MARK: Reading

  async function refresh() {
    const mac = state.me.macID;
    const [cloud, board, desk, picks, mine] = await Promise.allSettled([
      fetch(CLOUD + "/board?mac=" + encodeURIComponent(mac)).then((r) => r.ok ? r.json() : null),
      one("crew_boards?select=doc,updated_at&device_id=" + eq(mac)),
      one("desk_snapshots?select=doc,updated_at&device_id=" + eq(mac)),
      api("crew_suggestions?select=id,status,detail,payload,created_at,handled_at&order=created_at.desc&limit=50&public_key=" + eq(state.me.publicKey)),
      one("crew_pairings?select=member_name,max_stake,daily_limit,alert_topic&public_key=" + eq(state.me.publicKey)),
    ]);
    if (cloud.status === "fulfilled" && cloud.value?.doc) {
      state.board = cloud.value.doc;
      state.boardAt = new Date(cloud.value.at);
      state.macAt = new Date(cloud.value.macAt);
    } else if (board.status === "fulfilled" && board.value) {
      state.board = board.value.doc;
      state.boardAt = state.macAt = new Date(board.value.updated_at);
    }
    if (desk.status === "fulfilled" && desk.value) {
      try {
        const opened = await openDesk(desk.value.doc);
        state.deskLocked = !opened;
        if (opened) { state.desk = opened; state.deskAt = new Date(desk.value.updated_at); }
      } catch { state.deskLocked = true; }
    }
    if (mine.status === "fulfilled" && mine.value) state.meRow = mine.value;
    if (mine.status === "fulfilled" && mine.value === null) return signedOut();
    if (state.deskLocked) {
      state.lockedSince = state.lockedSince || Date.now();
      if (Date.now() - state.lockedSince > 40000 && !state.boxResent) { state.boxResent = true; registerBox(true).catch(console.error); }
    } else { state.lockedSince = null; state.boxResent = false; }
    if (picks.status === "fulfilled" && picks.value) {
      state.picks = picks.value.map((r) => ({ ...r, p: safeJSON(r.payload) }));
      announce();
    }
    applyTheme();
    render();
    if (state.desk && Date.now() - state.booksAt > 300000) loadBooks().catch(console.error);
  }

  /// Every model's whole book, kept on this browser so a model's history
  /// opens at once. Read again every five minutes.
  async function loadBooks(only) {
    const mac = state.me.macID;
    const ids = only ? [only] : (state.desk?.models || []).map((m) => m.id);
    if (!only) state.booksAt = Date.now();
    for (let i = 0; i < ids.length; i += 8) {
      const chunk = ids.slice(i, i + 8);
      const list = chunk.map((id) => `"${mac}/model/${id}"`).join(",");
      const rows = await api(`desk_snapshots?select=device_id,doc,updated_at&device_id=in.(${encodeURIComponent(list)})`).catch(() => []);
      for (const r of rows || []) {
        try {
          const book = await openBook(r.doc);
          if (book?.id) { state.books[book.id] = book; state.books[book.id]._at = new Date(r.updated_at); }
        } catch (e) { console.warn("book", e); }
      }
    }
    render();
  }

  /// A toast when one of his picks gets an answer.
  function announce() {
    for (const r of state.picks) {
      const before = state.lastStatus[r.id];
      if (before === "pending" && r.status !== "pending" && r.status !== "withdrawn") {
        const what = pickName(r.p);
        if (r.status === "placed") { toast(`Approved: ${what}. ${r.detail || ""}`); buzz([30, 40, 30]); }
        else if (r.status === "declined") toast(`Not this time: ${what}.`, true);
        else toast(`${what}: ${r.detail || r.status}`, true);
        if (document.hidden) notify(r.status === "placed" ? `Approved: ${what}` : r.status === "declined" ? `Declined: ${what}` : what, r.detail || "");
      }
      state.lastStatus[r.id] = r.status;
    }
  }

  function notify(title, body) {
    if (!("Notification" in window) || Notification.permission !== "granted") return;
    navigator.serviceWorker?.ready.then((reg) => reg.showNotification(title, { body, icon: "icon-192.png" }))
      .catch(() => { try { new Notification(title, { body }); } catch {} });
  }

  // MARK: The desk, read as the phone reads it

  const desk = () => state.desk;
  const devil = () => state.desk?.devil || null;
  const accounts = () => state.desk?.accounts || [];
  function devilAccount() {
    const d = devil();
    if (!d?.accountName) return accounts().find((a) => a.isMain) || null;
    return accounts().find((a) => a.name === d.accountName) || null;
  }
  const devilBets = () => devil()?.book?.bets || [];
  const devilOpen = () => devilBets().filter((b) => b.status === "open");
  function devilEquity() {
    const a = devilAccount();
    if (a) return a.equity;
    const book = devil()?.book;
    if (book?.isReal && book.walletCash != null) return book.walletCash + devilOpen().reduce((s, b) => s + (b.worth || 0), 0);
    return null;
  }
  function models() {
    return [...(state.desk?.models || [])].sort((a, b) =>
      a.armed !== b.armed ? (a.armed ? -1 : 1) : (b.equity - b.start) - (a.equity - a.start));
  }
  const modelByID = (id) => (state.desk?.models || []).find((m) => m.id === id) || null;

  /// A model's bets: the kept book with the desk's live figures laid over.
  function modelBets(m) {
    const book = state.books[m.id];
    const byID = new Map();
    for (const b of book?.bets || []) byID.set(b.id, b);
    for (const b of m.bets || []) byID.set(b.id, { ...(byID.get(b.id) || {}), ...b });
    return [...byID.values()].sort((a, b) => new Date(b.placedAt) - new Date(a.placedAt));
  }

  const matchByID = (id) => (state.board?.matches || []).find((m) => m.id === id) || null;
  const liveMatches = () => (state.board?.matches || []).filter((m) => m.live).sort(byKickoff);
  const upcoming = () => (state.board?.matches || []).filter((m) => !m.live && !m.finished && new Date(m.kickoff) > Date.now() - 3 * 3600e3).sort(byKickoff);
  const byKickoff = (a, b) => new Date(a.kickoff) - new Date(b.kickoff);
  const scoreOf = (m) => m.live || m.finished ? (m.score || (m.homeGoals != null ? `${m.homeGoals}–${m.awayGoals}` : null)) : null;
  const myMatches = () => new Set((state.desk?.bets || []).map((b) => b.matchID).filter((x) => x != null));

  /// The two teams of a model bet.
  function teams(b) {
    if (b.home && b.away) return [b.home, b.away];
    for (const sep of [" v ", " vs ", " - "]) {
      const p = String(b.fixture || "").split(sep);
      if (p.length === 2) return p;
    }
    return [b.fixture || "", ""];
  }
  const betResult = (b) => b.profit != null ? b.profit : b.worth != null ? b.worth - b.stake : null;
  const statusTint = (s) => s === "won" ? "up" : s === "lost" ? "down" : s === "open" ? "" : "muted";

  // MARK: Drawing

  let pressing = false, owed = false;
  document.addEventListener("pointerdown", () => { pressing = true; }, true);
  const lift = () => { pressing = false; if (owed) { owed = false; setTimeout(render, 0); } };
  document.addEventListener("pointerup", lift, true);
  document.addEventListener("pointercancel", lift, true);

  function render() {
    if (!state.me) return;
    if (pressing) { owed = true; return; }
    renderTabbar();
    renderPage();
    renderLayers();
  }

  const ICON = {
    overview: `<path d="M2 2h4v4H2zM8 2h4v4H8zM2 8h4v4H2zM8 8h4v4H8z"/>`,
    models: `<path d="M2 12.5h10M3.5 12V7.5M7 12V3M10.5 12V5.5"/>`,
    market: `<path d="M2 3.5h10M2 7h10M2 10.5h10"/>`,
    devil: `<path d="M3 2l2 3.2M11 2L9 5.2"/><circle cx="7" cy="8.5" r="3.5"/>`,
  };
  const TABS = [["overview", "Overview"], ["models", "Models"], ["market", "Market"], ["devil", "Devil Mode"]];
  const svgIcon = (body, w = 1.4) => `<svg viewBox="0 0 14 14" fill="none" stroke="currentColor" stroke-width="${w}" stroke-linecap="round" stroke-linejoin="round">${body}</svg>`;
  const SEARCH = `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="7" cy="7" r="4.8"/><path d="M10.6 10.6 14 14"/></svg>`;
  const GEAR = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 1 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 1 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 1 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 1 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 1 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 1 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 1 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 1 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z"/></svg>`;
  const XMARK = `<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><path d="M4 4l8 8M12 4l-8 8"/></svg>`;
  const CHEV = `<svg class="chev" viewBox="0 0 10 10" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M3.5 1.5 7 5l-3.5 3.5"/></svg>`;

  function renderTabbar() {
    const bar = $("tabbar");
    bar.hidden = false;
    const pending = state.picks.filter((r) => r.status === "pending").length;
    const on = macOnline();
    const brand = `<div class="brand"><img src="icon-192.png" alt="" width="28" height="28"><div><b>portgas</b><span>crew</span></div></div>
      <button class="find" data-open="search">${SEARCH}<span>Search</span><kbd>${/Mac/.test(navigator.platform) ? "⌘" : "Ctrl "}K</kbd></button>`;
    const foot = `<div class="sidefoot"><button data-open="settings">${GEAR}<span>Settings</span></button>
      <div class="macline"><span class="dot ${on ? "on" : state.macAt ? "off" : ""}"></span><span class="ell">${esc(state.desk?.deviceName || "The Mac")} · ${on ? "running" : state.macAt ? "off" : "…"}</span></div>
      <div class="small ell">Signed in as ${esc(state.me?.name || "crew")}</div></div>`;
    const html = brand + TABS.map(([id, title]) => `<button data-tab="${id}" class="${state.tab === id ? "on" : ""}">${svgIcon(ICON[id], state.tab === id ? 1.8 : 1.4)}${title}${id === "overview" && pending ? `<span class="badge">${pending}</span>` : ""}<kbd>${TABS.findIndex((t) => t[0] === id) + 1}</kbd></button>`).join("") + foot;
    if (bar.dataset.sig !== html) { bar.dataset.sig = html; bar.innerHTML = html; }
  }

  /// A tab's page: the header with search and the gear, the Mac's line,
  /// then the content. Redrawn only when what it shows changed.
  function renderPage() {
    const body = { overview: overviewPage, models: modelsPage, market: marketPage, devil: devilPage }[state.tab] || overviewPage;
    const title = TABS.find((t) => t[0] === state.tab)?.[1] || "Overview";
    const html = `${header(title)}${macStrip()}<div class="body">${body()}</div>`;
    if (page.dataset.view !== state.tab) { delete page.dataset.sig; page.dataset.view = state.tab; }
    if (page.dataset.sig !== html) {
      page.dataset.sig = html;
      page.innerHTML = html;
      afterDraw(page);
    }
    const band = state.tab === "overview" || (state.tab === "devil" && devil()?.isRunning);
    band ? startDither() : stopDither();
  }

  function header(title) {
    return `<div class="head"><h1>${esc(title)}</h1>
      <button class="ibtn" data-open="search" aria-label="Search">${SEARCH}</button>
      <button class="ibtn" data-open="settings" aria-label="Settings">${GEAR}</button></div>`;
  }

  const macOnline = () => state.macAt && Date.now() - state.macAt < 60000;
  function macStrip() {
    const name = state.desk?.deviceName || state.board?.deviceName || "The Mac";
    const on = macOnline();
    const text = !state.macAt ? "Looking for the Mac…" : on ? `${esc(name)} is running` : `${esc(name)} is off · last seen ${ago(state.macAt)}`;
    return `<div class="strip ${state.macAt && !on ? "off" : ""}"><span class="dot ${on ? "on" : state.macAt ? "off" : ""}"></span><span class="ell">${text}</span>${state.desk?.killSwitch ? `<span class="killed">KILLED</span>` : ""}</div>`;
  }

  // MARK: Pieces

  const sec = (title, detail, right = "") => `<div class="sec"><h2>${esc(title)}</h2>${detail != null && detail !== "" ? `<span class="d">· ${esc(detail)}</span>` : ""}<span class="sp"></span>${right}</div>`;
  const stat = (label, value, tint = "") => `<div class="stat"><span class="l">${esc(label)}</span><span class="v ${tint}">${value}</span></div>`;
  const emptyNote = (text) => `<p class="empty">${esc(text)}</p>`;
  const seg = (name, options, value, wide = false) => `<div class="seg ${wide ? "wide" : ""}">${options.map(([v, t]) =>
    `<button data-seg="${name}" data-v="${esc(String(v))}" class="${String(v) === String(value) ? "on" : ""}">${esc(t)}</button>`).join("")}</div>`;
  function tileBar(lit, count = 20, h = 6) {
    return `<div class="tiles" style="grid-template-columns:repeat(${count},1fr)">${Array.from({ length: count }, (_, i) => `<i class="${i < lit ? "on" : ""}" style="height:${h}px"></i>`).join("")}</div>`;
  }

  /// A line of values, oldest first: no axes, the last point marked.
  function sparkline(values, color = "var(--up)", h = 90) {
    if (!values || values.length < 2) return "";
    const lo = Math.min(...values), hi = Math.max(...values), span = Math.max(hi - lo, 0.01);
    const W = 300, n = values.length;
    const pt = (v, i) => [(W * i) / (n - 1), h - (h * (v - lo) / span) * 0.9 - h * 0.05];
    const line = values.map((v, i) => pt(v, i).map((x) => x.toFixed(1)).join(",")).join(" ");
    const [ex, ey] = pt(values[n - 1], n - 1);
    const id = "g" + Math.random().toString(36).slice(2, 8);
    return `<svg class="spark" viewBox="0 0 ${W} ${h}" preserveAspectRatio="none" style="height:${h}px">
      <defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="${color}" stop-opacity="0.25"/><stop offset="1" stop-color="${color}" stop-opacity="0"/></linearGradient></defs>
      <polygon points="0,${h} ${line} ${W},${h}" fill="url(#${id})"/>
      <polyline points="${line}" fill="none" stroke="${color}" stroke-width="1.5" vector-effect="non-scaling-stroke"/>
      <rect x="${ex - 3}" y="${ey - 3}" width="6" height="6" fill="${color}"/></svg>`;
  }
  const moneyColor = (v) => v > 0.005 ? "var(--up)" : v < -0.005 ? "var(--down)" : "var(--muted)";

  /// League marks, as the Mac bundles them, by the board's league names.
  const LEAGUE_FILES = { "Premier League": "PL", "La Liga": "LAL", "Serie A": "SA", "Bundesliga": "BUN", "Ligue 1": "FL1",
    "Primeira Liga": "PPL", "Championship": "ELC", "Eredivisie": "DED", "Brasileirão": "BSA", "Europa League": "UEL",
    "League One": "EL1", "League Two": "EL2", "National League": "ENL", "Champions League": "CL", "Saudi Pro League": "SPL",
    "Copa del Rey": "CDR", "FA Cup": "FAC", "Carabao Cup": "EFLC", "Coppa Italia": "CIT", "DFB-Pokal": "DFB", "International": "INT" };
  const leagueBadge = (name, cls = "") => LEAGUE_FILES[name] ? `<img class="lg ${cls}" src="leagues/${LEAGUE_FILES[name]}.png" alt="" onerror="this.remove()">` : "";

  function crest(url, cls = "", name = "") {
    const src = crestSrc(url);
    const blank = `<span class="crest blank ${cls}">${esc((name || "").trim().charAt(0))}</span>`;
    return src ? `<img class="crest ${cls}" src="${esc(src)}" alt="" loading="lazy" onerror="this.outerHTML='${blank.replace(/'/g, "&#39;").replace(/"/g, "&quot;")}'">` : blank;
  }
  function crestSrc(url) {
    if (!url) return null;
    const file = String(url).split("/").pop();
    if (String(url).startsWith("file:")) return /^crest-\d+\.png$/.test(file) ? "crests/" + file : null;
    if (decodeURIComponent(file).startsWith("soccer ball-")) return null;
    return url;
  }

  function priceTiles(m, tappable = false) {
    const p = m.prices || [];
    if (!p.some((x) => x != null)) return "";
    const cls = ["h", "x", "a"], key = ["1", "X", "2"];
    return `<div class="prices">${[0, 1, 2].map((i) => tappable
      ? `<button data-pick="${m.id}:${i}"><span class="k">${key[i]}</span><span class="${cls[i]}">${cents(p[i])}</span></button>`
      : `<div><span class="k">${key[i]}</span><span class="${cls[i]}">${cents(p[i])}</span></div>`).join("")}</div>`;
  }

  /// A fixture as a row: league, time or score, the two clubs, the prices.
  function fixtureRow(m, mine, showPrices = true) {
    const score = scoreOf(m);
    return `<button class="card p12 fx ${mine ? "up" : m.live ? "live" : "thin"}" data-open="match:${m.id}">
      <div class="top">${leagueBadge(m.league)}<span class="${m.live ? "live" : ""}">${m.live ? "LIVE" + (m.minute != null ? " " + m.minute + "'" : "") : timeLabel(m.kickoff)}</span><span class="sp"></span>${score ? `<span class="v13 b" style="color:var(--text)">${esc(score)}</span>` : ""}</div>
      <div class="teams">${crest(m.homeCrest, "", m.home)}<span class="ell">${esc(m.home)}</span><span class="v">v</span><span class="ell">${esc(m.away)}</span>${crest(m.awayCrest, "", m.away)}</div>
      ${showPrices ? priceTiles(m) : ""}</button>`;
  }

  function fixtureChip(m, mine) {
    return `<button class="fchip ${mine ? "mine" : m.live ? "live" : ""}" data-open="match:${m.id}">${leagueBadge(m.league)}${crest(m.homeCrest, "c14", m.home)}<span class="ell">${esc(m.home)} v ${esc(m.away)}</span>${crest(m.awayCrest, "c14", m.away)}${m.live ? `<span class="v11 down">${esc(scoreOf(m) || "live")}</span>` : ""}</button>`;
  }

  // MARK: Rank shields

  const SHIELD = [".#########.", "###########", "###########", "###########", "###########", "###########",
    "###########", "###########", ".#########.", "..#######..", "...#####...", "....###...."];
  const GLYPHS = {
    ball: [".###.", "#.#.#", "##.##", "#.#.#", ".###."], star: ["..#..", ".###.", "#####", ".###.", ".#.#."],
    trophy: ["#####", "#####", ".###.", "..#..", ".###."], crown: ["#.#.#", "#.#.#", "#####", "#####", "....."],
    boot: ["..##.", "..##.", ".####", "#####", "##.##"], q: [".###.", "#...#", "..##.", ".....", "..#.."],
  };
  const shieldCache = new Map();
  /// A rung's pixel shield, as the Mac draws it; the grey "?" unranked.
  function shield(index, height = 40, earned = true) {
    const key = index + ":" + height;
    let svg = shieldCache.get(key);
    if (!svg) {
      const gray = (v) => `rgb(${v},${v},${v})`;
      const C = { black: cssVar("bg"), muted: cssVar("muted"), home: cssVar("home"), rust: cssVar("down"), up: cssVar("up"), gold: cssVar("gold") };
      let look;
      if (index == null) look = [gray(20), "q", gray(92), 0, gray(58)];
      else if (index === 17) look = [C.black, "boot", C.gold, 0, C.gold];
      else if (index === 18) look = [C.gold, "ball", C.black, 0, null];
      else {
        const groups = [[gray(42), "ball", C.muted, null], [C.muted, "ball", C.black, null], [gray(206), "star", C.black, null],
          [C.home, "star", C.rust, null], [C.rust, "trophy", C.home, null], [C.up, "trophy", C.black, null],
          [C.home, "crown", C.rust, C.rust], [C.black, "crown", C.up, C.up]];
        const g = groups[Math.min(groups.length - 1, Math.floor((index - 1) / 2))];
        look = [g[0], g[1], g[2], index % 2 === 1 ? 1 : 2, g[3]];
      }
      const [fill, glyphName, glyphColor, bars, edge] = look;
      const glyph = GLYPHS[glyphName];
      let rects = "";
      for (let r = 0; r < 12; r++) for (let c = 0; c < 11; c++) {
        let color = null;
        if (SHIELD[r][c] === "#") {
          const below = r + 1 < 12 ? SHIELD[r + 1][c] : ".";
          const border = r === 0 || c === 0 || c === 10 || SHIELD[r][c - 1] !== "#" || SHIELD[r][c + 1] !== "#" || below !== "#";
          color = border && edge ? edge : fill;
        }
        if (r >= 2 && r < 7 && c >= 3 && c < 8 && glyph[r - 2][c - 3] === "#") color = glyphColor;
        if (bars >= 1 && r === 8 && c >= 3 && c <= 7) color = glyphColor;
        if (bars >= 2 && r === 9 && c >= 4 && c <= 6) color = glyphColor;
        if (color) rects += `<rect x="${c}" y="${r}" width="1.02" height="1.02" fill="${color}"/>`;
      }
      svg = `<svg viewBox="0 0 11 12" width="${(height * 11 / 12).toFixed(1)}" height="${height}" shape-rendering="crispEdges">${rects}</svg>`;
      shieldCache.set(key, svg);
    }
    return `<span class="shield ${earned ? "" : "dull"}">${svg}</span>`;
  }

  /// The plan's ladder, spread as the Mac spreads it: evenly in growth from
  /// start to target.
  function ladder(start, target, days, startDate, names) {
    start = Math.max(0.01, start); target = Math.max(start * 1.01, target); days = Math.max(1, days);
    const count = Math.max(2, names.length);
    const growth = Math.pow(target / start, 1 / days);
    const balance = (i) => start * Math.pow(target / start, i / (count - 1));
    const day = (i) => Math.round((days * i) / (count - 1));
    const date = (i) => new Date(+startDate + day(i) * 86400e3);
    const expected = (on = new Date()) => start * Math.pow(growth, Math.max(0, Math.min(days, (on - startDate) / 86400e3)));
    let standing = null;
    const at = (worth) => { let s = null; for (let i = 0; i < count; i++) if (worth >= balance(i) * 0.999) s = i; return s; };
    const stakeShare = (growth - 1) / (1 / 0.92 - 1);
    return { start, target, days, startDate, names, count, growth, balance, day, date, expected, at, stakeShare, standing,
             ends: new Date(+startDate + days * 86400e3) };
  }
  function effort(share) {
    if (share < 0.15) return ["Easy going", "up"];
    if (share < 0.35) return ["Steady", ""];
    if (share < 0.6) return ["Hard", "gold"];
    if (share <= 1) return ["Very hard", "down"];
    return ["Not at 92¢", "down"];
  }
  const FALLBACK_RANKS = ["Sunday League", "Pub Team", "Academy", "Reserves", "Bench Warmer", "Squad Player", "First Team", "Regular",
    "Vice-Captain", "Captain", "Fan Favourite", "Club Legend", "International", "Star", "World Class", "Ballon d'Or", "Golden Boot", "GOAT"];
  function savedLadder() {
    const p = state.desk?.plan;
    if (!p?.isSet || p.start == null || p.target == null || !p.days || !p.startDate) return null;
    return ladder(p.start, p.target, p.days, new Date(p.startDate), p.rankNames?.length ? p.rankNames : FALLBACK_RANKS);
  }

  // MARK: Overview

  function overviewPage() {
    return `<div class="cols"><div class="col">${accountBlock()}<div class="pair">${devilCard()}${rankCard()}</div>${picksBlock()}${betsBlock()}</div>
      <div class="col side">${comingBlock()}</div></div>`;
  }

  function accountBlock() {
    const a = devilAccount() || accounts().find((x) => x.isMain) || accounts()[0];
    if (!a) return `<div class="worth"><div class="who">${state.deskLocked ? "The desk is locked" : "No account yet"}</div><div class="big">—</div>${lockedNote()}</div>`;
    const curve = a.curve || [];
    const change = curve.length ? a.equity - curve[0] : null;
    return `<div class="worth" style="display:flex;flex-direction:column;gap:10px">
      <div><div class="who">${esc(a.name)} · ${a.isLive ? "real" : "paper"}</div><div class="big">${usd(a.equity)}</div></div>
      ${change != null ? `<div class="row base"><span class="v17" style="color:${moneyColor(change)}">${signedUSD(change)}</span><span class="note">over ${curve.length} day${curve.length === 1 ? "" : "s"}</span><span class="sp"></span>${Math.abs(a.unrealised || 0) > 0.005 ? `<span class="v11" style="color:${moneyColor(a.unrealised)}">open ${signedUSD(a.unrealised)}</span>` : ""}</div>` : ""}
      ${curve.length > 1 ? sparkline([...curve, a.equity]) : ""}
      ${(a.sessions || []).length ? `<div class="sessions">${a.sessions.slice(0, 4).map((s) => `<div><div class="l">${esc(s.label)}</div><div class="v11" style="color:${moneyColor(s.result)}">${signedUSD(s.result)}</div></div>`).join("")}</div>` : ""}
    </div>`;
  }

  function lockedNote() {
    if (!state.deskLocked) return "";
    const long = state.lockedSince && Date.now() - state.lockedSince > 60000;
    return `<p class="note" style="margin-top:8px">The Mac hasn't handed this browser its key yet.${long ? ` <button class="btn" data-act="relogin" style="margin-top:8px">Sign in again with your code</button>` : ""}</p>`;
  }

  function devilCard() {
    const d = devil();
    const run = d?.isRunning;
    return `<button class="card" data-tab="devil">
      <div class="row" style="gap:6px"><span class="dot ${run ? "on blink" : ""}"></span><span class="b">Devil Mode</span></div>
      <div class="v17 ${run ? "up" : "muted"}">${!d ? "—" : run ? "Running" : "Paused"}</div>
      <div class="small ell" style="color:var(--muted)">${d ? `${esc(d.modelName || "—")} · ${d.sessionBets} bet${d.sessionBets === 1 ? "" : "s"}` : "No desk yet"}</div>
      ${d ? `<div class="v13" style="color:${moneyColor(d.sessionResult)}">${signedUSD(d.sessionResult)}</div>` : ""}
    </button>`;
  }

  function rankCard() {
    const dk = desk();
    const open = dk?.bets?.length || 0;
    return `<button class="card" data-open="rank">
      <div class="row"><span class="b sp">Rank</span>${shield(dk?.plan?.careerIndex ?? null, 18)}</div>
      <div class="v17 ell">${esc(dk?.rank || "Unranked")}</div>
      <div class="small ell" style="color:var(--muted)">${dk?.nextRank ? "next: " + esc(dk.nextRank) : "&nbsp;"}</div>
      <div class="v13 muted">${open} open bet${open === 1 ? "" : "s"}</div>
    </button>`;
  }

  /// His picks: waiting ones, and the ones answered in the last day.
  function picksBlock() {
    const recent = state.picks.filter((r) => r.status === "pending" || (r.handled_at && Date.now() - new Date(r.handled_at) < 86400e3) || Date.now() - new Date(r.created_at) < 86400e3);
    if (!recent.length) return "";
    const pending = recent.filter((r) => r.status === "pending").length;
    return sec("Your picks", pending ? `${pending} waiting` : "last 24 h") +
      `<div class="card p12 thin list" style="gap:0">${recent.slice(0, 10).map(pickRow).join("")}</div>`;
  }

  function pickRow(r) {
    const p = r.p || {};
    const tint = { placed: "up", declined: "down", failed: "down", refused: "down", pending: "", withdrawn: "muted" }[r.status] || "muted";
    const label = { placed: "Approved", declined: "Declined", failed: "Failed", refused: "Refused", pending: "Waiting", withdrawn: "Withdrawn", placing: "Placing" }[r.status] || r.status;
    return `<div class="pickrow">
      <div class="row"><span class="b ell">${esc(pickName(p))}</span><span class="sp"></span><span class="v11 ${tint}">${label.toUpperCase()}</span></div>
      <div class="row"><span class="small ell">${esc(fixtureOf(p))}${p.kind === "sell" ? "" : ` · ${usd(p.stake || 0)} at ${cents(p.price)}`}${p.accountName ? " · " + esc(p.accountName) : ""}</span><span class="sp"></span>${r.status === "pending" ? `<button class="withdraw" data-withdraw="${esc(r.id)}">Withdraw</button>` : `<span class="small">${ago(new Date(r.handled_at || r.created_at))}</span>`}</div>
      ${r.detail && r.status !== "pending" ? `<div class="small">${esc(r.detail)}</div>` : ""}
    </div>`;
  }

  function betsBlock() {
    const bets = [...(desk()?.bets || [])].sort((a, b) => a.clockLive !== b.clockLive ? (a.clockLive ? -1 : 1) : a.number - b.number);
    return sec("Your bets", bets.length ? `${bets.length} open` : "") +
      (bets.length ? `<div class="stack8 grid">${bets.slice(0, 12).map(betCard).join("")}</div>`
        : emptyNote(state.desk ? "Nothing open right now." : "Waiting for the Mac's desk."));
  }

  /// An open bet as the Mac's strip draws it.
  function betCard(b) {
    const moved = b.worth - b.stake;
    return `<button class="card p12 ${b.clockLive ? "up" : ""}" data-open="${b.matchID != null ? "match:" + b.matchID : ""}" style="gap:8px">
      <div class="row" style="gap:6px">${crest(b.homeCrest, "", b.homeName)}${crest(b.awayCrest, "", b.awayName)}<span class="ell">${esc(b.homeName)} v ${esc(b.awayName)}</span><span class="sp"></span><span class="v11 ${b.clockLive ? "down" : "muted"}">${esc(b.clock || "")}</span></div>
      <div class="row base"><span class="b ell">${esc(b.pick)}</span>${b.isReal ? `<span class="v11 up">REAL</span>` : ""}<span class="sp"></span><span class="v13" style="color:${moneyColor(moved)}">${signedUSD(moved)}</span></div>
      <div class="row"><span class="v11 muted">${usd(b.stake)} at ${cents(b.entry)}</span><span class="v11 muted">now ${cents(b.now)}</span><span class="sp"></span>${(b.trail || []).length > 1 ? `<span style="width:70px">${sparkline(b.trail, moneyColor(moved), 16)}</span>` : ""}</div>
      ${b.accountName ? `<div class="small">${esc(b.accountName)}</div>` : ""}
    </button>`;
  }

  function comingBlock() {
    const end = Date.now() + state.ui.ahead * 86400e3;
    const games = [...liveMatches(), ...upcoming()].filter((m) => new Date(m.kickoff) < end);
    const mine = myMatches();
    const days = groupBy(games, (m) => dayKey(m.kickoff));
    return sec("What's coming", "", seg("ahead", [[1, "1d"], [3, "3d"], [7, "1w"]], state.ui.ahead)) +
      (games.length ? "" : emptyNote(`Nothing on the Mac's list in the next ${state.ui.ahead === 1 ? "day" : state.ui.ahead + " days"}.`)) +
      days.map(([k, list]) => {
        const slots = groupBy(list, (m) => m.kickoff);
        return `<div class="day"><div class="t">${esc(dayTitle(list[0].kickoff))} <span class="dim" style="font-weight:400">· ${list.length} match${list.length === 1 ? "" : "es"}</span></div>
          ${slots.map(([t, ms]) => `<div class="slot"><span class="time">${timeLabel(t)}</span><div class="chips">${ms.map((m) => fixtureChip(m, mine.has(m.id))).join("")}</div></div>`).join("")}</div>`;
      }).join("");
  }

  // MARK: Models

  function modelsPage() {
    let list = models();
    if (state.ui.sort === 1) list = list.sort((a, b) => (b.won - b.lost) - (a.won - a.lost) || b.won - a.won);
    if (state.ui.sort === 2) list = list.sort((a, b) => a.code.localeCompare(b.code, undefined, { numeric: true }));
    const up = list.filter((m) => m.equity > m.start + 0.005).length;
    const running = devil()?.benchRunning === true;
    return `<div class="card stats">${stat("Bench", running ? "Running" : "Off", running ? "up" : "muted")}${stat("Making money", `${up} of ${list.length}`)}${stat("Open bets", list.reduce((s, m) => s + m.open, 0))}</div>` +
      sec("On the bench", list.length, seg("sort", [[0, "Return"], [1, "Record"], [2, "Name"]], state.ui.sort)) +
      (list.length ? `<div class="stack8 grid">${list.map(modelRow).join("")}</div>`
        : emptyNote(state.desk ? "No models on the desk. A Mac running an older portgas doesn't send them." : "Waiting for the Mac's desk."));
  }

  const modelState = (m) => m.armed ? "Armed in Devil Mode" : m.benched ? "Betting on the bench" : "Sitting out";
  const winRate = (m) => m.won + m.lost > 0 ? m.won / (m.won + m.lost) : null;

  function modelRow(m) {
    const made = m.equity - m.start;
    const pct = m.start > 0 ? (made / m.start) * 100 : 0;
    const wr = winRate(m);
    return `<button class="card p12 model ${m.armed ? "up" : ""}" data-open="model:${m.id}">
      <div class="row"><span class="code ${m.armed ? "armed" : ""}">${esc(m.code)}</span>
        <div class="sp"><div class="name ell">${esc(m.name)}${m.starred ? ` <span class="gold">★</span>` : ""}</div><div class="state ${m.armed ? "armed" : ""}">${modelState(m)}</div></div>
        <div style="text-align:right"><div class="v13">${usd(m.equity)}</div><div class="v11" style="color:${moneyColor(made)}">${pctLabel(pct)}</div></div>${CHEV}</div>
      ${tileBar(wr == null ? 0 : Math.round(wr * 20), 20, 6)}
    </button>`;
  }

  function modelPage(id) {
    const m = modelByID(id);
    if (!m) return emptyNote("This model isn't on the desk any more.");
    const made = m.equity - m.start;
    const pct = m.start > 0 ? (made / m.start) * 100 : 0;
    const book = state.books[m.id];
    const bets = modelBets(m);
    const open = bets.filter((b) => b.status === "open"), settled = bets.filter((b) => b.status !== "open");
    const decided = m.won + m.lost, wr = winRate(m);
    const curve = book?.curve || m.curve;
    const results = settled.filter((b) => b.status === "won" || b.status === "lost").map((b) => b.status);
    const run = results.findIndex((s) => s !== results[0]);
    const streakText = results.length ? (results[0] === "won" ? "W" : "L") + (run === -1 ? results.length : run) : "—";
    const profits = settled.map((b) => b.profit).filter((x) => x != null);
    const best = profits.filter((x) => x > 0), worst = profits.filter((x) => x < 0);
    const staked = m.staked ?? bets.reduce((s, b) => s + b.stake, 0);
    const fees = m.fees ?? bets.reduce((s, b) => s + (b.fees || 0), 0);
    const n = m.settled ?? decided;
    const perBet = n > 0 ? m.profit / n : null;
    const avgPrice = bets.length ? bets.reduce((s, b) => s + b.price, 0) / bets.length : null;
    const atRisk = open.reduce((s, b) => s + b.stake, 0);
    const list = state.ui.modelShow === 0 ? open : settled;
    return `
      <div class="row" style="gap:12px"><span class="code ${m.armed ? "armed" : ""}" style="font-size:15px;padding:6px 9px">${esc(m.code)}</span>
        <div class="sp"><div style="font-size:20px;font-weight:600" class="ell">${esc(m.name)}${m.starred ? ` <span class="gold" style="font-size:12px">★</span>` : ""}</div>
        <div class="row" style="gap:6px"><span class="dot ${m.armed || m.benched ? "on" : ""}" style="width:6px;height:6px"></span><span class="${m.armed ? "up" : "muted"}">${modelState(m)}</span></div></div></div>
      <div class="card">
        <div class="row base"><span class="v34">${usd(m.equity)}</span><span class="sp"></span><div style="text-align:right"><div class="v13" style="font-size:15px;color:${moneyColor(made)}">${signedUSD(made)}</div><div class="v11" style="color:${moneyColor(made)}">${pctLabel(pct)}</div></div></div>
        ${curve && curve.length > 1 ? sparkline([...curve, m.equity], moneyColor(made), 110) + `<div class="row"><span class="small">Started ${usd(m.start)}</span><span class="sp"></span><span class="small">after ${n} settled</span></div>`
          : `<span class="small">${curve == null ? "The Mac doesn't send this model's history yet." : "No settled bets yet, so no line to draw."}</span>`}
      </div>
      <div class="card" style="gap:12px">${sec("Record")}
        <div class="stats">${stat("Won–lost", `${m.won}–${m.lost}`)}${stat("Win rate", wr == null ? "—" : Math.round(wr * 100) + "%")}${stat("Open", m.open)}</div>
        ${tileBar(wr == null ? 0 : Math.round(wr * 20), 20, 8)}
        <div class="stats">${stat("Streak", streakText)}${stat("Best", best.length ? signedUSD(Math.max(...best)) : "—", "up")}${stat("Worst", worst.length ? signedUSD(Math.min(...worst)) : "—", worst.length ? "down" : "")}</div>
      </div>
      <div class="card" style="gap:12px">${sec("Money")}
        <div class="stats">${stat("Settled profit", signedUSD(m.profit), tintOf(m.profit))}${stat("A bet", perBet == null ? "—" : signedUSD(perBet), tintOf(perBet || 0))}</div>
        <div class="stats">${stat("Staked", usd(staked))}${stat("Fees", usd(fees))}${stat("At risk", usd(atRisk))}</div>
        <div class="stats">${stat("Avg price", avgPrice == null ? "—" : cents(avgPrice))}${stat("Return on stake", staked > 0 ? pctLabel((m.profit / staked) * 100) : "—", tintOf(m.profit))}</div>
      </div>
      ${m.notes || m.basedOn || m.created ? `<div class="card">${sec("About")}
        ${m.basedOn ? `<div class="kv"><span>Based on</span><span>${esc(m.basedOn)}</span></div>` : ""}
        ${m.created ? `<div class="kv"><span>Made</span><span>${new Date(m.created).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" })}</span></div>` : ""}
        ${m.notes ? `<p class="note">${esc(m.notes)}</p>` : ""}</div>` : ""}
      ${sec("Bets", bets.length, seg("modelShow", [[0, "Open " + open.length], [1, "Settled"]], state.ui.modelShow))}
      <span class="small">${book ? `Every bet is on this browser · synced ${ago(book._at || new Date(book.at))}` : "Showing the newest bets; the full history is on its way."}</span>
      ${list.length ? `<div class="stack">${list.map((b) => betLine(b, m)).join("")}</div>` : emptyNote(state.ui.modelShow === 0 ? "No open bets." : "Nothing settled yet.")}`;
  }

  /// One bet on one line: crests, the pick, the result.
  function betLine(b, m) {
    const [home, away] = teams(b);
    const r = betResult(b);
    return `<button class="betline" data-open="bet:${m ? m.id : "devil"}:${esc(b.id)}">
      <span class="crests">${crest(b.homeCrest, "c18", home)}${crest(b.awayCrest, "c18", away)}</span>
      <span class="sp"><div class="pick ell">${esc(b.pick)}</div><div class="fix ell">${esc(b.fixture)}${b.score ? " · " + esc(b.score) : ""}</div></span>
      ${r != null ? `<span class="v13" style="color:${b.status === "open" ? moneyColor(r) : `var(--${b.status === "won" ? "up" : b.status === "lost" ? "down" : "muted"})`}">${signedUSD(r)}</span>`
        : `<span class="v11 ${statusTint(b.status)}">${esc(b.status.toUpperCase())}</span>`}
    </button>`;
  }

  function findBet(modelID, betID) {
    if (modelID === "devil") {
      const b = devilBets().find((x) => x.id === betID);
      return b ? { bet: b, code: "DM", model: "Devil Mode" + (b.ai ? " · " + b.ai : "") } : null;
    }
    const m = modelByID(modelID);
    if (!m) return null;
    const b = modelBets(m).find((x) => x.id === betID);
    return b ? { bet: b, code: m.code, model: m.name, m } : null;
  }

  function betPage(modelID, betID) {
    const found = findBet(modelID, betID);
    if (!found) return emptyNote("This bet isn't on the desk any more.");
    const { bet: b, code, model } = found;
    const [home, away] = teams(b);
    const r = betResult(b);
    const others = models().flatMap((m) => modelBets(m).filter((x) => x.matchID === b.matchID && x.id !== b.id).map((x) => ({ m, b: x })));
    const total = others.map((o) => betResult(o.b)).filter((x) => x != null).reduce((s, x) => s + x, 0);
    return `
      <div class="card hero" style="gap:14px">
        <div class="row"><span class="code">${esc(code)}</span><span class="muted ell sp">${esc(model)}</span><span class="v11 muted">${shortDate(b.placedAt)}</span></div>
        <div class="sides"><div class="side">${crest(b.homeCrest, "c44", home)}<span class="n">${esc(home)}</span></div>
          <div class="score ${b.score ? "" : "v"}">${esc(b.score || "v")}</div>
          <div class="side">${crest(b.awayCrest, "c44", away)}<span class="n">${esc(away)}</span></div></div>
      </div>
      <div class="card" style="gap:12px">
        <div class="row base"><span class="b" style="font-size:17px">${esc(b.pick)}</span><span class="sp"></span><span class="v11 b ${statusTint(b.status)}">${esc(b.status.toUpperCase())}</span></div>
        ${r != null ? `<div class="v34" style="color:${moneyColor(r)}">${signedUSD(r)}</div>` : ""}
        <div class="stats">${stat("Paid", `${usd(b.stake)} at ${cents(b.price)}`)}${b.closePrice != null ? stat("Sold at", cents(b.closePrice)) : b.now != null ? stat("Now", cents(b.now)) : ""}${b.minute != null ? stat("Went in", `${b.minute}'${b.goals > 0 ? " · " + b.goals + " gl" : ""}`) : ""}</div>
      </div>
      ${b.note ? `<div class="card"><p class="note">${esc(b.note)}</p></div>` : ""}
      ${others.length ? sec("Other bets on this match", signedUSD(total)) + `<div class="stack">${others.map((o) => {
        const x = betResult(o.b);
        return `<button class="betline" data-open="bet:${o.m.id}:${esc(o.b.id)}"><span class="v11 b" style="width:44px;flex:none">${esc(o.m.code)}</span><span class="ell sp">${esc(o.b.pick)}</span>${x != null ? `<span class="v13" style="color:${moneyColor(x)}">${signedUSD(x)}</span>` : ""}</button>`;
      }).join("")}</div>` : ""}
      ${matchByID(b.matchID) ? `<button class="wide-btn" data-open="match:${b.matchID}">Open the match</button>` : ""}`;
  }

  // MARK: Market

  function marketPage() {
    const live = liveMatches(), up = upcoming(), mine = myMatches();
    let filter = state.ui.market;
    if (filter == null) filter = live.length ? 0 : 1;
    const base = filter === 0 ? live : filter === 1 ? up : up.filter((m) => mine.has(m.id) || (m.prices || []).some((p) => p != null));
    const leagues = [...new Set([...live, ...up].map((m) => m.league).filter(Boolean))].sort();
    const shown = base.filter((m) => !state.ui.league || m.league === state.ui.league);
    const days = groupBy(shown, (m) => dayKey(m.kickoff));
    return seg("market", [[0, "Live " + live.length], [1, "Upcoming"], [2, "Priced"]], filter, true) +
      (leagues.length > 1 ? `<div class="lchips">${[["", "All"], ...leagues.map((l) => [l, l])].map(([v, t]) =>
        `<button class="lchip ${(state.ui.league || "") === v ? "on" : ""}" data-seg="league" data-v="${esc(v)}">${leagueBadge(v)}${esc(t)}</button>`).join("")}</div>` : "") +
      (shown.length ? "" : emptyNote(filter === 0 ? "Nothing live right now." : "Nothing on the Mac's list here.")) +
      days.map(([, list]) => `<div class="stack8"><div class="b dayhead" style="padding-top:6px">${esc(dayTitle(list[0].kickoff))} <span class="dim" style="font-weight:400">· ${list.length}</span></div><div class="stack8 grid fxgrid">${list.map((m) => fixtureRow(m, mine.has(m.id))).join("")}</div></div>`).join("") +
      (state.boardAt ? `<span class="small">Prices as the desk last saw them · read ${ago(state.boardAt)}</span>` : "");
  }

  // MARK: A match

  /// Every bet on a match: his desk's, Devil Mode's and each model's.
  function betsOnMatch(id, m) {
    const found = [], seen = new Set();
    const outcome = (pick) => {
      const lower = String(pick || "").toLowerCase();
      const isNo = lower.endsWith(" · no") || lower.startsWith("no on ") || lower.startsWith("not ");
      if (lower.includes("draw")) return [1, isNo];
      if (!m) return [null, isNo];
      const h = likeness(pick, m.home), a = likeness(pick, m.away);
      if (!h && !a) return [null, isNo];
      return [h >= a ? 0 : 2, isNo];
    };
    for (const b of desk()?.bets || []) if (b.matchID === id) {
      seen.add(b.id);
      found.push({ id: b.id, tag: b.isReal ? "REAL" : "PAPER", who: b.accountName || "The desk", outcome: b.outcomeIndex ?? outcome(b.pick)[0],
        pick: b.pick, price: b.entry, stake: b.stake, status: "open", result: b.worth - b.stake, now: b.now, isReal: b.isReal, deskBet: b });
    }
    for (const b of devilBets()) if (b.matchID === id && !seen.has(b.id)) {
      seen.add(b.id);
      found.push({ id: b.id, tag: "DM", who: "Devil Mode" + (b.ai ? " · " + b.ai : ""), outcome: outcome(b.pick)[0], pick: b.pick, price: b.price,
        stake: b.stake, placedAt: b.placedAt, status: b.status, result: betResult(b), now: b.now, open: ["devil", b.id] });
    }
    for (const mm of models()) for (const b of modelBets(mm)) if (b.matchID === id && !seen.has(b.id)) {
      seen.add(b.id);
      found.push({ id: b.id, tag: mm.code, who: mm.name, outcome: outcome(b.pick)[0], pick: b.pick, price: b.price, stake: b.stake,
        placedAt: b.placedAt, status: b.status, result: betResult(b), now: b.now, open: [mm.id, b.id] });
    }
    return found;
  }
  const outcomeColor = (o) => ["var(--home)", "var(--draw)", "var(--away)"][o] || "var(--muted)";

  function matchPage(id) {
    const m = matchByID(id);
    const bets = betsOnMatch(id, m);
    const queued = devil()?.queue?.find((q) => q.matchID === id);
    const reading = devil()?.readings?.find((r) => r.matchID === id);
    let out = "";
    if (m) {
      const score = scoreOf(m);
      out += `<div class="card hero" style="gap:12px">
        <div class="row" style="gap:6px">${leagueBadge(m.league, "l14")}<span class="muted">${esc(m.league || "")}</span><span class="sp"></span>
          ${m.live ? `<span class="livepill"><span class="dot off"></span>LIVE${m.minute != null ? " " + m.minute + "'" : ""}</span>` : `<span class="v11 muted">${m.finished ? "Full time" : esc(dayTitle(m.kickoff)) + " " + timeLabel(m.kickoff)}</span>`}</div>
        <div class="sides">${heroSide(m.home, m.homeCrest, m.info?.homePosition)}<div class="score ${score ? "" : "v"}">${esc(score || "v")}</div>${heroSide(m.away, m.awayCrest, m.info?.awayPosition)}</div>
        ${!m.live && !m.finished ? `<div class="note" style="text-align:center">Kicks off ${untilLabel(m.kickoff)}</div>` : ""}
        ${priceTiles(m, true)}
        <span class="small" style="text-align:center">Tap a price to suggest a bet to the owner.</span>
      </div>`;
      out += m.slug ? `<div class="card" style="gap:8px"><div class="chart-head">${sec("Prices")}<span class="sp"></span>${seg("range:" + id, [["2h", "2h"], ["6h", "6h"], ["1d", "1d"], ["1w", "1w"], ["max", "All"]], state.charts[id]?.range || (m.live ? "2h" : "1d"))}</div>
        <div class="chart" id="chart-${id}"></div><div class="legend" id="legend-${id}"></div></div>` : emptyNote("No Polymarket market linked to this match yet, so no prices to draw.");
    } else {
      const past = bets.find((b) => b.open) && findBet(...bets.find((b) => b.open).open)?.bet;
      if (past) {
        const [home, away] = teams(past);
        out += `<div class="card hero" style="gap:12px"><div class="row"><span class="muted sp">${past.score ? "Full time" : "Played"}</span><span class="v11 muted">${shortDate(past.placedAt)}</span></div>
          <div class="sides">${heroSide(home, past.homeCrest)}<div class="score ${past.score ? "" : "v"}">${esc(past.score || "v")}</div>${heroSide(away, past.awayCrest)}</div></div>`;
      } else out += emptyNote("This match isn't on the desk's list.");
    }
    const mine = state.picks.filter((r) => r.p?.matchID === id && (r.status === "pending" || Date.now() - new Date(r.created_at) < 86400e3));
    if (mine.length) out += sec("Your picks", mine.length) + `<div class="card p12 thin list" style="gap:0">${mine.map(pickRow).join("")}</div>`;
    if (bets.length) {
      const open = bets.filter((b) => b.status === "open");
      const staked = bets.reduce((s, b) => s + b.stake, 0), atRisk = open.reduce((s, b) => s + b.stake, 0);
      const result = bets.map((b) => b.result).filter((x) => x != null).reduce((s, x) => s + x, 0);
      const real = bets.filter((b) => b.isReal).reduce((s, b) => s + b.stake, 0);
      out += `<div class="card" style="gap:12px"><div class="stats">${stat(open.length ? "Up or down" : "Result", signedUSD(result), tintOf(result))}${stat("Staked", usd(staked))}${stat("At risk", usd(atRisk))}</div>
        <div class="outbar">${bets.map((b) => `<i style="flex:${Math.max(0.02, b.stake / Math.max(staked, 0.01))};background:${outcomeColor(b.outcome)};opacity:${b.status === "open" ? 1 : 0.4}"></i>`).join("")}</div>
        <span class="small">${bets.length} bet${bets.length === 1 ? "" : "s"}, ${open.length} open${real > 0 ? ` · ${usd(real)} real money` : " · all paper"}</span></div>`;
      out += sec("Bets on this match", bets.length) + `<div class="stack8">${bets.map(matchBetRow).join("")}</div>`;
    }
    if (queued) out += `<div class="card" style="gap:6px"><div class="row" style="gap:6px"><span class="dot ${queued.skipped ? "off" : "on"}" style="width:6px;height:6px"></span><span class="b">Devil Mode</span></div>
      <p class="note ${queued.skipped ? "down" : ""}">${queued.skipped ? "Switched off for this match on the Mac." : "In the queue: it watches this match."}</p>
      ${reading ? `<div class="v11">${esc(reading.note)}</div>` : ""}</div>`;
    if (m?.info) out += formCard(m);
    return out;
  }

  function heroSide(name, url, position) {
    return `<div class="side">${crest(url, "c44", name)}<span class="n">${esc(name)}</span>${position ? `<span class="small">#${position} in the table</span>` : ""}</div>`;
  }

  /// Where they stand and how they've met, from the board's notes.
  function formCard(m) {
    const i = m.info;
    const lines = [];
    if (i.homePosition || i.awayPosition) lines.push(`<div class="kv"><span>Table</span><span class="v13">#${i.homePosition ?? "–"} v #${i.awayPosition ?? "–"}</span></div>`);
    if (i.homeRank || i.awayRank) lines.push(`<div class="kv"><span>World club rank</span><span class="v13">#${i.homeRank ?? "–"} v #${i.awayRank ?? "–"}</span></div>`);
    if (i.homeWins != null || i.draws != null) lines.push(`<div class="kv"><span>Head to head</span><span class="v13">${i.homeWins ?? 0}–${i.draws ?? 0}–${i.awayWins ?? 0}</span></div>`);
    if (i.last) lines.push(`<div class="kv"><span>Last time</span><span class="v13">${esc(i.last)}</span></div>`);
    if (!lines.length) return "";
    return `<div class="card" style="gap:10px">${sec("Form")}${lines.join("")}</div>`;
  }

  function matchBetRow(b) {
    const w = (x) => (Math.max(0, Math.min(1, x)) * 100).toFixed(1) + "%";
    const sell = b.deskBet && !sellAsked(b.deskBet.id) ? `<button class="withdraw" data-sell="${esc(b.deskBet.id)}">Suggest cashing out</button>` : b.deskBet ? `<span class="small">Cash-out asked</span>` : "";
    return `<${b.open ? "button" : "div"} class="card p12 ${b.status === "open" ? "" : "thin"}" ${b.open ? `data-open="bet:${b.open[0]}:${esc(b.open[1])}"` : ""} style="gap:8px">
      <div class="row" style="gap:8px"><span class="who-tag ${b.tag === "REAL" ? "real" : ""}">${esc(b.tag)}</span><span class="small ell sp" style="color:var(--muted)">${esc(b.who)}</span><span class="v11 ${statusTint(b.status)}">${esc(b.status.toUpperCase())}</span></div>
      <div class="row" style="gap:8px"><span class="ocol" style="background:${outcomeColor(b.outcome)}"></span><span class="b ell" style="font-size:15px">${esc(b.pick)}</span><span class="sp"></span>${b.result != null ? `<span class="v13" style="font-size:15px;color:${moneyColor(b.result)}">${signedUSD(b.result)}</span>` : ""}</div>
      ${b.now != null && b.status === "open" ? `<div class="pathbar"><span class="track"></span><span class="fill" style="left:${w(Math.min(b.now, b.price))};width:${w(Math.abs(b.now - b.price))};background:${b.now >= b.price ? "var(--up)" : "var(--down)"}"></span><span class="mark" style="left:calc(${w(b.price)} - 1px)"></span></div>` : ""}
      <div class="row"><span class="v11 muted">${usd(b.stake)} at ${cents(b.price)}${b.now != null ? " · now " + cents(b.now) : ""}</span><span class="sp"></span>${b.placedAt ? `<span class="v11 dim">${shortDate(b.placedAt)} ${timeLabel(b.placedAt)}</span>` : sell}</div>
    </${b.open ? "button" : "div"}>`;
  }

  // MARK: Devil Mode

  function devilPage() {
    const d = devil();
    if (!d) return emptyNote(state.deskLocked ? "The desk is locked for this browser right now." : "Waiting for the Mac's desk.") + lockedNote();
    const queued = (d.queue || []).filter((q) => !q.skipped).length;
    const open = devilOpen(), settled = devilBets().filter((b) => b.status !== "open").slice(0, 8);
    const won = devilBets().filter((b) => b.status === "won").length, lost = devilBets().filter((b) => b.status === "lost").length;
    const reasons = [d.book?.hold, d.book?.stopped].filter(Boolean);
    const eq = devilEquity();
    const items = d.queue || [];
    const log = (d.book?.log || []).slice(0, 10);
    return `<div class="cols"><div class="col">
      <div class="card ${d.isRunning ? "up" : ""}" style="gap:12px">
        <div class="row"><div class="sp"><div class="v34 ${d.isRunning ? "up" : ""}">${d.isRunning ? "Running" : "Paused"}</div>
          <div class="note">${esc(cap(d.aggression))} · ${d.book?.isReal ? "real money" : "paper"}</div></div></div>
        <span class="small">Only the owner starts or pauses it, from his Mac or phone.</span>
        ${!macOnline() ? `<span class="small down">The Mac is off, so these are its last numbers.</span>` : ""}
      </div>
      <div class="card" style="gap:14px">
        <div class="stats">${stat("Armed model", esc(d.modelName || "—"))}${stat("Account", esc(d.accountName || "—"))}</div>
        <div class="stats">${stat("Equity", eq == null ? "—" : usd(eq))}${stat("This session", signedUSD(d.sessionResult), tintOf(d.sessionResult))}</div>
        <div class="stats">${stat("Open", open.length)}${stat("Won–lost", `${won}–${lost}`)}${stat("Queue", queued)}</div>
        <div class="stats">${stat("Max a bet", usd(d.maxStakePerBet))}${stat("Stop-loss", usd(d.stopLoss))}${stat("Session bets", d.sessionBets)}</div>
        ${d.sessionStart ? `<span class="small">Session since ${new Date(d.sessionStart).toLocaleString([], { weekday: "short", hour: "2-digit", minute: "2-digit" })}</span>` : ""}
      </div>
      ${reasons.length ? `<div class="card rust">${reasons.map((r) => `<p class="note down">${esc(r)}</p>`).join("")}</div>` : ""}
      ${sec("Bets", `${open.length} open`)}
      ${open.length || settled.length ? `<div class="stack8">${[...open, ...settled].map(devilBetRow).join("")}</div>` : emptyNote("No Devil Mode bets yet.")}
      </div><div class="col side">
      ${sec("Queue", `${items.length} in 48 h`)}
      ${items.length ? `<div class="card p12 thin list" style="gap:0">${items.slice(0, 20).map((q) => `<button class="row" data-open="match:${q.matchID}" style="padding:9px 0;width:100%">
          <span class="v11 muted" style="width:62px;flex:none">${timeLabel(q.kickoff)}</span><span class="ell sp ${q.skipped ? "dim" : ""}" style="${q.skipped ? "text-decoration:line-through" : ""}">${esc(q.fixture)}</span>
          <span class="small">${isToday(q.kickoff) ? "today" : new Date(q.kickoff).toLocaleDateString([], { weekday: "short" })}</span></button>`).join("")}</div>` : emptyNote("No matches in the next 48 hours.")}
      ${log.length ? sec("What it's doing") + `<div class="card p12 thin" style="gap:8px">${log.map((l) => `<div><div class="row"><span class="small b ell sp" style="color:var(--text)">${esc(l.fixture)}</span><span class="v11 dim">${timeLabel(l.at)}</span></div><p class="note">${esc(l.text)}${l.repeats > 1 ? " ×" + l.repeats : ""}</p></div>`).join("")}</div>` : ""}</div></div>`;
  }

  function devilBetRow(b) {
    const r = betResult(b);
    return `<button class="card p12 ${b.status === "open" ? "" : "thin"}" data-open="bet:devil:${esc(b.id)}" style="gap:6px">
      <div class="row"><span class="ell sp">${esc(b.fixture)}</span><span class="v11 ${statusTint(b.status)}">${esc(b.status.toUpperCase())}</span></div>
      <div class="row"><span class="b ell sp">${esc(b.pick)}</span>${r != null ? `<span class="v13" style="color:${moneyColor(r)}">${signedUSD(r)}</span>` : ""}</div>
      <span class="v11 muted ell">${usd(b.stake)} at ${cents(b.price)}${b.now != null ? " · now " + cents(b.now) : ""}${b.ai ? " · " + esc(b.ai) : ""}</span>
    </button>`;
  }

  // MARK: Rank

  function rankPage() {
    const plan = desk()?.plan;
    if (!plan) return emptyNote(state.desk ? "The Mac hasn't sent the plan yet." : "Waiting for the Mac's desk.");
    const names = plan.rankNames?.length ? plan.rankNames : FALLBACK_RANKS;
    const L = savedLadder();
    const bal = plan.balance || 0;
    const at = L ? L.at(bal) : null;
    const next = L ? (at == null ? 0 : at + 1 < L.count ? at + 1 : null) : null;
    let out = `<div class="card" style="gap:14px"><div class="row" style="gap:16px">${shield(at == null ? null : at + 1, 84)}
      <div class="sp" style="display:flex;flex-direction:column;gap:4px"><div style="font-size:20px;font-weight:600">${esc(!L ? "Compounding not set" : at != null ? names[at] : "Below plan start")}</div>
      <span class="note">${at != null ? `Rank ${at + 1} of ${names.length}` : !L ? `No plan on ${esc(plan.accountName)}` : "Not on the ladder yet"}</span>
      <span class="v17">${usd(bal)}</span><span class="small">${esc(plan.accountName)}</span></div></div>`;
    if (L && next != null) {
      const from = at == null ? 0 : L.balance(at), to = L.balance(next);
      const share = Math.max(0, Math.min(1, (bal - from) / Math.max(0.01, to - from)));
      const due = L.date(next), late = due < new Date();
      out += `<div class="progress"><i style="width:${(share * 100).toFixed(1)}%"></i></div>
        <div class="row">${shield(next + 1, 18, false)}<span class="b">Next: ${esc(names[next])}</span><span class="sp"></span><span class="v13 up">${usd(Math.max(0, to - bal))} to go</span></div>
        <span class="small">At ${usd(to)}, ${late ? "was due" : "due"} ${longDate(due)}${late ? " · overdue" : ""}</span>`;
    } else if (L && at === names.length - 1) out += `<p class="note up">Top of the ladder.</p>`;
    out += `</div>`;
    if (L) {
      const expected = L.expected(), gap = bal - expected;
      out += `<div class="card" style="gap:12px">${sec("Against the plan")}
        <div class="stats">${stat("Plan says", usd(expected))}${stat(gap >= 0 ? "Ahead by" : "Behind by", usd(Math.abs(gap)), tintOf(gap))}</div>
        <div class="stats">${stat("A day", pctLabel((L.growth - 1) * 100))}${stat("Today's profit", usd(bal * (L.growth - 1)))}</div>
        <p class="note">${L.stakeShare <= 1 ? `One bet a day at 92¢, staking ${Math.round(L.stakeShare * 100)}% of the account (${usd(bal * L.stakeShare)}).` : "Needs more than one all-in bet at 92¢ a day."}</p></div>`;
    }
    out += planCard(L, names, bal);
    const shown = state.ui.plan ? draftLadder(names) : L;
    if (shown) {
      out += sec("The ladder", `${names.length} ranks`) + `<div class="card p12 thin list" style="gap:0">` +
        Array.from({ length: shown.count }, (_, k) => shown.count - 1 - k).map((i) => {
          const here = at === i && !state.ui.plan, earned = at != null && i <= at && !state.ui.plan;
          const open = state.ui.rung === i;
          let extra = "";
          if (open) {
            const days = Math.max(1, (shown.date(i) - Date.now()) / 86400e3);
            const g = Math.pow(Math.max(shown.balance(i), bal * 1.0001) / Math.max(0.01, bal), 1 / days);
            const [word, tint] = effort((g - 1) / (1 / 0.92 - 1));
            extra = bal >= shown.balance(i) ? `<div class="small up" style="padding:0 0 8px 44px">Reached.</div>`
              : `<div class="small" style="padding:0 0 8px 44px">From today: ${pctLabel((g - 1) * 100)} a day for ${Math.round(days)} days · <span class="${tint}">${word}</span></div>`;
          }
          return `<div><button class="rung ${here ? "here" : ""}" data-rung="${i}">${shield(i + 1, 30, earned || here)}<span class="sp"><div class="b ell">${esc(shown.names[i] || "Rank " + (i + 1))}</div><div class="small">${shortDate(shown.date(i))} · day ${shown.day(i)}</div></span><span class="v13">${usd(shown.balance(i))}</span></button>${extra}</div>`;
        }).join("") + `</div>`;
    }
    return out;
  }

  function draftLadder(names) {
    const p = state.ui.plan;
    return ladder(p.start, p.target, p.days, new Date(p.first + "T00:00:00"), names);
  }

  /// The plan as the Mac keeps it. He can try other numbers here and see
  /// what they'd ask of the account; only the owner can save a plan.
  function planCard(L, names, bal) {
    const p = state.ui.plan;
    let body;
    if (p) {
      const d = draftLadder(names);
      const [word, tint] = effort(d.stakeShare);
      body = `
        <div class="field"><span>Days</span><span class="row" style="gap:8px"><button class="step" data-plan="days:-10">−</button><input id="planDays" inputmode="numeric" value="${p.days}" style="width:70px;text-align:center"><button class="step" data-plan="days:10">+</button></span></div>
        <div class="field"><span>Start</span><input id="planStart" inputmode="decimal" value="${p.start}"></div>
        <div class="field"><span>Target</span><input id="planTarget" inputmode="decimal" value="${p.target}"></div>
        <div class="xs">${[2, 5, 10, 50, 100].map((x) => `<button data-plan="x:${x}" class="${Math.abs(p.target / p.start - x) < 0.01 ? "on" : ""}">${x}×</button>`).join("")}</div>
        <div class="field"><span>First day</span><input id="planFirst" type="date" value="${p.first}" style="width:160px"></div>
        <div class="hair"></div>
        <div class="stats">${stat("A day", pctLabel((d.growth - 1) * 100))}${stat("Stake at 92¢", Math.round(d.stakeShare * 100) + "%")}${stat("Effort", word, tint)}</div>
        <span class="small">Ends ${longDate(d.ends)}. Only the owner can save a plan, on his Mac or phone.</span>`;
    } else if (L) {
      body = `<div class="kv"><span>Start</span><span>${usd(L.start)}</span></div>
        <div class="kv"><span>Target</span><span>${usd(L.target)} · ${(L.target / L.start).toFixed(1)}×</span></div>
        <div class="kv"><span>Days</span><span>${L.days}</span></div>
        <div class="kv"><span>Runs</span><span>${shortDate(L.startDate)} → ${longDate(L.ends)}</span></div>`;
    } else body = `<p class="note">No plan set on the Mac yet. Try one here to see what it would ask of the account.</p>`;
    return `<div class="card" style="gap:12px">${sec("Plan", "", p ? `<button class="muted" data-plan="cancel">Close</button>` : `<button class="up b" data-plan="try">Try a plan</button>`)}${body}</div>`;
  }

  // MARK: Search

  const PAGES = [
    ["Overview", "home account worth curve rank devil coming", "tab:overview"], ["Models", "bench models record", "tab:models"],
    ["Market", "matches live upcoming prices fixtures", "tab:market"], ["Devil Mode", "autopilot queue log", "tab:devil"],
    ["Rank & plan", "rank ladder compounding plan target", "rank"], ["Settings", "theme alerts limits mac", "settings"],
  ];

  function searchResults() {
    const words = state.ui.query.toLowerCase().split(/\s+/).filter(Boolean);
    const fold = (s) => String(s || "").toLowerCase().normalize("NFD").replace(/[̀-ͯ]/g, "");
    const hits = (s) => words.every((w) => fold(s).includes(fold(w)));
    const all = [...liveMatches(), ...upcoming()];
    const mine = myMatches();
    const pageRow = ([t, , go]) => `<button class="hit" data-open="${go}"><span class="sp b">${esc(t)}</span>${CHEV}</button>`;
    const list = (rows) => `<div class="card p12 thin list" style="gap:0">${rows.join("")}</div>`;
    if (!words.length) {
      return sec("Go to") + list(PAGES.map(pageRow)) + sec("Next up") + `<div class="stack8">${all.slice(0, 6).map((m) => fixtureRow(m, mine.has(m.id), false)).join("")}</div>`;
    }
    const pages = PAGES.filter(([t, k]) => hits(t + " " + k));
    const ms = models().filter((m) => hits(m.name + " " + m.code));
    const bets = [];
    for (const m of models()) for (const b of modelBets(m)) {
      if (hits(`${b.fixture} ${b.pick} ${m.code} ${m.name} ${b.status} ${b.rule || ""} ${b.home || ""} ${b.away || ""}`)) bets.push({ m, b });
    }
    for (const b of devilBets()) if (hits(`${b.fixture} ${b.pick} devil mode ${b.status}`)) bets.push({ m: null, b });
    bets.sort((x, y) => new Date(y.b.placedAt) - new Date(x.b.placedAt));
    const matches = all.filter((m) => hits(`${m.home} ${m.away} ${m.league || ""}`));
    const teamNames = new Map();
    for (const m of all) for (const [n, c] of [[m.home, m.homeCrest], [m.away, m.awayCrest]]) if (hits(n) && !teamNames.has(n)) teamNames.set(n, { crest: c, next: m });
    const accts = accounts().filter((a) => hits(`${a.name} account ${a.isLive ? "real live" : "paper"}`));
    const themes = Object.entries(PRESETS).filter(([, p]) => hits(`${p[0]} ${p[1]} theme`));
    let out = "";
    if (!pages.length && !ms.length && !bets.length && !matches.length && !teamNames.size && !accts.length && !themes.length) out += emptyNote(`Nothing matches “${state.ui.query}”.`);
    if (pages.length) out += sec("Go to") + list(pages.map(pageRow));
    if (ms.length) out += sec("Models", ms.length) + list(ms.slice(0, 10).map((m) => `<button class="hit" data-open="model:${m.id}"><span class="code ${m.armed ? "armed" : ""}">${esc(m.code)}</span><span class="sp ell">${esc(m.name)}</span><span class="v11" style="color:${moneyColor(m.equity - m.start)}">${pctLabel(m.start > 0 ? ((m.equity - m.start) / m.start) * 100 : 0)}</span></button>`));
    if (bets.length) out += sec("Bets", bets.length) + list(bets.slice(0, 25).map(({ m, b }) => {
      const r = betResult(b);
      return `<button class="hit" data-open="bet:${m ? m.id : "devil"}:${esc(b.id)}"><span class="v11 b" style="width:44px;flex:none">${esc(m ? m.code : "DM")}</span><span class="sp" style="min-width:0"><div class="ell">${esc(b.fixture)}</div><div class="small ell" style="color:var(--muted)">${esc(b.pick)} · ${esc(b.status)}</div></span>${r != null ? `<span class="v11" style="color:${moneyColor(r)}">${signedUSD(r)}</span>` : ""}</button>`;
    }));
    if (teamNames.size) out += sec("Teams", teamNames.size) + list([...teamNames].slice(0, 8).map(([n, t]) => `<button class="hit" data-open="match:${t.next.id}">${crest(t.crest, "c18", n)}<span class="sp" style="min-width:0"><div class="b ell">${esc(n)}</div><div class="small ell">Next: ${esc(t.next.home)} v ${esc(t.next.away)} · ${t.next.live ? "live" : esc(dayTitle(t.next.kickoff)) + " " + timeLabel(t.next.kickoff)}</div></span></button>`));
    if (matches.length) out += sec("Matches", matches.length) + `<div class="stack8">${matches.slice(0, 12).map((m) => fixtureRow(m, mine.has(m.id))).join("")}</div>`;
    if (accts.length) out += sec("Accounts", accts.length) + list(accts.map((a) => `<div class="hit"><span class="sp b ell">${esc(a.name)}</span><span class="v11 ${a.isLive ? "up" : "muted"}">${a.isLive ? "REAL" : "PAPER"}</span><span class="v13">${usd(a.equity)}</span></div>`));
    if (themes.length) out += sec("Themes", themes.length) + list(themes.map(([id, p]) => themeRow(id, p)));
    return out;
  }

  // MARK: Settings

  function themeRow(id, p) {
    const colors = p.slice(2);
    return `<button class="theme" data-theme="${id}"><span class="swatch">${[0, 2, 3, 7].map((i) => `<i style="background:#${colors[i]}"></i>`).join("")}</span>
      <span class="sp"><div class="b">${esc(p[0])}</div><div class="small">${esc(p[1])}</div></span>${state.theme === id ? `<span class="check">✓</span>` : ""}</button>`;
  }

  function settingsPage() {
    const r = state.meRow || {};
    const d = devil();
    const topic = r.alert_topic;
    const canNotify = "Notification" in window;
    const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
    const macPal = macPalette();
    return `
      <p class="note">This is the crew's window on the owner's desk. His Mac does the betting and runs the models; everything here is what it publishes. Your picks go to him to approve.</p>
      <div class="card" style="gap:8px">${sec("You")}
        <div class="kv"><span>Signed in as</span><span class="b">${esc(state.me.name || r.member_name || "Crew")}</span></div>
        <div class="kv"><span>A pick, at most</span><span class="v13">${r.max_stake != null ? usd(Number(r.max_stake)) : "—"}</span></div>
        <div class="kv"><span>A day, at most</span><span class="v13">${r.daily_limit != null ? usd(Number(r.daily_limit)) : "—"}</span></div>
      </div>
      <button class="card" data-open="rank"><div class="row">${shield(desk()?.plan?.careerIndex ?? null, 30)}<div class="sp"><div class="b" style="font-size:15px">Rank & compounding plan</div><div class="small" style="color:var(--muted)">The ladder, where the main account stands, and its plan.</div></div>${CHEV}</div></button>
      <div class="card" style="gap:10px">${sec("Hearing back")}
        ${canNotify && Notification.permission !== "granted" ? `<button class="btn" data-act="notify">Notify me in this browser</button>` : canNotify ? `<span class="small">This browser shows a notice when a pick is answered.</span>` : ""}
        ${topic ? `<p class="note">Answers are pushed to ntfy topic <b class="mono">${esc(topic)}</b>. Install the <a href="https://ntfy.sh/" target="_blank" rel="noopener">ntfy</a> app and subscribe to it.</p><button class="btn bad" data-act="push-off">Stop pushes</button>`
          : `<button class="btn" data-act="push-on">Push answers to my phone</button>`}
        ${!standalone ? `<span class="small">${/iPhone|iPad/.test(navigator.userAgent) ? "Tip: Share → Add to Home Screen makes this an app." : "Tip: install this page as an app from the browser menu."}</span>` : ""}
      </div>
      <div class="card" style="gap:8px">${sec("The Mac")}
        <div class="kv"><span>${esc(state.desk?.deviceName || "The Mac")}</span><span class="${macOnline() ? "up" : "down"}">${macOnline() ? "Running" : state.macAt ? "Off · " + ago(state.macAt) : "—"}</span></div>
        <div class="kv"><span>Devil Mode</span><span>${d ? (d.isRunning ? "Running" : "Paused") : "—"}</span></div>
        <div class="kv"><span>Kill switch</span><span class="${state.desk?.killSwitch ? "down" : ""}">${state.desk?.killSwitch ? "On: nothing places" : "Off"}</span></div>
        <div class="kv"><span>Desk read</span><span>${state.deskAt ? ago(state.deskAt) : "—"}</span></div>
      </div>
      ${sec("Theme")}
      <div class="card p12 thin list" style="gap:0">
        <button class="theme" data-theme="mac"><span class="swatch">${(macPal || PRESETS.ink.slice(2)).filter((_, i) => [0, 2, 3, 7].includes(i)).map((c) => `<i style="background:#${c}"></i>`).join("")}</span>
          <span class="sp"><div class="b">Same as the Mac</div><div class="small">Whatever the owner picked there</div></span>${state.theme === "mac" ? `<span class="check">✓</span>` : ""}</button>
        ${Object.entries(PRESETS).map(([id, p]) => themeRow(id, p)).join("")}
      </div>
      <span class="small">The theme is only for this browser.</span>`;
  }

  // MARK: Layers

  const layerTitle = { model: "Model", bet: "Bet", match: "Match", rank: "Rank", settings: "Settings" };

  function openLayer(spec) {
    const [kind, a, b] = spec.split(":");
    if (kind === "tab") { state.layers = []; return goTab(a); }
    if (kind === "search") {
      if (!state.layers.some((l) => l.kind === "search")) state.layers.push({ kind: "search" });
    } else if (kind === "settings" || kind === "rank") {
      state.layers = state.layers.filter((l) => l.kind !== kind);
      state.layers.push({ kind });
    } else if (kind === "match") {
      state.layers = state.layers.filter((l) => !(l.kind === "match"));
      state.layers.push({ kind, id: Number(a) });
      const m = matchByID(Number(a));
      if (m?.slug) setTimeout(() => loadChart(m), 0);
    } else if (kind === "model") {
      state.layers = state.layers.filter((l) => l.kind !== "model" && l.kind !== "bet");
      state.layers.push({ kind, id: a });
      if (!state.books[a] || Date.now() - (state.books[a]._fetched || 0) > 60000) {
        loadBooks(a).then(() => { if (state.books[a]) state.books[a]._fetched = Date.now(); }).catch(console.error);
      }
    } else if (kind === "bet") {
      state.layers = state.layers.filter((l) => l.kind !== "bet");
      state.layers.push({ kind, model: a, id: b });
    }
    buzz(8);
    render();
  }

  function closeLayer() {
    state.layers.pop();
    render();
  }

  function goTab(tab) {
    if (state.tab !== tab) buzz(8);
    state.tab = tab;
    setPref("crew.tab", tab);
    window.scrollTo(0, 0);
    render();
  }

  function renderLayers() {
    const host = $("layers");
    const keys = state.layers.map((l, i) => i + ":" + l.kind + ":" + (l.id ?? "") + ":" + (l.model ?? ""));
    // Drop layers that closed.
    [...host.children].forEach((el) => { if (!keys.includes(el.dataset.key)) el.remove(); });
    state.layers.forEach((l, i) => {
      const key = keys[i];
      let el = [...host.children].find((x) => x.dataset.key === key);
      if (!el) {
        el = document.createElement("div");
        el.className = "layer";
        el.dataset.key = key;
        el.dataset.kind = l.kind;
        el.style.zIndex = 10 + i;
        if (l.kind === "search") {
          el.innerHTML = `<div class="lscrim" data-close></div><div class="sheetpage"><div class="search"><label>${SEARCH}<input id="q" placeholder="Matches, teams, models, bets" autocomplete="off" autocorrect="off" spellcheck="false" value="${esc(state.ui.query)}"></label><button class="cancel" data-close>Cancel</button></div><div class="scroll"><div class="body" data-content></div></div></div>`;
          const q = el.querySelector("#q");
          q.oninput = () => { state.ui.query = q.value; drawLayerBody(el, l, true); };
          setTimeout(() => q.focus(), 30);
        } else {
          el.innerHTML = `<div class="lscrim" data-close></div><div class="sheetpage"><div class="ohead"><h1>${layerTitle[l.kind]}</h1><button class="ibtn" data-close aria-label="Close">${XMARK}</button></div><div class="scroll"><div class="body" data-content></div></div></div>`;
        }
        host.appendChild(el);
      }
      el.classList.toggle("under", i < state.layers.length - 1);
      drawLayerBody(el, l);
    });
    document.body.style.overflow = state.layers.length && !desktop.matches ? "hidden" : "";
  }

  function drawLayerBody(el, l, force) {
    const body = el.querySelector("[data-content]");
    const html = l.kind === "search" ? searchResults() : l.kind === "settings" ? settingsPage() : l.kind === "rank" ? rankPage()
      : l.kind === "model" ? modelPage(l.id) : l.kind === "bet" ? betPage(l.model, l.id) : l.kind === "match" ? matchPage(l.id) : "";
    if (!force && body.dataset.sig === html) return;
    // Don't redraw a form he's typing in.
    if (!force && body.contains(document.activeElement) && document.activeElement.tagName === "INPUT") return;
    body.dataset.sig = html;
    body.innerHTML = html;
    afterDraw(body);
    if (l.kind === "match") drawChart(matchByID(l.id) || { id: l.id });
  }

  function afterDraw(root) {
    root.querySelectorAll("#planDays,#planStart,#planTarget,#planFirst").forEach((input) => {
      input.onchange = () => {
        const p = state.ui.plan;
        if (!p) return;
        if (input.id === "planDays") p.days = Math.max(1, Math.min(5000, Math.round(Number(input.value) || p.days)));
        if (input.id === "planStart") p.start = Math.max(0.01, Number(input.value.replace(/[$,]/g, "")) || p.start);
        if (input.id === "planTarget") p.target = Math.max(p.start * 1.01, Number(input.value.replace(/[$,]/g, "")) || p.target);
        if (input.id === "planFirst" && input.value) p.first = input.value;
        input.blur();
        render();
      };
    });
  }

  // MARK: Taps

  document.addEventListener("click", (e) => {
    const t = e.target.closest("[data-tab],[data-open],[data-close],[data-seg],[data-theme],[data-pick],[data-sell],[data-withdraw],[data-act],[data-plan],[data-rung]");
    if (!t || !state.me) return;
    if (t.dataset.tab) { state.layers = []; return goTab(t.dataset.tab); }
    if (t.dataset.open) return openLayer(t.dataset.open);
    if (t.hasAttribute("data-close")) return closeLayer();
    if (t.dataset.seg) {
      const name = t.dataset.seg, v = t.dataset.v;
      buzz(6);
      if (name.startsWith("range:")) { const m = matchByID(Number(name.slice(6))); if (m) loadChart(m, v); return render(); }
      if (name === "league") state.ui.league = v || null;
      else state.ui[name] = Number(v);
      return render();
    }
    if (t.dataset.theme) { state.theme = t.dataset.theme; setPref("crew.theme", state.theme); applyTheme(); buzz(8); return render(); }
    if (t.dataset.pick) { const [id, i] = t.dataset.pick.split(":").map(Number); return openSheet(id, i); }
    if (t.dataset.sell) { e.stopPropagation(); return openSellSheet(t.dataset.sell); }
    if (t.dataset.withdraw) {
      if (t.dataset.armed) return withdraw(t.dataset.withdraw, t);
      t.dataset.armed = "1"; t.textContent = "Tap again to withdraw"; t.classList.add("armed");
      setTimeout(() => { if (t.isConnected && t.dataset.armed) { delete t.dataset.armed; t.textContent = "Withdraw"; t.classList.remove("armed"); } }, 3500);
      return;
    }
    if (t.dataset.rung) { const i = Number(t.dataset.rung); state.ui.rung = state.ui.rung === i ? null : i; return render(); }
    if (t.dataset.plan) return planAction(t.dataset.plan);
    if (t.dataset.act === "notify") return Notification.requestPermission().then(render);
    if (t.dataset.act === "push-on") return setTopic("portgas-" + [...crypto.getRandomValues(new Uint8Array(10))].map((b) => b.toString(16).padStart(2, "0")).join(""));
    if (t.dataset.act === "push-off") return setTopic(null);
    if (t.dataset.act === "relogin") return signedOut("Type your code again and the Mac hands this browser its key.");
  });

  function planAction(a) {
    const plan = desk()?.plan;
    if (a === "try") {
      const L = savedLadder();
      const today = new Date();
      state.ui.plan = L ? { days: L.days, start: round2(L.start), target: round2(L.target), first: isoDay(L.startDate) }
        : { days: 120, start: round2(plan?.balance || 100), target: round2((plan?.balance || 100) * 10), first: isoDay(today) };
    } else if (a === "cancel") state.ui.plan = null;
    else if (a.startsWith("days:")) state.ui.plan.days = Math.max(1, Math.min(5000, state.ui.plan.days + Number(a.slice(5))));
    else if (a.startsWith("x:")) state.ui.plan.target = round2(state.ui.plan.start * Number(a.slice(2)));
    buzz(6);
    render();
  }

  async function setTopic(topic) {
    try {
      await api("crew_pairings?public_key=" + eq(state.me.publicKey), {
        method: "PATCH", headers: { Prefer: "return=minimal" }, body: JSON.stringify({ alert_topic: topic }),
      });
      state.meRow = { ...(state.meRow || {}), alert_topic: topic };
      toast(topic ? "Subscribe to the topic in ntfy and you'll hear back there." : "Pushes off.");
      render();
    } catch (e) { toast("Couldn't change it: " + (e.message || e), true); }
  }

  /// Marks his pick withdrawn, only while it's still waiting.
  async function withdraw(id, button) {
    button.disabled = true;
    button.textContent = "Withdrawing…";
    try {
      const rows = await api(`crew_suggestions?id=eq.${encodeURIComponent(id)}&status=eq.pending&public_key=` + eq(state.me.publicKey), {
        method: "PATCH", headers: { Prefer: "return=representation" },
        body: JSON.stringify({ status: "withdrawn", detail: `Withdrawn by ${state.me.name || "him"}.`, handled_at: new Date().toISOString() }),
      });
      const r = state.picks.find((x) => x.id === id);
      if (rows?.length) {
        if (r) { r.status = "withdrawn"; r.detail = rows[0].detail; }
        state.lastStatus[id] = "withdrawn";
        toast("Withdrawn. The owner won't see it.");
      } else {
        toast("Too late: it's already been answered.", true);
        refresh().catch(console.error);
      }
      render();
    } catch (e) {
      button.disabled = false;
      button.textContent = "Withdraw";
      toast("Couldn't withdraw: " + (e.message || e), true);
    }
  }

  // MARK: The chart

  async function eventFor(slug) {
    const cached = state.events[slug];
    if (cached && Date.now() - cached._at < 60000) return cached;
    const res = await fetch("https://gamma-api.polymarket.com/events?slug=" + encodeURIComponent(slug));
    const ev = (await res.json())?.[0];
    if (!ev) throw new Error("Polymarket doesn't have this match any more.");
    ev._at = Date.now();
    state.events[slug] = ev;
    return ev;
  }

  /// The "yes" token of each of home, draw, away, the way the Mac picks them.
  function yesTokens(ev) {
    const open = (ev.markets || []).filter((x) => x.closed !== true);
    const all = open.length >= 3 ? open : ev.markets || [];
    let pool = all.filter((x) => x.sportsMarketType === "moneyline");
    if (pool.length < 3) pool = all;
    const isDraw = (x) => (x.slug || "").endsWith("-draw") || (x.groupItemTitle || "").toLowerCase().startsWith("draw")
      || (x.question || "").toLowerCase().includes("end in a draw");
    const draw = pool.find(isDraw);
    const teamsList = pool.filter((x) => x !== draw);
    if (!draw || teamsList.length < 2) return null;
    const [h, a] = (ev.title || "").split(/\s+vs\.?\s+/i);
    const best = (list, name) => list.reduce((b, x) => (likeness(x.groupItemTitle || x.question, name) > likeness(b.groupItemTitle || b.question, name) ? x : b), list[0]);
    const home = h ? best(teamsList, h) : teamsList[0];
    const rest = teamsList.filter((x) => x !== home);
    const away = a ? best(rest, a) : rest[0];
    const token = (x) => { try { return JSON.parse(x.clobTokenIds)[0]; } catch { return null; } };
    const tokens = [token(home), token(draw), token(away)];
    return tokens.every(Boolean) ? tokens : null;
  }

  function likeness(a, b) {
    const words = (s) => String(s || "").toLowerCase().normalize("NFD").replace(/[^a-z0-9 ]/g, " ").split(/\s+/).filter((w) => w.length > 2);
    const x = words(a), y = new Set(words(b));
    return x.filter((w) => y.has(w)).length / Math.max(1, Math.max(x.length, y.size));
  }

  /// Polymarket's data API, as the Mac reads it since the CLOB's history
  /// went: buckets in seconds, retried at the smallest size a long range
  /// allows.
  async function history(token, range) {
    const now = Math.floor(Date.now() / 1000);
    const spec = { "2h": { start: now - 7200, bucket: 60 }, "6h": { start: now - 21600, bucket: 120 }, "1d": { interval: "1d", bucket: 300 },
                   "1w": { interval: "1w", bucket: 3600 }, max: { interval: "max", bucket: 21600 } }[range];
    let bucket = spec.bucket;
    for (let attempt = 0; attempt < 2; attempt++) {
      const q = new URLSearchParams({ token_id: token, bucket_seconds: bucket, limit: 10000 });
      if (spec.start) { q.set("start", spec.start); q.set("end", now); } else q.set("interval", spec.interval);
      const res = await fetch("https://data-api.polymarket.com/v2/prices-history?" + q);
      const body = await res.json().catch(() => ({}));
      if (res.ok) return (body.data || []).map((d) => ({ t: d.timestamp, p: d.price })).sort((a, b) => a.t - b.t);
      const least = /at least (\d+)/.exec(body.error || "")?.[1];
      if (!least) throw new Error(body.error || "Polymarket answered " + res.status);
      bucket = Number(least);
    }
    return [];
  }

  async function loadChart(m, range) {
    range ||= state.charts[m.id]?.range || (m.live ? "2h" : "1d");
    const c = { ...(state.charts[m.id] || {}), range, loading: true };
    state.charts[m.id] = c;
    try {
      const tokens = yesTokens(await eventFor(m.slug));
      if (!tokens) throw new Error("This match has no home/draw/away market to chart.");
      c.series = await Promise.all(tokens.map((t) => history(t, range)));
      c.error = null;
    } catch (e) { c.error = e.message || String(e); }
    c.loading = false;
    c.at = Date.now();
    if (state.charts[m.id] === c) drawChart(m);
  }

  /// The prices over time: 0–100¢ on the right, kickoff marked, the bets
  /// on it as dots, and all three under the finger.
  function drawChart(m) {
    const el = $("chart-" + m.id), c = state.charts[m.id];
    if (!el) return;
    if (!c || (c.loading && !c.series)) { el.innerHTML = `<p class="note" style="padding:12px 0">Loading prices…</p>`; return; }
    if (c.error) { el.innerHTML = `<p class="note" style="padding:12px 0">${esc(c.error)}</p>`; return; }
    const series = c.series || [];
    const all = series.flat();
    if (!all.length) { el.innerHTML = `<p class="note" style="padding:12px 0">No trades in this range yet.</p>`; return; }
    const colors = [cssVar("home"), cssVar("draw"), cssVar("away")];
    const W = Math.max(260, el.clientWidth), H = el.clientHeight || 240;
    const L = 2, R = 34, T = 10, B = 20;
    const t0 = Math.min(...all.map((d) => d.t)), t1 = Math.max(...all.map((d) => d.t));
    const span = Math.max(1, t1 - t0);
    const x = (t) => L + ((t - t0) / span) * (W - L - R);
    const y = (p) => T + (1 - p) * (H - T - B);
    const ko = new Date(m.kickoff) / 1000;
    const tick = (t) => new Date(t * 1000).toLocaleString([], span > 36 * 3600 ? { day: "numeric", month: "short" } : { hour: "2-digit", minute: "2-digit" });
    let svg = `<svg width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">`;
    for (let g = 0; g <= 1.0001; g += 0.25) svg += `<line x1="${L}" x2="${W - R}" y1="${y(g)}" y2="${y(g)}" class="grid"/><text x="${W - 2}" y="${y(g) + 3}" class="axis" text-anchor="end">${Math.round(g * 100)}¢</text>`;
    for (let i = 0; i <= 2; i++) { const t = t0 + (span * i) / 2; svg += `<text x="${x(t)}" y="${H - 4}" class="axis" text-anchor="${i === 0 ? "start" : i === 2 ? "end" : "middle"}">${tick(t)}</text>`; }
    if (ko > t0 && ko < t1) svg += `<line x1="${x(ko)}" x2="${x(ko)}" y1="${T}" y2="${H - B}" class="ko"/>`;
    const pts = (s) => s.map((d) => x(d.t).toFixed(1) + "," + y(d.p).toFixed(1)).join(" ");
    series.forEach((s, i) => { if (s.length) svg += `<polyline points="${pts(s)}" fill="none" stroke="${colors[i]}" stroke-width="${i === 1 ? 1.3 : 1.7}"/>`; });
    for (const b of betsOnMatch(m.id, m)) {
      if (!b.placedAt || b.outcome == null) continue;
      const t = new Date(b.placedAt) / 1000;
      if (t < t0 || t > t1) continue;
      svg += `<rect x="${x(t) - 3}" y="${y(b.price) - 3}" width="6" height="6" fill="${colors[b.outcome]}" class="marker"/>`;
    }
    svg += `<line id="xh-${m.id}" x1="0" x2="0" y1="${T}" y2="${H - B}" class="xhair" visibility="hidden"/></svg>`;
    el.innerHTML = svg;
    const at = (s, t) => { let lo = 0, hi = s.length - 1; while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (s[mid].t <= t) lo = mid; else hi = mid - 1; } return s[lo]; };
    const legend = (t) => {
      const lg = $("legend-" + m.id);
      if (!lg) return;
      const names = [m.home, "Draw", m.away];
      lg.innerHTML = series.map((s, i) => s.length ? `<span><i style="background:${colors[i]}"></i>${esc(names[i])} ${cents(at(s, t).p)}</span>` : "").join("") +
        `<span class="sp"></span><span>${t === t1 ? "now" : new Date(t * 1000).toLocaleString([], { day: "numeric", month: "short", hour: "2-digit", minute: "2-digit" })}</span>`;
    };
    legend(t1);
    const hair = $("xh-" + m.id);
    const move = (ev) => {
      const r = el.getBoundingClientRect();
      const px = Math.min(W - R, Math.max(L, ev.clientX - r.left));
      legend(t0 + ((px - L) / (W - L - R)) * span);
      hair.setAttribute("x1", px); hair.setAttribute("x2", px); hair.setAttribute("visibility", "visible");
    };
    const leave = () => { hair.setAttribute("visibility", "hidden"); legend(t1); };
    el.onpointermove = move; el.onpointerdown = move; el.onpointerleave = leave; el.onpointerup = (e) => { if (e.pointerType !== "mouse") leave(); };
  }

  // MARK: Suggesting

  function openSheet(matchID, index, side = "yes") {
    const m = matchByID(matchID);
    if (!m) return;
    state.sheet = { matchID, index, side, stake: state.sheet?.stake || 10, note: "", accountID: startAccount() };
    drawSheet();
    $("scrim").hidden = false;
    $("sheet").hidden = false;
  }

  function closeSheet() {
    state.sheet = null;
    $("scrim").hidden = true;
    $("sheet").hidden = true;
  }
  $("scrim").onclick = closeSheet;

  function sellAsked(betID) {
    return state.picks.some((r) => r.status === "pending" && r.p?.kind === "sell" && r.p?.betID === betID);
  }

  function openSellSheet(betID) {
    const b = (state.desk?.bets || []).find((x) => x.id === betID);
    if (!b) return;
    state.sheet = { sell: betID, note: "" };
    const mv = b.worth - b.stake;
    $("sheet").innerHTML = `
      <div class="kicker">${esc(b.homeName)} v ${esc(b.awayName)}${b.clock ? " · " + esc(b.clock) : ""}</div>
      <h2>Cash out ${esc(b.pick)}</h2>
      <div class="sub">${usd(b.stake)} in at ${cents(b.entry)} · now ${cents(b.now)}${b.isReal ? " · real money" : ""}</div>
      <div class="payout"><span>Worth now</span><b>${usd(b.worth)} <span style="color:${moneyColor(mv)}">(${signedUSD(mv)})</span></b></div>
      <textarea id="note" rows="2" maxlength="140" placeholder="Why? (optional)"></textarea>
      <button class="go" id="send">Suggest cashing out</button>
      <button class="ghost" id="cancel">Cancel</button>`;
    $("cancel").onclick = closeSheet;
    $("send").onclick = () => suggestSell(b, $("note").value.trim());
    $("scrim").hidden = false;
    $("sheet").hidden = false;
  }

  async function suggestSell(b, note) {
    const btn = $("send");
    btn.disabled = true;
    btn.textContent = "Sending…";
    try {
      const id = crypto.randomUUID();
      const price = Math.min(0.99, Math.max(0.01, b.now ?? b.entry ?? 0.5));
      const payload = JSON.stringify({
        suggestionID: id, macID: state.me.macID, createdAt: Math.floor(Date.now() / 1000),
        matchID: b.matchID ?? 0, eventSlug: "", outcomeIndex: 0,
        stake: Math.max(0.01, Math.round(b.worth * 100) / 100), price,
        kind: "sell", betID: b.id, label: b.pick, ...(note ? { note } : {}),
      });
      await sendPick(id, payload);
      closeSheet();
      toast(`Sent. Cash out ${b.pick}, waiting for approval.`);
    } catch (e) {
      btn.disabled = false;
      btn.textContent = "Try again";
      toast("Couldn't send: " + (e.message || e), true);
    }
  }

  function drawSheet() {
    const s = state.sheet;
    const m = matchByID(s.matchID);
    if (!m) return closeSheet();
    const no = s.side === "no";
    const price = no ? m.noPrices?.[s.index] ?? null : m.prices?.[s.index] ?? null;
    const label = [m.home, "Draw", m.away][s.index];
    const says = (n) => s.index === 1 ? (n ? "No draw" : "Draw") : n ? `${label} don't win` : `${label} to win`;
    const capPick = Number(state.meRow?.max_stake) || Infinity;
    const capDay = Number(state.meRow?.daily_limit) || null;
    const presets = [5, 10, 20, 50, 100].filter((v) => v <= capPick);
    if (s.stake > capPick) s.stake = capPick;
    const accts = accounts();
    const acct = accts.find((a) => a.id === s.accountID) || null;
    const left = leftToday(capDay);
    $("sheet").innerHTML = `
      <div class="kicker">${esc(m.home)} v ${esc(m.away)}${m.live ? ` · ${esc(scoreOf(m) || "")} ${m.minute ?? ""}'` : " · " + esc(dayTitle(m.kickoff)) + " " + timeLabel(m.kickoff)}</div>
      <div class="yesno">
        <button data-side="yes" class="${no ? "" : "on"}"><b>Yes</b><span>${esc(says(false))}</span><em>${cents(m.prices?.[s.index])}</em></button>
        <button data-side="no" class="${no ? "on" : ""}" ${m.noPrices?.[s.index] == null ? "disabled" : ""}><b>No</b><span>${esc(says(true))}</span><em>${cents(m.noPrices?.[s.index])}</em></button>
      </div>
      <h2>${esc(says(no))}</h2>
      <div class="sub">${price == null ? "No price right now" : `${cents(price)} now · ${Math.round(price * 100)}% chance by the market`}</div>
      ${capPick < Infinity ? `<div class="sub">Your limit: ${usd(capPick)} a pick${capDay ? ` · ${usd(capDay)} a day, ${usd(left)} left today` : ""}</div>` : ""}
      ${accts.length ? `<div class="kicker">Into account</div>
        <div class="accts">${accts.map((a) => `<button data-acct="${esc(a.id)}" class="${a.id === s.accountID ? "on" : ""} ${a.isLive ? "live" : ""}"><b>${esc(a.name)}</b><span>${a.isLive ? "REAL · " : ""}${usd(a.cash)} cash</span></button>`).join("")}</div>
        <div class="sub" id="acctNote">${acctNote(acct, s.stake)}</div>` : `<div class="sub">The owner picks the account.</div>`}
      <div class="stakes" style="grid-template-columns: repeat(${Math.max(1, presets.length)}, 1fr)">${presets.map((v) => `<button data-stake="${v}" class="${s.stake === v ? "on" : ""}">$${v}</button>`).join("")}</div>
      <div class="money-in"><span class="muted">$</span><input id="stake" inputmode="decimal" value="${s.stake}" aria-label="Stake"></div>
      <div class="payout"><span>If it lands</span><b id="pays">${price ? usd(s.stake / price) : "–"}</b></div>
      <textarea id="note" rows="2" maxlength="140" placeholder="Why? (optional)">${esc(s.note)}</textarea>
      <button class="go" id="send" ${price == null ? "disabled" : ""}>Suggest ${usd(s.stake)}</button>
      <button class="ghost" id="cancel">Cancel</button>`;
    const sheet = $("sheet");
    sheet.querySelectorAll("[data-stake]").forEach((b) => b.onclick = () => { s.stake = Number(b.dataset.stake); s.note = $("note").value; drawSheet(); });
    sheet.querySelectorAll("[data-side]").forEach((b) => b.onclick = () => { s.side = b.dataset.side; s.note = $("note").value; drawSheet(); });
    sheet.querySelectorAll("[data-acct]").forEach((b) => b.onclick = () => { s.accountID = b.dataset.acct; setPref("crew.account", s.accountID); s.note = $("note").value; drawSheet(); });
    $("stake").oninput = (e) => {
      s.stake = Math.max(0, Number(e.target.value.replace(",", ".")) || 0);
      $("pays").textContent = price ? usd(s.stake / price) : "–";
      $("send").textContent = s.stake > capPick ? "Over your " + usd(capPick) + " limit" : "Suggest " + usd(s.stake);
      $("send").disabled = !(s.stake > 0) || s.stake > capPick || price == null;
      sheet.querySelectorAll("[data-stake]").forEach((b) => b.classList.toggle("on", Number(b.dataset.stake) === s.stake));
      if ($("acctNote")) $("acctNote").innerHTML = acctNote(acct, s.stake);
    };
    $("cancel").onclick = closeSheet;
    $("send").onclick = () => suggest(m, s.index, s.stake, $("note").value.trim(), price, s.side, acct);
  }

  function startAccount() {
    const accts = accounts();
    const ids = [pref("crew.account", null), state.desk?.crewAccountID];
    return ids.find((id) => id && accts.some((a) => a.id === id)) || accts.find((a) => !a.isLive)?.id || accts[0]?.id || null;
  }

  function acctNote(a, stake) {
    if (!a) return "";
    if (a.isLive) return `<span class="warn">Real money.</span> The owner still has to approve it.`;
    if (stake > a.cash) return `<span class="warn">More than its ${usd(a.cash)} cash.</span>`;
    return "Paper money: practice, nothing real.";
  }

  function leftToday(capDay) {
    if (!capDay) return Infinity;
    const today = new Date().toDateString();
    const used = state.picks.filter((r) => r.status === "placed" && r.p?.kind !== "sell" && new Date(r.created_at).toDateString() === today)
      .reduce((a, r) => a + (Number(r.p.stake) || 0), 0);
    return Math.max(0, capDay - used);
  }

  async function suggest(m, index, stake, note, price, side = "yes", account = null) {
    const btn = $("send");
    btn.disabled = true;
    btn.textContent = "Sending…";
    try {
      const id = crypto.randomUUID();
      const payload = JSON.stringify({
        suggestionID: id, macID: state.me.macID, createdAt: Math.floor(Date.now() / 1000),
        matchID: m.id, eventSlug: m.slug, outcomeIndex: index,
        stake: Math.round(stake * 100) / 100, price, ...(side === "no" ? { side: "no" } : {}), ...(note ? { note } : {}),
        ...(account ? { accountID: account.id, accountName: account.name } : {}),
        label: [m.home, "Draw", m.away][index], fixture: `${m.home} v ${m.away}`,
      });
      await sendPick(id, payload);
      closeSheet();
      toast(`Sent. ${usd(stake)} on ${pickName(JSON.parse(payload))}${account ? " into " + account.name : ""}, waiting for approval.`);
    } catch (e) {
      btn.disabled = false;
      btn.textContent = "Try again";
      toast("Couldn't send: " + (e.message || e), true);
    }
  }

  async function sendPick(id, payload) {
    await api("crew_suggestions", {
      method: "POST",
      headers: { Prefer: "return=minimal" },
      body: JSON.stringify({ id, device_id: state.me.macID, public_key: state.me.publicKey, payload, signature: await sign(payload), status: "pending" }),
    });
    state.picks.unshift({ id, status: "pending", payload, p: JSON.parse(payload), created_at: new Date().toISOString() });
    state.lastStatus[id] = "pending";
    // Tells the owner's phone when the Mac isn't up to it.
    fetch(CLOUD, { method: "POST", headers: { "Content-Type": "text/plain" }, body: JSON.stringify({ crewNotify: id }) }).catch(() => {});
    buzz(20);
    render();
  }

  function pickName(p) {
    if (!p) return "?";
    if (p.kind === "sell") return "Cash out " + (p.label || "a bet");
    const m = matchByID(p.matchID);
    const name = p.outcomeIndex === 1 ? "Draw" : m ? [m.home, "", m.away][p.outcomeIndex] : p.label || ["Home", "Draw", "Away"][p.outcomeIndex];
    return p.side === "no" ? "No on " + name : name;
  }
  function fixtureOf(p) {
    const m = matchByID(p?.matchID);
    if (m) return m.home + " v " + m.away;
    if (p?.fixture) return p.fixture;
    return "A match";
  }

  // MARK: The pixel band

  // The phone's dither: 2-pixel cells on a 4×4 ordered threshold, one of
  // five slow patterns, blending to the next every few seconds. Drawn at a
  // modest rate and only while the page shows.
  const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
  let ditherColor = [255, 113, 235], ditherRAF = 0, ditherCanvas = null;
  const dither = { prev: 0, cur: 0, start: 0, nextAt: 0 };
  function density(pattern, x, y, phase) {
    switch (pattern) {
      case 0: return x - y + 0.14 * Math.sin(phase - 5 * x + 3 * y);
      case 1: return 0.60 - y + 0.32 * Math.sin(phase - 20 * x);
      case 2: return 0.56 - y + 0.32 * Math.cos(phase - 23 * Math.hypot(x - 0.73, y * 0.40));
      case 3: return 0.22 - y + 0.72 * Math.max(0, 1 - Math.abs(x - (0.50 + 0.40 * Math.sin(phase))) * 3.1);
      default: return 0.64 - y + 0.29 * Math.sin(phase + 13 * x + 5 * y) * Math.cos(phase - 7 * x + 9 * y);
    }
  }
  function startDither() {
    if (!ditherCanvas || !ditherCanvas.isConnected) {
      ditherCanvas = document.createElement("canvas");
      ditherCanvas.className = "dither";
      $("app").prepend(ditherCanvas);
    }
    if (ditherRAF) return;
    let last = 0;
    const reduce = matchMedia("(prefers-reduced-motion: reduce)").matches;
    const frame = (now) => {
      ditherRAF = requestAnimationFrame(frame);
      if (document.hidden || now - last < 66) return;
      last = now;
      const c = ditherCanvas;
      if (!c?.isConnected) return;
      const w = Math.ceil(c.clientWidth / 2), h = Math.ceil(c.clientHeight / 2);
      if (!w || !h) return;
      if (c.width !== w || c.height !== h) { c.width = w; c.height = h; }
      if (!dither.nextAt) dither.nextAt = now + 4000 + Math.random() * 3000;
      if (now > dither.nextAt && !reduce) {
        dither.prev = dither.cur;
        let n; do { n = Math.floor(Math.random() * 5); } while (n === dither.cur);
        dither.cur = n; dither.start = now; dither.nextAt = now + 4000 + Math.random() * 3000;
      }
      const phase = reduce ? 0 : ((now / 1000) % 4) * (Math.PI / 2);
      const p = Math.max(0, Math.min(1, (now - dither.start) / 1100));
      const blend = p * p * (3 - 2 * p);
      const ctx = c.getContext("2d");
      const img = ctx.createImageData(w, h);
      const [r, g, b] = ditherColor, a = Math.round(255 * 0.26);
      for (let py = 0; py < h; py++) {
        const uy = (py * 2) / Math.max(2, h * 2);
        for (let px = 0; px < w; px++) {
          const ux = (px * 2) / Math.max(2, w * 2);
          const th = BAYER[(py % 4) * 4 + (px % 4)] / 16;
          let on = density(dither.cur, ux, uy, phase) > th ? 1 : 0;
          if (blend < 1 && dither.prev !== dither.cur) on = (density(dither.prev, ux, uy, phase) > th ? 1 : 0) * (1 - blend) + on * blend;
          if (on > 0) { const k = (py * w + px) * 4; img.data[k] = r; img.data[k + 1] = g; img.data[k + 2] = b; img.data[k + 3] = Math.round(a * on); }
        }
      }
      ctx.putImageData(img, 0, 0);
    };
    ditherRAF = requestAnimationFrame(frame);
  }
  function stopDither() {
    if (ditherRAF) cancelAnimationFrame(ditherRAF);
    ditherRAF = 0;
    ditherCanvas?.remove();
  }

  // MARK: Little things

  function usd(v) { v = Number(v) || 0; return (v < -0.0049 ? "−$" : "$") + Math.abs(v).toLocaleString("en-US", { minimumFractionDigits: 2, maximumFractionDigits: 2 }); }
  function signedUSD(v) { v = Number(v) || 0; return (v >= 0 ? "+" : "−") + usd(Math.abs(v)); }
  function cents(p) { return p == null ? "—" : Math.round(p * 100) + "¢"; }
  function pctLabel(v) { return (v >= 0 ? "+" : "−") + Math.abs(v).toFixed(1) + "%"; }
  const tintOf = (v) => v > 0.005 ? "up" : v < -0.005 ? "down" : "";
  const round2 = (v) => Math.round(v * 100) / 100;
  const isoDay = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, "0")}-${String(d.getDate()).padStart(2, "0")}`;
  function cap(s) { return s ? s[0].toUpperCase() + s.slice(1) : ""; }
  function esc(s) { return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])); }
  function safeJSON(s) { try { return JSON.parse(s); } catch { return null; } }
  function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }
  function buzz(p) { try { navigator.vibrate?.(p); } catch {} }
  function timeLabel(iso) { return new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }); }
  const shortDate = (d) => new Date(d).toLocaleDateString([], { day: "numeric", month: "short" });
  const longDate = (d) => new Date(d).toLocaleDateString([], { day: "numeric", month: "short", year: "numeric" });
  const isToday = (d) => new Date(d).toDateString() === new Date().toDateString();
  const dayKey = (iso) => new Date(iso).toDateString();
  function dayTitle(iso) {
    const d = new Date(iso), t = new Date();
    const diff = Math.round((new Date(d.getFullYear(), d.getMonth(), d.getDate()) - new Date(t.getFullYear(), t.getMonth(), t.getDate())) / 86400000);
    if (diff === 0) return "Today";
    if (diff === 1) return "Tomorrow";
    if (diff === -1) return "Yesterday";
    return d.toLocaleDateString([], { weekday: "long", day: "numeric", month: "short" });
  }
  function untilLabel(iso) {
    const min = Math.floor((new Date(iso) - Date.now()) / 60000);
    if (min <= 0) return "now";
    if (min < 60) return `in ${min} min`;
    if (min < 1440) return `in ${Math.floor(min / 60)} h ${min % 60} min`;
    return `in ${Math.floor(min / 1440)} d`;
  }
  function ago(date) {
    const s = Math.max(0, Math.round((Date.now() - date) / 1000));
    if (s < 60) return s + "s ago";
    if (s < 3600) return Math.round(s / 60) + " min ago";
    if (s < 86400) return Math.round(s / 3600) + " h ago";
    return Math.round(s / 86400) + " d ago";
  }
  function groupBy(list, key) {
    const map = new Map();
    for (const x of list) { const k = key(x); if (!map.has(k)) map.set(k, []); map.get(k).push(x); }
    return [...map];
  }

  let toastTimer;
  function toast(text, bad) {
    const t = $("toast");
    t.textContent = text;
    t.classList.toggle("bad", !!bad);
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => (t.hidden = true), 4000);
  }

  // MARK: Start

  let timer;
  function start() {
    try { navigator.storage?.persist?.().catch(() => {}); } catch {}
    registerBox().catch(console.error);
    page.innerHTML = `${header("Overview")}<div class="body"><p class="note">Loading the desk…</p></div>`;
    clearInterval(timer);
    refresh().catch(console.error);
    timer = setInterval(() => { if (!document.hidden) refresh().catch(console.error); }, 5000);
    // A live match's chart moves: read it again every half minute.
    setInterval(() => {
      const top = state.layers[state.layers.length - 1];
      const m = top?.kind === "match" ? matchByID(top.id) : null;
      if (m?.live && m.slug && !document.hidden) loadChart(m);
    }, 30000);
  }
  document.addEventListener("visibilitychange", () => { if (!document.hidden && state.me) refresh().catch(console.error); });
  window.addEventListener("hashchange", () => { if (inviteFromLink()) location.reload(); });
  const desktop = matchMedia("(min-width: 1000px)");
  desktop.addEventListener("change", () => { const top = state.layers[state.layers.length - 1]; render(); if (top?.kind === "match") drawChart(matchByID(top.id) || { id: top.id }); });
  window.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { if (state.sheet) closeSheet(); else if (state.layers.length) closeLayer(); return; }
    if (!state.me) return;
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement?.tagName || "");
    if ((e.key === "k" && (e.metaKey || e.ctrlKey)) || (e.key === "/" && !typing)) { e.preventDefault(); openLayer("search"); return; }
    if (typing || e.metaKey || e.ctrlKey || e.altKey || state.sheet) return;
    const n = Number(e.key);
    if (n >= 1 && n <= TABS.length) { state.layers = []; goTab(TABS[n - 1][0]); }
  });
  let width = innerWidth;
  window.addEventListener("resize", () => {
    if (innerWidth === width) return;
    width = innerWidth;
    const top = state.layers[state.layers.length - 1];
    if (top?.kind === "match") drawChart(matchByID(top.id) || { id: top.id });
  });

  if ("serviceWorker" in navigator) navigator.serviceWorker.register("sw.js").catch(() => {});

  applyTheme();
  if (!KEY || !cfg.supabaseURL) {
    page.innerHTML = `<p class="note" style="padding:40px 16px">This page has no desk configured.</p>`;
  } else {
    boot().catch((e) => { console.error(e); state.me ? start() : renderJoin(null); });
  }

  /// Signed in, signed back in without a code, or asked for one.
  async function boot() {
    const invite = inviteFromLink();
    if (state.me) {
      let pair;
      try { pair = await keyGet("me"); } catch { pair = undefined; }
      if (pair !== undefined) {
        const pk = pair ? b64(await crypto.subtle.exportKey("raw", pair.publicKey)) : null;
        if (pk !== state.me.publicKey) {
          clearMe();
          if (!(await restore())) return renderJoin(invite, "This browser forgot you. Type your code again and you're back.", true);
        }
      }
    }
    if (invite && (!state.me || state.me.macID !== invite.mac)) return renderJoin(invite);
    if (state.me) return start();
    if (await restore()) return start();
    renderJoin(invite);
  }

  async function restore() {
    try {
      const pair = await keyGet("me");
      if (!pair) return false;
      const publicKey = b64(await crypto.subtle.exportKey("raw", pair.publicKey));
      const row = await one("crew_pairings?select=device_id,member_name&approved=is.true&public_key=" + eq(publicKey));
      if (!row) return false;
      const saved = await keyGet("profile").catch(() => null);
      saveMe({ macID: row.device_id, name: row.member_name || saved?.name || "", publicKey });
      return true;
    } catch { return false; }
  }
})();
