// Dashboard card: what the door's thermal sensor sees, live, in 4 x 4 cells. Press a cell to mute it.
// Loaded by the Wayzn integration in local mode. Config: { type: "custom:wayzn-cells-card", title?, entry_id?, door_side? }
// The sensor's last column is the one by the door. Seen from inside, facing the door, that is on the left; `door_side: right`
// is for a door fitted the other way round. The cells' numbers on the door are the same either way.
const CELLS = 16;
const SILENT_MS = 5000; // the door is asked every second: nothing for this long means the view is old

const STYLE = `
  .in { padding: 0 16px 16px; }
  .view { display: flex; gap: 8px; max-width: 380px; margin: 0 auto 12px; }
  .view.right { flex-direction: row-reverse; }
  .unused { flex: 1; border-radius: 10px; display: flex; align-items: center; justify-content: center; text-align: center;
    padding: 6px; font-size: 13px; border: 1px solid var(--divider-color);
    background: repeating-linear-gradient(45deg, transparent 0 6px, var(--divider-color) 6px 7px); }
  .unused span { background: var(--card-background-color); border-radius: 6px; padding: 4px 6px; }
  .doorside { flex: none; width: 32px; border-radius: 8px; background: #1e3a5f; color: #fff; display: flex; align-items: center;
    justify-content: center; writing-mode: vertical-rl; font-weight: 700; letter-spacing: .3em; border: 2px solid #f4c542; }
  .grid { flex: 1; display: grid; grid-template-columns: repeat(4, 1fr); gap: 6px; }
  .grid button { aspect-ratio: 1; border-radius: 10px; border: 1px solid var(--divider-color); cursor: pointer; padding: 2px;
    display: flex; flex-direction: column; align-items: center; justify-content: center; line-height: 1.25;
    font: 600 16px var(--primary-font-family, sans-serif); color: var(--primary-text-color);
    background: color-mix(in srgb, #e8590c calc(var(--heat, 0) * 1%), var(--card-background-color)); transition: background .4s; }
  .grid button small { font-size: 11px; font-weight: 400; }
  .grid button.hot { border: 2px solid #e8590c; }
  .grid button.muted { border: 2px dashed var(--secondary-text-color); color: var(--secondary-text-color);
    background: repeating-linear-gradient(45deg, transparent 0 6px, var(--divider-color) 6px 8px); }
  .grid.old { opacity: .4; }
  .ask { border-radius: 10px; padding: 10px 12px; margin-bottom: 12px; font-size: 14px; border: 1px solid var(--warning-color, #ffa600); }
  .ask div { margin-top: 8px; display: flex; gap: 8px; }
  .ask button { font: inherit; border-radius: 8px; padding: 6px 12px; cursor: pointer; border: 1px solid var(--divider-color);
    background: var(--card-background-color); color: var(--primary-text-color); }
  p { margin: 0 0 6px; font-size: 13px; color: var(--secondary-text-color); }
  .link { font: inherit; border: 0; padding: 0; background: none; color: var(--primary-color); cursor: pointer; text-decoration: underline; }
  p.bad { color: var(--error-color); }
  [hidden] { display: none !important; }`;

class WayznCellsCard extends HTMLElement {
  setConfig(config) {
    this._config = config;
    if (this._head) { this._head.header = config.title ?? "What the door's sensor sees"; this._show(); }
  }

  get _doorRight() { return this._config?.door_side === "right"; }
  _column(c) { return this._doorRight ? c & 3 : 3 - (c & 3); }

  set hass(hass) {
    this._hass = hass;
    if (!this._head) this._build();
    if (this.isConnected) this._subscribe();
  }

  connectedCallback() {
    this._watch = setInterval(() => this._check(), 1000);
    if (this._hass) this._subscribe();
  }

  disconnectedCallback() {
    clearInterval(this._watch);
    this._drop();
  }

  getCardSize() { return 6; }
  static getStubConfig() { return {}; }

  _build() {
    const root = this.attachShadow({ mode: "open" });
    root.innerHTML = `<style>${STYLE}</style><ha-card><div class="in"><div class="view"><div class="doorside">DOOR</div>
      <div class="unused door" hidden><span>The door fills this half: ignored</span></div><div class="grid" role="group"></div>
      <div class="unused far" hidden><span>Ignored</span></div></div>
      <div class="ask" hidden><span></span><div><button class="yes">Mute it</button><button class="no">Leave it on</button></div></div>
      <p class="half"><span></span> <button class="link"></button></p><p class="msg"></p><p>Seen from inside, facing the door. The number is how much warmer than the empty doorway a cell is, in °C. An orange edge is warm enough to
      keep the door open. Press a cell to mute it: heat there no longer opens the door or keeps it open. Mute only cells no dog
      uses: the door doesn't see a dog there, and only the motor's force limit would stop it closing on one.</p></div></ha-card>`;
    const get = s => root.querySelector(s);
    this._head = get("ha-card"); this._grid = get(".grid"); this._ask = get(".ask"); this._msg = get(".msg"); this._view = get(".view"); this._half = get(".half");
    this._offDoor = get(".unused.door"); this._offFar = get(".unused.far");
    this._half.lastElementChild.onclick = () => { this._stopAsking(); this._send("view", { view: this._data.view ? 0 : 1 }); };
    this._head.header = this._config?.title ?? "What the door's sensor sees";
    for (let c = 0; c < CELLS; c++) {
      const b = document.createElement("button");
      b.append(document.createElement("span"), document.createElement("small"));
      b.onclick = () => this._press(c);
      this._grid.append(b);
    }
    get(".yes").onclick = () => { const c = this._asking; this._stopAsking(); this._mute(c, true); };
    get(".no").onclick = () => this._stopAsking();
    this._show();
  }

  _subscribe() {
    if (this._sub) return;
    const entry = this._config?.entry_id ? { entry_id: this._config.entry_id } : {};
    this._heard = Date.now();
    const sub = this._sub = this._hass.connection.subscribeMessage(
      data => { if (this._sub === sub) { this._data = data; this._heard = Date.now(); this._show(); } },
      { type: "wayzn/cells/subscribe", ...entry });
    sub.catch(e => {
      if (this._sub !== sub) return;
      this._data = { available: false, reason: e.message || "Home Assistant doesn't answer." };
      this._show();
    });
  }

  _drop() {
    const sub = this._sub;
    this._sub = null;
    if (sub) sub.then(stop => stop()).catch(() => {});
  }

  // The integration may have been reloaded under us: say the view is old, and ask again.
  _check() {
    if (!this._hass || !this._sub || Date.now() - this._heard < SILENT_MS) return;
    if (this._data?.available) this._data = { available: false, reason: "No news from the door." };
    this._show();
    this._drop();
    this._subscribe();
  }

  _show() {
    if (!this._grid) return;
    const d = this._data, ok = !!d?.available;
    this._view.className = this._doorRight ? "view right" : "view";
    this._offDoor.hidden = d?.view !== 1; this._offFar.hidden = d?.view !== 2;
    this._half.hidden = !ok || d.view == null;
    this._half.firstElementChild.textContent = d?.view ? "All 16 cells cover one half of the view; the other half counts for nothing."
      : "Half of the view only sees the door itself?";
    this._half.lastElementChild.textContent = d?.view ? "Use the whole view" : "Put all 16 cells on the other half";
    this._grid.className = "grid" + (ok ? "" : " old");
    [...this._grid.children].forEach((b, c) => {
      const off = ok && !!(d.muted >> c & 1), heat = ok ? d.heat[c] : undefined;
      b.disabled = !ok;
      b.style.gridArea = `${(c >> 2) + 1} / ${this._column(c) + 1}`;
      b.className = off ? "muted" : heat >= d?.level ? "hot" : "";
      b.style.setProperty("--heat", heat === undefined ? 0 : Math.round(Math.max(0, Math.min(1, (heat - 0.3) / 1.7)) * 75));
      b.children[0].textContent = heat === undefined ? "–" : heat.toFixed(1);
      b.children[1].textContent = off ? "muted" : ok && d.dogs[c] ? `dogs: ${d.dogs[c]}` : "";
      b.setAttribute("aria-pressed", off);
      b.setAttribute("aria-label", `${this._name(c)}: ${heat === undefined ? "no reading" : heat.toFixed(1) + " degrees warmer"}`
        + (off ? ", muted" : ""));
    });
    this._msg.className = ok ? "msg" : "msg bad";
    this._msg.textContent = !d ? "Asking the door…" : !ok ? d.reason : !d.heat.length ? "The sensor isn't ready yet."
      : "“dogs” counts how often a cell was warm when the door noticed a dog, since the door last started.";
    if (!ok) this._stopAsking();
  }

  _name(c) { return `row ${(c >> 2) + 1}, column ${this._column(c) + 1}`; }
  _stopAsking() { this._asking = null; this._ask.hidden = true; }

  _press(c) {
    const d = this._data;
    this._stopAsking();
    if (!d?.available) return;
    if (d.muted >> c & 1) return this._mute(c, false);
    if (!d.dogs[c]) return this._mute(c, true);
    this._asking = c;
    this._ask.firstElementChild.textContent = `Dogs use this cell (${this._name(c)}): it was warm ${d.dogs[c]} `
      + `${d.dogs[c] === 1 ? "time" : "times"} when the door noticed one. Muted, the door may not open for them, and may close on them.`;
    this._ask.hidden = false;
  }

  _mute(cell, muted) { return this._send("mute", { cell, muted }); }

  async _send(what, data) {
    const entry = this._config?.entry_id ? { entry_id: this._config.entry_id } : {};
    try {
      await this._hass.connection.sendMessagePromise({ type: `wayzn/cells/${what}`, ...data, ...entry });
    } catch (e) {
      this.dispatchEvent(new CustomEvent("hass-notification", { bubbles: true, composed: true,
        detail: { message: e.code === "unauthorized" ? "Only an administrator can change this." : `Not changed: ${e.message}` } }));
    }
  }
}

if (!customElements.get("wayzn-cells-card")) {
  customElements.define("wayzn-cells-card", WayznCellsCard);
  (window.customCards = window.customCards || []).push({ type: "wayzn-cells-card", name: "Wayzn sensor view",
    description: "What the door's thermal sensor sees, live. Press a cell to mute it." });
}
