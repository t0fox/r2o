const win = window;

const labels = {
  wireguard: "WireGuard", "amnezia-wg": "AmneziaWG", "masque-h2": "MASQUE · HTTP/2", "masque-h3": "MASQUE · HTTP/3"
};
const outcomes = {
  "local-error": "Локальная ошибка",
  "no-handshake": "Без рукопожатия",
  handshake: "Только рукопожатие",
  unstable: "Нестабильно",
  confirmed: "Подтверждён"
};
const completed = {
  register: "Устройство зарегистрировано.",
  "enable-account": "Устройство включено в аккаунте Cloudflare.",
  revoke: "Регистрация отозвана.",
  scan: "Проверка завершена.",
  stop: "Операция WARP остановлена.",
  configure: "Маршруты сохранены."
};
const failed = {
  register: "Cloudflare не завершил регистрацию устройства.",
  "enable-account": "Не удалось включить устройство в аккаунте Cloudflare.",
  revoke: "Не удалось отозвать регистрацию в Cloudflare.",
  scan: "Поиск прервался. Проверьте регистрацию WARP и доступ к сети.",
  connect: "Туннель завершил работу с ошибкой. Проверьте маршруты и поддержку TUN на роутере.",
  stop: "Не удалось отключить туннель.",
  configure: "Маршруты отклонены. Проверьте имена LAN, домены, IP-адреса и маски подсетей."
};
const confirmations = {
  revoke: ["Отозвать регистрацию?", "Cloudflare удалит выбранное устройство. Для нового подключения потребуется регистрация.", "Отозвать"]
};
const keys = ["lan", "domains", "destinations", "devices"];
const dec1 = new Intl.NumberFormat("ru", { maximumFractionDigits: 1 });
const dec2 = new Intl.NumberFormat("ru", { maximumFractionDigits: 2 });

function finite(value) {
  return typeof value === "number" && Number.isFinite(value) && value >= 0;
}

function delay(value) {
  return finite(value) ? dec1.format(value) + " мс" : "—";
}

function rate(value) {
  if (!finite(value)) return "—";
  if (value >= 1e6) return dec2.format(value / 1e6) + " Мбит/с";
  if (value >= 1e3) return dec1.format(value / 1e3) + " кбит/с";
  return dec1.format(value) + " бит/с";
}

function metricValue(value, kind) {
  if (!finite(value)) return "—";
  if (kind === "rss_kib") return dec2.format(value / 1024) + " МиБ";
  if (kind === "cpu_percent") return dec1.format(value) + " %";
  return rate(value);
}

function create(doc, tag, value) {
  const node = doc.createElement(tag);
  if (value !== undefined) node.textContent = value;
  return node;
}

function best(rows, field, descending) {
  return rows.filter(row => finite(row[field]))
    .sort((a, b) => (a[field] - b[field]) * (descending ? -1 : 1))
    .slice(0, 5);
}

function bars(node, rows, field, format, empty) {
  const doc = node.ownerDocument;
  if (!rows.length) {
    node.replaceChildren(create(doc, "li", empty));
    return;
  }
  const max = Math.max(1, ...rows.map(row => row[field]));
  node.replaceChildren(...rows.map(row => {
    const item = create(doc, "li");
    const label = create(doc, "div");
    const meter = create(doc, "meter");
    const address = row.endpoint.address;
    label.append(create(doc, "span", address), create(doc, "strong", format(row[field])));
    meter.max = max;
    meter.value = row[field];
    meter.setAttribute("aria-label", address + " · " + format(row[field]));
    item.append(label, meter);
    return item;
  }));
}

function sparkline(figure, points, kind) {
  const last = points.at(-1);
  figure.querySelector("strong").textContent = metricValue(last, kind);
  const canvas = figure.querySelector("canvas");
  const context = canvas.getContext("2d");
  if (!context) return;
  const { width, height } = canvas;
  const style = win.getComputedStyle(figure);
  context.clearRect(0, 0, width, height);
  context.strokeStyle = style.getPropertyValue("--line");
  context.beginPath();
  for (let i = 1; i <= 3; i += 1) {
    context.moveTo(0, height * i / 4);
    context.lineTo(width, height * i / 4);
  }
  context.stroke();
  if (!points.some(finite)) return;
  const max = Math.max(1, ...points.filter(finite));
  const gap = (width - 10) / Math.max(1, points.length - 1);
  context.lineWidth = 2;
  context.strokeStyle = style.getPropertyValue("--acc");
  context.fillStyle = context.strokeStyle;
  context.beginPath();
  let seen = false;
  points.forEach((value, i) => {
    const x = 5 + i * gap;
    if (!finite(value)) {
      seen = false;
      return;
    }
    const y = height - 5 - value / max * (height - 10);
    if (seen) context.lineTo(x, y);
    else {
      context.moveTo(x, y);
      context.fillRect(x - 1, y - 1, 2, 2);
    }
    seen = true;
  });
  context.stroke();
}


const gameTabs = { games: "Игры", devices: "Устройства", lists: "Мои списки" };
const deviceModes = {
  inherit: "Общие профили",
  direct: "Напрямую",
  profiles: "Только выбранные профили",
  all: "Весь трафик через WARP"
};
const gameIcons = {
  game: "M7 8h10a4 4 0 0 1 4 3l1 5a2 2 0 0 1-3 2l-3-3H8l-3 3a2 2 0 0 1-3-2l1-5a4 4 0 0 1 4-3Zm0 3v4m-2-2h4m7-1h.01m3 2h.01",
  device: "M4 5h16a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1V6a1 1 0 0 1 1-1Zm8 12v4m-4 0h8",
  list: "M5 5h14M5 12h14M5 19h14M2 5h.01M2 12h.01M2 19h.01"
};

function gameIcon(doc, kind) {
  const svg = doc.createElementNS("http://www.w3.org/2000/svg", "svg");
  const path = doc.createElementNS(svg.namespaceURI, "path");
  svg.setAttribute("class", "warp-game-icon");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  path.setAttribute("d", gameIcons[kind]);
  svg.append(path);
  return svg;
}

function toggleProfile(ids, id, checked) {
  const index = ids.indexOf(id);
  if (checked && index === -1) ids.push(id);
  else if (!checked && index !== -1) ids.splice(index, 1);
}

class GamePanel {
  constructor(parent) {
    this.parent = parent;
    this.doc = parent.doc;
    this.manager = parent.manager;
    this.mode = "";
    this.search = {};
    this.dirty = false;
    this.$("warp-game-search").oninput = event => {
      this.search[this.mode] = event.target.value;
      this.draw();
    };
    this.$("warp-refresh-games").onclick = () => this.submit("refresh-games");
    this.$("warp-refresh-devices").onclick = () => this.load();
    this.$("warp-game-save").onclick = () => this.submit("configure-games", this.settings);
    this.$("warp-add-list").onclick = () => this.addList();
  }

  $(id) { return this.parent.$(id); }

  show(mode) {
    this.mode = gameTabs[mode] ? mode : "";
    this.$("warp-game-settings").hidden = !this.mode;
    if (!this.mode) return;
    this.$("warp-game-title").textContent = gameTabs[mode];
    this.$("warp-game-search").value = this.search[mode] || "";
    this.$("warp-refresh-games").hidden = mode !== "games";
    this.$("warp-refresh-devices").hidden = mode !== "devices";
    this.$("warp-add-list").hidden = mode !== "lists";
    this.draw();
    if (!this.settings) void this.load();
  }

  async load() {
    if (this.loading || this.manager.state?.game_busy) return;
    this.loading = true;
    this.message = "";
    this.bad = false;
    const request = new AbortController();
    this.request = request;
    this.render();
    try {
      const reply = await win.fetch("/api/warp/games", { cache: "no-store", signal: request.signal });
      const data = await reply.json();
      if (!reply.ok) throw new Error(data.message);
      if (request.signal.aborted) return;
      this.catalog = data.catalog;
      this.devices = data.devices || [];
      if (!this.dirty) this.settings = data.settings || { selected: [], devices: [], lists: [] };
      this.draw();
    } catch (error) {
      if (request.signal.aborted) return;
      this.message = error.message || "Не удалось загрузить профили WARP.";
      this.bad = true;
    } finally {
      this.loading = false;
      this.request = null;
      this.render();
    }
  }

  dispose() {
    this.mode = "";
    this.request?.abort();
  }

  async submit(action, data) {
    if (this.submitted || this.loading) return;
    this.message = "";
    this.submitted = action;
    if (!await this.manager.action(action, action, data)) {
      this.submitted = "";
      this.bad = true;
      this.message = this.manager.error?.message || "Не удалось выполнить операцию.";
      this.render();
    }
  }

  render() {
    if (!this.mode) return;
    const state = this.manager.state;
    const last = state.game_last;
    if (this.submitted && !this.manager.localAction && !state.game_busy && last?.action === this.submitted) {
      this.submitted = "";
      this.bad = !last.ok;
      if (last.ok && last.action === "configure-games") {
        this.dirty = false;
        this.message = "Настройки сохранены.";
      } else if (last.ok) {
        this.message = "Списки обновлены.";
      } else {
        this.message = last.action === "configure-games"
          ? "Проверьте правила, идентификаторы профилей и размер списков."
          : "Не удалось обновить списки. Повторите попытку.";
      }
      if (last.ok) {
        const message = this.message;
        void this.load().then(() => {
          if (!this.bad) this.message = message;
          this.render();
        });
      }
    }
    const blocked = !state.controls || !!(state.game_busy || this.loading || this.submitted);
    this.$("warp-refresh-games").disabled = blocked;
    this.$("warp-refresh-devices").disabled = blocked;
    this.$("warp-add-list").disabled = blocked || !this.settings || this.settings.lists.length >= 32;
    this.$("warp-game-save").disabled = blocked || !this.dirty;
    this.$("warp-game-rows").querySelectorAll("input, select, textarea, button").forEach(field => { field.disabled = blocked; });
    const message = this.$("warp-game-message");
    message.dataset.tone = this.bad && !blocked ? "bad" : "idle";
    message.textContent = this.loading ? "Считываем настройки WARP…"
      : state.game_busy === "refresh-games" ? "Обновляем игровые списки…"
      : this.submitted ? "Сохраняем настройки…" : this.message || (this.dirty ? "Есть несохранённые изменения." : "");
  }

  markDirty() {
    this.dirty = true;
    this.bad = false;
    this.message = "";
    this.render();
  }

  matches(...fields) {
    const query = this.search[this.mode]?.trim().toLocaleLowerCase() || "";
    return fields.some(field => String(field ?? "").toLocaleLowerCase().includes(query));
  }

  allProfiles() {
    return [
      ...(this.catalog?.profiles || []),
      ...this.settings.lists.map(list => ({ id: list.id, title: list.title, kind: "local", entry_count: list.entries.length }))
    ];
  }

  draw() {
    if (!this.mode || !this.settings) return;
    const profileList = this.allProfiles();
    const meta = this.$("warp-game-meta");
    const rows = this.$("warp-game-rows");
    switch (this.mode) {
      case "games": {
        const builtIn = this.catalog?.profiles || [];
        const date = this.catalog?.updated_at;
        const updated = finite(date) && date > 0 ? new Intl.DateTimeFormat("ru", {
          dateStyle: "medium", timeStyle: "short"
        }).format(date * 1000) : "Ещё не обновлялись";
        meta.textContent = updated + " · " + builtIn.length + " проф. · "
          + builtIn.reduce((sum, item) => sum + item.entry_count, 0) + " записей";
        rows.replaceChildren(...profileList.filter(profile => this.matches(profile.id, profile.title))
          .map(profile => this.profileRow(profile)));
        break;
      }
      case "devices": {
        const found = new Map(this.devices.map(device => [device.mac, device]));
        for (const device of this.settings.devices) {
          if (!found.has(device.mac)) found.set(device.mac, { mac: device.mac, addresses: [] });
        }
        meta.textContent = this.devices.length + " устройств обнаружено · " + this.settings.devices.length + " с настройками";
        rows.replaceChildren(...Array.from(found.values())
          .filter(device => this.matches(device.name, device.mac, device.interface, ...device.addresses))
          .map(device => this.deviceRow(device, profileList)));
        break;
      }
      case "lists":
        meta.textContent = this.settings.lists.length + " списков · "
          + this.settings.lists.reduce((sum, item) => sum + item.entries.length, 0) + " записей";
        rows.replaceChildren(...this.settings.lists.filter(list => this.matches(list.title, ...list.entries))
          .map(list => this.listRow(list)));
        break;
    }
    if (!rows.firstElementChild) rows.append(create(this.doc, "p", this.search[this.mode]?.trim() ? "По вашему запросу ничего не найдено."
      : { games: "Обновите списки, чтобы загрузить игровые профили.", devices: "Подключите устройства к выбранным интерфейсам LAN.", lists: "Добавьте свой список адресов или доменов." }[this.mode]));
    this.render();
  }

  row(title, icon) {
    const row = create(this.doc, "article");
    row.className = "warp-game-entry";
    const head = create(this.doc, "div");
    head.className = "warp-card-head";
    const name = create(this.doc, "span");
    name.className = "warp-game-label";
    name.append(gameIcon(this.doc, icon), create(this.doc, "strong", title));
    head.append(name);
    row.append(head);
    return { row, head, name };
  }

  profileRow(profile) {
    const { row, head, name } = this.row(profile.title, profile.kind === "local" ? "list" : "game");
    const detail = create(this.doc, "span", profile.entry_count + " записей" + (profile.broad ? " · Широкий охват" : ""));
    detail.className = "warp-game-tag";
    name.append(detail);
    const label = create(this.doc, "label");
    label.className = "warp-game-toggle";
    const input = this.selection(profile, this.settings.selected);
    input.setAttribute("role", "switch");
    label.append(input);
    head.append(label);
    return row;
  }

  selection(profile, selected) {
    const input = create(this.doc, "input");
    input.type = "checkbox";
    input.checked = selected.includes(profile.id);
    input.setAttribute("aria-label", profile.title);
    input.onchange = () => {
      toggleProfile(selected, profile.id, input.checked);
      this.markDirty();
    };
    return input;
  }

  deviceRow(device, profiles) {
    const { row, head, name } = this.row(device.name || device.mac, "device");
    const details = create(this.doc, "span", [device.name && device.mac, device.interface, ...device.addresses].filter(Boolean).join(" · "));
    details.className = "warp-game-tag";
    name.append(details);
    const stored = this.settings.devices.find(item => item.mac === device.mac);
    const select = create(this.doc, "select");
    select.className = "panel-select";
    select.dataset.nativeSelect = "";
    select.setAttribute("aria-label", "Маршрутизация " + (device.name || device.mac));
    for (const [mode, title] of Object.entries(deviceModes)) {
      const option = create(this.doc, "option", title);
      option.value = mode;
      select.append(option);
    }
    select.value = stored?.mode || "inherit";
    select.onchange = () => {
      this.settings.devices = this.settings.devices.filter(item => item.mac !== device.mac);
      if (select.value !== "inherit") this.settings.devices.push({
        mac: device.mac,
        mode: select.value,
        profiles: select.value === "profiles" ? [...(stored?.profiles || this.settings.selected)] : []
      });
      this.markDirty();
      const replacement = this.deviceRow(device, profiles);
      row.replaceWith(replacement);
      replacement.querySelector("select").focus();
    };
    head.append(select);
    const effective = stored?.mode === "profiles" ? stored.profiles : !stored ? this.settings.selected : [];
    const active = create(this.doc, "p");
    active.className = "warp-secondary";
    const showActive = () => {
      if (stored?.mode === "direct" || stored?.mode === "all") active.textContent = deviceModes[stored.mode];
      else active.textContent = "Активные профили · " + (effective.map(id => profiles.find(item => item.id === id)?.title || id).join(", ") || "—");
    };
    showActive();
    row.append(active);
    if (stored?.mode === "profiles") {
      const folder = create(this.doc, "details");
      const summary = create(this.doc, "summary", "Выбрать профили устройства");
      const pick = create(this.doc, "div");
      pick.className = "warp-game-profile-list";
      for (const profile of profiles) {
        const label = create(this.doc, "label");
        const input = this.selection(profile, stored.profiles);
        input.addEventListener("change", showActive);
        label.append(input, this.doc.createTextNode(profile.title));
        pick.append(label);
      }
      folder.append(summary, pick);
      row.append(folder);
    }
    return row;
  }

  addList() {
    const nonce = win.crypto.getRandomValues(new Uint32Array(2));
    const list = { id: "local-" + nonce[0].toString(16) + "-" + nonce[1].toString(16), title: "Новый список", entries: [] };
    this.settings.lists.push(list);
    this.$("warp-game-search").value = this.search.lists = "";
    this.markDirty();
    this.draw();
    this.$("warp-game-rows").lastElementChild?.querySelector("input[type=text]")?.focus();
  }

  listRow(list) {
    const { row, head, name } = this.row(list.title, "list");
    const size = create(this.doc, "span", list.entries.length + " записей");
    size.className = "warp-game-tag";
    name.append(size);
    const remove = create(this.doc, "button", "Удалить");
    remove.className = "btn";
    remove.type = "button";
    remove.setAttribute("aria-label", "Удалить список " + list.title);
    remove.onclick = () => {
      this.settings.lists = this.settings.lists.filter(item => item.id !== list.id);
      toggleProfile(this.settings.selected, list.id, false);
      for (const device of this.settings.devices) toggleProfile(device.profiles, list.id, false);
      this.markDirty();
      this.draw();
    };
    head.append(remove);
    const label = create(this.doc, "label", "Название");
    const title = create(this.doc, "input");
    title.type = "text";
    title.maxLength = 96;
    title.value = list.title;
    title.oninput = () => {
      list.title = title.value;
      name.querySelector("strong").textContent = list.title;
      this.markDirty();
    };
    label.append(title);
    const entryLabel = create(this.doc, "label", "Домены, маски, IP-адреса и подсети");
    const entries = create(this.doc, "textarea");
    entries.rows = 3;
    entries.placeholder = "*.example.net\n203.0.113.8/32";
    entries.spellcheck = false;
    entries.value = list.entries.join("\n");
    entries.oninput = () => {
      list.entries = entries.value.split(/\r?\n/).map(entry => entry.trim()).filter(Boolean);
      size.textContent = list.entries.length + " записей";
      this.markDirty();
    };
    entryLabel.append(entries);
    row.append(label, entryLabel);
    return row;
  }
}

class WarpPanel {
  constructor(app, manager) {
    this.app = app;
    this.manager = manager;
    this.doc = app.doc;
    this.error = "";
    this.mode = "scan";
    this.games = new GamePanel(this);
    this.routesDirty = false;
    this.savingRoutes = false;
    this.routeVersion = "";
    this.samples = [];
    this.scanKey = "";
    this.$("warp-protocol").addEventListener("change", () => this.render());
    this.$("warp-confirmed-only").addEventListener("change", () => this.renderScan());
    this.$("warp-routing").addEventListener("input", () => {
      this.routesDirty = true;
      this.error = "";
      this.render();
    });
    this.$("warp-routing").addEventListener("submit", event => {
      event.preventDefault();
      const form = event.target.elements;
      const routing = Object.fromEntries(keys.map(key => [
        key, form[key].value.split(/\r?\n/).map(entry => entry.trim()).filter(Boolean)
      ]));
      if (!routing.lan.length) {
        this.error = "Укажите хотя бы один интерфейс LAN.";
        this.render();
        return;
      }
      void this.doAction("configure", { routing });
    });
    this.$("warp").querySelectorAll("[data-warp-mode]").forEach(button => {
      button.addEventListener("click", () => this.setMode(button.dataset.warpMode));
    });
    this.$("warp").querySelectorAll("[data-warp-action]").forEach(button => {
      button.addEventListener("click", () => void this.doAction(button.dataset.warpAction));
    });
    this.$("warp").querySelectorAll("[data-warp-confirm]").forEach(button => {
      button.addEventListener("click", () => {
        const action = button.dataset.warpConfirm;
        const [title, text, yes] = confirmations[action];
        this.app.ask({ title, text, yes }, () => void this.doAction(action));
      });
    });
  }

  dispose() { this.games.dispose(); }

  get state() { return this.manager.state; }
  get localAction() { return this.manager.localAction; }

  $(id) {
    return this.doc.getElementById(id);
  }

  text(id, value) {
    const node = this.$(id);
    if (node.textContent !== value) node.textContent = value;
  }

  setMode(mode) {
    this.mode = mode;
    this.$("warp").querySelectorAll("[data-warp-mode]").forEach(button => {
      button.setAttribute("aria-pressed", String(button.dataset.warpMode === mode));
    });
    this.$("warp-scan-mode").hidden = mode !== "scan";
    this.$("warp-connect-mode").hidden = mode !== "connect";
    this.$("warp").querySelectorAll(".warp-settings, .warp-account").forEach(node => { node.hidden = !!gameTabs[mode]; });
    this.games.show(mode);
    this.render();
  }

  async doAction(action, data = {}) {
    if (this.localAction) return;
    const protocol = this.$("warp-protocol").value;
    const hasAccount = protocol.startsWith("masque") ? "masque" : "wireguard";
    let command = action;
    if (["register", "enable-account", "revoke"].includes(action)) command = action + "/" + hasAccount;
    if (action === "connect") command += "/" + protocol;
    if (action === "scan") {
      command = (this.$("warp-speed-test").checked ? "scan-speed" : "scan") + "/" + protocol;
    }
    this.error = "";
    if (action === "configure") this.savingRoutes = true;
    if (!await this.manager.action(action, command, data.routing)) this.savingRoutes = false;
  }

  render() {
    const state = this.state;
    const busy = state.busy || this.localAction;
    const active = state.operation || state.starting;
    const controls = state.controls && !busy;
    const blocked = !controls || active;
    const last = busy ? null : state.last;
    if (this.savingRoutes && !state.busy && state.last?.action === "configure") {
      this.savingRoutes = false;
      if (state.last.ok) this.routesDirty = false;
    }

    const protocol = this.$("warp-protocol").value;
    const account = protocol.startsWith("masque") ? state.masque_account : state.wireguard_account;
    const accountName = protocol.startsWith("masque") ? "MASQUE" : "WireGuard и AmneziaWG";
    this.text("warp-account-status", account ? "Регистрация есть · " + accountName : "Нужна регистрация · " + accountName);
    this.$("warp-register").hidden = !!account;
    this.$("warp-register").disabled = !!blocked;
    this.$("warp-enable-account").hidden = !account;
    this.$("warp-enable-account").textContent = protocol.startsWith("masque")
      ? "Завершить регистрацию" : "Включить аккаунт";
    this.$("warp-enable-account").disabled = !!blocked;
    this.$("warp-revoke").hidden = !account;
    this.$("warp-revoke").disabled = !!blocked;
    this.$("warp-scan").disabled = !!blocked || !account;
    this.$("warp-scan").hidden = state.operation === "scan";
    this.$("warp-cancel").hidden = state.operation !== "scan";
    this.$("warp-cancel").disabled = !state.controls || busy === "stop";
    this.$("warp-speed-test").disabled = !!blocked || !account;
    this.$("warp-connect").disabled = !!blocked || !account || !state.routing || this.routesDirty;
    this.$("warp-connect").hidden = state.operation === "connect" || !!state.starting;
    this.$("warp-stop").hidden = state.operation !== "connect" && !state.starting;
    this.$("warp-stop").disabled = !controls || state.operation !== "connect";
    this.$("warp-save").disabled = !!blocked;
    this.$("warp-routing").querySelectorAll("textarea").forEach(field => { field.disabled = !!blocked; });

    const parentError = this.manager.error;
    const warpError = this.error || (["configure-games", "refresh-games", "install", "rollback", "remove"]
      .includes(parentError?.action) ? "" : parentError?.message);
    const lastMessage = last && (last.ok ? completed[last.action] : failed[last.action]);
    const message = warpError || lastMessage || (busy && "Операция WARP выполняется…") || "";
    this.$("warp-operation-message").hidden = !message;
    this.$("warp-operation-message").dataset.tone = warpError || last?.ok === false ? "bad" : "idle";
    this.text("warp-operation-message", message);
    this.renderRoutes();
    this.renderScan();
    this.renderRuntime();
    this.games.render();
  }

  renderRoutes() {
    const routing = this.state.routing;
    const version = JSON.stringify(routing || null);
    if (!this.routesDirty && this.routeVersion !== version) {
      this.routeVersion = version;
      keys.forEach(key => {
        this.$("warp-routing").elements[key].value = Array.isArray(routing?.[key]) ? routing[key].join("\n") : "";
      });
    }
    const note = this.routesDirty ? "Сохраните изменения перед подключением." : "";
    this.$("warp-route-note").hidden = !note;
    this.text("warp-route-note", note);
  }

  renderScan() {
    const state = this.state;
    if (!state || this.app.screen !== "warp" || this.mode !== "scan") return;
    const protocol = this.$("warp-protocol").value;
    const scan = state.scan?.protocol === protocol ? state.scan : null;
    const scanning = state.busy === "scan" || this.localAction === "scan" || state.operation === "scan";
    const phase = scan?.phase;
    const done = typeof scan?.done === "number" ? scan.done : undefined;
    const total = typeof scan?.total === "number" ? scan.total : undefined;
    const rows = Array.isArray(scan?.rows) ? scan.rows.filter(row => row?.endpoint?.address) : [];
    let note = "Готово к запуску.";
    if (scanning) {
      note = phase === "scanning" ? "Проверяем рукопожатие и HTTPS внутри туннеля…"
        : phase === "speed" ? "Измеряем скорость подтверждённых узлов…" : "Запускаем проверку…";
    } else if (phase === "complete") note = "Поиск завершён.";
    else if (scan) note = "Поиск прерван. Показаны собранные результаты.";
    this.text("warp-scan-status", note);
    this.text("warp-scan-run", scan ? [labels[protocol], scan.parallel > 0 ? scan.parallel + " паралл." : "",
      finite(scan.elapsed_ms) ? dec1.format(scan.elapsed_ms / 1000) + " с" : ""].filter(Boolean).join(" · ") : "");
    const progress = this.$("warp-progress");
    progress.hidden = !scanning;
    progress.max = Math.max(1, total || 1);
    if (done === undefined || phase === "speed" || phase === "complete") progress.removeAttribute("value");
    else progress.value = done;
    const good = rows.filter(row => row.outcome === "confirmed");
    const latencies = best(good, "https_ms", false);
    const speeds = best(good, "speed_bps", true);
    this.text("warp-checked", done === undefined || total === undefined ? "—" : done + " / " + total);
    this.text("warp-confirmed", scan ? String(good.length) : "—");
    this.text("warp-best-latency", delay(latencies[0]?.https_ms));
    this.text("warp-best-speed", rate(speeds[0]?.speed_bps));
    const confirmedOnly = this.$("warp-confirmed-only").checked;
    const shown = confirmedOnly ? good : rows;
    this.$("warp-scan-charts").hidden = !good.length;
    this.$("warp-table").hidden = !shown.length;
    this.$("warp-rows-empty").hidden = !!shown.length;
    this.text("warp-rows-empty", !scan ? "Запустите поиск для выбранного транспорта."
      : confirmedOnly ? "Подтверждённых узлов пока нет." : "Результатов пока нет.");
    const key = JSON.stringify([confirmedOnly, rows]);
    if (this.scanKey === key) return;
    this.scanKey = key;
    bars(this.$("warp-latency-bars"), latencies, "https_ms", delay, "Нет подтверждённых измерений.");
    bars(this.$("warp-speed-bars"), speeds, "speed_bps", rate, "Запустите поиск с измерением скорости.");
    this.$("warp-rows").replaceChildren(...shown.map(row => {
      const node = create(this.doc, "tr");
      const first = create(this.doc, "th", row.endpoint.address);
      first.scope = "row";
      const mark = create(this.doc, "span", outcomes[row.outcome] || "—");
      mark.className = "warp-outcome";
      mark.dataset.tone = row.outcome === "confirmed" ? "ok" : row.outcome === "unstable" ? "warn" : "idle";
      const status = create(this.doc, "td");
      status.append(mark);
      const country = row.node_country || "";
      const placement = [row.node, row.node_city, country].filter(Boolean).join(" · ");
      const loss = value => finite(value) ? dec1.format(value) + " %" : "—";
      node.append(first, status, ...[placement || "—", row.region || "—", delay(row.handshake_ms),
        delay(row.https_ms), loss(row.loss_percent), loss(row.https_loss_percent),
        rate(row.speed_bps)].map(value => create(this.doc, "td", value)));
      return node;
    }));
  }

  renderRuntime() {
    const state = this.state;
    if (!state) return;
    const tunnel = state.tunnel || {};
    const live = state.operation === "connect" || state.starting;
    const phase = live ? tunnel.phase || "connecting" : "stopped";
    const labelsByPhase = { ready: "Туннель работает", connecting: "Подключаем WARP…",
      recovering: "Восстанавливаем WARP…", stale: "Нет свежего отчёта", stopped: "Туннель отключён" };
    const notes = { ready: "Выбранные потоки идут через WARP.", connecting: "Проверяем трафик внутри туннеля.",
      recovering: "Выбранные потоки временно используют обычный маршрут.",
      stale: "Последний подтверждённый замер устарел.", stopped: "Выберите транспорт и настройте маршруты." };
    this.text("warp-tunnel-label", labelsByPhase[phase] || "Проверяем туннель…");
    this.$("warp-lamp").dataset.tone = phase === "ready" ? "ok" : live ? "warn" : "idle";
    if (this.app.screen !== "warp" || this.mode !== "connect") return;
    this.text("warp-tunnel-note", (notes[phase] || "") + (live && tunnel.protocol ? " " + (labels[tunnel.protocol] || tunnel.protocol) : ""));
    this.text("warp-active-endpoint", tunnel.endpoint || "—");
    this.text("warp-active-location", [tunnel.region, tunnel.node].filter(Boolean).join(" · ") || "—");
    this.text("warp-active-latency", delay(tunnel.latency_ms));
    this.text("warp-active-bps", rate(tunnel.rx_bps) + " / " + rate(tunnel.tx_bps));

    const metrics = ["rx_bps", "tx_bps", "rss_kib", "cpu_percent"];
    if (!live) this.samples = [];
    const stamp = tunnel.sampled_at_ms;
    if (live && metrics.some(key => finite(tunnel[key])) && (stamp === undefined || stamp !== this.samples.at(-1)?.stamp)) {
      this.samples.push({ stamp, values: metrics.map(key => tunnel[key]) });
      if (this.samples.length > 30) this.samples.shift();
    }
    const chart = this.$("warp-runtime-charts");
    chart.hidden = !this.samples.length;
    if (!chart.hidden) chart.querySelectorAll("[data-warp-metric]").forEach(figure => {
      const kind = figure.dataset.warpMetric;
      const index = metrics.indexOf(kind);
      sparkline(figure, this.samples.map(sample => sample.values[index]), kind);
    });
  }
}

export { WarpPanel };
