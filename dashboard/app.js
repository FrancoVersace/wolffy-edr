"use strict";

const API = "/api/v1";
const PAGE_SIZE = 25;
const SEVERITIES = ["critical", "high", "medium", "low"];
const SEVERITY_LABEL = { critical: "Crítica", high: "Alta", medium: "Media", low: "Baja" };
const SEVERITY_PLURAL = { critical: "críticas", high: "altas", medium: "medias", low: "bajas" };
const RISK_LABELS = { clean: "Limpio", suspicious: "Sospechoso", investigate: "Investigar", compromised: "Comprometido" };
const RISK_VAR = { clean: "--ok", suspicious: "--medium", investigate: "--high", compromised: "--critical" };
const EVENT_LABELS = { process_start: "Proceso", file_event: "Archivo", network_connect: "Red", listening_port: "Puerto", web_request: "Web" };
const TITLES = { overview: "Resumen", alerts: "Alertas", agents: "Agentes", events: "Eventos", rules: "Reglas", agent_detail: "Agente" };

let token = sessionStorage.getItem("wolffy_token") || "";
let currentName = null;
let current = null;
let lastAlertCount = null;
let searchTimeout = null;
let cleanups = [];
const agentNames = new Map();
const expandedAlerts = new Set();

// ── DOM helpers ──
function h(tag, props, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(props || {})) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") el.className = v;
        else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
        else el.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children.flat(Infinity)) {
        if (c === null || c === undefined || c === false) continue;
        if (c instanceof Node) el.appendChild(c);
        else el.appendChild(document.createTextNode(String(c)));
    }
    return el;
}
function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); }
function svgIcon(paths, cls = "icon") {
    const s = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    s.setAttribute("viewBox", "0 0 24 24");
    s.setAttribute("class", cls);
    s.setAttribute("aria-hidden", "true");
    s.innerHTML = paths;
    return s;
}
const ICON = {
    left: '<path d="m15 18-6-6 6-6"/>',
    right: '<path d="m9 18 6-6-6-6"/>',
    x: '<path d="M18 6 6 18M6 6l12 12"/>',
    copy: '<rect x="9" y="9" width="13" height="13" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
};
function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

// ── API ──
async function api(path, opts = {}) {
    const headers = Object.assign({}, opts.headers || {});
    if (token) headers.Authorization = "Bearer " + token;
    const r = await fetch(API + path, Object.assign({}, opts, { headers }));
    if (r.status === 401) { showLogin(Boolean(token)); throw new Error("auth"); }
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.json();
}

// ── Formatters ──
const fmtNum = n => Number(n || 0).toLocaleString("es-ES");
function fmtTime(iso) { return iso ? new Date(iso).toLocaleString("es-ES") : "-"; }
function fmtWhen(iso) {
    if (!iso) return "-";
    const d = new Date(iso);
    const time = d.toLocaleTimeString("es-ES", { hour: "2-digit", minute: "2-digit" });
    if (d.toDateString() === new Date().toDateString()) return time;
    return d.toLocaleDateString("es-ES", { day: "numeric", month: "short" }) + ", " + time;
}
function ago(iso) {
    if (!iso) return "nunca";
    const s = Math.max(0, Math.round((Date.now() - new Date(iso).getTime()) / 1000));
    if (s < 60) return "hace " + s + " s";
    if (s < 3600) return "hace " + Math.round(s / 60) + " min";
    if (s < 86400) return "hace " + Math.round(s / 3600) + " h";
    return "hace " + Math.round(s / 86400) + " d";
}
function when(iso) { return h("time", { datetime: iso, title: fmtTime(iso) }, fmtWhen(iso)); }

function sevLabel(sev, filterable = true) {
    const label = SEVERITY_LABEL[sev] || sev;
    if (!filterable) return h("span", { class: "sev-label " + sev }, label);
    return h("button", {
        type: "button",
        class: "sev-label " + sev,
        title: "Ver alertas de severidad " + label.toLowerCase(),
        onclick: (e) => { e.stopPropagation(); filterAlerts(sev); },
    }, label);
}
function riskLabel(level, score) {
    return h("span", { class: "dot-label " + (level || "clean") },
        RISK_LABELS[level] || level || "Limpio",
        score !== undefined && score !== null ? h("span", { class: "muted mono" }, String(score)) : null);
}
function statusLabel(status) {
    return h("span", { class: "dot-label " + status }, status === "online" ? "En línea" : "Sin conexión");
}
function agentName(id) { return agentNames.get(id) || id; }
function rememberAgents(list) { for (const a of list) agentNames.set(a.id, a.hostname || a.id); }

function summarize(ev) {
    const d = ev.data || {};
    switch (ev.event_type) {
        case "process_start": return (d.name || "?") + " (PID " + d.pid + ")" + (d.cmdline ? "  " + d.cmdline : "");
        case "file_event": return (d.action || "?") + "  " + (d.path || "");
        case "network_connect": return (d.process_name || "?") + " → " + d.remote_ip + ":" + d.remote_port;
        case "listening_port": return (d.process_name || "?") + " escuchando en :" + d.port;
        case "web_request": return (d.client_ip || "?") + "  " + (d.method || "") + " " + (d.status ?? "-") + "  " + (d.payload || d.url || "");
        default: return JSON.stringify(d).slice(0, 200);
    }
}

// Campos clave de cada tipo de evento, en el orden en que se leen al investigar
const EVENT_FACTS = {
    web_request: [["client_ip", "Origen"], ["method", "Método"], ["path", "Ruta"], ["status", "Respuesta HTTP"],
        ["payload", "Petición decodificada", "code"], ["user_agent", "User-Agent"], ["source", "Fuente"]],
    process_start: [["name", "Proceso"], ["pid", "PID"], ["username", "Usuario"], ["parent_name", "Proceso padre"],
        ["cmdline", "Línea de comandos", "code"], ["target", "Ruta"]],
    network_connect: [["process_name", "Proceso"], ["remote_ip", "Destino"], ["remote_port", "Puerto"], ["process_path", "Ruta"]],
    file_event: [["action", "Acción"], ["path", "Archivo", "code"], ["sha256", "SHA-256", "code"]],
    listening_port: [["process_name", "Proceso"], ["port", "Puerto"], ["bind_address", "Dirección"], ["process_path", "Ruta"]],
};
function eventFacts(ev) {
    const spec = EVENT_FACTS[ev && ev.type];
    if (!spec) return null;
    const items = spec.filter(([key]) => ev[key] !== undefined && ev[key] !== null && ev[key] !== "");
    if (!items.length) return null;
    return h("dl", { class: "facts" }, items.map(([key, label, kind]) => [
        h("dt", null, label),
        h("dd", { class: kind === "code" ? "code" : (typeof ev[key] === "number" ? "mono" : null) }, String(ev[key])),
    ]));
}

// ── Widgets ──
function card(title, meta, ...body) {
    return h("section", { class: "card" },
        h("div", { class: "card-head" }, h("h2", null, title), meta || null),
        ...body);
}
function emptyState(title, hint) {
    return h("div", { class: "empty" }, h("strong", null, title), hint ? h("span", null, hint) : null);
}
function table(headers, rows, empty) {
    if (!rows.length) return empty;
    return h("div", { class: "table-wrap" },
        h("table", null,
            h("thead", null, h("tr", null, headers.map(t => {
                const [label, cls] = Array.isArray(t) ? t : [t, null];
                return h("th", { scope: "col", class: cls }, label);
            }))),
            h("tbody", null, rows)));
}
function rowLink(key, onActivate, ...cells) {
    const row = h("tr", {
        class: "clickable", tabindex: "0", "data-key": key,
        onclick: onActivate,
        onkeydown: (e) => {
            if (e.target !== row) return;
            if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onActivate(); }
        },
    }, cells);
    return row;
}
function pager(state, total, fn) {
    const pages = Math.max(1, Math.ceil(total / PAGE_SIZE));
    const page = Math.floor(state.offset / PAGE_SIZE) + 1;
    const from = total ? state.offset + 1 : 0;
    const to = Math.min(total, state.offset + PAGE_SIZE);
    return h("nav", { class: "pager", "aria-label": "Paginación" },
        h("span", { class: "muted" }, from + "–" + to + " de " + fmtNum(total)),
        h("button", { type: "button", class: "btn small", disabled: page <= 1, onclick: () => { state.offset -= PAGE_SIZE; fn(); } },
            svgIcon(ICON.left), "Anterior"),
        h("button", { type: "button", class: "btn small", disabled: page >= pages, onclick: () => { state.offset += PAGE_SIZE; fn(); } },
            "Siguiente", svgIcon(ICON.right)));
}
function segmented(label, options, value, fn) {
    const group = h("div", { class: "seg", role: "group", "aria-label": label });
    const buttons = options.map(([v, l, cls]) => h("button", {
        type: "button", "aria-pressed": String(v === value),
        onclick: (e) => {
            buttons.forEach(b => b.setAttribute("aria-pressed", String(b === e.currentTarget)));
            fn(v);
        },
    }, cls ? h("span", { class: "sev-label " + cls }, l) : l));
    group.append(...buttons);
    return group;
}
function stat(label, value, sub, cls) {
    return h("section", { class: "card stat " + (cls || "") },
        h("div", { class: "stat-label" }, label),
        h("div", { class: "stat-value" }, value),
        sub ? h("div", { class: "stat-sub" }, sub) : null);
}

// ── Canvas charts ──
function setupCanvas(canvas) {
    const dpr = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.round(rect.width * dpr);
    canvas.height = Math.round(rect.height * dpr);
    const ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, rect.width, rect.height);
    return { ctx, W: rect.width, H: rect.height };
}
// Four grid steps of a whole, round size: 4, 8, 20, 40, 80, 200...
function niceMax(v) {
    const raw = Math.max(1, v / 4);
    const mag = Math.pow(10, Math.floor(Math.log10(raw)));
    for (const m of [1, 2, 5, 10]) if (m * mag >= raw) return 4 * m * mag;
    return 40 * mag;
}
function chartFrame(ctx, W, H, pad, maxVal, fmt) {
    const muted = cssVar("--text-3");
    ctx.font = "11px " + cssVar("--mono");
    ctx.textAlign = "right";
    ctx.textBaseline = "middle";
    for (let i = 0; i <= 4; i++) {
        const y = Math.round(pad.top + (H - pad.top - pad.bottom) * (1 - i / 4)) + .5;
        ctx.strokeStyle = i === 0 ? "rgba(237,237,237,.14)" : "rgba(237,237,237,.06)";
        ctx.beginPath(); ctx.moveTo(pad.left, y); ctx.lineTo(W - pad.right, y); ctx.stroke();
        ctx.fillStyle = muted;
        ctx.fillText(fmt(maxVal * i / 4), pad.left - 8, y);
    }
}
function makeChart(container, render, tipFor) {
    const canvas = h("canvas", { role: "img" });
    const tip = h("div", { class: "chart-tip", hidden: true });
    container.append(canvas, tip);
    const state = { data: null, hover: -1, layout: null };
    const paint = () => {
        if (!state.data || !canvas.isConnected) return;
        const { ctx, W, H } = setupCanvas(canvas);
        state.layout = render(ctx, W, H, state.data, state.hover);
    };
    const ro = new ResizeObserver(paint);
    ro.observe(container);
    cleanups.push(() => ro.disconnect());
    if (tipFor) {
        canvas.addEventListener("mousemove", (e) => {
            const L = state.layout;
            if (!L) return;
            const r = canvas.getBoundingClientRect();
            const x = e.clientX - r.left;
            const i = Math.floor((x - L.left) / L.slot);
            const idx = i >= 0 && i < L.count ? i : -1;
            if (idx !== state.hover) { state.hover = idx; paint(); }
            if (idx < 0) { tip.hidden = true; return; }
            clear(tip); tip.append(...tipFor(state.data[idx]));
            tip.hidden = false;
            const cx = L.left + L.slot * (idx + .5);
            const left = Math.min(Math.max(cx - tip.offsetWidth / 2, 0), r.width - tip.offsetWidth);
            tip.style.left = left + "px";
        });
        canvas.addEventListener("mouseleave", () => { state.hover = -1; tip.hidden = true; paint(); });
    }
    return {
        canvas,
        set(data, label) { state.data = data; canvas.setAttribute("aria-label", label); paint(); },
    };
}

function hourBuckets(timeline, hours = 24) {
    const byHour = new Map();
    for (const b of timeline) byHour.set(Math.floor(new Date(b.timestamp).getTime() / 3600000), b);
    const nowH = Math.floor(Date.now() / 3600000);
    const out = [];
    for (let k = nowH - hours + 1; k <= nowH; k++) {
        const b = byHour.get(k) || {};
        out.push({
            hour: new Date(k * 3600000),
            critical: b.critical || 0, high: b.high || 0, medium: b.medium || 0, low: b.low || 0,
            total: b.total || 0,
        });
    }
    return out;
}
function hourLabel(d) { return d.toLocaleTimeString("es-ES", { hour: "2-digit", minute: "2-digit" }); }

function renderAlertBars(ctx, W, H, data, hover) {
    const pad = { top: 8, right: 0, bottom: 28, left: 32 };
    const maxVal = niceMax(Math.max(1, ...data.map(d => d.total)));
    chartFrame(ctx, W, H, pad, maxVal, v => String(Math.round(v)));
    const chartW = W - pad.left - pad.right;
    const chartH = H - pad.top - pad.bottom;
    const slot = chartW / data.length;
    const barW = Math.max(4, Math.min(24, Math.round(slot * .6)));
    const base = pad.top + chartH;
    const colors = { critical: cssVar("--critical"), high: cssVar("--high"), medium: cssVar("--medium"), low: cssVar("--low") };
    data.forEach((d, i) => {
        const x = Math.round(pad.left + slot * i + (slot - barW) / 2);
        if (i === hover) {
            ctx.fillStyle = "rgba(237,237,237,.05)";
            ctx.fillRect(pad.left + slot * i, pad.top, slot, chartH);
        }
        let y = base;
        const segs = ["low", "medium", "high", "critical"].filter(s => d[s]);
        segs.forEach((s, si) => {
            const hh = Math.max(2, (d[s] / maxVal) * chartH);
            y -= hh;
            ctx.fillStyle = colors[s];
            ctx.beginPath();
            const top = si === segs.length - 1;
            if (ctx.roundRect) ctx.roundRect(x, y, barW, hh - (top ? 0 : 1), top ? [3, 3, 0, 0] : 0);
            else ctx.rect(x, y, barW, hh - (top ? 0 : 1));
            ctx.fill();
        });
        const isLast = i === data.length - 1;
        const every = slot * 3 < 48 ? 6 : 3;
        const nearEnd = data.length - 1 - i < every / 2 + 1;
        if ((i % every === 0 && !nearEnd) || isLast) {
            ctx.fillStyle = isLast ? cssVar("--text-2") : cssVar("--text-3");
            ctx.font = "11px " + cssVar("--mono");
            ctx.textAlign = isLast ? "right" : "center";
            ctx.textBaseline = "alphabetic";
            ctx.fillText(isLast ? "ahora" : hourLabel(d.hour), isLast ? W - pad.right : x + barW / 2, H - 8);
        }
    });
    return { left: pad.left, slot, count: data.length };
}
function alertBarTip(d) {
    const end = new Date(d.hour.getTime() + 3600000);
    return [
        h("div", { class: "tip-title" }, hourLabel(d.hour) + "–" + hourLabel(end)),
        ...SEVERITIES.filter(s => d[s]).map(s => h("div", { class: "tip-row" }, h("span", { class: "sev-label " + s }, SEVERITY_LABEL[s]), h("span", { class: "mono" }, String(d[s])))),
        d.total ? null : h("div", { class: "muted" }, "Sin alertas"),
    ];
}

const METRIC_SERIES = [["cpu", "CPU", "--accent"], ["memory", "Memoria", "--text-2"], ["disk", "Disco", "--line-chart"]];
function metricColor(v) { return v === "--line-chart" ? "#5c5c62" : cssVar(v); }
function renderMetricLines(ctx, W, H, data) {
    const pad = { top: 8, right: 0, bottom: 28, left: 40 };
    chartFrame(ctx, W, H, pad, 100, v => Math.round(v) + "%");
    const chartW = W - pad.left - pad.right;
    const chartH = H - pad.top - pad.bottom;
    const xAt = i => pad.left + (i / Math.max(1, data.length - 1)) * chartW;
    [...METRIC_SERIES].reverse().forEach(([key, , color]) => {
        ctx.strokeStyle = metricColor(color);
        ctx.lineWidth = key === "cpu" ? 2 : 1.5;
        ctx.lineJoin = "round";
        ctx.beginPath();
        data.forEach((d, i) => {
            const y = pad.top + chartH * (1 - Math.min(100, d[key] || 0) / 100);
            i === 0 ? ctx.moveTo(xAt(i), y) : ctx.lineTo(xAt(i), y);
        });
        ctx.stroke();
    });
    ctx.fillStyle = cssVar("--text-3");
    ctx.font = "11px " + cssVar("--mono");
    ctx.textBaseline = "alphabetic";
    [0, Math.floor(data.length / 2), data.length - 1].forEach((i, n) => {
        if (!data[i]) return;
        ctx.textAlign = n === 0 ? "left" : n === 2 ? "right" : "center";
        ctx.fillText(hourLabel(new Date(data[i].timestamp)), xAt(i), H - 8);
    });
    return null;
}

function drawGauge(svg, score, level) {
    const color = cssVar(RISK_VAR[level] || "--text-3");
    const pct = Math.max(0, Math.min(score, 100)) / 100;
    const cx = 100, cy = 100, r = 84;
    const end = Math.PI - pct * Math.PI;
    const x2 = cx + r * Math.cos(end), y2 = cy - r * Math.sin(end);
    svg.innerHTML = `
        <path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${cx + r} ${cy}" fill="none" stroke="rgba(237,237,237,.08)" stroke-width="10" stroke-linecap="round"/>
        ${pct > 0.01 ? `<path d="M ${cx - r} ${cy} A ${r} ${r} 0 0 1 ${x2.toFixed(2)} ${y2.toFixed(2)}" fill="none" stroke="${color}" stroke-width="10" stroke-linecap="round"/>` : ""}
        <text x="${cx}" y="${cy - 8}" text-anchor="middle" fill="${cssVar("--text")}" font-size="40" font-weight="500" style="font-variant-numeric: tabular-nums">${Number(score) || 0}</text>`;
    svg.setAttribute("aria-label", "Puntuación de riesgo " + score + " de 100");
}

// ── Toasts ──
function toast(title, msg, kind) {
    const container = document.getElementById("toasts");
    const remove = () => {
        if (!el.isConnected) return;
        const hadFocus = el.contains(document.activeElement);
        el.classList.add("removing");
        setTimeout(() => {
            el.remove();
            if (hadFocus) (container.querySelector(".toast-close") || document.getElementById("search-input")).focus();
        }, 180);
    };
    const el = h("div", { class: "toast " + (kind || "") },
        h("div", { class: "toast-body" },
            h("div", { class: "toast-title" }, title),
            h("div", { class: "toast-msg" }, msg)),
        h("button", { type: "button", class: "toast-close", "aria-label": "Cerrar notificación", onclick: remove }, svgIcon(ICON.x)));
    container.prepend(el);
    const auto = () => { if (el.contains(document.activeElement)) setTimeout(auto, 2000); else remove(); };
    setTimeout(auto, 8000);
}

function beep() {
    try { const ac = new (window.AudioContext || window.webkitAudioContext)(); const o = ac.createOscillator(); const g = ac.createGain(); o.connect(g); g.connect(ac.destination); o.frequency.value = 660; g.gain.value = 0.08; o.start(); o.stop(ac.currentTime + 0.12); } catch (e) {}
}

// ── Alert rows ──
function alertRow(alert, full, refresh) {
    const cols = full ? 7 : 5;
    const copyBtn = h("button", { type: "button", class: "btn small quiet" }, svgIcon(ICON.copy), "Copiar JSON");
    const json = JSON.stringify(alert.event, null, 2);
    copyBtn.onclick = (e) => {
        e.stopPropagation();
        navigator.clipboard.writeText(json).then(() => toast("Copiado", "El evento está en el portapapeles", "ok"));
    };
    const open = expandedAlerts.has(alert.id);
    const detail = h("tr", { class: "detail", hidden: !open },
        h("td", { colspan: cols },
            h("div", { class: "detail-head" }, h("span", null, "Evento que disparó la regla"), copyBtn),
            eventFacts(alert.event),
            eventFacts(alert.event)
                ? h("details", { class: "raw" }, h("summary", null, "JSON completo"), h("pre", null, json))
                : h("pre", null, json)));
    const toggle = () => {
        detail.hidden = !detail.hidden;
        row.setAttribute("aria-expanded", String(!detail.hidden));
        if (detail.hidden) expandedAlerts.delete(alert.id); else expandedAlerts.add(alert.id);
    };
    const row = rowLink("alert-" + alert.id, toggle,
        h("td", { class: "sev-cell " + alert.severity }, sevLabel(alert.severity)),
        h("td", null, alert.rule_name, h("div", { class: "sub mono" }, alert.rule_id)),
        h("td", { class: "nowrap" }, agentName(alert.agent_id), agentNames.has(alert.agent_id) ? h("div", { class: "sub mono" }, alert.agent_id) : null),
        h("td", { class: "break" }, alert.message),
        full ? h("td", { class: "mono nowrap" }, alert.mitre_attack || "-") : null,
        h("td", { class: "nowrap muted" }, when(alert.timestamp)),
        full ? h("td", { class: "num" }, alert.acknowledged
            ? h("span", { class: "muted" }, "Reconocida")
            : h("button", {
                type: "button", class: "btn small",
                onclick: async (e) => { e.stopPropagation(); await api("/alerts/" + alert.id + "/ack", { method: "POST" }); refresh(); },
            }, "Reconocer")) : null);
    row.setAttribute("aria-expanded", String(open));
    if (alert.acknowledged) row.classList.add("acked");
    return [row, detail];
}

function searchFor(text) {
    const input = document.getElementById("search-input");
    input.value = text;
    input.focus();
    doSearch(text);
}

// Lista ordenada por gravedad: la barra fina compara volumen entre orígenes
function attackerList(list) {
    if (!list.length) return emptyState("Sin ataques web", "Wolffy lee los logs de nginx, Apache e IIS, o usa python wolffy.py sensor");
    const max = Math.max(...list.map(a => a.alerts));
    return h("ul", { class: "attackers" }, list.map(a => h("li", null,
        h("button", {
            type: "button", class: "attacker " + a.worst,
            title: "Buscar alertas de " + a.client_ip,
            onclick: () => searchFor(a.client_ip),
        },
            h("span", { class: "attacker-ip mono" }, a.client_ip),
            h("span", { class: "attacker-count mono" }, fmtNum(a.alerts)),
            h("span", { class: "attacker-bar", "aria-hidden": "true" }, h("i", { style: "width:" + Math.max(4, Math.round(a.alerts / max * 100)) + "%" })),
            h("span", { class: "attacker-sub" },
                a.rules.slice(0, 2).map(r => r.rule_name).join(" · ") + (a.rules.length > 2 ? " +" + (a.rules.length - 2) : "")),
            h("span", { class: "attacker-meta" }, (a.paths[0] || "") + " · " + ago(a.last_seen))))));
}

function filterAlerts(sev) {
    views.alerts.state.severity = sev;
    views.alerts.state.status = "open";
    views.alerts.state.offset = 0;
    navigate("alerts");
}

// ── Views ──
const views = {
    overview: {
        mount(root) {
            this.stats = h("div", { class: "stats" });
            const chartBox = h("div", { class: "chart" });
            this.chart = makeChart(chartBox, renderAlertBars, alertBarTip);
            this.chartMeta = h("span", { class: "meta" });
            this.alertsDiv = h("div");
            this.agentsDiv = h("div");
            this.attackersDiv = h("div");
            root.append(
                this.stats,
                h("section", { class: "card" },
                    h("div", { class: "card-head" },
                        h("h2", null, "Alertas en las últimas 24 h"),
                        h("div", { class: "legend", "aria-hidden": "true" },
                            SEVERITIES.map(s => h("span", null, h("i", { style: "background: var(--" + s + ")" }), SEVERITY_LABEL[s])))),
                    chartBox),
                h("div", { class: "grid-main" },
                    h("section", { class: "card flush" },
                        h("div", { class: "card-head" }, h("h2", null, "Alertas abiertas"),
                            h("button", { type: "button", class: "link-btn", onclick: () => filterAlerts("") }, "Ver todas")),
                        this.alertsDiv),
                    h("div", { class: "stack" },
                        h("section", { class: "card flush" },
                            h("div", { class: "card-head" }, h("h2", null, "Agentes"),
                                h("button", { type: "button", class: "link-btn", onclick: () => navigate("agents") }, "Ver todos")),
                            this.agentsDiv),
                        h("section", { class: "card flush" },
                            h("div", { class: "card-head" }, h("h2", null, "Orígenes de ataques web"),
                                h("span", { class: "meta" }, "Últimas 24 h")),
                            this.attackersDiv))));
        },
        async refresh(stats) {
            const [alerts, agents, timeline, attackers] = await Promise.all([
                api("/alerts?acknowledged=false&limit=8"), api("/agents"), api("/alerts/timeline?hours=24").catch(() => []),
                api("/alerts/attackers?hours=24&limit=6").catch(() => []),
            ]);
            rememberAgents(agents);
            const o = stats.alerts.open_by_severity;
            const offline = stats.agents.total - stats.agents.online;

            clear(this.stats);
            this.stats.append(
                h("section", { class: "card stat" + (o.critical > 0 ? " alarm" : "") },
                    h("div", { class: "stat-label" }, "Alertas abiertas"),
                    h("div", { class: "stat-value" }, fmtNum(stats.alerts.open)),
                    h("div", { class: "sev-breakdown" }, SEVERITIES.map(s => h("button", {
                        type: "button", class: "sev-chip" + (o[s] ? "" : " zero"),
                        onclick: () => filterAlerts(s),
                    }, h("span", { class: "sev-label " + s, "aria-hidden": "true" }), h("b", null, fmtNum(o[s])), " " + SEVERITY_PLURAL[s])))),
                stat("Agentes en línea",
                    [fmtNum(stats.agents.online), h("span", { class: "of" }, " / " + fmtNum(stats.agents.total))],
                    stats.agents.total === 0 ? "Ningún agente registrado" : offline ? offline + " sin conexión" : "Todos conectados"),
                stat("Eventos en la última hora", fmtNum(stats.events.last_hour), fmtNum(stats.events.total) + " en total"),
                stat("Alertas en 24 h", fmtNum(stats.alerts.last_24h), fmtNum(stats.alerts.total) + " en total"));

            const buckets = hourBuckets(timeline);
            const total = buckets.reduce((a, b) => a + b.total, 0);
            const peak = buckets.reduce((a, b) => (b.total > a.total ? b : a), buckets[0]);
            this.chart.set(buckets, total
                ? total + " alertas en 24 horas, máximo de " + peak.total + " a las " + hourLabel(peak.hour)
                : "Sin alertas en 24 horas");

            clear(this.alertsDiv);
            this.alertsDiv.append(table(["Severidad", "Regla", "Agente", "Detalle", "Hora"],
                alerts.items.map(a => alertRow(a, false)),
                emptyState("Sin alertas abiertas", "Las nuevas aparecerán aquí")));

            clear(this.attackersDiv);
            this.attackersDiv.append(attackerList(attackers));

            clear(this.agentsDiv);
            this.agentsDiv.append(table(["Equipo", "Riesgo", "Estado", ["Visto", "num"]],
                agents.map(a => rowLink("agent-" + a.id, () => navigate("agent/" + a.id),
                    h("td", null, a.hostname || a.id, h("div", { class: "sub mono" }, a.ip_address)),
                    h("td", null, riskLabel(a.risk_level)),
                    h("td", null, statusLabel(a.status)),
                    h("td", { class: "num nowrap muted" }, ago(a.last_seen)))),
                emptyState("Esperando agentes", "Arranca uno con python wolffy.py agent")));
        },
    },
    alerts: {
        state: { severity: "", status: "open", offset: 0 },
        mount(root) {
            const s = this.state;
            const reload = () => { s.offset = 0; this.refresh(); };
            this.body = h("div");
            this.ackAll = h("button", {
                type: "button", class: "btn",
                onclick: async () => {
                    const q = s.severity ? "?severity=" + s.severity : "";
                    await api("/alerts/ack-all" + q, { method: "POST" });
                    toast("Alertas reconocidas", s.severity ? "Todas las de severidad " + SEVERITY_LABEL[s.severity].toLowerCase() : "Todas las abiertas", "ok");
                    refreshCurrent();
                },
            }, "Reconocer todas");
            root.append(h("div", { class: "toolbar" },
                segmented("Severidad", [["", "Todas"], ...SEVERITIES.map(v => [v, SEVERITY_LABEL[v], v])],
                    s.severity, v => { s.severity = v; reload(); }),
                segmented("Estado", [["open", "Abiertas"], ["ack", "Reconocidas"], ["all", "Todas"]],
                    s.status, v => { s.status = v; reload(); }),
                h("span", { class: "spacer" }),
                this.ackAll), this.body);
        },
        async refresh() {
            const s = this.state;
            const p = new URLSearchParams({ limit: PAGE_SIZE, offset: s.offset });
            if (s.severity) p.set("severity", s.severity);
            if (s.status === "open") p.set("acknowledged", "false");
            if (s.status === "ack") p.set("acknowledged", "true");
            const [data, agents] = await Promise.all([api("/alerts?" + p), api("/agents").catch(() => [])]);
            rememberAgents(agents);
            this.ackAll.textContent = s.severity ? "Reconocer todas las " + SEVERITY_PLURAL[s.severity] : "Reconocer todas";
            clear(this.body);
            this.body.append(
                h("section", { class: "card flush" }, table(
                    ["Severidad", "Regla", "Agente", "Detalle", "MITRE", "Hora", ["", "num"]],
                    data.items.map(a => alertRow(a, true, () => refreshCurrent())),
                    emptyState("Sin alertas", s.status === "open" ? "No queda nada por revisar con este filtro" : "Prueba con otro filtro"))),
                ...(data.total > PAGE_SIZE ? [pager(s, data.total, () => this.refresh())] : []));
        },
    },
    agents: {
        mount(root) { this.body = h("section", { class: "card flush" }); root.append(this.body); },
        async refresh() {
            const agents = await api("/agents");
            rememberAgents(agents);
            clear(this.body);
            this.body.append(table(
                ["Equipo", "IP", "Sistema", "Versión", "Riesgo", "Estado", "Visto", ["Abiertas", "num"]],
                agents.map(a => rowLink("agent-" + a.id, () => navigate("agent/" + a.id),
                    h("td", null, a.hostname || a.id, h("div", { class: "sub mono" }, a.id)),
                    h("td", { class: "mono nowrap" }, a.ip_address),
                    h("td", { class: "secondary" }, a.os_info),
                    h("td", { class: "mono" }, a.version),
                    h("td", null, riskLabel(a.risk_level, a.risk_score)),
                    h("td", null, statusLabel(a.status)),
                    h("td", { class: "nowrap muted" }, ago(a.last_seen)),
                    h("td", { class: "num mono" + (a.open_alerts ? "" : " muted") }, String(a.open_alerts)))),
                emptyState("Sin agentes", "Arranca uno con python wolffy.py agent")));
        },
    },
    events: {
        state: { type: "", offset: 0 },
        mount(root) {
            const s = this.state;
            this.body = h("div");
            root.append(h("div", { class: "toolbar" },
                segmented("Tipo de evento", [["", "Todos"], ...Object.entries(EVENT_LABELS)],
                    s.type, v => { s.type = v; s.offset = 0; this.refresh(); })), this.body);
        },
        async refresh() {
            const s = this.state;
            const p = new URLSearchParams({ limit: PAGE_SIZE, offset: s.offset });
            if (s.type) p.set("event_type", s.type);
            const data = await api("/events?" + p);
            clear(this.body);
            this.body.append(
                h("section", { class: "card flush" }, table(["Hora", "Agente", "Tipo", "Detalle"],
                    data.items.map(e => h("tr", null,
                        h("td", { class: "nowrap muted" }, when(e.timestamp)),
                        h("td", { class: "nowrap" }, agentName(e.agent_id)),
                        h("td", null, h("span", { class: "tag" }, EVENT_LABELS[e.event_type] || e.event_type)),
                        h("td", { class: "break mono" }, summarize(e)))),
                    emptyState("Sin eventos", "Los agentes aún no han enviado actividad"))),
                ...(data.total > PAGE_SIZE ? [pager(s, data.total, () => this.refresh())] : []));
        },
    },
    rules: {
        mount(root) { this.body = h("section", { class: "card flush" }); root.append(this.body); },
        async refresh() {
            const data = await api("/rules");
            clear(this.body);
            const active = data.items.filter(r => r.enabled).length;
            this.body.append(h("div", { class: "card-head" },
                h("h2", null, "Reglas cargadas"),
                h("span", { class: "meta" }, active + " activas de " + data.items.length)));
            if (data.errors.length) this.body.append(h("p", { class: "error notice" }, data.errors.length + " reglas con errores: " + data.errors.join("; ")));
            this.body.append(table(["ID", "Regla", "Severidad", "Evento", "Plataformas", "MITRE", "Estado"],
                data.items.map(r => h("tr", null,
                    h("td", { class: "mono nowrap sev-cell " + r.severity }, r.id),
                    h("td", null, r.name, h("div", { class: "sub" }, r.description)),
                    h("td", null, sevLabel(r.severity)),
                    h("td", null, h("span", { class: "tag" }, EVENT_LABELS[r.event_type] || r.event_type)),
                    h("td", { class: "secondary" }, r.platforms.length ? r.platforms.join(", ") : "Todas"),
                    h("td", { class: "mono nowrap" }, r.mitre || "-"),
                    h("td", null, h("span", { class: "dot-label " + (r.enabled ? "on" : "off") }, r.enabled ? "Activa" : "Desactivada")))),
                emptyState("Sin reglas", "Añádelas en config/rules.yaml")));
        },
    },
    agent_detail: {
        agentId: null,
        mount(root) {
            this.info = h("dl", { class: "info-list" });
            this.gauge = document.createElementNS("http://www.w3.org/2000/svg", "svg");
            this.gauge.setAttribute("viewBox", "0 0 200 112");
            this.gauge.setAttribute("class", "gauge-svg");
            this.gauge.setAttribute("role", "img");
            this.gaugeLevel = h("div", { class: "gauge-level" });
            const chartBox = h("div", { class: "chart short" });
            this.chart = makeChart(chartBox, renderMetricLines);
            this.legend = h("div", { class: "legend" });
            this.alertsDiv = h("div");
            root.append(
                h("button", { type: "button", class: "btn small quiet back", onclick: () => navigate("agents") }, svgIcon(ICON.left), "Agentes"),
                h("div", { class: "agent-head" },
                    card("Información", null, this.info),
                    card("Riesgo", null, h("div", { class: "gauge-wrap" }, this.gauge, this.gaugeLevel,
                        h("div", { class: "gauge-note" }, "Según alertas abiertas de las últimas 24 h")))),
                h("div", { class: "grid-main" },
                    card("Uso del sistema", this.legend, chartBox),
                    h("section", { class: "card flush" }, h("div", { class: "card-head" }, h("h2", null, "Alertas recientes")), this.alertsDiv)));
        },
        async refresh() {
            const id = this.agentId;
            if (!id) return;
            const [agent, metrics, alerts, risk] = await Promise.all([
                api("/agents/" + id), api("/agents/" + id + "/metrics?limit=60"),
                api("/alerts?agent_id=" + id + "&limit=10"), api("/agents/" + id + "/risk").catch(() => ({ score: 0, level: "clean" })),
            ]);
            agentNames.set(agent.id, agent.hostname || agent.id);
            document.getElementById("title").textContent = agent.hostname || agent.id;
            document.title = (agent.hostname || agent.id) + " · Wolffy EDR";

            clear(this.info);
            this.info.append(...[
                ["Equipo", agent.hostname], ["ID", agent.id, true], ["IP", agent.ip_address, true],
                ["Sistema", agent.os_info], ["Versión", agent.version, true], ["Estado", statusLabel(agent.status)],
                ["Primera conexión", fmtTime(agent.first_seen)], ["Última conexión", ago(agent.last_seen)],
            ].map(([l, v, mono]) => h("div", { class: "info-row" }, h("dt", null, l), h("dd", { class: mono ? "mono" : null }, v || "-"))));

            drawGauge(this.gauge, risk.score, risk.level);
            this.gaugeLevel.textContent = RISK_LABELS[risk.level] || risk.level;
            this.gaugeLevel.style.color = cssVar(RISK_VAR[risk.level] || "--text");

            const series = [...metrics].sort((a, b) => new Date(a.timestamp) - new Date(b.timestamp));
            const last = series[series.length - 1] || {};
            clear(this.legend);
            this.legend.append(...METRIC_SERIES.map(([k, label, color]) =>
                h("span", null, h("i", { style: "background:" + metricColor(color) }), label,
                    h("span", { class: "mono muted" }, last[k] !== undefined ? Math.round(last[k]) + "%" : "-"))));
            this.chart.set(series, series.length
                ? "Uso de CPU, memoria y disco en los últimos " + series.length + " registros"
                : "Sin métricas");

            clear(this.alertsDiv);
            this.alertsDiv.append(table(["Severidad", "Regla", "Mensaje", "Hora"],
                alerts.items.map(a => h("tr", { class: a.acknowledged ? "acked" : null },
                    h("td", { class: "sev-cell " + a.severity }, sevLabel(a.severity)),
                    h("td", null, a.rule_name),
                    h("td", { class: "break" }, a.message),
                    h("td", { class: "nowrap muted" }, when(a.timestamp)))),
                emptyState("Sin alertas", "Este equipo no ha disparado ninguna regla")));
        },
    },
};

// ── Global status ──
function setConnection(ok) {
    const n = document.getElementById("conn");
    n.className = "conn " + (ok ? "ok" : "bad");
    n.textContent = ok ? "Conectado" : "Sin conexión con el servidor";
}
function updateGlobal(stats) {
    const o = stats.alerts.open_by_severity;
    const totalOpen = stats.alerts.open;
    if (lastAlertCount !== null && totalOpen > lastAlertCount) {
        const diff = totalOpen - lastAlertCount;
        toast(diff === 1 ? "Nueva alerta" : diff + " alertas nuevas", "Sin reconocer: " + totalOpen, o.critical > 0 ? "critical" : "high");
        if (o.critical > 0) beep();
    }
    lastAlertCount = totalOpen;
    const count = document.getElementById("nav-alerts-count");
    count.textContent = totalOpen ? fmtNum(totalOpen) : "";
    count.classList.toggle("hot", o.critical > 0);
    count.title = totalOpen ? totalOpen + " alertas abiertas" : "";
}

async function refreshCurrent() {
    if (!current) return;
    const view = document.getElementById("view");
    view.setAttribute("aria-busy", "true");
    const focused = document.activeElement && document.activeElement.closest && document.activeElement.closest("#view [data-key]");
    const focusKey = focused ? focused.dataset.key : null;
    try {
        const stats = await api("/stats");
        updateGlobal(stats);
        await current.refresh(stats);
        if (focusKey && !document.activeElement.closest("#view")) {
            const again = view.querySelector('[data-key="' + CSS.escape(focusKey) + '"]');
            if (again) again.focus({ preventScroll: true });
        }
        setConnection(true);
        document.getElementById("updated").textContent = "Actualizado " + new Date().toLocaleTimeString("es-ES");
    } catch (e) {
        if (e.message !== "auth") setConnection(false);
    } finally {
        view.setAttribute("aria-busy", "false");
    }
}

// ── Navigation ──
function parseRoute(hash) {
    const raw = (hash || "").replace(/^#/, "");
    if (raw.startsWith("agent/")) return { name: "agent_detail", agentId: decodeURIComponent(raw.slice(6)) };
    return { name: views[raw] && raw !== "agent_detail" ? raw : "overview" };
}
function navigate(route) {
    if (location.hash.slice(1) === route) show(parseRoute(route));
    else location.hash = route;
}
function show(route) {
    const { name, agentId } = route;
    cleanups.forEach(fn => fn());
    cleanups = [];
    currentName = name;
    current = views[name];
    if (name === "agent_detail") current.agentId = agentId;
    document.getElementById("title").textContent = TITLES[name] || name;
    document.title = (TITLES[name] || name) + " · Wolffy EDR";
    const navName = name === "agent_detail" ? "agents" : name;
    document.querySelectorAll(".nav-item").forEach(a => {
        const on = a.dataset.view === navName;
        a.classList.toggle("active", on);
        if (on) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
    });
    const root = document.getElementById("view");
    clear(root);
    root.classList.remove("view-enter");
    void root.offsetWidth;
    root.classList.add("view-enter");
    current.mount(root);
    refreshCurrent();
    setDrawer(false);
}

function showLogin(failed) {
    const dlg = document.getElementById("login");
    document.getElementById("login-error").hidden = !failed;
    if (!dlg.open) dlg.showModal();
}

// ── Mobile drawer ──
function setDrawer(open) {
    const sidebar = document.getElementById("sidebar");
    if (sidebar.classList.contains("open") === open) return;
    sidebar.classList.toggle("open", open);
    document.getElementById("scrim").hidden = !open;
    const toggle = document.getElementById("menu-toggle");
    toggle.setAttribute("aria-expanded", String(open));
    if (open) sidebar.querySelector(".nav-item.active, .nav-item").focus();
    else if (sidebar.contains(document.activeElement)) toggle.focus();
}

// ── Search ──
function closeSearch() { document.getElementById("search-results").hidden = true; }
function doSearch(q) {
    const overlay = document.getElementById("search-results");
    clearTimeout(searchTimeout);
    if (!q || q.length < 2) { overlay.hidden = true; return; }
    searchTimeout = setTimeout(async () => {
        try {
            const data = await api("/search?q=" + encodeURIComponent(q));
            clear(overlay);
            overlay.hidden = false;
            if (!data.alerts.length && !data.events.length) {
                overlay.append(emptyState("Sin resultados", "Nada coincide con «" + q + "»"));
                return;
            }
            if (data.alerts.length) {
                overlay.append(h("h2", null, "Alertas · " + data.alerts.length));
                data.alerts.forEach(a => overlay.append(
                    h("button", { type: "button", class: "search-hit", onclick: () => { closeSearch(); filterAlerts(a.severity); } },
                        sevLabel(a.severity, false), h("span", null, a.rule_name),
                        h("span", { class: "hit-sub" }, agentName(a.agent_id) + " · " + a.message))));
            }
            if (data.events.length) {
                overlay.append(h("h2", null, "Eventos · " + data.events.length));
                data.events.forEach(e => overlay.append(
                    h("button", { type: "button", class: "search-hit", onclick: () => { closeSearch(); views.events.state.type = e.event_type; views.events.state.offset = 0; navigate("events"); } },
                        h("span", { class: "tag" }, EVENT_LABELS[e.event_type] || e.event_type), h("span", null, agentName(e.agent_id)),
                        h("span", { class: "hit-sub mono" }, summarize(e)))));
            }
        } catch (e) { overlay.hidden = true; }
    }, 300);
}

// ── Init ──
window.addEventListener("hashchange", () => show(parseRoute(location.hash)));
document.getElementById("refresh").addEventListener("click", refreshCurrent);

const purgeDialog = document.getElementById("purge-dialog");
document.getElementById("purge-btn").addEventListener("click", () => purgeDialog.showModal());
purgeDialog.addEventListener("close", async () => {
    const choice = purgeDialog.returnValue;
    purgeDialog.returnValue = "";
    if (choice !== "purge") return;
    try {
        await api("/purge", { method: "POST" });
        lastAlertCount = null;
        toast("Datos borrados", "La base de datos está vacía", "ok");
        refreshCurrent();
    } catch (e) {
        toast("No se pudo borrar", "El servidor rechazó la petición", "critical");
    }
});

const loginDialog = document.getElementById("login");
loginDialog.addEventListener("cancel", e => e.preventDefault());
document.getElementById("login-form").addEventListener("submit", () => {
    token = document.getElementById("token-input").value.trim();
    sessionStorage.setItem("wolffy_token", token);
    refreshCurrent();
});

document.getElementById("menu-toggle").addEventListener("click", () => setDrawer(!document.getElementById("sidebar").classList.contains("open")));
document.getElementById("scrim").addEventListener("click", () => setDrawer(false));

const searchInput = document.getElementById("search-input");
searchInput.addEventListener("input", e => doSearch(e.target.value.trim()));
searchInput.addEventListener("focus", e => { if (e.target.value.trim().length >= 2) doSearch(e.target.value.trim()); });
document.addEventListener("click", e => {
    if (!e.target.closest(".search-box") && !e.target.closest(".search-overlay")) closeSearch();
});
document.addEventListener("keydown", e => {
    if (e.key === "Escape") {
        if (!document.getElementById("search-results").hidden) { closeSearch(); searchInput.blur(); }
        setDrawer(false);
        return;
    }
    const typing = e.target.closest("input, textarea, select, [contenteditable]");
    if (e.key === "/" && !typing && !document.querySelector("dialog[open]")) {
        e.preventDefault();
        searchInput.focus();
    }
});

setInterval(() => {
    if (!document.hidden && !loginDialog.open && !purgeDialog.open) refreshCurrent();
}, 5000);

show(parseRoute(location.hash));
