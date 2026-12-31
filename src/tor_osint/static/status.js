/* Estado de la red, de las alertas y de la recopilación en segundo plano. */

import { api, code, fmtDate, h, link, toast } from "./core.js";

const netPill = document.getElementById("net-pill");
const torPill = document.getElementById("tor-pill");
const collectPill = document.getElementById("collect-pill");
const alertPill = document.getElementById("alert-pill");

/** Actualiza el indicador de alertas pendientes de la cabecera. */
export function setAlertCount(count) {
  alertPill.hidden = !count;
  alertPill.textContent = `${count} alerta(s)`;
}

/** Muestra si esta sesión puede hacer consultas externas. */
export function setNetwork(providers) {
  const on = providers.filter((p) => p.enabled);
  const tor = on.some((p) => p.id === "tor");
  torPill.hidden = !tor;
  netPill.className = on.length ? "pill warn" : "pill ok";
  netPill.textContent = on.length ? `Red: ${on.length} origen(es)` : "Sin red";
  netPill.title = on.length ? `Consultas externas habilitadas: ${on.map((p) => p.id).join(", ")}` : "Consultas externas desactivadas";
}

export async function refreshStatus() {
  try {
    const s = await api("/api/summary");
    setAlertCount(s.open_alerts);
    setNetwork(s.providers);
  } catch { /* indicadores opcionales */ }
}

let timer = null;
const listeners = new Set();

function updatePill(job) {
  collectPill.hidden = job.state === "idle";
  if (job.state === "running") {
    collectPill.className = "pill warn";
    collectPill.textContent = `Consultando ${job.current}/${job.total}`;
  } else if (job.state === "done") {
    collectPill.className = job.failed.length ? "pill bad" : "pill ok";
    collectPill.textContent = `Consultas: ${job.stored.length} ok · ${job.failed.length} fallo(s)`;
  } else {
    collectPill.className = "pill bad";
    collectPill.textContent = "Consultas: error";
  }
}

export async function pollCollect() {
  clearTimeout(timer);
  try {
    const job = await api("/api/collect");
    updatePill(job);
    listeners.forEach((fn) => fn(job));
    if (job.state === "running") timer = setTimeout(pollCollect, 1500);
    else if (job.state === "done") refreshStatus();
  } catch {
    timer = setTimeout(pollCollect, 5000);
  }
}

/** Solo se llama después de que el usuario acepte la advertencia de confirmCollect(). */
export async function startCollect(sourceIds = []) {
  try {
    const job = await api("/api/collect", { method: "POST", body: { source_ids: sourceIds, acknowledged: true } });
    toast(`Consultando ${job.total} fuente(s).`);
    updatePill(job);
    listeners.forEach((fn) => fn(job));
    timer = setTimeout(pollCollect, 800);
  } catch (err) {
    toast(err.message, true);
  }
}

export function collectPanel() {
  const box = h("div", { class: "panel", "aria-live": "polite" });
  const render = (job) => {
    if (job.state === "idle") {
      box.replaceChildren(h("h2", { class: "flush" }, "Estado de las consultas"),
        h("p", { class: "muted flush-bottom" }, "No se ha lanzado ninguna consulta en esta sesión."));
      return;
    }
    const pct = job.total ? Math.round((job.current / job.total) * 100) : 0;
    const items = [h("h2", { class: "flush" }, "Estado de las consultas"),
      h("p", {}, h("span", { class: "tag" }, { running: "en curso", done: "terminado", error: "error" }[job.state]),
        job.started_at ? h("span", { class: "muted" }, ` · inicio ${fmtDate(job.started_at)}`) : "")];
    if (job.state === "running") {
      items.push(h("div", { class: "progress", role: "progressbar", "aria-label": "Progreso", "aria-valuenow": pct, "aria-valuemin": 0, "aria-valuemax": 100 },
        h("div", { style: `width:${pct}%` })));
      if (job.current_name) items.push(h("p", { class: "muted" }, "Consultando ", code(job.current_name)));
    }
    if (job.state === "done") {
      items.push(h("div", { class: "row" },
        h("span", { class: "pill" }, `${job.new} nueva(s)`),
        h("span", { class: job.changed ? "pill warn" : "pill" }, `${job.changed} con cambios`),
        h("span", { class: job.alerts ? "pill bad" : "pill" }, `${job.alerts} alerta(s)`),
        job.changed ? link("/changes", "Ver cambios") : "",
        job.alerts ? link("/watch", "Ver alertas") : ""));
    }
    if (job.error) items.push(h("p", { class: "error" }, `Error: ${job.error}`));
    if (job.failed.length) {
      items.push(h("p", {}, h("strong", {}, `Fallidas (${job.failed.length})`)),
        h("ul", { class: "plain" }, job.failed.map((f) => h("li", {}, code(f.name), h("br"), h("span", { class: "muted" }, f.reason)))));
    }
    if (job.skipped) items.push(h("p", { class: "notice" }, `${job.skipped} fuente(s) omitidas por el límite de consultas.`));
    box.replaceChildren(...items);
  };
  listeners.clear();
  listeners.add(render);
  render({ state: "idle" });
  pollCollect();
  return box;
}
