/* Gestión de fuentes: alta, edición, baja, historial, importación y consultas. */

import { api, code, field, fmtDate, go, h, link, post, rerender, table, toast } from "./core.js";
import { collectPanel, startCollect } from "./status.js";

const STATUS = { active: "activa", paused: "pausada", retired: "retirada" };
const RELIABILITY = {
  A: "A · fiable", B: "B · normalmente fiable", C: "C · bastante fiable",
  D: "D · normalmente no fiable", E: "E · no fiable", F: "F · sin valorar",
};
const ACTIONS = {
  "source.add": "Alta", "source.update": "Modificación", "source.remove": "Eliminación", "source.run": "Recopilación",
};
const ACCEPTS = {
  término: ["Término", "acme corp"],
  dominio: ["Dominio", "example.com"],
  "URL .onion": ["URL .onion", "http://<56 caracteres>.onion/"],
};
const MAX_IMPORT = 10 * 1024 * 1024;

function options(map, current) {
  return Object.entries(map).map(([v, t]) => h("option", { value: v, selected: v === current }, t));
}

function addForm(providers) {
  const type = h("select", {},
    h("option", { value: "" }, "Referencia (documentos que importas tú)"),
    providers.map((p) => h("option", { value: p.id }, p.id === "tor" ? "Servicio onion (por Tor)" : `Consulta a ${p.label}`)));
  const locator = h("input", { type: "text", required: true, maxlength: 2000, spellcheck: "false", autocomplete: "off" });
  const locatorLabel = h("span", {});
  const name = h("input", { type: "text", maxlength: 200, placeholder: "opcional" });
  const category = h("input", { type: "text", maxlength: 60, placeholder: "foro, prensa, registro…" });
  const reliability = h("select", {}, options(RELIABILITY, "F"));
  const hint = h("p", { class: "muted flush-bottom" });
  const sync = () => {
    const p = providers.find((x) => x.id === type.value);
    locatorLabel.textContent = p ? ACCEPTS[p.accepts][0] : "Origen";
    locator.placeholder = p ? ACCEPTS[p.accepts][1] : "nombre o dirección del origen";
    hint.textContent = p?.id === "tor"
      ? "Dar de alta no visita nada. Al consultar, la aplicación contacta con el servicio onion a través de Tor."
      : p ? `Dar de alta no envía nada. Al consultar, ${p.hosts.join(", ")} conocerá tu IP y este ${p.accepts}.`
      : "El origen es solo un dato: la aplicación nunca lo visita.";
  };
  type.addEventListener("change", sync);
  sync();
  const form = h("form", { class: "fields" }, field("Tipo", type),
    field(locatorLabel, locator), field("Nombre", name),
    field("Categoría", category), field("Fiabilidad", reliability),
    h("div", { class: "field-actions" }, h("button", { type: "submit" }, "Añadir fuente")));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const body = { provider: type.value, locator: locator.value, name: name.value, category: category.value, reliability: reliability.value };
    if (await post("/api/sources", body, "Fuente añadida")) rerender();
  });
  return h("div", { class: "panel" }, h("h2", { class: "flush" }, "Añadir fuente"), form, hint);
}

async function toBase64(file) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

function importForm(sources) {
  const file = h("input", { type: "file", required: true, accept: ".html,.htm,.xhtml,.txt,.md,.log,.csv,.json" });
  const source = h("select", { required: true }, sources.map((s) => h("option", { value: s.id }, s.name)));
  const url = h("input", { type: "text", maxlength: 2000, placeholder: "opcional: dirección de la que procede", spellcheck: "false" });
  const button = h("button", { type: "submit" }, "Importar documento");
  const form = h("form", { class: "fields" }, field("Documento", file), field("Fuente", source),
    field("Dirección atribuida", url), h("div", { class: "field-actions" }, button));
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const picked = file.files[0];
    if (picked.size > MAX_IMPORT) {
      toast("Máximo 10 MB desde la web. Para ficheros mayores usa «tor-osint import».", true);
      return;
    }
    button.disabled = true;
    const r = await post("/api/import",
      { id: Number(source.value), filename: picked.name, url: url.value, content: await toBase64(picked) },
      (res) => `${res.new ? "Página nueva" : res.changes.length ? "Versión con cambios" : "Sin cambios"} · ${res.iocs} IOC(s) · ${res.alerts} alerta(s)`);
    button.disabled = false;
    if (r) go(`/page/${r.page_id}`);
  });
  return h("div", { class: "panel" }, h("h2", { class: "flush" }, "Importar documento"),
    sources.length ? form : h("p", { class: "muted" }, "Primero añade una fuente de tipo referencia."),
    h("p", { class: "muted flush-bottom" }, "Se analiza en local, sin ejecutar nada. Importar otra vez la misma dirección crea una versión comparable."));
}

/** Advertencia de privacidad: qué sale y quién lo recibe. Sin aceptarla no hay consulta. */
function confirmCollect(sources, providers) {
  const labels = new Map(providers.map((p) => [p.id, p]));
  const lines = sources.slice(0, 10).map((s) => `• ${s.locator}\n   → ${labels.get(s.provider).receives}`);
  if (sources.length > 10) lines.push(`… y ${sources.length - 10} más`);
  const tor = sources.some((s) => s.provider === "tor");
  const note = tor ? "\n\nTor contacta con el propio servicio: no es pasivo. Si Tor falla, no se intenta una conexión directa." : "";
  if (window.confirm(`Se enviarán ${sources.length} consulta(s) externas:\n\n${lines.join("\n")}${note}\n\n¿Continuar?`)) {
    startCollect(sources.map((s) => s.id));
  }
}

function sourceRow(s, enabled, providers) {
  const edit = (key, map) => h("select", {
    "aria-label": `${key === "status" ? "Estado" : "Fiabilidad"} de ${s.name}`, class: "compact",
    onchange: async (ev) => { if (!await post("/api/sources/update", { id: s.id, [key]: ev.target.value }, "Fuente actualizada")) rerender(); },
  }, options(map, s[key]));
  const rename = async () => {
    const name = window.prompt("Nombre de la fuente", s.name);
    if (name && name !== s.name && await post("/api/sources/update", { id: s.id, name }, "Fuente actualizada")) rerender();
  };
  const remove = async () => {
    if (window.confirm(`¿Eliminar la fuente «${s.name}»? Sus ${s.pages} página(s) se conservan.`)
      && await post("/api/sources/delete", { id: s.id }, "Fuente eliminada")) rerender();
  };
  return h("tr", {},
    h("td", {}, link(`/source/${s.id}`, s.name), s.category ? [" ", h("span", { class: "tag" }, s.category)] : null, h("br"), code(s.locator)),
    h("td", {}, s.provider || "referencia"),
    h("td", {}, edit("reliability", RELIABILITY)),
    h("td", {}, edit("status", STATUS)),
    h("td", { class: "num" }, link(`/iocs?source=${s.id}`, String(s.pages))),
    h("td", { class: "hide-sm" }, s.last_run_at ? [fmtDate(s.last_run_at), h("br"), h("span", { class: "muted" }, s.last_result)] : "—"),
    h("td", {}, h("div", { class: "row" },
      s.provider ? h("button", { type: "button", class: "small", disabled: !enabled.has(s.provider) || s.status === "retired", title: enabled.has(s.provider) ? null : "Origen no habilitado", onclick: () => confirmCollect([s], providers) }, "Consultar") : null,
      h("button", { type: "button", class: "small secondary", onclick: rename }, "Renombrar"),
      h("button", { type: "button", class: "small secondary", onclick: remove }, "Eliminar"))));
}

export async function renderSources() {
  const data = await api("/api/sources");
  const enabled = new Set(data.providers.filter((p) => p.enabled).map((p) => p.id));
  const runnable = data.items.filter((s) => s.status === "active" && enabled.has(s.provider));
  return [
    h("h1", {}, "Fuentes"),
    h("p", { class: "lead" }, "Origen de cada evidencia: documentos que importas tú, consultas a proveedores registrados o servicios onion que añades tú."),
    enabled.size ? null : h("p", { class: "notice" }, "Las consultas externas están desactivadas. ", link("/settings", "Cómo habilitarlas")),
    enabled.size ? h("div", { class: "notice", role: "note" }, h("strong", {}, "Consultas externas habilitadas en esta sesión:"),
      h("ul", {}, data.providers.filter((p) => p.enabled).map((p) => h("li", {}, `${p.label}. Recibe → ${p.receives}.`))),
      link("/audit?network=1", "Ver actividad externa")) : null,
    h("div", { class: "grid-2" }, addForm(data.providers), importForm(data.items.filter((s) => s.kind === "reference"))),
    h("div", { class: "row spread" }, h("h2", {}, `Fuentes registradas (${data.items.length})`),
      h("button", { type: "button", disabled: !runnable.length, onclick: () => confirmCollect(runnable, data.providers) }, `Consultar activas (${runnable.length})`)),
    table(["Fuente", "Tipo", "Fiabilidad", "Estado", { label: "Páginas", num: true }, { label: "Última recopilación", cls: "hide-sm" }, "Acciones"],
      data.items.map((s) => sourceRow(s, enabled, data.providers)), "Todavía no hay fuentes. Añade una arriba para empezar."),
    enabled.size ? h("div", { style: "margin-top:16px" }, collectPanel()) : null,
  ];
}

export async function renderSourceHistory(route) {
  const data = await api(`/api/sources/${encodeURIComponent(route.arg || "")}/history`);
  return [
    h("p", {}, link("/sources", "← Fuentes")),
    h("h1", {}, `Historial de la fuente ${route.arg}`),
    table(["Fecha", "Usuario", "Evento", "Detalles"],
      data.items.map((e) => h("tr", {}, h("td", {}, fmtDate(e.at)), h("td", {}, e.actor),
        h("td", {}, ACTIONS[e.action] || e.action),
        h("td", { class: "small" }, Object.entries(e.details).filter(([k]) => k !== "source_id")
          .map(([k, v]) => h("span", { class: "kv" }, h("span", { class: "muted" }, k + "="), typeof v === "object" ? JSON.stringify(v) : String(v)))))),
      "Sin eventos para esta fuente."),
  ];
}
