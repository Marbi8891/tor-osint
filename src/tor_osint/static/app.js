/* tor-osint — punto de entrada del frontend: router por hash. */

import { appendAll, h } from "./core.js";
import {
  renderAudit, renderChanges, renderDiff, renderGraph, renderTimeline, renderWatch,
} from "./research.js";
import { renderSourceHistory, renderSources } from "./sources.js";
import { pollCollect, refreshStatus } from "./status.js";
import {
  renderDuplicates, renderExport, renderIocs, renderNotFound, renderPage, renderPages,
  renderPanel, renderRelated, renderSearch, renderSettings,
} from "./views.js";

const view = document.getElementById("view");

const routes = {
  panel: renderPanel,
  sources: renderSources,
  source: renderSourceHistory,
  timeline: renderTimeline,
  settings: renderSettings,
  changes: renderChanges,
  diff: renderDiff,
  pages: renderPages,
  page: renderPage,
  search: renderSearch,
  iocs: renderIocs,
  related: renderRelated,
  graph: renderGraph,
  watch: renderWatch,
  duplicates: renderDuplicates,
  export: renderExport,
  audit: renderAudit,
};

// Vistas de detalle que resaltan la pestaña de su sección.
const navAlias = { page: "pages", related: "iocs", diff: "changes", audit: "export", source: "sources" };

function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "") || "panel";
  const [path, query = ""] = raw.split("?");
  const parts = path.split("/").map(decodeURIComponent);
  return { name: parts[0], arg: parts[1], params: new URLSearchParams(query) };
}

async function router() {
  const route = parseHash();
  const render = routes[route.name] || renderNotFound;
  const active = navAlias[route.name] || route.name;
  for (const a of document.querySelectorAll(".tabs a")) {
    if (a.dataset.route === active) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  }
  view.replaceChildren(h("p", { class: "muted" }, "Cargando…"));
  try {
    const content = await render(route);
    view.replaceChildren();
    appendAll(view, [content]); // descarta null/false de secciones opcionales
  } catch (err) {
    view.replaceChildren(h("h1", {}, "Error"), h("p", { class: "error" }, err.message));
  }
  // Título propio por vista: es lo que anuncia el lector de pantalla y lo que ve el historial.
  document.title = `${view.querySelector("h1")?.textContent || "tor-osint"} · tor-osint`;
  view.focus({ preventScroll: true });
}

window.addEventListener("hashchange", router);
router();
pollCollect();
refreshStatus();

// El router usa el hash, así que el enlace de salto mueve el foco sin cambiar de vista.
document.getElementById("skip-link").addEventListener("click", (ev) => {
  ev.preventDefault();
  view.focus();
});
