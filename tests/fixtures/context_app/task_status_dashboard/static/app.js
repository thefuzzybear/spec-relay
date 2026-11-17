const draftKey = "task-status-dashboard-fixture-draft-v1";
const roleControl = document.querySelector("#role");
const draftInput = document.querySelector("#draft");
const message = document.querySelector("#message");
const taskList = document.querySelector("#tasks");
const retryButton = document.querySelector("#retry");
const nextButton = document.querySelector("#next-page");
const pageSummary = document.querySelector("#page-summary");
let offset = 0;
let lastQuery = "";

function setMessage(text, kind = "") {
  message.textContent = text;
  message.dataset.kind = kind;
}

async function request(path, options = {}) {
  const headers = new Headers(options.headers || {});
  headers.set("X-Fixture-Role", roleControl.value);
  if (options.body) headers.set("Content-Type", "application/json");
  const response = await fetch(path, { ...options, headers, cache: "no-store" });
  const body = await response.json();
  return { response, body, correlationId: response.headers.get("X-Correlation-ID") };
}

async function loadBuildInfo() {
  const { response, body } = await request("/api/build-info");
  if (!response.ok) throw new Error("Build information is unavailable.");
  const target = document.querySelector("#build-identities");
  target.replaceChildren();
  for (const [label, key] of [["Frontend", "frontend_build_id"], ["Backend", "backend_build_id"], ["Fixture", "fixture_build_id"]]) {
    const term = document.createElement("dt");
    term.textContent = label;
    const value = document.createElement("dd");
    value.textContent = body[key];
    target.append(term, value);
  }
}

function queryString() {
  const params = new URLSearchParams();
  const status = document.querySelector("#status-filter").value;
  const title = document.querySelector("#title-filter").value;
  if (status) params.set("status", status);
  if (title) params.set("title", title);
  params.set("offset", String(offset));
  return params.toString();
}

function renderTasks(items) {
  taskList.replaceChildren();
  for (const task of items) {
    const row = document.createElement("li");
    const title = document.createElement("span");
    title.className = "task-title";
    title.textContent = task.title;
    const details = document.createElement("span");
    details.className = "task-meta";
    details.textContent = `#${task.id} · ${task.status} · updated ${task.updated_at}`;
    row.append(title, details);
    if (roleControl.value === "editor") {
      const actions = document.createElement("div");
      actions.className = "task-actions";
      const select = document.createElement("select");
      select.setAttribute("aria-label", `Status for ${task.title} ${task.id}`);
      for (const [value, label] of [["open", "Open"], ["in_progress", "In progress"], ["done", "Done"]]) {
        const option = document.createElement("option");
        option.value = value;
        option.textContent = label;
        option.selected = value === task.status;
        select.append(option);
      }
      const save = document.createElement("button");
      save.type = "button";
      save.textContent = "Save status";
      save.addEventListener("click", async () => {
        const result = await request(`/api/tasks/${task.id}`, {
          method: "PATCH", body: JSON.stringify({ status: select.value }),
        });
        if (!result.response.ok) {
          setMessage(`Status update failed (${result.response.status}). Correlation ${result.correlationId}.`, "error");
          return;
        }
        setMessage(`Status saved. Correlation ${result.correlationId}.`, "notice");
        await loadTasks();
      });
      actions.append(select, save);
      row.append(actions);
    }
    taskList.append(row);
  }
}

async function loadTasks() {
  lastQuery = queryString();
  retryButton.hidden = true;
  nextButton.hidden = true;
  const result = await request(`/api/tasks?${lastQuery}`);
  if (result.response.status === 503) {
    taskList.replaceChildren();
    pageSummary.textContent = "";
    setMessage("Task data is unavailable. Select Retry to request it again.", "error");
    retryButton.hidden = false;
    return;
  }
  if (!result.response.ok) {
    taskList.replaceChildren();
    pageSummary.textContent = "";
    setMessage(`Task request failed (${result.response.status}). Correlation ${result.correlationId}.`, "error");
    return;
  }
  renderTasks(result.body.items);
  const current = result.body.items.length;
  pageSummary.textContent = `Showing ${current} of ${result.body.total} matching tasks.`;
  if (result.body.partial) {
    pageSummary.textContent += " More results exist.";
    nextButton.hidden = false;
  }
  setMessage(`Task data is current. Correlation ${result.correlationId}.`, "notice");
}

document.querySelector("#create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const rawTitle = draftInput.value;
  const result = await request("/api/tasks", {
    method: "POST", body: JSON.stringify({ title: rawTitle }),
  });
  if (!result.response.ok) {
    setMessage(`Create failed (${result.response.status}). The draft remains saved. Correlation ${result.correlationId}.`, "error");
    return;
  }
  draftInput.value = "";
  localStorage.removeItem(draftKey);
  offset = 0;
  setMessage(`Task ${result.body.id} was created. Correlation ${result.correlationId}.`, "notice");
  await loadTasks();
});

draftInput.value = localStorage.getItem(draftKey) || "";
draftInput.addEventListener("input", () => localStorage.setItem(draftKey, draftInput.value));
document.querySelector("#apply-filter").addEventListener("click", () => { offset = 0; loadTasks(); });
nextButton.addEventListener("click", () => { offset = Math.min(4, offset + 2); loadTasks(); });
retryButton.addEventListener("click", () => loadTasks());
roleControl.addEventListener("change", () => loadTasks());

loadBuildInfo().catch(() => setMessage("Build information is unavailable.", "error"));
loadTasks();
