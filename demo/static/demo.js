// Calls the JSON blueprint mounted at /auth and shows the outcome.
async function api(path, body, headers = {}) {
  const options = { method: body === undefined ? "GET" : "POST", headers };
  if (body) {
    options.headers["Content-Type"] = "application/json";
    options.body = JSON.stringify(body);
  }
  const response = await fetch("/auth" + path, options);
  return { ok: response.ok, data: await response.json() };
}

function show(text) {
  document.getElementById("result").textContent = text;
}

function bindForm(id, path, done, headers = {}) {
  document.getElementById(id).addEventListener("submit", async (event) => {
    event.preventDefault();
    const body = Object.fromEntries(new FormData(event.target));
    const { ok, data } = await api(path, body, { ...headers });
    ok ? done(data) : show("Error: " + data.error);
  });
}
