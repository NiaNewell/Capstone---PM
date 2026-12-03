(function () {
let currentGroup = null;

const message = document.getElementById("message");

function setMessage(text) {
  message.textContent = text || "";
}

function clearChildren(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

// ------- groups ------

async function loadGroups() {
  const result = await getJSON("/groups", sessionStorage.getItem("token"));

  if (result.status === 401) {
    window.location.href = "/";
    return;
  }

  if (!result.ok) {
    setMessage("Could not load groups.");
    return;
  }

  const list = document.getElementById("group-list");
  clearChildren(list);

  if (result.data.groups.length === 0) {
    const li = document.createElement("li");
    li.textContent = "No groups yet.";
    li.className = "muted";
    list.appendChild(li);
    return;
  }

  for (const name of result.data.groups) {
    const li = document.createElement("li");

    const btn = document.createElement("button");
    btn.type = "button";
    btn.textContent = name;
    btn.className = name === currentGroup ? "group-btn active" : "group-btn";
    btn.addEventListener("click", () => {
      currentGroup = name;
      loadGroups();
      loadEntries();
    });

    li.appendChild(btn);
    list.appendChild(li);
  }
}

document.getElementById("group-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setMessage("");

  const input = document.getElementById("group-name");
  const name = input.value.trim();
  if (!name) return;

  const result = await postJSON(
    "/groups",
    { name },
    sessionStorage.getItem("token")
  );

  if (result.status === 401) {
    window.location.href = "/";
    return;
  }

  if (result.ok) {
    input.value = "";
    loadGroups();
  } else {
    setMessage((result.data && result.data.error) || "Could not create group.");
  }
});

// ---------- entries ----------

async function loadEntries() {
  const container = document.getElementById("entries");
  clearChildren(container);

  document.getElementById("entries-heading").textContent = currentGroup
    ? "Entries — " + currentGroup
    : "Entries";

  if (!currentGroup) {
    const p = document.createElement("p");
    p.textContent = "Select a group to see its entries.";
    p.className = "muted";
    container.appendChild(p);
    return;
  }

  const result = await getJSON(
    "/groups/" + encodeURIComponent(currentGroup) + "/entries",
    sessionStorage.getItem("token")
  );

  if (result.status === 401) {
    window.location.href = "/";
    return;
  }

  if (!result.ok) {
    setMessage("Could not load entries.");
    return;
  }

  if (result.data.entries.length === 0) {
    const p = document.createElement("p");
    p.textContent = "No credentials in this group.";
    p.className = "muted";
    container.appendChild(p);
    return;
  }

  for (const entry of result.data.entries) {
    container.appendChild(buildEntryRow(entry));
  }
}

function buildEntryRow(entry) {
  const row = document.createElement("div");
  row.className = "entry-row";

  const site = document.createElement("span");
  site.className = "entry-site";
  site.textContent = entry.site;

  const user = document.createElement("span");
  user.className = "entry-user";
  user.textContent = entry.username;

  const pass = document.createElement("span");
  pass.className = "entry-pass";
  pass.textContent = "••••••••";

  let revealed = false;

  const reveal = document.createElement("button");
  reveal.type = "button";
  reveal.textContent = "Reveal";
  reveal.addEventListener("click", async () => {
    if (revealed) {
      pass.textContent = "••••••••";
      reveal.textContent = "Reveal";
      revealed = false;
      return;
    }

    const r = await getJSON(
      "/entries/" +
        encodeURIComponent(currentGroup) + "/" +
        encodeURIComponent(entry.site) + "/secret",
      sessionStorage.getItem("token")
    );

    if (r.ok) {
      pass.textContent = r.data.password;
      reveal.textContent = "Hide";
      revealed = true;
    } else {
      setMessage("Could not reveal password.");
    }
  });

  const del = document.createElement("button");
  del.type = "button";
  del.textContent = "Delete";
  del.className = "btn-danger";
  del.addEventListener("click", async () => {
    if (!confirm("Delete the credential for " + entry.site + "?")) return;

    const r = await fetch(
      "/entries/" +
        encodeURIComponent(currentGroup) +
        "/" +
        encodeURIComponent(entry.site),
      { method: "DELETE", headers: authHeader() }
    );

    if (r.status === 401) {
      window.location.href = "/";
      return;
    }

    if (r.ok) {
      loadEntries();
    } else {
      setMessage("Could not delete.");
    }
  });

  row.append(site, user, pass, reveal, del);
  return row;
}

document.getElementById("entry-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  setMessage("");

  if (!currentGroup) {
    setMessage("Select a group first.");
    return;
  }

  const site = document.getElementById("entry-site").value.trim();
  const username = document.getElementById("entry-user").value.trim();
  const password = document.getElementById("entry-pass").value;

  if (!site || !username || !password) {
    setMessage("Fill in site, username and password.");
    return;
  }

  const result = await postJSON(
    "/groups/" + encodeURIComponent(currentGroup) + "/entries",
    { site, username, password },
    sessionStorage.getItem("token")
  );

  if (result.status === 401) {
    window.location.href = "/";
    return;
  }

  if (result.ok) {
    document.getElementById("entry-site").value = "";
    document.getElementById("entry-user").value = "";
    document.getElementById("entry-pass").value = "";
    loadEntries();
  } else if (result.status === 409) {
    setMessage("That site already exists. Delete it first, or use overwrite.");
  } else {
    setMessage((result.data && result.data.error) || "Could not add entry.");
  }
});

// ---------- logout ----------

document.getElementById("logout-btn").addEventListener("click", async () => {
  await postJSON("/auth/logout", {}, sessionStorage.getItem("token"));
  sessionStorage.removeItem("token");
  window.location.href = "/";
});

// ---------- init ----------

(async function init() {
  const token = sessionStorage.getItem("token");
  if (!token) {
    window.location.href = "/";
    return;
  }

  const check = await getJSON("/auth/session", token);
  if (!check.ok) {
    sessionStorage.removeItem("token");
    window.location.href = "/";
    return;
  }

  loadGroups();
  loadEntries();
}) ();
})();
