const API = "";

async function postJSON(path, body, token) {  
    const headers = { "Content-Type": "application/json" };
    if (token) headers["Authorization"] = "Bearer " + token;
  
    const res = await fetch(API + path, {    
        method: "POST",    
        headers: headers,    
        body: JSON.stringify(body),  
    });

    let data = null;  
    try { data = await res.json(); } catch (e) { /* no body */ }

    return { ok: res.ok, status: res.status, data: data };
}

async function getJSON(path, token) {
  const headers = {};
  if (token) {
    headers["Authorization"] = "Bearer " + token;
  }

  const res = await fetch(path, { headers: headers });

  let data = null;
  try {
    data = await res.json();
  } catch (e) {
    
  }

  return { ok: res.ok, status: res.status, data: data };
}

function authHeader() {
  const token = sessionStorage.getItem("token");
  return token ? { Authorization: "Bearer " + token } : {};
}

