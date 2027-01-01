const $ = id => document.getElementById(id);

// XMLHttpRequest is used because it reports progress
function transfer(method, url, body, label) {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest(), started = performance.now();
    const show = e => {
      $("status").hidden = false;
      $("status").querySelector("span").textContent = label;
      $("status").querySelector("progress").value = e.lengthComputable ? e.loaded / e.total : 0;
    };
    xhr.open(method, url);
    if (method === "GET") { xhr.responseType = "arraybuffer"; xhr.onprogress = show; }
    else xhr.upload.onprogress = show;
    xhr.onload = () => { $("status").hidden = true;
      resolve({ xhr, seconds: (performance.now() - started) / 1000 }); };
    xhr.onerror = () => { $("status").hidden = true; reject(new Error("Server unreachable")); };
    xhr.send(body);
  });
}

// saved in this browser, shown on the dashboard
function record(kind, name, size, seconds) {
  const list = JSON.parse(localStorage.getItem("transfers") || "[]");
  list.unshift({ kind, name, size, seconds });
  localStorage.setItem("transfers", JSON.stringify(list.slice(0, 30)));
}

async function download(m) {
  try {
    const { xhr, seconds } = await transfer("GET", `/file/${m.id}`, null, "Downloading");
    if (xhr.status !== 200) throw new Error("Download failed");
    const data = new Uint8Array(xhr.response);
    if (m.sha256 && sha256(data) !== m.sha256) throw new Error("SHA-256 mismatch: file is damaged");
    record("Download", m.file, data.length, seconds);
    const a = el("a");
    a.href = URL.createObjectURL(new Blob([data]));
    a.download = m.file;
    a.click();
    if (m.sha256) alert("SHA-256 verified: " + m.file);
  } catch (error) { alert(error.message); }
}
let peer = null, lastId = 0, people = [], loading = false;

function el(tag, cls, text) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  if (text) node.textContent = text;   // textContent blocks HTML injection
  return node;
}

async function api(url, options) {
  const res = await fetch(url, options);
  if (res.status === 401) location.href = "/login";
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || "Request failed");
  return data;
}

function drawContacts() {
  const term = $("search").value.toLowerCase();
  const list = people.filter(p => (p.name + " " + p.username).toLowerCase().includes(term));
  $("contacts").replaceChildren(...list.map(p => {
    const row = el("div", "contact" + (peer === p.username ? " active" : ""));
    const info = el("div");
    info.append(el("b", "", p.name), el("small", "", p.username),
                el("span", "last", p.last || "No messages yet"));
    row.append(el("div", "avatar", p.name[0].toUpperCase()), info);
    row.onclick = () => openChat(p);
    return row;
  }));
}

async function loadContacts() {
  people = await api("/api/contacts");
  drawContacts();
}

function openChat(person) {
  peer = person.username;
  lastId = 0;
  $("messages").replaceChildren();
  $("empty").hidden = true;
  $("conversation").hidden = false;
  $("peerName").textContent = person.name;
  $("peerUser").textContent = person.username;
  $("peerAvatar").textContent = person.name[0].toUpperCase();
  $("app").classList.add("open");
  drawContacts();
  loadMessages();
}

async function loadMessages() {
  if (!peer || loading) return;
  loading = true;
  const current = peer;
  try {
    const items = await api(`/api/messages/${current}?after=${lastId}`);
    if (current !== peer) return;
    for (const m of items) {
      if (m.id <= lastId) continue;
      const bubble = el("div", "bubble " + (m.mine ? "mine" : "theirs"));
      if (m.file) {
        if (m.image) {
          const img = el("img");
          img.src = `/file/${m.id}?view=1`;
          img.onload = () => $("messages").scrollTop = $("messages").scrollHeight;
          bubble.append(img);
        }
        const link = el("a", "filelink", "📄 " + m.file + "  ⬇");
        link.href = `/file/${m.id}`;
        link.onclick = e => { e.preventDefault(); download(m); };
        bubble.append(link);
      }
      if (m.body) bubble.append(el("div", "", m.body));
      bubble.append(el("time", "", m.time));
      $("messages").append(bubble);
      $("messages").scrollTop = $("messages").scrollHeight;
      lastId = m.id;
    }
  } finally {
    loading = false;
  }
}

function clearFile() {
  $("file").value = "";
  $("attached").hidden = true;
}

$("file").onchange = () => {
  const file = $("file").files[0];
  if (!file) return clearFile();
  $("attached").textContent = "📎 " + file.name + "  (click to remove)";
  $("attached").hidden = false;
};
$("attached").onclick = clearFile;

$("composer").onsubmit = async event => {
  event.preventDefault();
  const text = $("text").value.trim(), file = $("file").files[0];
  if (!peer || (!text && !file)) return;
  const form = new FormData();
  form.append("receiver", peer);
  form.append("body", text);
  try {
    if (file) {
      const hash = sha256(new Uint8Array(await file.arrayBuffer()));
      form.append("size", file.size);
      form.append("sha256", hash);
      form.append("file", file);
    }
    const { xhr, seconds } = await transfer("POST", "/api/send", form, "Sending");
    if (xhr.status !== 200) throw new Error(JSON.parse(xhr.responseText).error || "Send failed");
    if (file) record("Upload", file.name, file.size, seconds);
    $("text").value = "";
    clearFile();
    await loadMessages();
    await loadContacts();
  } catch (error) {
    alert(error.message);
  }
};

$("search").oninput = drawContacts;
$("backBtn").onclick = () => $("app").classList.remove("open");

loadContacts();
setInterval(loadMessages, 2000);
setInterval(loadContacts, 5000);
