const $ = s => document.querySelector(s);
const esc = s => String(s ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
let USER = null, timer = null;

async function api(path, opts = {}) {
  if (opts.body && !(opts.body instanceof FormData)) {
    opts.headers = {...(opts.headers || {}), "Content-Type":"application/json"};
    opts.body = JSON.stringify(opts.body);
  }
  const method = (opts.method || "GET").toUpperCase();
  if (["POST","PUT","PATCH","DELETE"].includes(method)) {
    opts.headers = {...(opts.headers || {}), "X-XHub-Request":"1"};
  }
  const r = await fetch("/api" + path, opts);
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error || "Something went wrong");
  return j;
}
const ago = t => { const s = Date.now()/1000 - t; if (s < 60) return "just now"; if (s < 3600) return Math.floor(s/60)+" min ago"; if (s < 86400) return Math.floor(s/3600)+" h ago"; return Math.floor(s/86400)+" d ago"; };
const size = n => n < 1024 ? n+" B" : n < 1048576 ? (n/1024).toFixed(1)+" KB" : (n/1048576).toFixed(1)+" MB";
const kind = p => { p = p.toLowerCase(); if (/\.(png|jpe?g|gif|webp|svg|bmp)$/.test(p)) return "image"; if (/\.(mp4|webm|mov|m4v|ogv)$/.test(p)) return "video"; if (/\.(mp3|wav|ogg|m4a|flac)$/.test(p)) return "audio"; if (/\.(txt|md|json|csv|srt|xml|html|css|js|py|log)$/.test(p)) return "text"; return "other"; };
const blobUrl = f => `/api/blob/${f.blob}?n=${encodeURIComponent(f.path)}`;
const natural = (a, b) => a.path.localeCompare(b.path, undefined, {numeric: true});
const dirOf = f => f.path.includes("/") ? f.path.slice(0, f.path.lastIndexOf("/")) : "";
const go = h => { location.hash = h; };

function header() {
  $("#hdr").innerHTML = `<a class="logo" href="#/"><img src="/static/logo.png" alt="">XHub</a>
   <input id="q" placeholder="Search animation projects..." value="">
   <span style="flex:1"></span>` + (USER
    ? `<a class="btn primary" href="#/new">+ New project</a><a href="#/u/${esc(USER)}">${esc(USER)}</a><button id="out">Sign out</button>`
    : `<a class="btn" href="#/login">Sign in</a><a class="btn primary" href="#/register">Sign up</a>`);
  $("#q").onkeydown = e => { if (e.key === "Enter") go("#/?q=" + encodeURIComponent(e.target.value)); };
  if (USER) $("#out").onclick = async () => { await api("/logout", {method:"POST"}); USER = null; header(); go("#/"); };
}

function repoCard(r) {
  return `<div class="row"><div class="grow"><a href="#/${esc(r.owner)}/${esc(r.name)}"><b>${esc(r.owner)} / ${esc(r.name)}</b></a>
    ${r.private ? '<span class="pill">Private</span>' : ""}<div class="mute">${esc(r.description) || "No description"}</div></div>
    <span class="mute">★ ${r.stars}</span><span class="mute">${r.commits} commits</span></div>`;
}

function renderVerification(username, email, message) {
  const app = $("#app");
  app.innerHTML = `<form class="auth box" id="verify-form" style="padding:24px">
    <h1>Check your email</h1><p class="mute">We sent a 10-digit verification code to <b>${esc(email)}</b>. The code expires in 10 minutes.</p>
    <label>10-digit verification code</label><input id="otp" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9]{10}" minlength="10" maxlength="10" placeholder="0000000000" required>
    <div class="err" id="ve" role="alert">${esc(message || "")}</div><button class="primary" style="width:100%">Verify email and create account</button>
    <button type="button" id="resend" style="width:100%;margin-top:10px">Resend code</button>
    <p class="mute"><a href="#/register">Back to registration</a></p></form>`;
  $("#verify-form").onsubmit = async e => {
    e.preventDefault(); const error = $("#ve"); error.textContent = "";
    try { const j = await api("/verify-email", {method:"POST", body:{username, code:$("#otp").value}}); USER = j.username; header(); go("#/"); }
    catch (x) { error.textContent = x.message; }
  };
  $("#resend").onclick = async () => {
    const b = $("#resend"), error = $("#ve"); b.disabled = true; error.textContent = "";
    try { const j = await api("/resend-verification", {method:"POST", body:{username}}); error.textContent = j.message; }
    catch (x) { error.textContent = x.message; }
    finally { b.disabled = false; }
  };
}

const pages = {
  async home(params) {
    const q = params.get("q") || "";
    const rs = await api("/repos" + (q ? "?q=" + encodeURIComponent(q) : ""));
    return `<h1>${q ? "Results for “" + esc(q) + "”" : "Explore animation projects"}</h1>
      <div class="box">${rs.length ? rs.map(repoCard).join("") : `<div class="empty">No projects yet.<br>${USER ? '<a href="#/new">Create the first one</a>' : '<a href="#/register">Sign up</a> and create the first one'}.</div>`}</div>`;
  },
  async user(name) {
    const rs = await api("/repos?user=" + encodeURIComponent(name));
    return `<h1>${esc(name)}</h1><div class="mute">${rs.length} project(s)</div>
      <div class="box">${rs.length ? rs.map(repoCard).join("") : '<div class="empty">No projects yet.</div>'}</div>`;
  },
  auth(mode) {
    const reg = mode === "register";
    setTimeout(() => {
      const form = $("#f");
      if (!form) return;
      form.onsubmit = async e => {
        e.preventDefault();
        const error = $("#e"); error.textContent = "";
        try {
          if (reg) {
            const j = await api("/register", {method:"POST", body:{username:$("#u").value.trim(), email:$("#em").value.trim(), password:$("#p").value}});
            renderVerification($("#u").value.trim(), $("#em").value.trim(), j.message);
          } else {
            const j = await api("/login", {method:"POST", body:{username:$("#u").value.trim(), password:$("#p").value}});
            USER = j.username; header(); go("#/");
          }
        } catch (x) { error.textContent = x.message; }
      };
    });
    return `<form class="auth box" id="f" style="padding:24px"><h1>${reg ? "Create your XHub account" : "Sign in to XHub"}</h1>
      ${reg ? '<p class="mute">One account for your animation projects, repositories and creative work.</p>' : ''}
      <label>Username</label><input id="u" autocomplete="username" minlength="3" maxlength="30" pattern="[A-Za-z0-9_-]+" required>
      ${reg ? '<label>Email address</label><input id="em" type="email" autocomplete="email" maxlength="254" placeholder="you@example.com" required>' : ''}
      <label>Password</label><input id="p" type="password" autocomplete="${reg ? "new" : "current"}-password" minlength="${reg ? 12 : 1}" maxlength="256" required>
      <div class="err" id="e" role="alert"></div><button class="primary" style="width:100%;margin-top:6px">${reg ? "Continue with email verification" : "Sign in"}</button>
      <p class="mute">${reg ? 'Already have an account? <a href="#/login">Sign in</a>' : 'New to XHub? <a href="#/register">Create an account</a>'}</p></form>`;
  },
  newRepo() {
    if (!USER) return pages.auth("login");
    setTimeout(() => {
      $("#f").onsubmit = async e => {
        e.preventDefault();
        try {
          const j = await api("/repos", {method:"POST", body:{name:$("#n").value, description:$("#d").value, private:$("#pv").value === "1"}});
          go(`#/${j.owner}/${j.name}`);
        } catch (x) { $("#e").textContent = x.message; }
      };
    });
    return `<form class="box" id="f" style="padding:24px;max-width:560px"><h1>Create a new project</h1>
      <label>Project name</label><input id="n" placeholder="my-short-film" required>
      <label>Description (optional)</label><input id="d" placeholder="A 2D short about...">
      <label>Visibility</label><select id="pv"><option value="0">Public</option><option value="1">Private</option></select>
      <div class="err" id="e"></div><button class="primary">Create project</button></form>`;
  },
};

function tabs(o, n, on, r) {
  const t = [["", "Files"], ["commits", "History (" + r.commits + ")"], ["issues", "Issues"]];
  if (r.files.some(f => kind(f.path) === "image")) t.splice(1, 0, ["play", "▶ Play"]);
  return `<h1><a href="#/u/${esc(o)}" style="color:var(--mute)">${esc(o)}</a> / ${esc(n)} ${r.private ? '<span class="pill">Private</span>' : ""}</h1>
    <div class="mute">${esc(r.description)}</div>
    <div class="actions"><button id="star">${r.starred ? "★ Starred" : "☆ Star"} · <span id="sc">${r.stars}</span></button>
    ${r.head ? `<a class="btn" href="/api/repos/${esc(o)}/${esc(n)}/zip/${r.head}">Download .zip</a>` : ""}
    ${r.is_owner ? '<button id="del" class="danger">Delete</button>' : ""}</div>
    <div class="tabs">${t.map(([k, l]) => `<a class="${k === on ? "on" : ""}" href="#/${esc(o)}/${esc(n)}${k ? "/" + k : ""}">${l}</a>`).join("")}</div>`;
}

function bindRepoButtons(o, n) {
  const s = $("#star");
  if (s) s.onclick = async () => { if (!USER) return go("#/login"); try { await api(`/repos/${o}/${n}/star`, {method:"POST"}); route(); } catch (x) { alert(x.message); } };
  const d = $("#del");
  if (d) d.onclick = async () => { if (confirm(`Delete ${n} and all its history?`)) { await api(`/repos/${o}/${n}`, {method:"DELETE"}); go("#/"); } };
}

async function repoPage(o, n) {
  const r = await api(`/repos/${o}/${n}`);
  const imgs = r.files.filter(f => kind(f.path) === "image").sort(natural);
  imgs.forEach(f => f.commit = r.head);
  const dirs = {};
  r.files.forEach(f => { const i = f.path.lastIndexOf("/"); const d = i < 0 ? "" : f.path.slice(0, i); (dirs[d] = dirs[d] || []).push(f); });
  setTimeout(() => {
    bindRepoButtons(o, n); setupPlayer(imgs); if (r.is_owner) setupUploader(o, n);
  });
  return tabs(o, n, "", r) + (imgs.length ? playerBox(imgs, o, n, false) : "")
    + `<div class="box">${r.files.length ? Object.keys(dirs).sort().map(d => (d ? `<div class="row mute"><b>${esc(d)}/</b></div>` : "") + dirs[d].map(f => `<div class="row"><div class="grow"><a href="#/${esc(o)}/${esc(n)}/file/${r.head}/${encodeURIComponent(f.path)}">${esc(f.path.split("/").pop())}</a></div><span class="mute">${size(f.size)}</span>${r.is_owner ? `<button class="danger rm" data-p="${esc(f.path)}">Remove</button>` : ""}</div>`).join("")).join("") : '<div class="empty">This project is empty.' + (r.is_owner ? "<br>Upload your first files below." : "") + "</div>"}</div>`
    + (r.is_owner ? `<h2>Commit new files</h2><div class="box" style="padding:16px">
      <div class="drop" id="drop">Tap to choose files or a whole folder<br><span class="mute">Images, video, audio, project files, any size</span>
        <div class="actions" style="justify-content:center"><button id="pf" type="button">Choose files</button><button id="pd" type="button">Choose folder</button></div></div>
      <input id="fi" type="file" multiple hidden><input id="fd" type="file" webkitdirectory hidden>
      <div id="pl"></div><label>Commit message</label><input id="msg" placeholder="Add scene 2 keyframes">
      <div class="err" id="e"></div><button class="primary" id="cm">Commit</button></div>` : "");
}

function playerBox(imgs, o, n, full) {
  const dirs = [...new Set(imgs.map(dirOf))].filter(d => imgs.filter(f => dirOf(f) === d).length > 1);
  const strip = full ? "" : `<div class="strip">${imgs.slice(0, 60).map(f => `<a href="#/${esc(o)}/${esc(n)}/file/${esc(f.commit || "")}/${encodeURIComponent(f.path)}"><img loading="lazy" src="${blobUrl(f)}"></a>`).join("")}</div>`;
  return `<div class="box"><div class="row"><b class="grow">Animation player</b>
    ${full ? "" : `<a class="btn" href="#/${esc(o)}/${esc(n)}/play">Open full page</a>`}<button id="share" type="button">Copy link</button></div>
    <div class="player"><img id="pimg" alt="frame">
    <div class="bar"><input id="pr" type="range" min="0" max="0" value="0" style="flex:1;min-width:140px"><span class="mute" id="pn"></span></div>
    <div class="bar"><button id="pp" class="primary">Play</button>
      <label style="margin:0">FPS</label><input id="fps" type="number" value="12" min="1" max="60" style="width:70px">
      <label style="margin:0"><input id="loop" type="checkbox" checked style="width:auto"> Loop</label>
      <button id="fs" type="button">Fullscreen</button></div>
    ${dirs.length > 1 ? `<div class="bar"><label style="margin:0">Sequence</label><select id="pdir" style="width:auto"><option value="*">All frames</option>${dirs.map(d => `<option value="${esc(d)}">${esc(d || "(root)")}</option>`).join("")}</select></div>` : ""}</div>${strip}</div>`;
}

function setupPlayer(all) {
  const img = $("#pimg"); if (!img) return;
  const sel = $("#pdir"); let seq = all, i = 0, on = false, cache = [];
  const show = () => { img.src = cache[i] ? cache[i].src : blobUrl(seq[i]); $("#pr").value = i; $("#pn").textContent = `${i + 1} / ${seq.length}`; };
  const stop = () => { clearInterval(timer); on = false; $("#pp").textContent = "Play"; };
  const load = () => { stop(); seq = sel && sel.value !== "*" ? all.filter(f => dirOf(f) === sel.value) : all; i = 0;
    cache = seq.map(f => { const im = new Image(); im.src = blobUrl(f); return im; }); $("#pr").max = seq.length - 1; show(); };
  $("#pp").onclick = () => {
    if (on) return stop();
    if (i >= seq.length - 1) i = 0;
    on = true; $("#pp").textContent = "Pause";
    timer = setInterval(() => {
      if (i >= seq.length - 1) { if ($("#loop").checked) i = 0; else return stop(); } else i++;
      show();
    }, 1000 / Math.max(1, Math.min(60, +$("#fps").value || 12)));
  };
  $("#pr").oninput = e => { i = +e.target.value; show(); };
  $("#fs").onclick = () => (img.requestFullscreen || img.webkitRequestFullscreen || (() => {})).call(img);
  $("#share").onclick = async () => { const u = location.origin + "/#/" + location.hash.split("/").slice(1, 3).join("/") + "/play"; try { await navigator.clipboard.writeText(u); $("#share").textContent = "Copied"; } catch { prompt("Copy this link", u); } };
  if (sel) sel.onchange = load;
  load();
}

async function playPage(o, n) {
  const r = await api(`/repos/${o}/${n}`);
  const imgs = r.files.filter(f => kind(f.path) === "image").sort(natural);
  const vids = r.files.filter(f => kind(f.path) === "video");
  setTimeout(() => { bindRepoButtons(o, n); setupPlayer(imgs); });
  return tabs(o, n, "play", r) + (imgs.length ? playerBox(imgs, o, n, true) : '<div class="empty">No image frames in this project yet.</div>')
    + (vids.length ? `<h2>Videos</h2>${vids.map(v => `<div class="box view" style="padding:14px"><div class="mute">${esc(v.path)}</div><video src="${blobUrl(v)}" controls playsinline style="width:100%"></video></div>`).join("")}` : "");
}

function setupUploader(o, n) {
  const m = location.hash.match(/^#\/([^/]+)\/([^/?]+)/);
  let pending = [];
  const draw = () => { $("#pl").innerHTML = pending.map((p, k) => `<div class="pending"><span>${esc(p.path)} <span class="mute">${size(p.file.size)}</span></span><a href="#" data-k="${k}" class="x">remove</a></div>`).join("");
    document.querySelectorAll(".x").forEach(a => a.onclick = e => { e.preventDefault(); pending.splice(+a.dataset.k, 1); draw(); }); };
  const add = files => { for (const f of files) pending.push({file: f, path: f.webkitRelativePath || f.name}); draw(); };
  $("#pf").onclick = () => $("#fi").click(); $("#pd").onclick = () => $("#fd").click();
  $("#fi").onchange = e => { add(e.target.files); e.target.value = ""; };
  $("#fd").onchange = e => { add(e.target.files); e.target.value = ""; };
  const removes = [];
  document.querySelectorAll(".rm").forEach(b => b.onclick = () => { removes.push(b.dataset.p); b.closest(".row").style.opacity = .4; b.disabled = true; });
  $("#cm").onclick = async () => {
    const fd = new FormData(); fd.append("message", $("#msg").value);
    pending.forEach(p => { fd.append("files", p.file); fd.append("paths", p.path); });
    removes.forEach(p => fd.append("remove", p));
    $("#cm").disabled = true; $("#cm").textContent = "Uploading...";
    try { await api(`/repos/${o}/${n}/commit`, {method:"POST", body: fd}); route(); }
    catch (x) { $("#e").textContent = x.message; $("#cm").disabled = false; $("#cm").textContent = "Commit"; }
  };
}

async function commitsPage(o, n) {
  const [r, cs] = await Promise.all([api(`/repos/${o}/${n}`), api(`/repos/${o}/${n}/commits`)]);
  setTimeout(() => bindRepoButtons(o, n));
  return tabs(o, n, "commits", r) + `<div class="box">${cs.length ? cs.map(c => `<div class="row"><div class="grow"><b>${esc(c.message)}</b><div class="mute">${esc(c.author)} committed ${ago(c.created)} · +${c.added} / −${c.removed} files</div></div>
    <code class="mute">${c.id.slice(0, 7)}</code><a class="btn" href="#/${esc(o)}/${esc(n)}/tree/${c.id}">Browse</a><a class="btn" href="/api/repos/${esc(o)}/${esc(n)}/zip/${c.id}">.zip</a></div>`).join("") : '<div class="empty">No commits yet.</div>'}</div>`;
}

async function treePage(o, n, cid) {
  const r = await api(`/repos/${o}/${n}`); const fs = await api(`/repos/${o}/${n}/files/${cid}`);
  setTimeout(() => bindRepoButtons(o, n));
  return tabs(o, n, "commits", r) + `<h2>Snapshot <code>${cid.slice(0, 7)}</code></h2><div class="box">${fs.map(f => `<div class="row"><div class="grow"><a href="#/${esc(o)}/${esc(n)}/file/${cid}/${encodeURIComponent(f.path)}">${esc(f.path)}</a></div><span class="mute">${size(f.size)}</span></div>`).join("") || '<div class="empty">Empty snapshot.</div>'}</div>`;
}

async function filePage(o, n, cid, path) {
  const fs = await api(`/repos/${o}/${n}/files/${cid}`); const f = fs.find(x => x.path === path);
  if (!f) throw new Error("File not found in this version");
  const u = blobUrl(f), k = kind(path); let body;
  if (k === "image") body = `<img src="${u}">`; else if (k === "video") body = `<video src="${u}" controls playsinline></video>`;
  else if (k === "audio") body = `<audio src="${u}" controls></audio>`;
  else if (k === "text" && f.size < 300000) body = `<pre>${esc(await (await fetch(u)).text())}</pre>`;
  else body = `<div class="empty">No preview for this file type.</div>`;
  return `<div class="mute"><a href="#/${esc(o)}/${esc(n)}">${esc(o)}/${esc(n)}</a> @ <code>${cid.slice(0, 7)}</code></div><h1>${esc(path)}</h1>
    <div class="actions"><a class="btn" href="${u}&dl=1" download="${esc(path.split("/").pop())}">Download</a><span class="mute">${size(f.size)}</span></div><div class="box view" style="padding:14px">${body}</div>`;
}

async function issuesPage(o, n) {
  const [r, is] = await Promise.all([api(`/repos/${o}/${n}`), api(`/repos/${o}/${n}/issues`)]);
  setTimeout(() => { bindRepoButtons(o, n);
    $("#ni").onclick = async () => { try { const j = await api(`/repos/${o}/${n}/issues`, {method:"POST", body:{title:$("#it").value, body:$("#ib").value}}); go(`#/${o}/${n}/issues/${j.num}`); } catch (x) { $("#e").textContent = x.message; } }; });
  return tabs(o, n, "issues", r) + `<div class="box">${is.length ? is.map(i => `<div class="row"><span class="${i.status}">●</span><div class="grow"><a href="#/${esc(o)}/${esc(n)}/issues/${i.num}"><b>${esc(i.title)}</b></a><div class="mute">#${i.num} by ${esc(i.author)} · ${ago(i.created)}</div></div><span class="mute">${i.comments} 💬</span></div>`).join("") : '<div class="empty">No issues. Use them for feedback like “fix timing in scene 3”.</div>'}</div>`
    + (USER ? `<h2>New issue</h2><div class="box" style="padding:16px"><input id="it" placeholder="Title"><label>Details</label><textarea id="ib" rows="4"></textarea><div class="err" id="e"></div><button class="primary" id="ni">Create issue</button></div>` : `<p class="mute"><a href="#/login">Sign in</a> to open an issue.</p>`);
}

async function issuePage(o, n, num) {
  const [r, i] = await Promise.all([api(`/repos/${o}/${n}`), api(`/repos/${o}/${n}/issues/${num}`)]);
  setTimeout(() => { bindRepoButtons(o, n);
    const c = $("#cc"); if (c) c.onclick = async () => { try { await api(`/repos/${o}/${n}/issues/${num}/comments`, {method:"POST", body:{body:$("#cb").value}}); route(); } catch (x) { $("#e").textContent = x.message; } };
    const t = $("#tg"); if (t) t.onclick = async () => { try { await api(`/repos/${o}/${n}/issues/${num}/toggle`, {method:"POST"}); route(); } catch (x) { alert(x.message); } }; });
  const item = (a, b, t) => `<div class="box"><div class="row mute"><b>${esc(a)}</b> · ${ago(t)}</div><div style="padding:12px 14px;white-space:pre-wrap;overflow-wrap:anywhere">${esc(b) || "<span class='mute'>No description</span>"}</div></div>`;
  return tabs(o, n, "issues", r) + `<h1>${esc(i.title)} <span class="mute">#${i.num}</span></h1><div class="${i.status}">● ${i.status}</div>` + item(i.author, i.body, i.created)
    + i.comments.map(c => item(c.author, c.body, c.created)).join("")
    + (USER ? `<div class="box" style="padding:16px"><textarea id="cb" rows="3" placeholder="Leave a comment"></textarea><div class="err" id="e"></div><div class="actions"><button class="primary" id="cc">Comment</button><button id="tg">${i.status === "open" ? "Close issue" : "Reopen issue"}</button></div></div>` : "");
}

async function route() {
  clearInterval(timer);
  const [path, qs] = (location.hash.slice(1) || "/").split("?"); const p = path.split("/").filter(Boolean).map(decodeURIComponent);
  const app = $("#app");
  try {
    let html;
    if (!p.length) html = await pages.home(new URLSearchParams(qs || ""));
    else if (p[0] === "login" || p[0] === "register") html = pages.auth(p[0]);
    else if (p[0] === "new") html = pages.newRepo();
    else if (p[0] === "u") html = await pages.user(p[1]);
    else if (p.length === 2) html = await repoPage(p[0], p[1]);
    else if (p[2] === "play") html = await playPage(p[0], p[1]);
    else if (p[2] === "commits") html = await commitsPage(p[0], p[1]);
    else if (p[2] === "tree") html = await treePage(p[0], p[1], p[3]);
    else if (p[2] === "file") html = await filePage(p[0], p[1], p[3], p.slice(4).join("/"));
    else if (p[2] === "issues" && p[3]) html = await issuePage(p[0], p[1], p[3]);
    else if (p[2] === "issues") html = await issuesPage(p[0], p[1]);
    else html = '<div class="empty">Page not found.</div>';
    app.innerHTML = html;
  } catch (x) { app.innerHTML = `<div class="empty">${esc(x.message)}<br><a href="#/">Back to Explore</a></div>`; }
  window.scrollTo(0, 0);
}
window.addEventListener("hashchange", route);
api("/me").then(j => { USER = j.username; }).catch(() => {}).finally(() => { header(); route(); });
