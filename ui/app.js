// Poor man's OTP - UI. Seeds never reach this side: Rust returns labels and codes only.
const { invoke } = window.__TAURI__.core;

const AUTO_LOCK_MS = 120_000;
const $ = (id) => document.getElementById(id);

let unlocked = false;
let dirty = false;
let ticker = null;
let lastInput = Date.now();

function status(text, kind = "") {
  const el = $("status");
  el.textContent = text;
  el.className = kind;
}

function errText(e) {
  return typeof e === "object" && e !== null && "message" in e ? e.message : String(e);
}

async function withTouch(text, fn) {
  $("busy-text").textContent = text;
  $("busy").hidden = false;
  try {
    return await fn();
  } finally {
    $("busy").hidden = true;
  }
}

function groupCode(code) {
  // 123456 -> "123 456", 12345678 -> "1234 5678"
  const h = Math.ceil(code.length / 2);
  return code.slice(0, h) + " " + code.slice(h);
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
  } catch {
    const t = document.createElement("textarea");
    t.value = text;
    document.body.appendChild(t);
    t.select();
    document.execCommand("copy");
    t.remove();
  }
}

function render(snap) {
  unlocked = snap.unlocked;
  dirty = snap.dirty;
  $("locked").hidden = unlocked;
  $("unlocked").hidden = !unlocked;
  $("dirty").hidden = !dirty;
  $("save-btn").disabled = !dirty;
  if (!unlocked) return;

  const list = $("accounts");
  $("empty").hidden = snap.accounts.length > 0;

  // Rebuild only when the set of accounts changes; otherwise update in place.
  if (list.children.length !== snap.accounts.length ||
      snap.accounts.some((a, i) => list.children[i].dataset.label !== a.label)) {
    list.replaceChildren(...snap.accounts.map((a, i) => {
      const li = document.createElement("li");
      li.className = "acct";
      li.dataset.label = a.label;
      li.innerHTML = `
        <div class="label"></div>
        <div class="code" title="Click to copy"></div>
        <div class="side">
          <span class="secs"></span>
          <button class="copy ghost">Copy</button>
          <button class="rm ghost" title="Remove">✕</button>
        </div>
        <div class="bar"><i></i></div>`;
      li.querySelector(".label").textContent = a.label;
      const doCopy = async () => {
        const code = li.dataset.code;
        await copy(code);
        status(`Copied code for ${a.label}.`, "ok");
      };
      li.querySelector(".code").addEventListener("click", doCopy);
      li.querySelector(".copy").addEventListener("click", doCopy);
      li.querySelector(".rm").addEventListener("click", () => removeAccount(i, a.label));
      return li;
    }));
  }
  snap.accounts.forEach((a, i) => {
    const li = list.children[i];
    li.dataset.code = a.code;
    const codeEl = li.querySelector(".code");
    codeEl.textContent = groupCode(a.code);
    codeEl.classList.toggle("low", a.remaining <= 5);
    li.querySelector(".secs").textContent = `${a.remaining}s`;
    li.querySelector(".bar > i").style.width = `${(a.remaining / a.period) * 100}%`;
  });
}

function startTicker() {
  stopTicker();
  ticker = setInterval(async () => {
    if (unlocked && !dirty && Date.now() - lastInput > AUTO_LOCK_MS) {
      await lock("Locked after 2 minutes of inactivity.");
      return;
    }
    render(await invoke("codes"));
  }, 1000);
}

function stopTicker() {
  if (ticker) clearInterval(ticker);
  ticker = null;
}

async function unlock(e) {
  e.preventDefault();
  const pin = $("pin").value;
  if (!pin) return;
  try {
    const snap = await withTouch("Touch your key to unlock…", () => invoke("unlock", { pin }));
    $("pin").value = "";
    $("create-box").hidden = true;
    lastInput = Date.now();
    render(snap);
    startTicker();
    status(`Unlocked: ${snap.accounts.length} account(s).`, "ok");
  } catch (err) {
    if (err && err.no_vault) {
      $("create-box").hidden = false;
      status("No vault found on this key.");
    } else {
      status(`Error: ${errText(err)}`, "error");
    }
  }
}

async function createVault() {
  const pin = $("pin").value;
  if (!pin) {
    status("Enter the key PIN first.", "error");
    $("pin").focus();
    return;
  }
  try {
    await withTouch("Touch your key to create the vault…", () => invoke("create_vault", { pin }));
    $("create-box").hidden = true;
    status("Vault created. Unlocking…", "ok");
    $("unlock-form").requestSubmit();
  } catch (err) {
    status(`Error: ${errText(err)}`, "error");
  }
}

async function addAccount(e) {
  e.preventDefault();
  try {
    const snap = await invoke("add_account", { label: $("label").value, secret: $("secret").value });
    $("label").value = "";
    $("secret").value = "";
    $("secret").type = "password";
    $("reveal").textContent = "Show";
    render(snap);
    status("Account added. Click “Save to key” to store it on the key.", "ok");
  } catch (err) {
    status(`Error: ${errText(err)}`, "error");
  }
}

async function removeAccount(index, label) {
  if (!confirm(`Remove “${label}”? It is deleted from the key on the next save.`)) return;
  try {
    render(await invoke("remove_account", { index }));
    status(`Removed ${label}. Save to apply.`);
  } catch (err) {
    status(`Error: ${errText(err)}`, "error");
  }
}

async function save() {
  try {
    const r = await withTouch("Saving to key…", () => invoke("save"));
    render(await invoke("codes"));
    status(`Saved and verified on the key (${r.used} of ${r.capacity} bytes of largeBlob in use).`, "ok");
  } catch (err) {
    status(`Save failed: ${errText(err)}`, "error");
  }
}

async function lock(message = "Locked.") {
  stopTicker();
  await invoke("lock");
  $("accounts").replaceChildren();
  render({ unlocked: false, dirty: false, accounts: [] });
  status(message);
  $("pin").focus();
}

// Pasting an otpauth:// URI into the secret field fills the label from it.
$("secret").addEventListener("input", () => {
  const v = $("secret").value.trim();
  if (v.startsWith("otpauth://") && !$("label").value) {
    try {
      const u = new URL(v);
      const issuer = u.searchParams.get("issuer");
      let label = decodeURIComponent(u.pathname.replace(/^\/+/, ""));
      if (issuer && !label.includes(":")) label = `${issuer}:${label}`;
      $("label").value = label;
    } catch { /* leave it to the Rust parser to report */ }
  }
});

$("reveal").addEventListener("click", () => {
  const s = $("secret");
  s.type = s.type === "password" ? "text" : "password";
  $("reveal").textContent = s.type === "password" ? "Show" : "Hide";
});

$("unlock-form").addEventListener("submit", unlock);
$("create-btn").addEventListener("click", createVault);
$("add-form").addEventListener("submit", addAccount);
$("save-btn").addEventListener("click", save);
$("lock-btn").addEventListener("click", () => lock());
for (const ev of ["keydown", "pointerdown", "pointermove", "wheel"]) {
  window.addEventListener(ev, () => { lastInput = Date.now(); }, { passive: true });
}
window.addEventListener("beforeunload", (e) => {
  if (dirty) { e.preventDefault(); e.returnValue = ""; }
});

$("pin").focus();
