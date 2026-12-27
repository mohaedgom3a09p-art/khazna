import {
  containerInfo,
  decryptBytes,
  encryptBytes,
  encryptedName,
  originalName,
} from "./crypto.js";
import { estimate, strengthColor } from "./strength.js";

const state = {
  mode: "encrypt",
  file: null,
  busy: false,
  objectUrl: null,
};

const MESSAGES = {
  "wrong-password": "كلمة السر غلط، أو الملف اتعدّل.",
  tampered: "الملف اتغيّر بعد ما اتشفر.",
  "bad-format": "ده مش ملف خزنة.",
  "bad-version": "الملف ده بنسخة مش مدعومة هنا.",
  truncated: "الملف ناقص، اتقطع في النص.",
  "trailing-data": "في بيانات زيادة في آخر الملف.",
  "empty-password": "اكتب كلمة سر الأول.",
};

const byId = (id) => document.getElementById(id);
let toastTimer = null;

function toast(message) {
  const node = byId("toast");
  node.textContent = message;
  node.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => node.classList.remove("show"), 2600);
}

function setStatus(text, mode) {
  const node = byId("status");
  node.textContent = text;
  node.className = `status ${mode || ""}`;
}

function humanSize(bytes) {
  if (bytes < 1024) return `${bytes} بايت`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} كيلو`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} ميجا`;
}

function refreshRunButton() {
  const ready = Boolean(state.file) && byId("password").value.length > 0 && !state.busy;
  byId("run").disabled = !ready;
}

function paintMeter() {
  const meter = byId("meter");
  if (state.mode !== "encrypt") {
    meter.hidden = true;
    return;
  }
  const value = byId("password").value;
  if (!value) {
    meter.hidden = true;
    return;
  }
  meter.hidden = false;
  const result = estimate(value);
  const fill = byId("meterFill");
  fill.style.width = `${Math.max(6, (result.score + 1) * 20)}%`;
  fill.style.background = strengthColor(result.score);
  byId("meterLabel").textContent = result.label;
  byId("meterBits").textContent = `~${result.bits} بت`;
  byId("advice").innerHTML = result.suggestions
    .slice(0, 3)
    .map((line) => `<li>${line.replaceAll("<", "&lt;")}</li>`)
    .join("");
}

function setMode(mode) {
  state.mode = mode;
  byId("tabEncrypt").classList.toggle("active", mode === "encrypt");
  byId("tabDecrypt").classList.toggle("active", mode === "decrypt");
  byId("passwordLabel").textContent = mode === "encrypt" ? "كلمة السر" : "كلمة السر اللي شفّرت بيها";
  byId("run").textContent = mode === "encrypt" ? "شفّر الملف" : "فك التشفير";
  byId("dropHint").textContent =
    mode === "encrypt"
      ? "أي نوع ملف. الملف بيتشفر جوه المتصفح، ومش بيطلع من جهازك."
      : "اختار ملف بامتداد .khz";
  byId("file").setAttribute("accept", mode === "encrypt" ? "" : ".khz");
  byId("result").hidden = true;
  byId("error").textContent = "";
  paintMeter();
  refreshRunButton();
}

function showPicked() {
  const node = byId("picked");
  if (!state.file) {
    node.hidden = true;
    return;
  }
  node.hidden = false;
  node.textContent = `${state.file.name} · ${humanSize(state.file.size)}`;
}

function pickFile(file) {
  state.file = file || null;
  byId("result").hidden = true;
  byId("error").textContent = "";
  showPicked();
  refreshRunButton();
}

function download(bytes, name) {
  if (state.objectUrl) URL.revokeObjectURL(state.objectUrl);
  const blob = new Blob([bytes], { type: "application/octet-stream" });
  state.objectUrl = URL.createObjectURL(blob);
  const link = byId("download");
  link.href = state.objectUrl;
  link.download = name;
  link.textContent = `نزّل ${name}`;
}

function showResult(title, meta, bytes, name) {
  byId("result").hidden = false;
  byId("resultTitle").textContent = title;
  byId("resultMeta").textContent = meta;
  download(bytes, name);
}

async function run() {
  if (state.busy || !state.file) return;
  const password = byId("password").value;
  if (!password) {
    byId("error").textContent = "اكتب كلمة سر الأول.";
    return;
  }

  state.busy = true;
  refreshRunButton();
  byId("error").textContent = "";
  byId("progress").hidden = false;
  byId("fill").style.width = "10%";
  setStatus(state.mode === "encrypt" ? "بيشفّر" : "بيفك التشفير", "busy");

  try {
    const buffer = new Uint8Array(await state.file.arrayBuffer());
    byId("fill").style.width = "45%";

    if (state.mode === "encrypt") {
      const sealed = await encryptBytes(buffer, password);
      byId("fill").style.width = "100%";
      const info = containerInfo(sealed);
      const name = encryptedName(state.file.name);
      showResult(
        "اتشفر",
        `${name} · ${humanSize(sealed.length)} · ${info.chunkCount} جزء · ${info.iterations.toLocaleString("en")} دورة`,
        sealed,
        name
      );
      setStatus("خلص", "done");
    } else {
      const opened = await decryptBytes(buffer, password);
      byId("fill").style.width = "100%";
      const name = originalName(state.file.name);
      showResult("اتفك", `${name} · ${humanSize(opened.length)}`, opened, name);
      setStatus("خلص", "done");
    }
  } catch (error) {
    byId("error").textContent = MESSAGES[error.code] || error.message || "حصلت مشكلة، جرب تاني.";
    setStatus("وقف", "");
  } finally {
    state.busy = false;
    byId("progress").hidden = true;
    byId("fill").style.width = "0%";
    refreshRunButton();
  }
}

function wire() {
  byId("tabEncrypt").addEventListener("click", () => setMode("encrypt"));
  byId("tabDecrypt").addEventListener("click", () => setMode("decrypt"));

  byId("pick").addEventListener("click", () => byId("file").click());
  byId("file").addEventListener("change", (event) => {
    pickFile(event.target.files?.[0]);
    event.target.value = "";
  });

  const drop = byId("drop");
  for (const name of ["dragenter", "dragover"]) {
    drop.addEventListener(name, (event) => {
      event.preventDefault();
      drop.classList.add("over");
    });
  }
  for (const name of ["dragleave", "drop"]) {
    drop.addEventListener(name, (event) => {
      event.preventDefault();
      drop.classList.remove("over");
    });
  }
  drop.addEventListener("drop", (event) => {
    const file = event.dataTransfer?.files?.[0];
    if (file) pickFile(file);
  });

  byId("password").addEventListener("input", () => {
    paintMeter();
    refreshRunButton();
  });

  byId("reveal").addEventListener("click", () => {
    const input = byId("password");
    const showing = input.type === "text";
    input.type = showing ? "password" : "text";
    byId("reveal").textContent = showing ? "إظهار" : "إخفاء";
  });

  byId("run").addEventListener("click", run);
}

async function registerServiceWorker() {
  if (!("serviceWorker" in navigator)) return;
  try {
    await navigator.serviceWorker.register("./sw.js", { scope: "./" });
  } catch (error) {
    toast("بيشتغل عادي، بس مش هيتحفظ للاستخدام أوفلاين");
  }
}

function boot() {
  wire();
  setMode("encrypt");
  registerServiceWorker();
}

boot();
