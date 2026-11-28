(function () {
  const $ = (id) => document.getElementById(id);

  const MODES = {
    url:      { button: "Scan URL" },
    file:     { button: "Scan file",     label: "File",     accept: "",                                                        hint: "Any file type, up to 32 MB" },
    image:    { button: "Scan image",    label: "Image",    accept: "image/*,.svg",                                            hint: "JPG, PNG, GIF, WebP, SVG. Up to 32 MB" },
    document: { button: "Scan document", label: "Document", accept: ".pdf,.doc,.docx,.xls,.xlsx,.ppt,.pptx,.txt,.rtf,.odt,.csv", hint: "PDF, Word, Excel, PowerPoint, text. Up to 32 MB" },
  };

  // The free VirusTotal key allows 4 requests per minute, so poll gently.
  const FIRST_POLL_MS = 8000;
  const POLL_MS = 15000;

  let mode = "url";
  let pollTimer = null;
  let failures = 0;

  const form = $("scan-form");
  const fileInput = $("file");
  const drop = $("drop");

  function setMode(next) {
    mode = next;
    document.querySelectorAll(".tabs button").forEach((b) =>
      b.setAttribute("aria-selected", String(b.dataset.mode === next))
    );
    const isUrl = next === "url";
    $("url-field").hidden = !isUrl;
    $("file-field").hidden = isUrl;
    $("submit").textContent = MODES[next].button;
    if (!isUrl) {
      $("file-label").textContent = MODES[next].label;
      fileInput.accept = MODES[next].accept;
      $("drop-hint").textContent = MODES[next].hint;
    }
    clearFile();
    showError("");
  }

  function clearFile() {
    fileInput.value = "";
    drop.classList.remove("has-file");
    $("drop-text").textContent = "Drop a file here or click to choose";
  }

  function showError(msg) {
    const el = $("error");
    el.textContent = msg;
    el.hidden = !msg;
  }

  function setBusy(busy) {
    $("submit").disabled = busy;
    $("progress").hidden = !busy;
    if (busy) $("result").hidden = true;
  }

  function stopPolling() {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = null;
  }

  document.querySelectorAll(".tabs button").forEach((b) =>
    b.addEventListener("click", () => setMode(b.dataset.mode))
  );

  fileInput.addEventListener("change", () => {
    const f = fileInput.files[0];
    drop.classList.toggle("has-file", !!f);
    $("drop-text").textContent = f ? f.name : "Drop a file here or click to choose";
  });

  ["dragenter", "dragover"].forEach((ev) =>
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("over"); })
  );
  ["dragleave", "drop"].forEach((ev) =>
    drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("over"); })
  );
  drop.addEventListener("drop", (e) => {
    if (e.dataTransfer.files.length) {
      fileInput.files = e.dataTransfer.files;
      fileInput.dispatchEvent(new Event("change"));
    }
  });

  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    showError("");
    stopPolling();

    let request;
    if (mode === "url") {
      const url = $("url").value.trim();
      if (!/^https?:\/\/\S+$/i.test(url)) {
        showError("Enter a full URL starting with http:// or https://");
        return;
      }
      $("progress-title").textContent = "Sending the URL";
      request = fetch("/api/scan/url", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url }),
      });
    } else {
      const f = fileInput.files[0];
      if (!f) { showError("Choose a file first."); return; }
      const body = new FormData();
      body.append("file", f);
      body.append("kind", mode);
      $("progress-title").textContent = "Uploading " + f.name;
      request = fetch("/api/scan/file", { method: "POST", body });
    }

    setBusy(true);
    try {
      const res = await request;
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Something went wrong.");
      $("progress-title").textContent = "Scanning";
      failures = 0;
      pollTimer = setTimeout(() => poll(data.analysis_id), FIRST_POLL_MS);
    } catch (err) {
      setBusy(false);
      showError(err.message);
    }
  });

  async function poll(id) {
    try {
      const res = await fetch("/api/analysis/" + encodeURIComponent(id));
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Something went wrong.");
      failures = 0;

      if (data.status === "completed") {
        setBusy(false);
        renderResult(data);
        return;
      }
      pollTimer = setTimeout(() => poll(id), POLL_MS);
    } catch (err) {
      failures += 1;
      if (failures >= 4) {
        setBusy(false);
        showError(err.message);
        return;
      }
      pollTimer = setTimeout(() => poll(id), POLL_MS);
    }
  }

  const VERDICTS = {
    malicious:  { title: "Malicious",           note: "One or more engines flagged this as dangerous. Do not open it." },
    suspicious: { title: "Suspicious",          note: "Some engines found this suspicious. Be careful and avoid opening it." },
    clean:      { title: "No threats detected", note: "No engine flagged this. That is a good sign, not a guarantee." },
  };

  function renderResult(data) {
    const s = data.stats;
    const total = s.malicious + s.suspicious + s.harmless + s.undetected;
    const hits = s.malicious + s.suspicious;
    const v = VERDICTS[data.verdict];

    const box = $("result");
    box.className = "panel result " + data.verdict;
    $("ring").className = "ring " + data.verdict;
    $("verdict-title").textContent = v.title;
    $("verdict-note").textContent = v.note;
    $("ring-num").textContent = hits;
    $("ring-of").textContent = "of " + total;
    $("c-mal").textContent = s.malicious;
    $("c-sus").textContent = s.suspicious;
    $("c-har").textContent = s.harmless;
    $("c-und").textContent = s.undetected;

    // Ring fills in proportion to engines that flagged it (a tiny sliver if clean).
    const circumference = 326.7;
    const ratio = total ? hits / total : 0;
    const arc = $("arc");
    arc.style.strokeDashoffset = circumference;
    requestAnimationFrame(() => {
      arc.style.strokeDashoffset = circumference * (1 - (hits ? Math.max(ratio, 0.04) : 1));
    });

    const list = $("flagged");
    list.replaceChildren();
    data.flagged.forEach((f) => {
      const li = document.createElement("li");
      const a = document.createElement("span");
      const b = document.createElement("span");
      a.textContent = f.engine;
      b.textContent = f.result;
      li.append(a, b);
      list.appendChild(li);
    });
    $("flagged-wrap").hidden = data.flagged.length === 0;

    const link = $("vt-link");
    link.hidden = !data.link;
    if (data.link) link.href = data.link;

    box.hidden = false;
    box.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  setMode("url");
})();