(() => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";
  const fileListEl = document.getElementById("fileList");
  const breadcrumbsEl = document.getElementById("breadcrumbs");
  const searchInput = document.getElementById("searchInput");
  const refreshBtn = document.getElementById("refreshBtn");
  const mkdirBtn = document.getElementById("mkdirBtn");
  const fileInput = document.getElementById("fileInput");
  const dropZone = document.getElementById("dropZone");
  const statusBanner = document.getElementById("statusBanner");
  const toastEl = document.getElementById("toast");

  let currentPath = "/";
  let currentEntries = [];
  let toastTimer = null;

  function showToast(message) {
    toastEl.textContent = message;
    toastEl.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 3200);
  }

  function setStatus(message) {
    if (!message) {
      statusBanner.textContent = "";
      statusBanner.classList.add("hidden");
      return;
    }
    statusBanner.textContent = message;
    statusBanner.classList.remove("hidden");
  }

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const value = bytes / Math.pow(1024, idx);
    return `${value.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  async function apiJson(url, options = {}) {
    const headers = {
      "X-CSRF-Token": csrfToken,
      ...(options.headers || {}),
    };
    const response = await fetch(url, { ...options, headers });
    if (response.status === 401) {
      window.location.href = "/login";
      throw new Error("Session expired.");
    }
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.detail || `Request failed (${response.status})`);
    }
    return data;
  }

  function renderBreadcrumbs() {
    breadcrumbsEl.innerHTML = "";
    const rootBtn = document.createElement("button");
    rootBtn.type = "button";
    rootBtn.className = "crumb-btn";
    rootBtn.textContent = "Drive";
    rootBtn.addEventListener("click", () => loadDirectory("/"));
    breadcrumbsEl.appendChild(rootBtn);

    const parts = currentPath.split("/").filter(Boolean);
    let accum = "";
    for (const part of parts) {
      accum += `/${part}`;
      const sep = document.createElement("span");
      sep.className = "crumb-sep";
      sep.textContent = "/";
      breadcrumbsEl.appendChild(sep);

      const targetPath = accum;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "crumb-btn";
      btn.textContent = part;
      btn.addEventListener("click", () => loadDirectory(targetPath));
      breadcrumbsEl.appendChild(btn);
    }
  }

  function renderEntries() {
    const query = searchInput.value.trim().toLowerCase();
    const filtered = query
      ? currentEntries.filter((entry) => entry.name.toLowerCase().includes(query))
      : currentEntries;

    fileListEl.innerHTML = "";
    if (!filtered.length) {
      const row = document.createElement("tr");
      const cell = document.createElement("td");
      cell.colSpan = 4;
      cell.className = "empty-cell";
      cell.textContent = query ? "No matching files." : "This folder is empty.";
      row.appendChild(cell);
      fileListEl.appendChild(row);
      return;
    }

    for (const entry of filtered) {
      const row = document.createElement("tr");

      const nameCell = document.createElement("td");
      const nameBtn = document.createElement("button");
      nameBtn.type = "button";
      nameBtn.className = `name-btn ${entry.is_dir ? "folder" : ""}`;
      nameBtn.textContent = `${entry.is_dir ? "📁" : "📄"} ${entry.name}`;
      nameBtn.addEventListener("click", () => {
        if (entry.is_dir) {
          loadDirectory(entry.path);
        } else {
          window.location.href = `/api/download?path=${encodeURIComponent(entry.path)}`;
        }
      });
      nameCell.appendChild(nameBtn);

      const sizeCell = document.createElement("td");
      sizeCell.className = "col-size";
      sizeCell.textContent = entry.is_dir ? "—" : formatBytes(entry.size);

      const dateCell = document.createElement("td");
      dateCell.className = "col-date";
      dateCell.textContent = entry.modified || "—";

      const actionsCell = document.createElement("td");
      actionsCell.className = "col-actions";
      const actionsWrap = document.createElement("div");
      actionsWrap.className = "actions-wrap";

      if (!entry.is_dir) {
        const dlLink = document.createElement("a");
        dlLink.className = "btn btn-secondary btn-sm";
        dlLink.href = `/api/download?path=${encodeURIComponent(entry.path)}`;
        dlLink.textContent = "Download";
        actionsWrap.appendChild(dlLink);
      }

      const renameBtn = document.createElement("button");
      renameBtn.type = "button";
      renameBtn.className = "btn btn-secondary btn-sm";
      renameBtn.textContent = "Rename";
      renameBtn.addEventListener("click", () => handleRename(entry));
      actionsWrap.appendChild(renameBtn);

      const deleteBtn = document.createElement("button");
      deleteBtn.type = "button";
      deleteBtn.className = "btn btn-danger btn-sm";
      deleteBtn.textContent = "Delete";
      deleteBtn.addEventListener("click", () => handleDelete(entry));
      actionsWrap.appendChild(deleteBtn);

      actionsCell.appendChild(actionsWrap);
      row.append(nameCell, sizeCell, dateCell, actionsCell);
      fileListEl.appendChild(row);
    }
  }

  async function loadDirectory(path) {
    setStatus("Loading folder...");
    try {
      const data = await apiJson(`/api/files?path=${encodeURIComponent(path)}`);
      currentPath = data.path;
      currentEntries = data.entries;
      renderBreadcrumbs();
      renderEntries();
      setStatus("");
    } catch (err) {
      setStatus(`Error: ${err.message}`);
    }
  }

  async function handleUploadFiles(files) {
    const fileList = Array.from(files || []);
    if (!fileList.length) return;

    for (let i = 0; i < fileList.length; i++) {
      const file = fileList[i];
      setStatus(`Uploading ${i + 1}/${fileList.length}: ${file.name}...`);
      const formData = new FormData();
      formData.append("path", currentPath);
      formData.append("file", file);
      try {
        await apiJson("/api/upload", { method: "POST", body: formData });
      } catch (err) {
        setStatus("");
        showToast(`Upload failed (${file.name}): ${err.message}`);
        return;
      }
    }

    setStatus("");
    showToast(`Uploaded ${fileList.length} file(s).`);
    await loadDirectory(currentPath);
  }

  async function handleCreateFolder() {
    const name = window.prompt("New folder name:");
    if (!name || !name.trim()) return;
    try {
      await apiJson("/api/mkdir", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: currentPath, name: name.trim() }),
      });
      showToast(`Created folder "${name.trim()}".`);
      await loadDirectory(currentPath);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function handleRename(entry) {
    const newName = window.prompt(`Rename "${entry.name}" to:`, entry.name);
    if (!newName || !newName.trim() || newName.trim() === entry.name) return;
    try {
      await apiJson("/api/rename", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: entry.path, new_name: newName.trim() }),
      });
      showToast(`Renamed to "${newName.trim()}".`);
      await loadDirectory(currentPath);
    } catch (err) {
      showToast(err.message);
    }
  }

  async function handleDelete(entry) {
    const kind = entry.is_dir ? "empty folder" : "file";
    if (!window.confirm(`Delete ${kind} "${entry.name}"?`)) return;
    try {
      await apiJson("/api/delete", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ path: entry.path, is_dir: entry.is_dir }),
      });
      showToast(`Deleted "${entry.name}".`);
      await loadDirectory(currentPath);
    } catch (err) {
      showToast(err.message);
    }
  }

  searchInput.addEventListener("input", renderEntries);
  refreshBtn.addEventListener("click", () => loadDirectory(currentPath));
  mkdirBtn.addEventListener("click", handleCreateFolder);
  fileInput.addEventListener("change", (event) => {
    handleUploadFiles(event.target.files);
    fileInput.value = "";
  });

  dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone.addEventListener("dragleave", () => {
    dropZone.classList.remove("drag-over");
  });
  dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropZone.classList.remove("drag-over");
    handleUploadFiles(event.dataTransfer.files);
  });

  loadDirectory("/");
})();
