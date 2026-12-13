(() => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

  // DOM references
  const driveContent = document.getElementById("driveContent");
  const breadcrumbsEl = document.getElementById("breadcrumbs");
  const searchInput = document.getElementById("searchInput");
  const clearSearchBtn = document.getElementById("clearSearchBtn");
  const sortSelect = document.getElementById("sortSelect");
  const refreshBtn = document.getElementById("refreshBtn");
  const viewToggleBtn = document.getElementById("viewToggleBtn");
  const viewToggleIcon = document.getElementById("viewToggleIcon");
  const themeToggleBtn = document.getElementById("themeToggleBtn");
  const themeToggleIcon = document.getElementById("themeToggleIcon");
  const securityBtn = document.getElementById("securityBtn");
  const sidebarSecurityBtn = document.getElementById("sidebarSecurityBtn");

  const sidebar = document.getElementById("sidebar");
  const sidebarBackdrop = document.getElementById("sidebarBackdrop");
  const menuToggleBtn = document.getElementById("menuToggleBtn");
  const brandHomeBtn = document.getElementById("brandHomeBtn");
  const navItems = Array.from(document.querySelectorAll(".nav-item"));

  const newMenuBtn = document.getElementById("newMenuBtn");
  const newMenu = document.getElementById("newMenu");
  const mobileFab = document.getElementById("mobileFab");
  const menuNewFolder = document.getElementById("menuNewFolder");
  const menuUploadFiles = document.getElementById("menuUploadFiles");
  const menuUploadFolder = document.getElementById("menuUploadFolder");
  const fileInput = document.getElementById("fileInput");
  const folderInput = document.getElementById("folderInput");

  const accountBtn = document.getElementById("accountBtn");
  const accountMenu = document.getElementById("accountMenu");

  const selectionBar = document.getElementById("selectionBar");
  const selectionCount = document.getElementById("selectionCount");
  const clearSelectionBtn = document.getElementById("clearSelectionBtn");
  const selDownloadBtn = document.getElementById("selDownloadBtn");
  const selMoveBtn = document.getElementById("selMoveBtn");
  const selRenameBtn = document.getElementById("selRenameBtn");
  const selDeleteBtn = document.getElementById("selDeleteBtn");
  const zipForm = document.getElementById("zipForm");
  const zipPathsInput = document.getElementById("zipPathsInput");

  const dropZone = document.getElementById("dropZone");
  const dragOverlay = document.getElementById("dragOverlay");
  const statusBanner = document.getElementById("statusBanner");

  const uploadPanel = document.getElementById("uploadPanel");
  const uploadPanelTitle = document.getElementById("uploadPanelTitle");
  const uploadList = document.getElementById("uploadList");
  const closeUploadPanel = document.getElementById("closeUploadPanel");

  const previewModal = document.getElementById("previewModal");
  const previewIcon = document.getElementById("previewIcon");
  const previewTitle = document.getElementById("previewTitle");
  const previewMeta = document.getElementById("previewMeta");
  const previewBody = document.getElementById("previewBody");
  const previewPrevBtn = document.getElementById("previewPrevBtn");
  const previewNextBtn = document.getElementById("previewNextBtn");
  const previewDownloadBtn = document.getElementById("previewDownloadBtn");
  const previewCloseBtn = document.getElementById("previewCloseBtn");

  const actionModal = document.getElementById("actionModal");
  const actionModalTitle = document.getElementById("actionModalTitle");
  const actionModalBody = document.getElementById("actionModalBody");
  const actionModalFooter = document.getElementById("actionModalFooter");
  const actionModalClose = document.getElementById("actionModalClose");

  const itemContextMenu = document.getElementById("itemContextMenu");
  const toastEl = document.getElementById("toast");

  // File category extensions
  const IMAGE_EXTS = new Set([".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp", ".ico"]);
  const VIDEO_EXTS = new Set([".mp4", ".m4v", ".webm", ".mov"]);
  const AUDIO_EXTS = new Set([".mp3", ".wav", ".ogg", ".m4a", ".flac", ".aac"]);
  const PDF_EXTS = new Set([".pdf"]);
  const TEXT_EXTS = new Set([
    ".txt", ".md", ".json", ".csv", ".log", ".py", ".js", ".ts", ".jsx", ".tsx",
    ".html", ".htm", ".css", ".xml", ".yaml", ".yml", ".sh", ".ini", ".conf",
    ".env", ".svg", ".sql", ".java", ".c", ".cpp", ".h", ".go", ".rs", ".toml"
  ]);

  // State
  let currentPath = "/";
  let currentEntries = [];
  let selectedPaths = new Set();
  let activeFilter = "all";
  let viewMode = localStorage.getItem("nas_view") || "grid";
  let themeMode = localStorage.getItem("nas_theme") || "light";
  let previewFilesList = [];
  let previewIndex = -1;
  let toastTimer = null;

  // Apply saved theme & view icon
  function applyTheme(mode) {
    themeMode = mode;
    document.documentElement.setAttribute("data-theme", mode);
    themeToggleIcon.textContent = mode === "dark" ? "☀️" : "🌙";
    localStorage.setItem("nas_theme", mode);
  }
  applyTheme(themeMode);

  function updateViewIcon() {
    viewToggleIcon.textContent = viewMode === "grid" ? "☰" : "⊞";
  }
  updateViewIcon();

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

  function extOf(name) {
    const idx = name.lastIndexOf(".");
    return idx >= 0 ? name.slice(idx).toLowerCase() : "";
  }

  function fileCategory(entry) {
    if (entry.is_dir) return "folder";
    const ext = extOf(entry.name);
    if (IMAGE_EXTS.has(ext)) return "image";
    if (VIDEO_EXTS.has(ext)) return "video";
    if (AUDIO_EXTS.has(ext)) return "audio";
    if (PDF_EXTS.has(ext) || TEXT_EXTS.has(ext) || ext === ".doc" || ext === ".docx") return "document";
    return "other";
  }

  function iconForEntry(entry) {
    if (entry.is_dir) return "📁";
    const ext = extOf(entry.name);
    if (IMAGE_EXTS.has(ext)) return "🖼️";
    if (VIDEO_EXTS.has(ext)) return "🎬";
    if (AUDIO_EXTS.has(ext)) return "🎵";
    if (PDF_EXTS.has(ext)) return "📕";
    if (TEXT_EXTS.has(ext)) return "📝";
    if (ext === ".zip" || ext === ".rar" || ext === ".7z" || ext === ".tar" || ext === ".gz") return "🗜️";
    return "📄";
  }

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const value = bytes / Math.pow(1024, idx);
    return `${value.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function closeAllMenus() {
    newMenu.classList.add("hidden");
    accountMenu.classList.add("hidden");
    itemContextMenu.classList.add("hidden");
  }

  function closeSidebarMobile() {
    sidebar.classList.remove("open");
    sidebarBackdrop.classList.add("hidden");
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

  function getFilteredAndSortedEntries() {
    const query = searchInput.value.trim().toLowerCase();
    let list = currentEntries.filter((entry) => {
      if (query && !entry.name.toLowerCase().includes(query)) return false;
      if (activeFilter !== "all" && !entry.is_dir) {
        return fileCategory(entry) === activeFilter;
      }
      if (activeFilter !== "all" && entry.is_dir) {
        return false;
      }
      return true;
    });

    const sortMode = sortSelect.value;
    list.sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      if (sortMode === "name-desc") return b.name.localeCompare(a.name);
      if (sortMode === "size-desc") return b.size - a.size;
      if (sortMode === "size-asc") return a.size - b.size;
      if (sortMode === "date-desc") return (b.modified || "").localeCompare(a.modified || "");
      if (sortMode === "type-asc") return extOf(a.name).localeCompare(extOf(b.name)) || a.name.localeCompare(b.name);
      return a.name.localeCompare(b.name);
    });
    return list;
  }

  function updateSelectionUI() {
    const count = selectedPaths.size;
    if (!count) {
      selectionBar.classList.add("hidden");
      return;
    }
    selectionBar.classList.remove("hidden");
    selectionCount.textContent = `${count} selected`;
    selRenameBtn.classList.toggle("hidden", count !== 1);
  }

  function toggleSelection(entry, checked) {
    if (checked) selectedPaths.add(entry.path);
    else selectedPaths.delete(entry.path);
    updateSelectionUI();
    renderEntries();
  }

  function renderBreadcrumbs() {
    breadcrumbsEl.innerHTML = "";
    const parts = currentPath.split("/").filter(Boolean);

    const rootBtn = document.createElement("button");
    rootBtn.type = "button";
    rootBtn.className = `crumb-btn ${parts.length === 0 ? "current" : ""}`;
    rootBtn.textContent = "My Drive";
    rootBtn.addEventListener("click", () => loadDirectory("/"));
    breadcrumbsEl.appendChild(rootBtn);

    let accum = "";
    parts.forEach((part, idx) => {
      accum += `/${part}`;
      const sep = document.createElement("span");
      sep.className = "crumb-sep";
      sep.textContent = "›";
      breadcrumbsEl.appendChild(sep);

      const targetPath = accum;
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `crumb-btn ${idx === parts.length - 1 ? "current" : ""}`;
      btn.textContent = part;
      btn.addEventListener("click", () => loadDirectory(targetPath));
      breadcrumbsEl.appendChild(btn);
    });
  }

  function openItemContextMenu(entry, anchorEl) {
    closeAllMenus();
    itemContextMenu.innerHTML = "";

    const addOption = (label, onClick, isDanger = false) => {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `menu-item ${isDanger ? "danger" : ""}`;
      btn.textContent = label;
      btn.addEventListener("click", (e) => {
        e.stopPropagation();
        closeAllMenus();
        onClick();
      });
      itemContextMenu.appendChild(btn);
    };

    if (entry.is_dir) {
      addOption("📂 Open folder", () => loadDirectory(entry.path));
      addOption("🗜️ Download as ZIP", () => triggerZipDownload([entry.path]));
    } else {
      addOption("👁️ Preview / View", () => openPreview(entry));
      addOption("⬇️ Download", () => {
        window.location.href = `/api/download?path=${encodeURIComponent(entry.path)}`;
      });
    }

    const div1 = document.createElement("div");
    div1.className = "menu-divider";
    itemContextMenu.appendChild(div1);

    addOption("✏️ Rename", () => openRenameModal(entry));
    addOption("📦 Move to...", () => openMoveModal([entry.path]));
    addOption("🗑️ Delete", () => openDeleteModal([entry]), true);

    const rect = anchorEl.getBoundingClientRect();
    itemContextMenu.classList.remove("hidden");
    const menuWidth = itemContextMenu.offsetWidth || 210;
    const left = Math.min(rect.right - menuWidth, window.innerWidth - menuWidth - 12);
    const top = Math.min(rect.bottom + 4, window.innerHeight - itemContextMenu.offsetHeight - 12);
    itemContextMenu.style.left = `${Math.max(12, left)}px`;
    itemContextMenu.style.top = `${Math.max(12, top)}px`;
  }

  function createItemCheckbox(entry) {
    const cb = document.createElement("input");
    cb.type = "checkbox";
    cb.className = "item-checkbox";
    cb.checked = selectedPaths.has(entry.path);
    cb.setAttribute("aria-label", `Select ${entry.name}`);
    cb.addEventListener("click", (e) => e.stopPropagation());
    cb.addEventListener("change", (e) => toggleSelection(entry, e.target.checked));
    return cb;
  }

  function createMoreButton(entry) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "icon-btn-sm";
    btn.textContent = "⋮";
    btn.setAttribute("aria-label", `Actions for ${entry.name}`);
    btn.addEventListener("click", (e) => {
      e.stopPropagation();
      openItemContextMenu(entry, btn);
    });
    return btn;
  }

  function renderGridView(entries) {
    const folders = entries.filter((e) => e.is_dir);
    const files = entries.filter((e) => !e.is_dir);
    driveContent.innerHTML = "";

    if (folders.length) {
      const heading = document.createElement("div");
      heading.className = "section-heading";
      heading.textContent = "Folders";
      driveContent.appendChild(heading);

      const grid = document.createElement("div");
      grid.className = "grid-folders";
      for (const folder of folders) {
        const card = document.createElement("div");
        card.className = `folder-card ${selectedPaths.has(folder.path) ? "selected" : ""}`;
        card.appendChild(createItemCheckbox(folder));

        const icon = document.createElement("span");
        icon.textContent = "📁";
        card.appendChild(icon);

        const title = document.createElement("div");
        title.className = "card-title";
        title.textContent = folder.name;
        title.title = folder.name;
        card.appendChild(title);

        card.appendChild(createMoreButton(folder));
        card.addEventListener("click", () => loadDirectory(folder.path));
        grid.appendChild(card);
      }
      driveContent.appendChild(grid);
    }

    if (files.length) {
      const heading = document.createElement("div");
      heading.className = "section-heading";
      heading.textContent = "Files";
      driveContent.appendChild(heading);

      const grid = document.createElement("div");
      grid.className = "grid-files";
      for (const file of files) {
        const card = document.createElement("div");
        card.className = `file-card ${selectedPaths.has(file.path) ? "selected" : ""}`;

        const top = document.createElement("div");
        top.className = "card-top";
        top.appendChild(createItemCheckbox(file));
        const title = document.createElement("div");
        title.className = "card-title";
        title.textContent = file.name;
        title.title = file.name;
        top.appendChild(title);
        top.appendChild(createMoreButton(file));

        const previewBox = document.createElement("div");
        previewBox.className = "card-preview-box";
        const ext = extOf(file.name);
        if (IMAGE_EXTS.has(ext) && file.size > 0 && file.size <= 3_000_000) {
          const img = document.createElement("img");
          img.className = "card-thumb";
          img.loading = "lazy";
          img.alt = file.name;
          img.src = `/api/preview?path=${encodeURIComponent(file.path)}`;
          previewBox.appendChild(img);
        } else {
          const iconSpan = document.createElement("span");
          iconSpan.className = "card-type-icon";
          iconSpan.textContent = iconForEntry(file);
          previewBox.appendChild(iconSpan);
        }

        const meta = document.createElement("div");
        meta.className = "card-meta";
        const sizeSpan = document.createElement("span");
        sizeSpan.textContent = formatBytes(file.size);
        const dateSpan = document.createElement("span");
        dateSpan.textContent = file.modified || "";
        meta.append(sizeSpan, dateSpan);

        card.append(top, previewBox, meta);
        card.addEventListener("click", () => openPreview(file));
        grid.appendChild(card);
      }
      driveContent.appendChild(grid);
    }
  }

  function renderListView(entries) {
    driveContent.innerHTML = "";
    const table = document.createElement("table");
    table.className = "file-table";

    const thead = document.createElement("thead");
    const headRow = document.createElement("tr");
    const checkTh = document.createElement("th");
    checkTh.className = "col-check";
    const selectAllCb = document.createElement("input");
    selectAllCb.type = "checkbox";
    selectAllCb.className = "item-checkbox";
    selectAllCb.checked = entries.length > 0 && entries.every((e) => selectedPaths.has(e.path));
    selectAllCb.addEventListener("change", (e) => {
      if (e.target.checked) entries.forEach((item) => selectedPaths.add(item.path));
      else entries.forEach((item) => selectedPaths.delete(item.path));
      updateSelectionUI();
      renderEntries();
    });
    checkTh.appendChild(selectAllCb);

    const nameTh = document.createElement("th");
    nameTh.textContent = "Name";
    const sizeTh = document.createElement("th");
    sizeTh.className = "col-size";
    sizeTh.textContent = "Size";
    const dateTh = document.createElement("th");
    dateTh.className = "col-date";
    dateTh.textContent = "Modified";
    const actionsTh = document.createElement("th");
    actionsTh.className = "col-actions";
    headRow.append(checkTh, nameTh, sizeTh, dateTh, actionsTh);
    thead.appendChild(headRow);

    const tbody = document.createElement("tbody");
    for (const entry of entries) {
      const row = document.createElement("tr");
      if (selectedPaths.has(entry.path)) row.classList.add("selected");

      const c1 = document.createElement("td");
      c1.className = "col-check";
      c1.appendChild(createItemCheckbox(entry));

      const c2 = document.createElement("td");
      const wrap = document.createElement("div");
      wrap.className = "row-name-wrap";
      const iconSpan = document.createElement("span");
      iconSpan.textContent = iconForEntry(entry);
      const nameSpan = document.createElement("span");
      nameSpan.className = "row-name";
      nameSpan.textContent = entry.name;
      wrap.append(iconSpan, nameSpan);
      c2.appendChild(wrap);

      const c3 = document.createElement("td");
      c3.className = "col-size";
      c3.textContent = entry.is_dir ? "—" : formatBytes(entry.size);

      const c4 = document.createElement("td");
      c4.className = "col-date";
      c4.textContent = entry.modified || "—";

      const c5 = document.createElement("td");
      c5.className = "col-actions";
      c5.appendChild(createMoreButton(entry));

      row.append(c1, c2, c3, c4, c5);
      row.addEventListener("click", () => {
        if (entry.is_dir) loadDirectory(entry.path);
        else openPreview(entry);
      });
      tbody.appendChild(row);
    }

    table.append(thead, tbody);
    driveContent.appendChild(table);
  }

  function renderEntries() {
    const entries = getFilteredAndSortedEntries();
    if (!entries.length) {
      driveContent.innerHTML = "";
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = searchInput.value.trim() || activeFilter !== "all"
        ? "No matching items in this folder."
        : "This folder is empty. Drag and drop files or click + New to upload.";
      driveContent.appendChild(empty);
      return;
    }
    if (viewMode === "grid") renderGridView(entries);
    else renderListView(entries);
  }

  async function loadDirectory(path) {
    setStatus("Loading folder...");
    selectedPaths.clear();
    updateSelectionUI();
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

  // --- Preview / Viewer ---
  async function openPreview(entry) {
    const visibleFiles = getFilteredAndSortedEntries().filter((e) => !e.is_dir);
    previewFilesList = visibleFiles;
    previewIndex = visibleFiles.findIndex((e) => e.path === entry.path);
    await renderPreviewEntry(entry);
  }

  async function renderPreviewEntry(entry) {
    previewIcon.textContent = iconForEntry(entry);
    previewTitle.textContent = entry.name;
    previewMeta.textContent = `${formatBytes(entry.size)}${entry.modified ? ` · ${entry.modified}` : ""}`;
    previewDownloadBtn.href = `/api/download?path=${encodeURIComponent(entry.path)}`;
    previewPrevBtn.disabled = previewIndex <= 0;
    previewNextBtn.disabled = previewIndex < 0 || previewIndex >= previewFilesList.length - 1;
    previewBody.innerHTML = "";
    previewModal.classList.remove("hidden");

    const ext = extOf(entry.name);
    const previewUrl = `/api/preview?path=${encodeURIComponent(entry.path)}`;

    if (IMAGE_EXTS.has(ext)) {
      const img = document.createElement("img");
      img.className = "preview-img";
      img.alt = entry.name;
      img.src = previewUrl;
      img.addEventListener("click", () => img.classList.toggle("zoomed"));
      previewBody.appendChild(img);
      return;
    }

    if (PDF_EXTS.has(ext)) {
      const frame = document.createElement("iframe");
      frame.className = "preview-frame";
      frame.title = entry.name;
      frame.src = previewUrl;
      previewBody.appendChild(frame);
      return;
    }

    if (VIDEO_EXTS.has(ext)) {
      const video = document.createElement("video");
      video.className = "preview-video";
      video.controls = true;
      video.playsInline = true;
      video.preload = "metadata";
      video.src = previewUrl;
      previewBody.appendChild(video);
      return;
    }

    if (AUDIO_EXTS.has(ext)) {
      const card = document.createElement("div");
      card.className = "preview-audio-card";
      const label = document.createElement("div");
      label.textContent = `🎵 ${entry.name}`;
      const audio = document.createElement("audio");
      audio.controls = true;
      audio.preload = "metadata";
      audio.style.width = "100%";
      audio.src = previewUrl;
      card.append(label, audio);
      previewBody.appendChild(card);
      return;
    }

    if (TEXT_EXTS.has(ext)) {
      const loading = document.createElement("div");
      loading.textContent = "Loading text preview...";
      previewBody.appendChild(loading);
      try {
        const res = await apiJson(`/api/preview-text?path=${encodeURIComponent(entry.path)}`);
        previewBody.innerHTML = "";
        if (res.is_binary) {
          renderPreviewFallback(entry, "This file contains binary data.");
          return;
        }
        const wrap = document.createElement("div");
        wrap.className = "preview-text-wrap";

        const bar = document.createElement("div");
        bar.className = "preview-text-bar";
        const info = document.createElement("span");
        info.textContent = res.truncated ? "Showing first 256 KB (truncated)" : "Full text preview";
        const copyBtn = document.createElement("button");
        copyBtn.type = "button";
        copyBtn.className = "btn btn-secondary btn-sm";
        copyBtn.textContent = "Copy";
        copyBtn.addEventListener("click", async () => {
          await navigator.clipboard?.writeText(res.content);
          showToast("Copied text to clipboard.");
        });
        bar.append(info, copyBtn);

        const pre = document.createElement("pre");
        pre.className = "preview-code";
        const code = document.createElement("code");
        code.textContent = res.content;
        pre.appendChild(code);

        wrap.append(bar, pre);
        previewBody.appendChild(wrap);
      } catch (err) {
        previewBody.innerHTML = "";
        renderPreviewFallback(entry, err.message);
      }
      return;
    }

    renderPreviewFallback(entry, "Direct browser preview is not supported for this file format.");
  }

  function renderPreviewFallback(entry, message) {
    const box = document.createElement("div");
    box.className = "preview-fallback";
    const icon = document.createElement("div");
    icon.style.fontSize = "2.5rem";
    icon.textContent = iconForEntry(entry);
    const msg = document.createElement("div");
    msg.textContent = message;
    const dl = document.createElement("a");
    dl.className = "btn btn-primary";
    dl.href = `/api/download?path=${encodeURIComponent(entry.path)}`;
    dl.textContent = "Download File";
    box.append(icon, msg, dl);
    previewBody.appendChild(box);
  }

  function closePreview() {
    previewBody.innerHTML = "";
    previewModal.classList.add("hidden");
  }

  // --- Action Modals ---
  function openModal(title, bodyBuilder, footerButtons) {
    actionModalTitle.textContent = title;
    actionModalBody.innerHTML = "";
    actionModalFooter.innerHTML = "";
    bodyBuilder(actionModalBody);

    for (const btnCfg of footerButtons) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = `btn ${btnCfg.variant || "btn-secondary"}`;
      btn.textContent = btnCfg.label;
      btn.addEventListener("click", btnCfg.onClick);
      actionModalFooter.appendChild(btn);
    }
    actionModal.classList.remove("hidden");
  }

  function closeActionModal() {
    actionModal.classList.add("hidden");
    actionModalBody.innerHTML = "";
    actionModalFooter.innerHTML = "";
  }

  function openNewFolderModal() {
    let inputEl;
    const submit = async () => {
      const name = inputEl.value.trim();
      if (!name) return;
      try {
        await apiJson("/api/mkdir", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: currentPath, name }),
        });
        closeActionModal();
        showToast(`Created folder "${name}".`);
        await loadDirectory(currentPath);
      } catch (err) {
        showToast(err.message);
      }
    };

    openModal("New Folder", (body) => {
      inputEl = document.createElement("input");
      inputEl.type = "text";
      inputEl.className = "modal-input";
      inputEl.placeholder = "Folder name";
      inputEl.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
      body.appendChild(inputEl);
      setTimeout(() => inputEl.focus(), 30);
    }, [
      { label: "Cancel", onClick: closeActionModal },
      { label: "Create", variant: "btn-primary", onClick: submit },
    ]);
  }

  function openRenameModal(entry) {
    let inputEl;
    const submit = async () => {
      const newName = inputEl.value.trim();
      if (!newName || newName === entry.name) return;
      try {
        await apiJson("/api/rename", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ path: entry.path, new_name: newName }),
        });
        closeActionModal();
        showToast(`Renamed to "${newName}".`);
        await loadDirectory(currentPath);
      } catch (err) {
        showToast(err.message);
      }
    };

    openModal("Rename", (body) => {
      inputEl = document.createElement("input");
      inputEl.type = "text";
      inputEl.className = "modal-input";
      inputEl.value = entry.name;
      inputEl.addEventListener("keydown", (e) => { if (e.key === "Enter") submit(); });
      body.appendChild(inputEl);
      setTimeout(() => { inputEl.focus(); inputEl.select(); }, 30);
    }, [
      { label: "Cancel", onClick: closeActionModal },
      { label: "Save", variant: "btn-primary", onClick: submit },
    ]);
  }

  function openMoveModal(paths) {
    let browsePath = currentPath;
    let listContainer;
    let pathLabel;

    async function refreshPicker(target) {
      pathLabel.textContent = `Destination: ${target === "/" ? "My Drive (/)" : target}`;
      listContainer.innerHTML = "<div style='padding:12px'>Loading folders...</div>";
      try {
        const res = await apiJson(`/api/files?path=${encodeURIComponent(target)}`);
        browsePath = res.path;
        pathLabel.textContent = `Destination: ${browsePath === "/" ? "My Drive (/)" : browsePath}`;
        listContainer.innerHTML = "";

        if (browsePath !== "/") {
          const parent = browsePath.slice(0, browsePath.lastIndexOf("/")) || "/";
          const upBtn = document.createElement("button");
          upBtn.type = "button";
          upBtn.className = "folder-picker-item";
          upBtn.textContent = "⬆️ .. (Parent folder)";
          upBtn.addEventListener("click", () => refreshPicker(parent));
          listContainer.appendChild(upBtn);
        }

        const folders = res.entries.filter((e) => e.is_dir && !paths.includes(e.path));
        if (!folders.length && browsePath === "/") {
          const empty = document.createElement("div");
          empty.style.padding = "12px";
          empty.textContent = "No subfolders available.";
          listContainer.appendChild(empty);
          return;
        }
        for (const folder of folders) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "folder-picker-item";
          btn.textContent = `📁 ${folder.name}`;
          btn.addEventListener("click", () => refreshPicker(folder.path));
          listContainer.appendChild(btn);
        }
      } catch (err) {
        listContainer.innerHTML = "";
        const errDiv = document.createElement("div");
        errDiv.style.padding = "12px";
        errDiv.textContent = err.message;
        listContainer.appendChild(errDiv);
      }
    }

    const submitMove = async () => {
      try {
        for (const p of paths) {
          await apiJson("/api/move", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: p, target_dir: browsePath }),
          });
        }
        closeActionModal();
        showToast(`Moved ${paths.length} item(s).`);
        await loadDirectory(currentPath);
      } catch (err) {
        showToast(err.message);
      }
    };

    openModal(`Move ${paths.length} item(s)`, (body) => {
      pathLabel = document.createElement("div");
      pathLabel.style.fontWeight = "600";
      listContainer = document.createElement("div");
      listContainer.className = "folder-picker-list";
      body.append(pathLabel, listContainer);
      refreshPicker(currentPath);
    }, [
      { label: "Cancel", onClick: closeActionModal },
      { label: "Move here", variant: "btn-primary", onClick: submitMove },
    ]);
  }

  function openDeleteModal(entries) {
    const hasDir = entries.some((e) => e.is_dir);
    let recursiveCheckbox = null;

    const confirmDelete = async () => {
      const recursive = Boolean(recursiveCheckbox && recursiveCheckbox.checked);
      try {
        for (const entry of entries) {
          await apiJson("/api/delete", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ path: entry.path, is_dir: entry.is_dir, recursive }),
          });
        }
        closeActionModal();
        showToast(`Deleted ${entries.length} item(s).`);
        await loadDirectory(currentPath);
      } catch (err) {
        showToast(err.message);
      }
    };

    openModal("Confirm Delete", (body) => {
      const msg = document.createElement("p");
      msg.style.margin = "0";
      msg.textContent = entries.length === 1
        ? `Permanently delete "${entries[0].name}" from your NAS drive?`
        : `Permanently delete ${entries.length} selected items from your NAS drive?`;
      body.appendChild(msg);

      if (hasDir) {
        const label = document.createElement("label");
        label.style.display = "flex";
        label.style.alignItems = "center";
        label.style.gap = "8px";
        recursiveCheckbox = document.createElement("input");
        recursiveCheckbox.type = "checkbox";
        const span = document.createElement("span");
        span.textContent = "Delete non-empty folders and all contents inside";
        label.append(recursiveCheckbox, span);
        body.appendChild(label);
      }
    }, [
      { label: "Cancel", onClick: closeActionModal },
      { label: "Delete", variant: "btn-danger", onClick: confirmDelete },
    ]);
  }

  async function openSecurityModal() {
    openModal("Security & Protocols", (body) => {
      body.textContent = "Checking active security posture...";
    }, [{ label: "Close", onClick: closeActionModal }]);

    try {
      const s = await apiJson("/api/security-status");
      actionModalBody.innerHTML = "";
      const rows = [
        ["Browser Transport (HTTPS)", s.https_active ? "Active" : "Local HTTP", s.https_active],
        ["Secure HttpOnly Cookies", s.cookie_secure ? "Enabled" : "Dev Mode", s.cookie_secure],
        ["Current Auth Method", s.auth_method, true],
        ["Password Hashing", s.password_hashing, true],
        ["2FA Authenticator (TOTP)", s.totp_2fa_enabled ? "Enabled" : "Optional (Not set)", s.totp_2fa_enabled],
        ["Google OAuth (PKCE)", s.google_oauth_enabled ? "Enabled" : "Optional (Not set)", s.google_oauth_enabled],
        ["CSRF & Origin Check", s.csrf_and_origin_protection ? "Enforced" : "Off", s.csrf_and_origin_protection],
        ["Login Rate Limiter", s.rate_limiting, true],
        ["Router FTP Encryption", s.ftp_tls_enabled ? "FTPS (TLS)" : "Plain FTP (Router limit)", s.ftp_tls_enabled],
      ];

      for (const [label, value, ok] of rows) {
        const row = document.createElement("div");
        row.className = "sec-row";
        const left = document.createElement("span");
        left.textContent = label;
        const badge = document.createElement("span");
        badge.className = `badge ${ok ? "badge-ok" : "badge-warn"}`;
        badge.textContent = value;
        row.append(left, badge);
        actionModalBody.appendChild(row);
      }
    } catch (err) {
      actionModalBody.textContent = err.message;
    }
  }

  // --- Uploads with XHR Progress ---
  function uploadSingleFile(file, targetDir, rowProgressEl, rowStatusEl) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      xhr.open("POST", "/api/upload");
      xhr.setRequestHeader("X-CSRF-Token", csrfToken);

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable) {
          const pct = Math.round((event.loaded / event.total) * 100);
          rowProgressEl.style.width = `${pct}%`;
          rowStatusEl.textContent = `${pct}%`;
        }
      };

      xhr.onload = () => {
        if (xhr.status === 401) {
          window.location.href = "/login";
          reject(new Error("Session expired"));
          return;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          rowProgressEl.style.width = "100%";
          rowStatusEl.textContent = "✓ Done";
          resolve();
        } else {
          const data = JSON.parse(xhr.responseText || "{}");
          rowStatusEl.textContent = "Failed";
          reject(new Error(data.detail || `HTTP ${xhr.status}`));
        }
      };

      xhr.onerror = () => {
        rowStatusEl.textContent = "Network error";
        reject(new Error("Network error during upload"));
      };

      const formData = new FormData();
      formData.append("path", targetDir);
      formData.append("relative_path", file.webkitRelativePath || "");
      formData.append("file", file);
      xhr.send(formData);
    });
  }

  async function handleUploadFiles(files) {
    const queue = Array.from(files || []);
    if (!queue.length) return;

    uploadPanel.classList.remove("hidden");
    uploadPanelTitle.textContent = `Uploading ${queue.length} item(s)...`;
    uploadList.innerHTML = "";

    let completed = 0;
    let failed = 0;
    const targetDir = currentPath;

    for (const file of queue) {
      const row = document.createElement("div");
      row.className = "upload-row";
      const top = document.createElement("div");
      top.className = "upload-row-top";
      const nameSpan = document.createElement("span");
      nameSpan.className = "upload-filename";
      nameSpan.textContent = file.webkitRelativePath || file.name;
      const statusSpan = document.createElement("span");
      statusSpan.textContent = "0%";
      top.append(nameSpan, statusSpan);

      const track = document.createElement("div");
      track.className = "progress-track";
      const fill = document.createElement("div");
      fill.className = "progress-fill";
      track.appendChild(fill);

      row.append(top, track);
      uploadList.appendChild(row);

      try {
        await uploadSingleFile(file, targetDir, fill, statusSpan);
        completed++;
      } catch (err) {
        failed++;
        showToast(`Upload failed (${file.name}): ${err.message}`);
      }
    }

    uploadPanelTitle.textContent = failed
      ? `Uploaded ${completed}/${queue.length} (${failed} failed)`
      : `Uploaded ${completed} item(s)`;
    await loadDirectory(currentPath);
  }

  function triggerZipDownload(paths) {
    if (!paths.length) return;
    zipPathsInput.value = JSON.stringify(paths);
    zipForm.submit();
  }

  // --- Event Wiring ---
  document.addEventListener("click", () => closeAllMenus());

  menuToggleBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    sidebar.classList.toggle("open");
    sidebarBackdrop.classList.toggle("hidden", !sidebar.classList.contains("open"));
  });
  sidebarBackdrop.addEventListener("click", closeSidebarMobile);

  brandHomeBtn.addEventListener("click", () => {
    activeFilter = "all";
    navItems.forEach((n) => n.classList.toggle("active", n.dataset.filter === "all"));
    loadDirectory("/");
  });

  navItems.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeFilter = btn.dataset.filter || "all";
      navItems.forEach((n) => n.classList.toggle("active", n === btn));
      closeSidebarMobile();
      renderEntries();
    });
  });

  searchInput.addEventListener("input", () => {
    clearSearchBtn.classList.toggle("hidden", !searchInput.value);
    renderEntries();
  });
  clearSearchBtn.addEventListener("click", () => {
    searchInput.value = "";
    clearSearchBtn.classList.add("hidden");
    renderEntries();
  });
  sortSelect.addEventListener("change", renderEntries);
  refreshBtn.addEventListener("click", () => loadDirectory(currentPath));

  viewToggleBtn.addEventListener("click", () => {
    viewMode = viewMode === "grid" ? "list" : "grid";
    localStorage.setItem("nas_view", viewMode);
    updateViewIcon();
    renderEntries();
  });

  themeToggleBtn.addEventListener("click", () => {
    applyTheme(themeMode === "dark" ? "light" : "dark");
  });

  securityBtn.addEventListener("click", openSecurityModal);
  sidebarSecurityBtn.addEventListener("click", () => {
    closeSidebarMobile();
    openSecurityModal();
  });

  accountBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const wasHidden = accountMenu.classList.contains("hidden");
    closeAllMenus();
    if (wasHidden) accountMenu.classList.remove("hidden");
  });

  newMenuBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    const wasHidden = newMenu.classList.contains("hidden");
    closeAllMenus();
    if (wasHidden) newMenu.classList.remove("hidden");
  });

  mobileFab.addEventListener("click", (e) => {
    e.stopPropagation();
    openModal("Create or Upload", (body) => {
      const makeBtn = (label, fn) => {
        const b = document.createElement("button");
        b.type = "button";
        b.className = "btn btn-secondary btn-full";
        b.textContent = label;
        b.addEventListener("click", () => { closeActionModal(); fn(); });
        body.appendChild(b);
      };
      makeBtn("📁 New folder", openNewFolderModal);
      makeBtn("📄 Upload files", () => fileInput.click());
      makeBtn("🗂️ Upload folder", () => folderInput.click());
    }, [{ label: "Cancel", onClick: closeActionModal }]);
  });

  menuNewFolder.addEventListener("click", () => {
    closeAllMenus();
    closeSidebarMobile();
    openNewFolderModal();
  });
  menuUploadFiles.addEventListener("click", () => {
    closeAllMenus();
    closeSidebarMobile();
    fileInput.click();
  });
  menuUploadFolder.addEventListener("click", () => {
    closeAllMenus();
    closeSidebarMobile();
    folderInput.click();
  });

  fileInput.addEventListener("change", (e) => {
    handleUploadFiles(e.target.files);
    fileInput.value = "";
  });
  folderInput.addEventListener("change", (e) => {
    handleUploadFiles(e.target.files);
    folderInput.value = "";
  });

  closeUploadPanel.addEventListener("click", () => uploadPanel.classList.add("hidden"));

  // Bulk Selection Actions
  clearSelectionBtn.addEventListener("click", () => {
    selectedPaths.clear();
    updateSelectionUI();
    renderEntries();
  });

  selDownloadBtn.addEventListener("click", () => {
    const selected = currentEntries.filter((e) => selectedPaths.has(e.path));
    if (selected.length === 1 && !selected[0].is_dir) {
      window.location.href = `/api/download?path=${encodeURIComponent(selected[0].path)}`;
      return;
    }
    triggerZipDownload(selected.map((e) => e.path));
  });

  selMoveBtn.addEventListener("click", () => {
    openMoveModal(Array.from(selectedPaths));
  });

  selRenameBtn.addEventListener("click", () => {
    const selected = currentEntries.filter((e) => selectedPaths.has(e.path));
    if (selected.length === 1) openRenameModal(selected[0]);
  });

  selDeleteBtn.addEventListener("click", () => {
    const selected = currentEntries.filter((e) => selectedPaths.has(e.path));
    if (selected.length) openDeleteModal(selected);
  });

  // Drag & drop upload
  let dragCounter = 0;
  dropZone.addEventListener("dragenter", (e) => {
    e.preventDefault();
    dragCounter++;
    dragOverlay.classList.remove("hidden");
  });
  dropZone.addEventListener("dragover", (e) => e.preventDefault());
  dropZone.addEventListener("dragleave", () => {
    dragCounter = Math.max(0, dragCounter - 1);
    if (dragCounter === 0) dragOverlay.classList.add("hidden");
  });
  dropZone.addEventListener("drop", (e) => {
    e.preventDefault();
    dragCounter = 0;
    dragOverlay.classList.add("hidden");
    handleUploadFiles(e.dataTransfer.files);
  });

  // Preview Navigation & Modals
  previewCloseBtn.addEventListener("click", closePreview);
  previewModal.addEventListener("click", (e) => {
    if (e.target === previewModal) closePreview();
  });
  previewPrevBtn.addEventListener("click", () => {
    if (previewIndex > 0) {
      previewIndex--;
      renderPreviewEntry(previewFilesList[previewIndex]);
    }
  });
  previewNextBtn.addEventListener("click", () => {
    if (previewIndex >= 0 && previewIndex < previewFilesList.length - 1) {
      previewIndex++;
      renderPreviewEntry(previewFilesList[previewIndex]);
    }
  });

  actionModalClose.addEventListener("click", closeActionModal);
  actionModal.addEventListener("click", (e) => {
    if (e.target === actionModal) closeActionModal();
  });

  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closeAllMenus();
      closePreview();
      closeActionModal();
      closeSidebarMobile();
    } else if (!previewModal.classList.contains("hidden")) {
      if (e.key === "ArrowLeft" && previewIndex > 0) {
        previewIndex--;
        renderPreviewEntry(previewFilesList[previewIndex]);
      } else if (e.key === "ArrowRight" && previewIndex < previewFilesList.length - 1) {
        previewIndex++;
        renderPreviewEntry(previewFilesList[previewIndex]);
      }
    }
  });

  loadDirectory("/");
})();
