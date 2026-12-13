(() => {
  const csrfToken = document.querySelector('meta[name="csrf-token"]')?.content || "";

  const contentArea = document.getElementById("contentArea");
  const breadcrumbsEl = document.getElementById("breadcrumbs");
  const sidebarFoldersEl = document.getElementById("sidebarFolders");
  const searchInput = document.getElementById("searchInput");
  const sortSelect = document.getElementById("sortSelect");
  const gridViewBtn = document.getElementById("gridViewBtn");
  const listViewBtn = document.getElementById("listViewBtn");
  const refreshBtn = document.getElementById("refreshBtn");
  const newBtn = document.getElementById("newBtn");
  const newDropdown = document.getElementById("newDropdown");
  const menuUploadBtn = document.getElementById("menuUploadBtn");
  const menuMkdirBtn = document.getElementById("menuMkdirBtn");
  const myDriveBtn = document.getElementById("myDriveBtn");
  const fileInput = document.getElementById("fileInput");
  const dropZone = document.getElementById("dropZone");
  const statusBanner = document.getElementById("statusBanner");
  const toastEl = document.getElementById("toast");

  const sidebar = document.getElementById("sidebar");
  const sidebarBackdrop = document.getElementById("sidebarBackdrop");
  const menuToggleBtn = document.getElementById("menuToggleBtn");

  const uploadPanel = document.getElementById("uploadPanel");
  const uploadTitle = document.getElementById("uploadTitle");
  const uploadPercent = document.getElementById("uploadPercent");
  const uploadBar = document.getElementById("uploadBar");

  const previewModal = document.getElementById("previewModal");
  const previewBackdrop = document.getElementById("previewBackdrop");
  const previewCloseBtn = document.getElementById("previewCloseBtn");
  const previewTitle = document.getElementById("previewTitle");
  const previewIcon = document.getElementById("previewIcon");
  const previewDownloadBtn = document.getElementById("previewDownloadBtn");
  const previewBody = document.getElementById("previewBody");
  const storagePercentBadge = document.getElementById("storagePercentBadge");
  const storageBar = document.getElementById("storageBar");
  const storageSub = document.getElementById("storageSub");

  const HIDDEN_SYSTEM_NAMES = new Set(["$RECYCLE.BIN", "System Volume Information"]);
  const IMAGE_EXTS = new Set(["png", "jpg", "jpeg", "gif", "webp", "bmp"]);
  const VIDEO_EXTS = new Set(["mp4", "webm", "mov"]);
  const AUDIO_EXTS = new Set(["mp3", "wav", "ogg", "m4a"]);
  const TEXT_EXTS = new Set([
    "txt", "md", "json", "csv", "log", "py", "js", "ts", "css",
    "html", "htm", "xml", "yaml", "yml", "ini", "conf", "sh", "sql", "svg",
  ]);
  const SHEET_EXTS = new Set(["csv", "xls", "xlsx", "ods"]);
  const DOC_EXTS = new Set(["doc", "docx", "rtf", "odt"]);
  const ARCHIVE_EXTS = new Set(["zip", "rar", "7z", "tar", "gz"]);

  const MAX_THUMBNAIL_BYTES = 3 * 1024 * 1024;
  const MAX_CONCURRENT_THUMBS = 2;
  const PAGE_SIZE = 100;

  const SVG_ICONS = {
    folder: '<svg viewBox="0 0 24 24" fill="currentColor"><path d="M10 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-8l-2-2z"/></svg>',
    image: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="4" width="18" height="16" rx="2"/><circle cx="8.5" cy="9.5" r="1.5"/><path d="m21 15-5-5L5 20"/></svg>',
    video: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="2" y="5" width="15" height="14" rx="2"/><path d="m17 10 5-3v10l-5-3z"/></svg>',
    audio: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M9 18V6l11-2v12"/><circle cx="6" cy="18" r="3"/><circle cx="17" cy="16" r="3"/></svg>',
    pdf: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 14h8M8 18h5"/></svg>',
    doc: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h8M8 9h2"/></svg>',
    sheet: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 10h18M9 4v16"/></svg>',
    code: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="m16 18 6-6-6-6M8 6l-6 6 6 6"/></svg>',
    archive: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v10a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8"/><path d="M10 12h4"/></svg>',
    file: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/></svg>',
    eye: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7z"/><circle cx="12" cy="12" r="3"/></svg>',
    download: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 4v12m0 0-4-4m4 4 4-4"/><path d="M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2"/></svg>',
    rename: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4z"/></svg>',
    trash: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18"/><path d="M8 6V4h8v2"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/></svg>',
    chevronRight: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="m9 18 6-6-6-6"/></svg>',
  };

  let currentPath = "/";
  let currentEntries = [];
  let visibleLimit = PAGE_SIZE;
  let viewMode = localStorage.getItem("balas_home_view") || "grid";
  let toastTimer = null;

  const folderCache = new Map();
  let thumbObserver = null;
  let thumbQueue = [];
  let activeThumbLoads = 0;

  function getExt(name) {
    const idx = name.lastIndexOf(".");
    return idx > 0 ? name.slice(idx + 1).toLowerCase() : "";
  }

  function getFileCategory(entry) {
    if (entry.is_dir) return "folder";
    const ext = getExt(entry.name);
    if (IMAGE_EXTS.has(ext)) return "image";
    if (VIDEO_EXTS.has(ext)) return "video";
    if (AUDIO_EXTS.has(ext)) return "audio";
    if (ext === "pdf") return "pdf";
    if (SHEET_EXTS.has(ext)) return "sheet";
    if (DOC_EXTS.has(ext)) return "doc";
    if (TEXT_EXTS.has(ext)) return "code";
    if (ARCHIVE_EXTS.has(ext)) return "archive";
    return "file";
  }

  function createTypeIcon(category) {
    const span = document.createElement("span");
    span.className = `type-icon icon-${category}`;
    span.innerHTML = SVG_ICONS[category] || SVG_ICONS.file;
    return span;
  }

  function createIconButton(iconKey, title, onClick, extraClass = "") {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = `icon-btn ${extraClass}`.trim();
    btn.title = title;
    btn.setAttribute("aria-label", title);
    btn.innerHTML = SVG_ICONS[iconKey];
    btn.addEventListener("click", (event) => {
      event.stopPropagation();
      onClick();
    });
    return btn;
  }

  function showToast(message) {
    toastEl.textContent = message;
    toastEl.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 3200);
  }

  function setStatus(message, isError = false) {
    if (!message) {
      statusBanner.textContent = "";
      statusBanner.classList.add("hidden");
      statusBanner.classList.remove("error");
      return;
    }
    statusBanner.textContent = message;
    statusBanner.classList.remove("hidden");
    statusBanner.classList.toggle("error", isError);
  }

  function formatBytes(bytes) {
    if (!bytes) return "0 B";
    const units = ["B", "KB", "MB", "GB", "TB"];
    const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
    const value = bytes / Math.pow(1024, idx);
    return `${value.toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
  }

  function closeMobileSidebar() {
    sidebar.classList.remove("open");
    sidebarBackdrop.classList.add("hidden");
  }

  function toggleNewDropdown(forceOpen) {
    const isHidden = newDropdown.classList.contains("hidden");
    const open = typeof forceOpen === "boolean" ? forceOpen : isHidden;
    newDropdown.classList.toggle("hidden", !open);
    newBtn.setAttribute("aria-expanded", String(open));
  }

  function resetThumbnailQueue() {
    if (thumbObserver) {
      thumbObserver.disconnect();
      thumbObserver = null;
    }
    thumbQueue = [];
    activeThumbLoads = 0;
  }

  function pumpThumbnailQueue() {
    while (activeThumbLoads < MAX_CONCURRENT_THUMBS && thumbQueue.length > 0) {
      const task = thumbQueue.shift();
      if (!task.container.isConnected) continue;
      activeThumbLoads += 1;

      const img = new Image();
      img.alt = task.name;
      img.onload = () => {
        activeThumbLoads -= 1;
        if (task.container.isConnected) {
          task.container.innerHTML = "";
          task.container.appendChild(img);
        }
        pumpThumbnailQueue();
      };
      img.onerror = () => {
        activeThumbLoads -= 1;
        pumpThumbnailQueue();
      };
      img.src = task.src;
    }
  }

  function scheduleLazyThumbnail(container, file) {
    const task = {
      container,
      name: file.name,
      src: `/api/preview?path=${encodeURIComponent(file.path)}`,
    };
    if (!("IntersectionObserver" in window)) {
      thumbQueue.push(task);
      pumpThumbnailQueue();
      return;
    }
    if (!thumbObserver) {
      thumbObserver = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (!entry.isIntersecting) continue;
            thumbObserver.unobserve(entry.target);
            if (entry.target._thumbTask) {
              thumbQueue.push(entry.target._thumbTask);
              delete entry.target._thumbTask;
            }
          }
          pumpThumbnailQueue();
        },
        { rootMargin: "160px" }
      );
    }
    container._thumbTask = task;
    thumbObserver.observe(container);
  }

  function renderSkeleton() {
    contentArea.innerHTML = "";
    const folderHead = document.createElement("div");
    folderHead.className = "section-heading";
    folderHead.textContent = "Folders";

    const folderGrid = document.createElement("div");
    folderGrid.className = "folder-grid";
    for (let i = 0; i < 4; i++) {
      const box = document.createElement("div");
      box.className = "skeleton-box skeleton-folder";
      folderGrid.appendChild(box);
    }

    const fileHead = document.createElement("div");
    fileHead.className = "section-heading";
    fileHead.textContent = "Files";

    const fileGrid = document.createElement("div");
    fileGrid.className = "file-grid";
    for (let i = 0; i < 4; i++) {
      const box = document.createElement("div");
      box.className = "skeleton-box skeleton-card";
      fileGrid.appendChild(box);
    }

    contentArea.append(folderHead, folderGrid, fileHead, fileGrid);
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
    rootBtn.textContent = "My Drive";
    rootBtn.addEventListener("click", () => loadDirectory("/"));
    breadcrumbsEl.appendChild(rootBtn);

    const parts = currentPath.split("/").filter(Boolean);
    let accum = "";
    for (const part of parts) {
      accum += `/${part}`;
      const sep = document.createElement("span");
      sep.className = "crumb-sep";
      sep.innerHTML = SVG_ICONS.chevronRight;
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

  function renderSidebarFolders(folders) {
    sidebarFoldersEl.innerHTML = "";
    if (!folders.length) {
      const empty = document.createElement("div");
      empty.className = "sidebar-folder-item";
      empty.textContent = "No subfolders here";
      sidebarFoldersEl.appendChild(empty);
      return;
    }

    for (const folder of folders) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "sidebar-folder-item";
      btn.appendChild(createTypeIcon("folder"));
      const label = document.createElement("span");
      label.textContent = folder.name;
      btn.appendChild(label);
      btn.addEventListener("click", () => {
        closeMobileSidebar();
        loadDirectory(folder.path);
      });
      sidebarFoldersEl.appendChild(btn);
    }
  }

  function getFilteredAndSortedEntries() {
    const query = searchInput.value.trim().toLowerCase();
    const visible = currentEntries.filter((entry) => {
      if (HIDDEN_SYSTEM_NAMES.has(entry.name)) return false;
      if (query && !entry.name.toLowerCase().includes(query)) return false;
      return true;
    });

    const sortBy = sortSelect.value;
    visible.sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      if (sortBy === "size") return (b.size || 0) - (a.size || 0);
      if (sortBy === "date") return (b.modified || "").localeCompare(a.modified || "");
      return a.name.localeCompare(b.name, undefined, { sensitivity: "base" });
    });
    return visible;
  }

  function renderGridView(folders, files, hasMore) {
    contentArea.innerHTML = "";
    if (!folders.length && !files.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = searchInput.value.trim()
        ? "No matching files or folders."
        : "This folder is empty. Drag files here or click + New to upload.";
      contentArea.appendChild(empty);
      return;
    }

    if (folders.length) {
      const heading = document.createElement("div");
      heading.className = "section-heading";
      heading.textContent = "Folders";
      contentArea.appendChild(heading);

      const folderGrid = document.createElement("div");
      folderGrid.className = "folder-grid";

      for (const folder of folders) {
        const card = document.createElement("div");
        card.className = "folder-card";
        card.addEventListener("click", () => loadDirectory(folder.path));

        const main = document.createElement("div");
        main.className = "folder-card-main";
        main.appendChild(createTypeIcon("folder"));
        const nameSpan = document.createElement("span");
        nameSpan.className = "folder-card-name";
        nameSpan.textContent = folder.name;
        main.appendChild(nameSpan);

        const actions = document.createElement("div");
        actions.className = "card-actions";
        actions.appendChild(createIconButton("rename", "Rename", () => handleRename(folder)));
        actions.appendChild(createIconButton("trash", "Delete", () => handleDelete(folder), "danger"));

        card.append(main, actions);
        folderGrid.appendChild(card);
      }
      contentArea.appendChild(folderGrid);
    }

    if (files.length) {
      const heading = document.createElement("div");
      heading.className = "section-heading";
      heading.textContent = "Files";
      contentArea.appendChild(heading);

      const fileGrid = document.createElement("div");
      fileGrid.className = "file-grid";

      for (const file of files) {
        const category = getFileCategory(file);
        const card = document.createElement("div");
        card.className = "file-card";

        const header = document.createElement("div");
        header.className = "file-card-header";
        header.appendChild(createTypeIcon(category));
        const nameEl = document.createElement("span");
        nameEl.className = "file-card-name";
        nameEl.textContent = file.name;
        nameEl.title = file.name;
        nameEl.addEventListener("click", () => openPreview(file));
        header.appendChild(nameEl);

        const thumb = document.createElement("div");
        thumb.className = "file-card-thumb";
        thumb.addEventListener("click", () => openPreview(file));

        const iconWrap = document.createElement("span");
        iconWrap.className = `file-thumb-icon icon-${category}`;
        iconWrap.innerHTML = SVG_ICONS[category] || SVG_ICONS.file;
        thumb.appendChild(iconWrap);

        if (category === "image" && (file.size || 0) <= MAX_THUMBNAIL_BYTES) {
          scheduleLazyThumbnail(thumb, file);
        }

        const footer = document.createElement("div");
        footer.className = "file-card-footer";
        const meta = document.createElement("span");
        meta.className = "file-card-meta";
        meta.textContent = formatBytes(file.size);

        const actions = document.createElement("div");
        actions.className = "card-actions";
        actions.appendChild(createIconButton("eye", "View", () => openPreview(file)));
        actions.appendChild(createIconButton("download", "Download", () => triggerDownload(file)));
        actions.appendChild(createIconButton("rename", "Rename", () => handleRename(file)));
        actions.appendChild(createIconButton("trash", "Delete", () => handleDelete(file), "danger"));

        footer.append(meta, actions);
        card.append(header, thumb, footer);
        fileGrid.appendChild(card);
      }
      contentArea.appendChild(fileGrid);
    }

    if (hasMore) {
      appendShowMoreButton();
    }
  }

  function renderListView(entries, hasMore) {
    contentArea.innerHTML = "";
    if (!entries.length) {
      const empty = document.createElement("div");
      empty.className = "empty-state";
      empty.textContent = searchInput.value.trim() ? "No matching files or folders." : "This folder is empty.";
      contentArea.appendChild(empty);
      return;
    }

    const wrap = document.createElement("div");
    wrap.className = "table-wrap";
    const table = document.createElement("table");
    table.className = "file-table";
    table.innerHTML = `
      <thead>
        <tr>
          <th>Name</th>
          <th class="col-size">Size</th>
          <th class="col-date">Modified</th>
          <th class="col-actions">Actions</th>
        </tr>
      </thead>
      <tbody></tbody>
    `;

    const tbody = table.querySelector("tbody");
    for (const entry of entries) {
      const category = getFileCategory(entry);
      const row = document.createElement("tr");

      const nameCell = document.createElement("td");
      const nameBtn = document.createElement("button");
      nameBtn.type = "button";
      nameBtn.className = "row-name-btn";
      nameBtn.appendChild(createTypeIcon(category));
      const textSpan = document.createElement("span");
      textSpan.textContent = entry.name;
      nameBtn.appendChild(textSpan);
      nameBtn.addEventListener("click", () => {
        if (entry.is_dir) loadDirectory(entry.path);
        else openPreview(entry);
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
      const actions = document.createElement("div");
      actions.className = "card-actions";
      if (!entry.is_dir) {
        actions.appendChild(createIconButton("eye", "View", () => openPreview(entry)));
        actions.appendChild(createIconButton("download", "Download", () => triggerDownload(entry)));
      }
      actions.appendChild(createIconButton("rename", "Rename", () => handleRename(entry)));
      actions.appendChild(createIconButton("trash", "Delete", () => handleDelete(entry), "danger"));
      actionsCell.appendChild(actions);

      row.append(nameCell, sizeCell, dateCell, actionsCell);
      tbody.appendChild(row);
    }

    wrap.appendChild(table);
    contentArea.appendChild(wrap);
    if (hasMore) {
      appendShowMoreButton();
    }
  }

  function appendShowMoreButton() {
    const wrap = document.createElement("div");
    wrap.className = "show-more-wrap";
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn btn-outline";
    btn.textContent = "Show more items";
    btn.addEventListener("click", () => {
      visibleLimit += PAGE_SIZE;
      renderEntries();
    });
    wrap.appendChild(btn);
    contentArea.appendChild(wrap);
  }

  function renderEntries() {
    resetThumbnailQueue();
    const allVisible = getFilteredAndSortedEntries();
    const sliced = allVisible.slice(0, visibleLimit);
    const hasMore = allVisible.length > visibleLimit;
    const folders = sliced.filter((item) => item.is_dir);
    const files = sliced.filter((item) => !item.is_dir);

    renderSidebarFolders(currentEntries.filter((item) => item.is_dir && !HIDDEN_SYSTEM_NAMES.has(item.name)));
    if (viewMode === "list") {
      renderListView(sliced, hasMore);
    } else {
      renderGridView(folders, files, hasMore);
    }
  }

  function updateViewToggle() {
    gridViewBtn.classList.toggle("active", viewMode === "grid");
    listViewBtn.classList.toggle("active", viewMode === "list");
  }

  function triggerDownload(entry) {
    window.location.href = `/api/download?path=${encodeURIComponent(entry.path)}`;
  }

  async function openPreview(entry) {
    const category = getFileCategory(entry);
    const previewUrl = `/api/preview?path=${encodeURIComponent(entry.path)}`;
    const downloadUrl = `/api/download?path=${encodeURIComponent(entry.path)}`;

    previewTitle.textContent = entry.name;
    previewIcon.innerHTML = "";
    previewIcon.appendChild(createTypeIcon(category));
    previewDownloadBtn.href = downloadUrl;
    previewBody.innerHTML = '<div class="loading-state">Loading preview...</div>';
    previewModal.classList.remove("hidden");

    if (category === "image") {
      const img = document.createElement("img");
      img.className = "preview-image";
      img.src = previewUrl;
      img.alt = entry.name;
      previewBody.innerHTML = "";
      previewBody.appendChild(img);
      return;
    }

    if (category === "pdf") {
      const frame = document.createElement("iframe");
      frame.className = "preview-frame";
      frame.src = previewUrl;
      frame.title = entry.name;
      previewBody.innerHTML = "";
      previewBody.appendChild(frame);
      return;
    }

    if (category === "video") {
      const video = document.createElement("video");
      video.className = "preview-video";
      video.controls = true;
      video.src = previewUrl;
      previewBody.innerHTML = "";
      previewBody.appendChild(video);
      return;
    }

    if (category === "audio") {
      const audio = document.createElement("audio");
      audio.className = "preview-audio";
      audio.controls = true;
      audio.src = previewUrl;
      previewBody.innerHTML = "";
      previewBody.appendChild(audio);
      return;
    }

    if (category === "code" || category === "sheet") {
      try {
        const response = await fetch(previewUrl);
        if (!response.ok) throw new Error(`Status ${response.status}`);
        const text = await response.text();
        const pre = document.createElement("pre");
        pre.className = "preview-code";
        const limit = 512 * 1024;
        pre.textContent = text.length > limit ? `${text.slice(0, limit)}\n\n... (preview truncated)` : text;
        previewBody.innerHTML = "";
        previewBody.appendChild(pre);
      } catch (err) {
        previewBody.innerHTML = "";
        const errMsg = document.createElement("div");
        errMsg.className = "preview-fallback";
        errMsg.textContent = `Could not load preview: ${err.message}`;
        previewBody.appendChild(errMsg);
      }
      return;
    }

    previewBody.innerHTML = "";
    const fallback = document.createElement("div");
    fallback.className = "preview-fallback";
    const msg = document.createElement("p");
    msg.textContent = "Preview is not available for this file type.";
    const dlBtn = document.createElement("a");
    dlBtn.className = "btn btn-primary";
    dlBtn.href = downloadUrl;
    dlBtn.textContent = "Download file";
    fallback.append(msg, dlBtn);
    previewBody.appendChild(fallback);
  }

  async function loadStorageUsage(forceRefresh = false) {
    if (!storageSub) return;
    try {
      const q = forceRefresh ? "?refresh=true" : "";
      const data = await apiJson(`/api/storage${q}`);
      const pct = Number(data.percent || 0);
      storagePercentBadge.textContent = `${pct}%`;
      storageBar.style.width = `${Math.max(pct, pct > 0 ? 2 : 0)}%`;
      storageBar.classList.toggle("high", pct >= 75 && pct < 90);
      storageBar.classList.toggle("critical", pct >= 90);
      const prefix = data.partial ? "~" : "";
      storageSub.textContent = `${prefix}${formatBytes(data.used_bytes)} of ${formatBytes(data.total_bytes)} used`;
    } catch {
      storageSub.textContent = "500 GB Seagate NAS";
    }
  }

  function closePreview() {
    previewModal.classList.add("hidden");
    previewBody.innerHTML = "";
  }

  async function loadDirectory(path, { forceRefresh = false } = {}) {
    visibleLimit = PAGE_SIZE;
    const cached = !forceRefresh ? folderCache.get(path) : null;

    if (cached) {
      currentPath = path;
      currentEntries = cached;
      renderBreadcrumbs();
      renderEntries();
      setStatus("");
    } else {
      currentPath = path;
      renderBreadcrumbs();
      renderSkeleton();
      setStatus("");
    }

    try {
      const refreshQuery = forceRefresh ? "&refresh=true" : "";
      const data = await apiJson(`/api/files?path=${encodeURIComponent(path)}${refreshQuery}`);
      const oldJson = cached ? JSON.stringify(cached) : null;
      const newJson = JSON.stringify(data.entries);
      folderCache.set(data.path, data.entries);

      if (currentPath === path || currentPath === data.path) {
        currentPath = data.path;
        currentEntries = data.entries;
        renderBreadcrumbs();
        if (!cached || oldJson !== newJson) {
          renderEntries();
        }
        setStatus("");
      }
    } catch (err) {
      if (!cached) {
        contentArea.innerHTML = "";
        setStatus(`Error: ${err.message}`, true);
      } else {
        showToast(`Background refresh failed: ${err.message}`);
      }
    }
  }

  function uploadSingleFile(file, index, total) {
    return new Promise((resolve, reject) => {
      const xhr = new XMLHttpRequest();
      const formData = new FormData();
      formData.append("path", currentPath);
      formData.append("file", file);

      uploadPanel.classList.remove("hidden");
      uploadTitle.textContent = `Uploading (${index + 1}/${total}): ${file.name}`;
      uploadPercent.textContent = "0%";
      uploadBar.style.width = "0%";

      xhr.open("POST", "/api/upload");
      xhr.setRequestHeader("X-CSRF-Token", csrfToken);

      xhr.upload.onprogress = (event) => {
        if (event.lengthComputable) {
          const pct = Math.round((event.loaded / event.total) * 100);
          uploadPercent.textContent = `${pct}%`;
          uploadBar.style.width = `${pct}%`;
        }
      };

      xhr.onload = () => {
        if (xhr.status === 401) {
          window.location.href = "/login";
          reject(new Error("Session expired."));
          return;
        }
        if (xhr.status >= 200 && xhr.status < 300) {
          resolve();
          return;
        }
        try {
          const parsed = JSON.parse(xhr.responseText);
          reject(new Error(parsed.detail || `Upload failed (${xhr.status})`));
        } catch {
          reject(new Error(`Upload failed (${xhr.status})`));
        }
      };

      xhr.onerror = () => reject(new Error("Network error during upload."));
      xhr.send(formData);
    });
  }

  async function handleUploadFiles(files) {
    const fileList = Array.from(files || []);
    if (!fileList.length) return;

    try {
      for (let i = 0; i < fileList.length; i++) {
        await uploadSingleFile(fileList[i], i, fileList.length);
      }
      folderCache.delete(currentPath);
      showToast(`Uploaded ${fileList.length} file(s).`);
      await loadDirectory(currentPath, { forceRefresh: true });
      loadStorageUsage(true);
    } catch (err) {
      showToast(err.message);
    } finally {
      uploadPanel.classList.add("hidden");
    }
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
      folderCache.delete(currentPath);
      showToast(`Created folder "${name.trim()}".`);
      await loadDirectory(currentPath, { forceRefresh: true });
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
      folderCache.delete(currentPath);
      showToast(`Renamed to "${newName.trim()}".`);
      await loadDirectory(currentPath, { forceRefresh: true });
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
      folderCache.delete(currentPath);
      showToast(`Deleted "${entry.name}".`);
      await loadDirectory(currentPath, { forceRefresh: true });
      loadStorageUsage(true);
    } catch (err) {
      showToast(err.message);
    }
  }

  searchInput.addEventListener("input", () => {
    visibleLimit = PAGE_SIZE;
    renderEntries();
  });
  sortSelect.addEventListener("change", renderEntries);
  refreshBtn.addEventListener("click", () => loadDirectory(currentPath, { forceRefresh: true }));

  gridViewBtn.addEventListener("click", () => {
    viewMode = "grid";
    localStorage.setItem("balas_home_view", "grid");
    updateViewToggle();
    renderEntries();
  });

  listViewBtn.addEventListener("click", () => {
    viewMode = "list";
    localStorage.setItem("balas_home_view", "list");
    updateViewToggle();
    renderEntries();
  });

  newBtn.addEventListener("click", (event) => {
    event.stopPropagation();
    toggleNewDropdown();
  });

  menuUploadBtn.addEventListener("click", () => {
    toggleNewDropdown(false);
    closeMobileSidebar();
    fileInput.click();
  });

  menuMkdirBtn.addEventListener("click", () => {
    toggleNewDropdown(false);
    closeMobileSidebar();
    handleCreateFolder();
  });

  myDriveBtn.addEventListener("click", () => {
    closeMobileSidebar();
    loadDirectory("/");
  });

  menuToggleBtn.addEventListener("click", () => {
    const isOpen = sidebar.classList.toggle("open");
    sidebarBackdrop.classList.toggle("hidden", !isOpen);
  });

  sidebarBackdrop.addEventListener("click", closeMobileSidebar);

  fileInput.addEventListener("change", (event) => {
    handleUploadFiles(event.target.files);
    fileInput.value = "";
  });

  dropZone.addEventListener("dragover", (event) => {
    event.preventDefault();
    dropZone.classList.add("drag-over");
  });
  dropZone.addEventListener("dragleave", (event) => {
    if (!dropZone.contains(event.relatedTarget)) {
      dropZone.classList.remove("drag-over");
    }
  });
  dropZone.addEventListener("drop", (event) => {
    event.preventDefault();
    dropZone.classList.remove("drag-over");
    handleUploadFiles(event.dataTransfer.files);
  });

  previewCloseBtn.addEventListener("click", closePreview);
  previewBackdrop.addEventListener("click", closePreview);

  document.addEventListener("click", () => toggleNewDropdown(false));
  document.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !previewModal.classList.contains("hidden")) {
      closePreview();
    }
  });

  updateViewToggle();
  loadDirectory("/").then(() => loadStorageUsage(false));
})();
