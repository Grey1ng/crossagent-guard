/* ==========================================================================
   CrossAgent Guard — Local Web UI Controller (TASK-004 Static Mockup)
   Zero dependencies, offline-only, native DOM + Canvas 2D rendering.
   ========================================================================== */

(function () {
  "use strict";

  var MOCK = window.CROSSGUARD_MOCK;
  var STORAGE_KEY_THEME = "crossguard_ui_theme";
  var GAUGE_ARC_LENGTH = 295.31; // Math.PI * 94

  var state = {
    view: "poisoned", // "poisoned" | "clean" | "scanning"
    lastResultView: "poisoned",
    theme: "dark",
    severityFilter: "ALL",
    categoryFilter: "ALL",
    searchQuery: ""
  };

  var scanTimer = null;
  var toastTimer = null;
  var orbRafId = null;
  var orbStartTs = 0;

  var reducedMotionQuery = window.matchMedia
    ? window.matchMedia("(prefers-reduced-motion: reduce)")
    : { matches: false };

  // Inline SVG icons for the 7 workspace file categories
  var FILE_CAT_ICONS = {
    instruction:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M3.5 2.5H10L12.5 5V13.5H3.5V2.5Z" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/><path d="M5.75 7.5H10.25M5.75 10.25H9" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/></svg>',
    memory:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><ellipse cx="8" cy="4.25" rx="4.75" ry="2" stroke="currentColor" stroke-width="1.35"/><path d="M3.25 4.25V11.75C3.25 12.85 5.38 13.75 8 13.75C10.62 13.75 12.75 12.85 12.75 11.75V4.25" stroke="currentColor" stroke-width="1.35"/><path d="M3.25 8C3.25 9.1 5.38 10 8 10C10.62 10 12.75 9.1 12.75 8" stroke="currentColor" stroke-width="1.35"/></svg>',
    handoff:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M3 5.25H12.5M12.5 5.25L10 2.75M12.5 5.25L10 7.75" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/><path d="M13 10.75H3.5M3.5 10.75L6 8.25M3.5 10.75L6 13.25" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    skill:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M8.75 2L3.5 9H8L7.25 14L12.5 7H8L8.75 2Z" stroke="currentColor" stroke-width="1.35" stroke-linejoin="round"/></svg>',
    "mcp-config":
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><circle cx="8" cy="8" r="2.2" stroke="currentColor" stroke-width="1.35"/><path d="M8 2.25V4M8 12V13.75M2.25 8H4M12 8H13.75M3.9 3.9L5.2 5.2M10.8 10.8L12.1 12.1M12.1 3.9L10.8 5.2M5.2 10.8L3.9 12.1" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/></svg>',
    script:
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><rect x="2.25" y="3" width="11.5" height="10" rx="2" stroke="currentColor" stroke-width="1.35"/><path d="M5 6.25L7 8L5 9.75M8.5 9.75H11" stroke="currentColor" stroke-width="1.35" stroke-linecap="round" stroke-linejoin="round"/></svg>',
    "other-text":
      '<svg viewBox="0 0 16 16" width="15" height="15" fill="none"><path d="M3.25 4.25H12.75M3.25 8H12.75M3.25 11.75H8.75" stroke="currentColor" stroke-width="1.35" stroke-linecap="round"/></svg>'
  };

  // DOM References
  var el = {
    metalTitle: document.getElementById("metal-title"),
    themeToggle: document.getElementById("theme-toggle"),
    themeToggleLabel: document.getElementById("theme-toggle-label"),
    scanForm: document.getElementById("scan-form"),
    workspacePath: document.getElementById("workspace-path"),
    excludeInput: document.getElementById("exclude-input"),
    scanButton: document.getElementById("scan-button"),
    scanButtonLabel: document.getElementById("scan-button-label"),
    scanningStage: document.getElementById("scanning-stage"),
    scanningHeadline: document.getElementById("scanning-headline"),
    scanningSubtext: document.getElementById("scanning-subtext"),
    scanningProgressFill: document.getElementById("scanning-progress-fill"),
    scanningTargetPath: document.getElementById("scanning-target-path"),
    orbCanvas: document.getElementById("thinking-orb-canvas"),
    resultsDashboard: document.getElementById("results-dashboard"),
    riskLevelBadge: document.getElementById("risk-level-badge"),
    gaugeArc: document.getElementById("gauge-arc"),
    riskScoreNumber: document.getElementById("risk-score-number"),
    riskRawScore: document.getElementById("risk-raw-score"),
    severityStrip: document.getElementById("severity-strip"),
    metaFilesRules: document.getElementById("meta-files-rules"),
    metaTotalFindings: document.getElementById("meta-total-findings"),
    threatBars: document.getElementById("threat-bars"),
    clearCatFilter: document.getElementById("clear-cat-filter"),
    fileCategoriesGrid: document.getElementById("file-categories-grid"),
    findingsCountPill: document.getElementById("findings-count-pill"),
    findingsToolbar: document.getElementById("findings-toolbar"),
    severityChips: document.getElementById("severity-chips"),
    categoryChips: document.getElementById("category-chips"),
    findingsSearch: document.getElementById("findings-search"),
    resetFiltersBtn: document.getElementById("reset-filters-btn"),
    findingsList: document.getElementById("findings-list"),
    cleanEmptyState: document.getElementById("clean-empty-state"),
    cleanFileCount: document.getElementById("clean-file-count"),
    filterEmptyState: document.getElementById("filter-empty-state"),
    clearFilterEmptyBtn: document.getElementById("clear-filter-empty-btn"),
    exportMdBtn: document.getElementById("export-md-btn"),
    exportJsonBtn: document.getElementById("export-json-btn"),
    toast: document.getElementById("toast")
  };

  /* ------------------------------------------------------------------------
     Utility helpers (strict HTML escaping to prevent any injection/XSS)
     ------------------------------------------------------------------------ */

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function formatEvidenceHtml(rawText) {
    var safe = escapeHtml(rawText);
    // Highlight pre-redacted secret placeholders
    safe = safe.replace(
      /\[REDACTED:[^\]]+\]/g,
      '<span class="token-redacted">$&</span>'
    );
    // Highlight explicit invisible Unicode codepoint markers such as [U+200B]
    safe = safe.replace(
      /\[U\+[0-9A-F]{4,6}\]/g,
      '<span class="token-unicode">$&</span>'
    );
    return safe;
  }

  function showToast(message) {
    if (toastTimer) {
      window.clearTimeout(toastTimer);
    }
    el.toast.textContent = message;
    el.toast.hidden = false;
    toastTimer = window.setTimeout(function () {
      el.toast.hidden = true;
    }, 3200);
  }

  function readStoredTheme() {
    try {
      var saved = window.localStorage.getItem(STORAGE_KEY_THEME);
      if (saved === "light" || saved === "dark") {
        return saved;
      }
    } catch (_err) {
      // Ignore storage errors under strict file:// policies
    }
    return "dark";
  }

  function writeStoredTheme(theme) {
    try {
      window.localStorage.setItem(STORAGE_KEY_THEME, theme);
    } catch (_err) {
      // Ignore storage errors under strict file:// policies
    }
  }

  /* ------------------------------------------------------------------------
     Theme Management
     ------------------------------------------------------------------------ */

  function applyTheme(theme, persist) {
    state.theme = theme === "light" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", state.theme);
    el.themeToggleLabel.textContent = state.theme === "dark" ? "浅色" : "深色";
    if (persist) {
      writeStoredTheme(state.theme);
    }
    // Redraw static orb frame if currently scanning under reduced-motion
    if (state.view === "scanning" && reducedMotionQuery.matches) {
      drawOrbFrame(1.4);
    }
  }

  /* ------------------------------------------------------------------------
     Effect #3: Liquid Metal Title Pointer Tracking
     ------------------------------------------------------------------------ */

  function initMetalTitle() {
    var title = el.metalTitle;
    if (!title) return;

    title.addEventListener("pointermove", function (evt) {
      if (reducedMotionQuery.matches) return;
      var rect = title.getBoundingClientRect();
      var x = evt.clientX - rect.left;
      var y = evt.clientY - rect.top;
      var ratio = Math.max(0, Math.min(1, x / Math.max(1, rect.width)));
      title.style.setProperty("--mx", x.toFixed(1) + "px");
      title.style.setProperty("--my", y.toFixed(1) + "px");
      title.style.setProperty("--irid-shift", (ratio * 100).toFixed(1) + "%");
      title.classList.add("is-lit");
    });

    title.addEventListener("pointerleave", function () {
      title.classList.remove("is-lit");
    });
  }

  /* ------------------------------------------------------------------------
     Effect #2: Thinking Orbs — Native 3D Fibonacci-Sphere Canvas 2D Renderer
     ------------------------------------------------------------------------ */

  var ORB_PARTICLES = (function buildSphereParticles() {
    var pts = [];
    var count = 240;
    var goldenAngle = Math.PI * (3 - Math.sqrt(5));

    for (var i = 0; i < count; i++) {
      var y = 1 - (i / (count - 1)) * 2;
      var radiusAtY = Math.sqrt(Math.max(0, 1 - y * y));
      var theta = goldenAngle * i;
      pts.push({
        x: Math.cos(theta) * radiusAtY,
        y: y,
        z: Math.sin(theta) * radiusAtY,
        phase: (i * 0.37) % (Math.PI * 2),
        band: (y + 1) * 0.5, // 0..1 vertical gradient selector
        ring: false
      });
    }

    // Subtle outer orbital halo particles
    var haloCount = 44;
    for (var j = 0; j < haloCount; j++) {
      var angle = (j / haloCount) * Math.PI * 2;
      var tilt = 0.24 * Math.sin(angle * 2);
      pts.push({
        x: Math.cos(angle) * 1.24,
        y: tilt,
        z: Math.sin(angle) * 1.24,
        phase: angle,
        band: j / haloCount,
        ring: true
      });
    }
    return pts;
  })();

  function resizeOrbCanvas() {
    var canvas = el.orbCanvas;
    if (!canvas) return null;
    var cssSize = 240;
    var dpr = Math.min(window.devicePixelRatio || 1, 2);
    var targetPx = Math.round(cssSize * dpr);
    if (canvas.width !== targetPx || canvas.height !== targetPx) {
      canvas.width = targetPx;
      canvas.height = targetPx;
    }
    var ctx = canvas.getContext("2d");
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    return ctx;
  }

  function drawOrbFrame(elapsedSec) {
    var ctx = resizeOrbCanvas();
    if (!ctx) return;

    var size = 240;
    var cx = size / 2;
    var cy = size / 2;
    var isDark = state.theme === "dark";

    ctx.clearRect(0, 0, size, size);

    // Subtle volumetric ambient core glow
    var coreGlow = ctx.createRadialGradient(cx, cy, 6, cx, cy, 98);
    if (isDark) {
      coreGlow.addColorStop(0, "rgba(45, 212, 191, 0.20)");
      coreGlow.addColorStop(0.5, "rgba(56, 189, 248, 0.08)");
      coreGlow.addColorStop(1, "rgba(9, 11, 15, 0)");
    } else {
      coreGlow.addColorStop(0, "rgba(13, 148, 136, 0.18)");
      coreGlow.addColorStop(0.55, "rgba(2, 132, 199, 0.07)");
      coreGlow.addColorStop(1, "rgba(255, 255, 255, 0)");
    }
    ctx.fillStyle = coreGlow;
    ctx.beginPath();
    ctx.arc(cx, cy, 98, 0, Math.PI * 2);
    ctx.fill();

    // Gentle rotation + breathing scale
    var rotY = elapsedSec * 0.46;
    var rotX = 0.28 + Math.sin(elapsedSec * 0.65) * 0.14;
    var cosY = Math.cos(rotY);
    var sinY = Math.sin(rotY);
    var cosX = Math.cos(rotX);
    var sinX = Math.sin(rotX);

    var breath = 1 + 0.055 * Math.sin(elapsedSec * 1.7);
    var baseRadius = 74 * breath;
    var fov = 3.1;

    var projected = new Array(ORB_PARTICLES.length);

    for (var i = 0; i < ORB_PARTICLES.length; i++) {
      var p = ORB_PARTICLES[i];
      var ripple = p.ring
        ? 1 + 0.025 * Math.cos(elapsedSec * 1.9 + p.phase)
        : 1 + 0.032 * Math.sin(elapsedSec * 2.3 + p.phase);

      var px = p.x * ripple;
      var py = p.y * ripple;
      var pz = p.z * ripple;

      // Rotate around Y axis
      var x1 = px * cosY - pz * sinY;
      var z1 = px * sinY + pz * cosY;
      // Rotate around X axis
      var y2 = py * cosX - z1 * sinX;
      var z2 = py * sinX + z1 * cosX;

      var scale = fov / (fov - z2);
      var sx = cx + x1 * baseRadius * scale;
      var sy = cy + y2 * baseRadius * scale;

      projected[i] = {
        x: sx,
        y: sy,
        z: z2,
        scale: scale,
        band: p.band,
        ring: p.ring
      };
    }

    // Back-to-front painter's sort
    projected.sort(function (a, b) {
      return a.z - b.z;
    });

    for (var k = 0; k < projected.length; k++) {
      var pt = projected[k];
      var depth = Math.max(0, Math.min(1, (pt.z + 1.25) / 2.5));
      var alpha = pt.ring
        ? (isDark ? 0.16 + depth * 0.45 : 0.18 + depth * 0.48)
        : (isDark ? 0.18 + depth * 0.80 : 0.20 + depth * 0.78);
      var dotRadius = (pt.ring ? 1.15 : 1.55) * (0.62 + depth * 0.88);

      // Brand cyan-teal core with subtle sky-blue & violet-indigo harmonic shimmer
      var rCol, gCol, bCol;
      if (isDark) {
        if (pt.band < 0.45) {
          rCol = 45; gCol = 212; bCol = 191; // cyan-teal
        } else if (pt.band < 0.78) {
          rCol = 56; gCol = 189; bCol = 248; // ice-sky
        } else {
          rCol = 167; gCol = 139; bCol = 250; // soft violet
        }
      } else {
        if (pt.band < 0.45) {
          rCol = 13; gCol = 148; bCol = 136; // deep teal
        } else if (pt.band < 0.78) {
          rCol = 2; gCol = 132; bCol = 199; // ocean sky
        } else {
          rCol = 109; gCol = 40; bCol = 217; // crisp indigo-violet
        }
      }

      if (depth > 0.62 && !pt.ring) {
        ctx.fillStyle = "rgba(" + rCol + "," + gCol + "," + bCol + "," + (alpha * 0.24).toFixed(3) + ")";
        ctx.beginPath();
        ctx.arc(pt.x, pt.y, dotRadius * 2.35, 0, Math.PI * 2);
        ctx.fill();
      }

      ctx.fillStyle = "rgba(" + rCol + "," + gCol + "," + bCol + "," + alpha.toFixed(3) + ")";
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, dotRadius, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function startOrbAnimation() {
    stopOrbAnimation();
    if (reducedMotionQuery.matches) {
      drawOrbFrame(1.4);
      return;
    }
    orbStartTs = performance.now();
    function tick(now) {
      if (state.view !== "scanning") {
        orbRafId = null;
        return;
      }
      var elapsed = (now - orbStartTs) / 1000 + 1.2;
      drawOrbFrame(elapsed);
      orbRafId = window.requestAnimationFrame(tick);
    }
    orbRafId = window.requestAnimationFrame(tick);
  }

  function stopOrbAnimation() {
    if (orbRafId !== null) {
      window.cancelAnimationFrame(orbRafId);
      orbRafId = null;
    }
  }

  /* ------------------------------------------------------------------------
     Dashboard Rendering (Gauge, Categories, File Inventory, Findings)
     ------------------------------------------------------------------------ */

  function getActiveDataset() {
    return MOCK.datasets[state.lastResultView] || MOCK.datasets.poisoned;
  }

  function renderGauge(data) {
    el.riskScoreNumber.textContent = String(data.score);
    el.riskRawScore.textContent =
      "raw: " + data.rawScore.toFixed(1) + " pts · " +
      (data.score > 0 ? "Severity Floor 生效" : "零告警通过");

    var level = data.riskLevel;
    el.riskLevelBadge.textContent = level;
    el.riskLevelBadge.className = "severity-badge sev-" + level.toLowerCase();

    var ratio = Math.max(0, Math.min(1, data.score / 100));
    // Show a subtle emerald cap arc at 0 so the clean gauge still looks alive
    var visualRatio = data.score === 0 ? 0.04 : ratio;
    var offset = GAUGE_ARC_LENGTH * (1 - visualRatio);
    el.gaugeArc.setAttribute("stroke-dashoffset", offset.toFixed(2));
    el.gaugeArc.classList.toggle("is-low", level === "LOW");

    var severities = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
    el.severityStrip.innerHTML = severities
      .map(function (sev) {
        var count = data.severityCounts[sev] || 0;
        return (
          '<div class="sev-mini tone-' + sev.toLowerCase() + '">' +
            '<span class="sev-mini-count">' + count + "</span>" +
            '<span class="sev-mini-label">' + sev + "</span>" +
          "</div>"
        );
      })
      .join("");

    el.metaFilesRules.textContent =
      "已分类文本文件 " + data.classifiedFiles + " · 执行规则 " + data.rulesExecuted;
    el.metaTotalFindings.textContent = data.totalFindings + " 条命中";
  }

  function renderThreatCategories(data) {
    var maxCount = 0;
    MOCK.threatCategories.forEach(function (cat) {
      var c = data.categoryCounts[cat.code] || 0;
      if (c > maxCount) maxCount = c;
    });

    el.clearCatFilter.hidden = state.categoryFilter === "ALL";

    el.threatBars.innerHTML = MOCK.threatCategories
      .map(function (cat) {
        var count = data.categoryCounts[cat.code] || 0;
        var pct = maxCount > 0 ? Math.max(count > 0 ? 8 : 0, Math.round((count / maxCount) * 100)) : 0;
        var isSelected = state.categoryFilter === cat.code;
        var fillTone = count === 0 ? "tone-zero" : "tone-" + cat.tone;

        return (
          '<button type="button" class="threat-bar-item' + (isSelected ? " is-selected" : "") + '" data-cat="' + cat.code + '" aria-pressed="' + (isSelected ? "true" : "false") + '">' +
            '<span class="threat-code">' + cat.code + "</span>" +
            '<span class="threat-name">' +
              '<span class="threat-name-zh">' + escapeHtml(cat.zh) + "</span>" +
              '<span class="threat-name-en">' + escapeHtml(cat.en) + "</span>" +
            "</span>" +
            '<span class="threat-track" aria-hidden="true">' +
              '<span class="threat-fill ' + fillTone + '" style="width: ' + pct + '%"></span>' +
            "</span>" +
            '<span class="threat-count' + (count === 0 ? " is-zero" : "") + '">' + count + "</span>" +
          "</button>"
        );
      })
      .join("");
  }

  function renderFileCategories(data) {
    el.fileCategoriesGrid.innerHTML = MOCK.fileCategoryMeta
      .map(function (meta) {
        var entry = data.fileCategories[meta.key] || { count: 0, sample: "—" };
        return (
          '<article class="file-cat-card">' +
            '<div class="file-cat-top">' +
              '<span class="file-cat-icon" aria-hidden="true">' + (FILE_CAT_ICONS[meta.key] || "") + "</span>" +
              '<span class="file-cat-weight">' + meta.weight + "</span>" +
            "</div>" +
            '<div class="file-cat-count">' + entry.count + "</div>" +
            '<div class="file-cat-meta">' +
              '<span class="file-cat-name">' + meta.key + "</span>" +
              '<span class="file-cat-zh">' + escapeHtml(meta.zh) + "</span>" +
            "</div>" +
            '<div class="file-cat-sample" title="' + escapeHtml(entry.sample) + '">' + escapeHtml(entry.sample) + "</div>" +
          "</article>"
        );
      })
      .join("");
  }

  function renderFilterChips(data) {
    var sevOptions = ["ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW"];
    el.severityChips.innerHTML = sevOptions
      .map(function (sev) {
        var label = sev === "ALL" ? "全部" : sev;
        var count = sev === "ALL" ? data.totalFindings : (data.severityCounts[sev] || 0);
        var active = state.severityFilter === sev;
        return (
          '<button type="button" class="filter-chip' + (active ? " is-active" : "") + '" data-sev-chip="' + sev + '">' +
            "<span>" + label + "</span>" +
            '<span class="chip-count">' + count + "</span>" +
          "</button>"
        );
      })
      .join("");

    var catOptions = ["ALL"].concat(
      MOCK.threatCategories.map(function (c) {
        return c.code;
      })
    );
    el.categoryChips.innerHTML = catOptions
      .map(function (code) {
        var label = code === "ALL" ? "全部" : code;
        var count = code === "ALL" ? data.totalFindings : (data.categoryCounts[code] || 0);
        var active = state.categoryFilter === code;
        return (
          '<button type="button" class="filter-chip' + (active ? " is-active" : "") + '" data-cat-chip="' + code + '">' +
            "<span>" + label + "</span>" +
            '<span class="chip-count">' + count + "</span>" +
          "</button>"
        );
      })
      .join("");

    var hasFilters =
      state.severityFilter !== "ALL" ||
      state.categoryFilter !== "ALL" ||
      state.searchQuery.trim() !== "";
    el.resetFiltersBtn.hidden = !hasFilters;
  }

  function renderFindings(data) {
    var total = data.findings.length;

    if (total === 0) {
      el.findingsCountPill.textContent = "0 条命中";
      el.findingsToolbar.hidden = true;
      el.findingsList.innerHTML = "";
      el.findingsList.hidden = true;
      el.filterEmptyState.hidden = true;
      el.cleanFileCount.textContent = String(data.classifiedFiles);
      el.cleanEmptyState.hidden = false;
      return;
    }

    el.findingsToolbar.hidden = false;
    el.cleanEmptyState.hidden = true;

    var query = state.searchQuery.trim().toLowerCase();
    var filtered = data.findings.filter(function (item) {
      if (state.severityFilter !== "ALL" && item.severity !== state.severityFilter) {
        return false;
      }
      if (state.categoryFilter !== "ALL" && item.category !== state.categoryFilter) {
        return false;
      }
      if (query) {
        var haystack = (
          item.id + " " + item.title + " " + item.file + " " +
          item.category + " " + item.fileCategory + " " + item.evidence
        ).toLowerCase();
        if (haystack.indexOf(query) === -1) {
          return false;
        }
      }
      return true;
    });

    el.findingsCountPill.textContent = "显示 " + filtered.length + " / " + total;

    if (filtered.length === 0) {
      el.findingsList.innerHTML = "";
      el.findingsList.hidden = true;
      el.filterEmptyState.hidden = false;
      return;
    }

    el.filterEmptyState.hidden = true;
    el.findingsList.hidden = false;
    el.findingsList.innerHTML = filtered
      .map(function (item) {
        return (
          '<article class="finding-card">' +
            '<div class="finding-top">' +
              '<div class="finding-badges">' +
                '<span class="severity-badge sev-' + item.severity.toLowerCase() + '">' + item.severity + "</span>" +
                '<span class="rule-id-pill">' + escapeHtml(item.id) + "</span>" +
                '<span class="cat-tag">' + escapeHtml(item.category) + "</span>" +
                (item.fixture ? '<span class="fixture-tag">fixture</span>' : "") +
              "</div>" +
              '<div class="finding-location-group">' +
                '<span class="finding-location">' + escapeHtml(item.file) + ":" + item.line + "</span>" +
                '<span class="file-cat-pill">' + escapeHtml(item.fileCategory) + "</span>" +
                '<span class="finding-points">+' + item.points.toFixed(1) + " pts</span>" +
              "</div>" +
            "</div>" +
            '<h3 class="finding-title">' + escapeHtml(item.title) + "</h3>" +
            '<div class="evidence-box">' + formatEvidenceHtml(item.evidence) + "</div>" +
            '<div class="remediation-row">' +
              '<span class="remediation-label">修复建议</span>' +
              "<span>" + escapeHtml(item.remediation) + "</span>" +
            "</div>" +
          "</article>"
        );
      })
      .join("");
  }

  function renderAllResults() {
    var data = getActiveDataset();
    renderGauge(data);
    renderThreatCategories(data);
    renderFileCategories(data);
    renderFilterChips(data);
    renderFindings(data);
  }

  /* ------------------------------------------------------------------------
     View State Controller (poisoned | clean | scanning)
     ------------------------------------------------------------------------ */

  function setDemoButtonsActive(activeView) {
    var buttons = document.querySelectorAll(".demo-btn");
    buttons.forEach(function (btn) {
      btn.classList.toggle("is-active", btn.getAttribute("data-demo") === activeView);
    });
  }

  function setView(viewName, options) {
    options = options || {};
    if (scanTimer) {
      window.clearTimeout(scanTimer);
      scanTimer = null;
    }

    state.view = viewName;
    document.body.setAttribute("data-view", viewName);
    setDemoButtonsActive(viewName);

    if (viewName === "scanning") {
      el.resultsDashboard.hidden = true;
      el.scanningStage.hidden = false;
      el.scanButtonLabel.textContent = "扫描中…";
      var targetVal = el.workspacePath.value.trim() || "samples/poisoned-workspace";
      el.scanningTargetPath.textContent = targetVal;
      el.scanningProgressFill.style.width = "64%";
      startOrbAnimation();
      return;
    }

    stopOrbAnimation();
    state.lastResultView = viewName === "clean" ? "clean" : "poisoned";
    el.scanningStage.hidden = true;
    el.resultsDashboard.hidden = false;
    el.scanButtonLabel.textContent = "一键扫描";

    // Reset filters when switching sample dataset
    if (!options.keepFilters) {
      state.severityFilter = "ALL";
      state.categoryFilter = "ALL";
      state.searchQuery = "";
      el.findingsSearch.value = "";
    }

    var ds = getActiveDataset();
    if (!options.keepPath) {
      el.workspacePath.value = ds.target;
    }

    renderAllResults();
  }

  function runMockScan() {
    var rawPath = el.workspacePath.value.trim().toLowerCase();
    var targetView = rawPath.indexOf("clean") !== -1 ? "clean" : "poisoned";
    setView("scanning");
    el.scanningProgressFill.style.width = "32%";

    window.setTimeout(function () {
      if (state.view === "scanning") {
        el.scanningProgressFill.style.width = "82%";
      }
    }, 650);

    scanTimer = window.setTimeout(function () {
      setView(targetView, { keepPath: true });
      showToast("样张演示扫描完成（使用本地假数据，TASK-005 将接入真实扫描引擎）");
    }, 1850);
  }

  /* ------------------------------------------------------------------------
     Event Listeners & Initialization
     ------------------------------------------------------------------------ */

  function bindEvents() {
    el.themeToggle.addEventListener("click", function () {
      applyTheme(state.theme === "dark" ? "light" : "dark", true);
    });

    el.scanForm.addEventListener("submit", function (evt) {
      evt.preventDefault();
      if (state.view === "scanning") {
        setView(state.lastResultView, { keepPath: true });
        return;
      }
      runMockScan();
    });

    // Exclude preset chips
    document.querySelectorAll(".preset-chip").forEach(function (chip) {
      chip.addEventListener("click", function () {
        el.excludeInput.value = chip.getAttribute("data-exclude") || "";
        showToast("已填充 --exclude 示例模式（样张占位演示）");
      });
    });

    // Interactive threat bar click -> toggle category filter
    el.threatBars.addEventListener("click", function (evt) {
      var btn = evt.target.closest(".threat-bar-item");
      if (!btn) return;
      var code = btn.getAttribute("data-cat");
      state.categoryFilter = state.categoryFilter === code ? "ALL" : code;
      renderAllResults();
    });

    el.clearCatFilter.addEventListener("click", function () {
      state.categoryFilter = "ALL";
      renderAllResults();
    });

    // Severity & category filter chips
    el.severityChips.addEventListener("click", function (evt) {
      var chip = evt.target.closest("[data-sev-chip]");
      if (!chip) return;
      state.severityFilter = chip.getAttribute("data-sev-chip");
      renderAllResults();
    });

    el.categoryChips.addEventListener("click", function (evt) {
      var chip = evt.target.closest("[data-cat-chip]");
      if (!chip) return;
      state.categoryFilter = chip.getAttribute("data-cat-chip");
      renderAllResults();
    });

    el.findingsSearch.addEventListener("input", function () {
      state.searchQuery = el.findingsSearch.value;
      renderFilterChips(getActiveDataset());
      renderFindings(getActiveDataset());
    });

    function resetAllFilters() {
      state.severityFilter = "ALL";
      state.categoryFilter = "ALL";
      state.searchQuery = "";
      el.findingsSearch.value = "";
      renderAllResults();
    }

    el.resetFiltersBtn.addEventListener("click", resetAllFilters);
    el.clearFilterEmptyBtn.addEventListener("click", resetAllFilters);

    // Export placeholder buttons
    el.exportMdBtn.addEventListener("click", function () {
      showToast("样张演示：Markdown 报告导出占位（将在 TASK-005 接入真实引擎后生成完整 .md 文件）");
    });
    el.exportJsonBtn.addEventListener("click", function () {
      showToast("样张演示：JSON 报告导出占位（将在 TASK-005 接入真实引擎后生成完整 .json 文件）");
    });

    // Demo corner dock switcher
    document.querySelectorAll(".demo-btn").forEach(function (btn) {
      btn.addEventListener("click", function () {
        var target = btn.getAttribute("data-demo");
        setView(target);
      });
    });
  }

  function applyQueryOverrides() {
    var params = new URLSearchParams(window.location.search);
    var themeParam = params.get("theme");
    if (themeParam === "light" || themeParam === "dark") {
      applyTheme(themeParam, false);
    } else {
      applyTheme(readStoredTheme(), false);
    }

    var demoParam = params.get("demo");
    if (demoParam === "clean" || demoParam === "scanning" || demoParam === "poisoned") {
      setView(demoParam);
    } else {
      setView("poisoned");
    }

    // Optional visual preview hooks for reproducible verification screenshots
    if (params.get("focus") === "path") {
      el.workspacePath.focus();
    }
    if (params.get("metal") === "lit" && !reducedMotionQuery.matches) {
      el.metalTitle.style.setProperty("--mx", "96px");
      el.metalTitle.style.setProperty("--my", "12px");
      el.metalTitle.style.setProperty("--irid-shift", "48%");
      el.metalTitle.classList.add("is-lit");
    }
  }

  initMetalTitle();
  bindEvents();
  applyQueryOverrides();
})();
