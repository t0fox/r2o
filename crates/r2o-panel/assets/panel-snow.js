/* Новогодняя тема панели: сезонный режим, приветствие, иконка и снег.
   Скрипт сам включает data-holiday="newyear" с 25 декабря и сам снимает его после
   10 января по местному времени, меняет поздравление и иконку после 31 декабря,
   переключает снег кнопкой и рисует его на одном canvas: слоистые хлопья и кристаллики
   (спрайты, без теней в кадре), шапки на верхних кромках карточек и кнопок, узкий сугроб
   у нижнего края рабочей области. Кромки карточек читаются заново каждый кадр, поэтому
   шапки не отстают при прокрутке и не остаются на прежнем экране после смены раздела.
   Уважает prefers-reduced-motion, prefers-contrast: more, forced-colors и Save-Data;
   на скрытой вкладке не рисует. */
(function (global) {
  "use strict";

  var START_MONTH = 11, START_DAY = 25, END_MONTH = 0, END_DAY = 10;
  var CHECK_MS = 60000;
  var MAX_DPR = 2;
  var TAU = Math.PI * 2;
  var SNOW_STORE = "r2o.ui.snow";
  var GREETING_STORE = "r2o.ui.greeting";
  var GREETINGS = {
    before: {
      title: "С наступающим Новым годом!",
      text: "Дорогие друзья! От всей души поздравляем вас с наступающим Новым годом! Желаем крепкого здоровья, счастья, семейного тепла, мирного неба над головой и меньше блокировок на вашем пути. Пусть новый год принесёт только приятные сюрпризы, а всё задуманное обязательно сбудется. Надеемся, что этот праздник ничто не очернит."
    },
    after: {
      title: "С Новым годом!",
      text: "Дорогие друзья! Сердечно поздравляем вас с Новым годом! Желаем крепкого здоровья, счастья, благополучия, мирного неба над головой и меньше блокировок на вашем пути. Пусть этот год будет добрым и стабильным, принесёт больше тёплых моментов и приятных новостей, а все планы обязательно сбудутся. Спасибо, что вы с R2O!"
    }
  };
  /* Верхние кромки этих блоков и кнопок принимают снег; вложенные карточки не дублируются. */
  var SURFACE_SELECTOR = ".status-panel, .card, .service-stack, .release-hero, .diag-collector, .diag-card, .tg-hero, .tg-flow-card, .tg-setting-card, .family-card, .box-card, .mast .btn, .mast .theme-toggle, .mast .snow-toggle, .mast .icon-button, .rail .index a, .rail .rail-search, .rail #nav-restore, .rail #nav-more";

  function active(date) {
    var month = date.getMonth(), day = date.getDate();
    return (month === START_MONTH && day >= START_DAY) || (month === END_MONTH && day <= END_DAY);
  }

  /* Снег без явного выбора пользователя не включается, если он просил меньше движения,
     повышенную контрастность, системные цвета или экономию трафика. */
  function allowed(win) {
    var nav = win.navigator;
    if (nav && nav.connection && nav.connection.saveData === true) return false;
    if (typeof win.matchMedia !== "function") return true;
    return !win.matchMedia("(prefers-reduced-motion: reduce)").matches &&
      !win.matchMedia("(prefers-contrast: more)").matches &&
      !win.matchMedia("(forced-colors: active)").matches;
  }

  function storedChoice(win) {
    try {
      var value = win.localStorage.getItem(SNOW_STORE);
      return value === "on" ? true : value === "off" ? false : null;
    } catch (error) {
      return null;
    }
  }

  function storedGreeting(win) {
    try { return win.localStorage.getItem(GREETING_STORE); } catch (error) { return null; }
  }

  function rememberGreeting(win, key) {
    try { win.localStorage.setItem(GREETING_STORE, key); } catch (error) { /* показ не повторится до перезагрузки */ }
  }

  function clamp(value, low, high) { return value < low ? low : value > high ? high : value; }

  function relaxSurface(src, dst, cols, depth, factor) {
    for (var i = 0; i < cols; i++) {
      var left = i > 0 ? src[i - 1] : 0;
      var right = i < cols - 1 ? src[i + 1] : 0;
      var next = src[i] + ((left + right) * 0.5 - src[i]) * factor;
      dst[i] = next > depth ? depth : next < 0 ? 0 : next;
    }
  }

  /* Порция снега ложится на шапку колоколом вокруг места падения. */
  function addCapMass(cap, center, total) {
    var spread = Math.min(16, Math.max(4, Math.round(cap.cols * 0.07)));
    var from = Math.max(0, center - spread), to = Math.min(cap.cols - 1, center + spread);
    var weightSum = spread + 1;
    for (var i = from; i <= to; i++) {
      cap.heights[i] += total * (1 - Math.abs(i - center) / (spread + 1)) / weightSum;
    }
  }

  function parseRgb(text) {
    var match = /^#([0-9a-f]{3}|[0-9a-f]{6})$/i.exec(String(text || "").trim());
    if (!match) return [243, 249, 254];
    var hex = match[1];
    if (hex.length === 3) hex = hex[0] + hex[0] + hex[1] + hex[1] + hex[2] + hex[2];
    return [parseInt(hex.slice(0, 2), 16), parseInt(hex.slice(2, 4), 16), parseInt(hex.slice(4, 6), 16)];
  }

  function create(win, doc) {
    var canvas = doc.createElement("canvas");
    canvas.className = "newyear-snow";
    canvas.setAttribute("aria-hidden", "true");
    doc.body.appendChild(canvas);
    var ctx = null;
    try { ctx = canvas.getContext("2d", { alpha: true }); } catch (error) { ctx = null; }
    if (!ctx) { canvas.remove(); return null; }
    /* Шапки карточек живут в прокручиваемом слое документа: композитор двигает их
       вместе с карточками без задержки rAF, поэтому при скролле и возврате на
       вкладку снег не отрывается от панелей. */
    var capLayer = doc.createElement("div");
    capLayer.className = "ny-caps";
    capLayer.setAttribute("aria-hidden", "true");
    doc.body.appendChild(capLayer);

    function nowMs() {
      return win.performance && typeof win.performance.now === "function" ? win.performance.now() : Date.now();
    }

    var colors = null, gradient = null, sprites = null;
    /* Спрайты рисуются один раз в закадровых canvas: мягкое пятно для дальних и средних
       слоёв и шестилучевой кристаллик для ближнего плана. */
    function makeSprites(flake) {
      var rgb = parseRgb(flake);
      function tint(alpha) { return "rgba(" + rgb[0] + "," + rgb[1] + "," + rgb[2] + "," + alpha + ")"; }
      var soft = doc.createElement("canvas");
      soft.width = soft.height = 48;
      var g = soft.getContext("2d");
      var glow = g.createRadialGradient(24, 24, 0, 24, 24, 24);
      glow.addColorStop(0, tint(1));
      glow.addColorStop(0.3, tint(0.96));
      glow.addColorStop(0.56, tint(0.42));
      glow.addColorStop(1, tint(0));
      g.fillStyle = glow;
      g.fillRect(0, 0, 48, 48);
      var crystal = doc.createElement("canvas");
      crystal.width = crystal.height = 64;
      g = crystal.getContext("2d");
      g.translate(32, 32);
      g.strokeStyle = tint(0.96);
      g.fillStyle = tint(1);
      g.lineCap = "round";
      g.lineJoin = "round";
      g.shadowColor = tint(0.8);
      g.shadowBlur = 4;
      for (var arm = 0; arm < 6; arm++) {
        g.save();
        g.rotate(arm * Math.PI / 3);
        g.lineWidth = 2.7;
        g.beginPath();
        g.moveTo(0, 0);
        g.lineTo(0, -27);
        g.stroke();
        g.lineWidth = 2.1;
        g.beginPath();
        g.moveTo(0, -9); g.lineTo(-5.8, -14.8);
        g.moveTo(0, -9); g.lineTo(5.8, -14.8);
        g.moveTo(0, -16); g.lineTo(-4.6, -20.6);
        g.moveTo(0, -16); g.lineTo(4.6, -20.6);
        g.stroke();
        g.restore();
      }
      g.lineWidth = 1.7;
      g.beginPath();
      for (var k = 0; k < 6; k++) {
        var a = k * Math.PI / 3 + Math.PI / 6;
        if (k === 0) g.moveTo(Math.cos(a) * 6.4, Math.sin(a) * 6.4);
        else g.lineTo(Math.cos(a) * 6.4, Math.sin(a) * 6.4);
      }
      g.closePath();
      g.stroke();
      g.shadowBlur = 0;
      g.beginPath();
      g.arc(0, 0, 3.2, 0, TAU);
      g.fill();
      return { soft: soft, crystal: crystal };
    }

    function readPalette() {
      var style = win.getComputedStyle(canvas);
      function value(name, fallback) { var text = style.getPropertyValue(name).trim(); return text || fallback; }
      colors = {
        flake: value("--ny-snow", "#f3f9fe"),
        top: value("--ny-cap-hi", "#ffffff"),
        mid: value("--ny-cap-mid", "#e4eff9"),
        low: value("--ny-cap-low", "#b8d2e8"),
        shade: value("--ny-shade", "rgba(2, 8, 16, .45)")
      };
      sprites = makeSprites(colors.flake);
      gradient = null;
    }
    readPalette();

    var W = 0, H = 0, dpr = 0, cols = 0, colW = 5, depth = 10;
    var heights = new Float32Array(0), scratch = new Float32Array(0);
    var flakes = [], puffs = [];
    var sparkles = [];
    for (var k = 0; k < 18; k++) {
      sparkles.push({
        x: (k * 0.61803398875 + 0.13) % 1,
        h: 0.2 + ((k * 0.37 + 0.11) % 1) * 0.55,
        phase: k * 1.7,
        speed: 0.7 + (k % 5) * 0.23
      });
    }

    var caps = new Map(), surfaces = [];
    var railRight = 0, groundMin = 0, headerBottom = 0;
    var pointer = { x: -1e4, y: -1e4, t: -1e4, vx: 0, vy: 0, active: false };
    var time = 0, last = 0, raf = 0, stopped = false;

    function resample(old, oldCols, nextCols) {
      var out = new Float32Array(nextCols);
      if (!old || oldCols < 2) return out;
      for (var i = 0; i < nextCols; i++) {
        var t = (i / (nextCols - 1)) * (oldCols - 1);
        var a = Math.floor(t), b = Math.min(oldCols - 1, a + 1), f = t - a;
        out[i] = old[a] * (1 - f) + old[b] * f;
      }
      return out;
    }

    function measure(first) {
      var root = doc.documentElement;
      var w = Math.max(1, Math.round((root && root.clientWidth) || win.innerWidth || 1));
      var h = Math.max(1, Math.round((root && root.clientHeight) || win.innerHeight || 1));
      var ratio = clamp(win.devicePixelRatio || 1, 1, MAX_DPR);
      if (!first && w === W && h === H && ratio === dpr) return false;
      var oldHeights = heights, oldCols = cols;
      W = w; H = h; dpr = ratio;
      canvas.width = Math.round(W * dpr);
      canvas.height = Math.round(H * dpr);
      colW = W < 560 ? 4 : 5;
      cols = Math.ceil(W / colW) + 1;
      depth = clamp(H * 0.014, 7, 12);
      heights = new Float32Array(cols);
      scratch = new Float32Array(cols);
      if (oldCols > 1) {
        for (var i = 0; i < cols; i++) {
          var t = (i / (cols - 1)) * (oldCols - 1);
          var a = Math.floor(t), b = Math.min(oldCols - 1, a + 1), f = t - a;
          heights[i] = oldHeights[a] * (1 - f) + oldHeights[b] * f;
        }
      }
      gradient = null;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      return true;
    }

    function capOverlay(cap) {
      if (cap.overlayCtx) return cap.overlayCtx;
      if (cap.overlay === null) return null;
      var c = doc.createElement("canvas"), g = null;
      c.className = "ny-cap";
      c.setAttribute("aria-hidden", "true");
      try { g = c.getContext("2d", { alpha: true }); } catch (error) { g = null; }
      if (!g) { cap.overlay = null; return null; }
      capLayer.appendChild(c);
      cap.overlay = c;
      cap.overlayCtx = g;
      return g;
    }

    function spawn(f, scatter) {
      var roll = Math.random();
      f.layer = roll < 0.5 ? 0 : roll < 0.88 ? 1 : 2;
      f.x = Math.random() * (W + 80) - 40;
      f.y = scatter ? Math.random() * H * 0.95 : -14 - Math.random() * 48;
      f.phase = Math.random() * TAU;
      f.rate = 0.5 + Math.random() * 0.8;
      f.vx = 0;
      if (f.layer === 0) {
        f.size = 5 + Math.random() * 4;
        f.speed = 14 + Math.random() * 12;
        f.sway = 4 + Math.random() * 8;
        f.alpha = 0.28 + Math.random() * 0.3;
        f.spin = 0;
      } else if (f.layer === 1) {
        f.size = 9 + Math.random() * 6;
        f.speed = 30 + Math.random() * 18;
        f.sway = 8 + Math.random() * 11;
        f.alpha = 0.52 + Math.random() * 0.28;
        f.spin = 0;
      } else {
        f.size = 13 + Math.random() * 8;
        f.speed = 46 + Math.random() * 30;
        f.sway = 11 + Math.random() * 15;
        f.alpha = 0.8 + Math.random() * 0.18;
        f.rot = Math.random() * TAU;
        f.spin = (Math.random() - 0.5) * 1.1;
      }
      f.vy = f.speed;
      f.r = f.layer === 2 ? f.size * 0.16 : f.size * 0.11;
      return f;
    }

    function fitFlakes(scatter) {
      var want = Math.round(clamp(W * H / 5000, 50, 250));
      while (flakes.length > want) flakes.pop();
      while (flakes.length < want) flakes.push(spawn({}, scatter));
    }

    function puff(x, y, vx, vy, r, mass) {
      if (puffs.length >= 80) return;
      puffs.push({ x: x, y: y, vx: vx, vy: vy, r: r, size: r * 7, mass: mass, alpha: 0.5 + Math.random() * 0.4 });
    }

    function burst(x, surface, removed, pvx, pvy) {
      var count = clamp(Math.round(removed * 0.75), 1, 7);
      var share = removed / count;
      for (var i = 0; i < count; i++) {
        puff(
          x + (Math.random() - 0.5) * 34,
          surface - 2 - Math.random() * 8,
          pvx * 0.22 + (Math.random() - 0.5) * 130,
          -45 - Math.random() * 100 - Math.min(90, Math.abs(pvy) * 0.12),
          1.2 + Math.random() * 1.8,
          share * (0.7 + Math.random() * 0.6)
        );
      }
    }

    /* Кромки карточек и кнопок читаются заново перед каждым шагом физики: прокрутка,
       смена раздела, перерисовка и возврат на вкладку не оставляют старых шапок. */
    function geometry() {
      var scrollX = win.scrollX || win.pageXOffset || 0, scrollY = win.scrollY || win.pageYOffset || 0;
      var mast = doc.querySelector(".mast");
      headerBottom = mast ? Math.max(0, mast.getBoundingClientRect().bottom) : 0;
      var rail = doc.querySelector(".rail");
      railRight = 0;
      var railBottom = false;
      if (rail && rail.getClientRects().length) {
        var rr = rail.getBoundingClientRect();
        railBottom = rr.top > H * 0.5;
        if (!railBottom && rr.left <= 0.5 && rr.width < W * 0.4) railRight = rr.right;
      }
      groundMin = clamp(Math.floor(railRight / colW), 0, cols - 1);
      caps.forEach(function (cap) { cap.seen = false; });
      var nodes = doc.querySelectorAll(SURFACE_SELECTOR);
      for (var i = 0; i < nodes.length; i++) {
        var el = nodes[i];
        if (!el.getClientRects || !el.getClientRects().length) continue;
        if (el.closest && el.closest("dialog, .command")) continue;
        if (railBottom && el.closest && el.closest(".rail")) continue;
        var parent = el.parentElement;
        if (parent && parent.closest(SURFACE_SELECTOR)) continue; // только внешние карточки и кнопки
        var r = el.getBoundingClientRect();
        if (r.width < 34 || r.height < 26 || r.bottom < 16 || r.top > H + 60) continue;
        if (r.right <= 0 || r.left >= W) continue;
        var cap = caps.get(el), chrome = !!(el.closest && el.closest(".mast, .rail"));
        if (!cap) {
          var radius = 12;
          try { radius = parseFloat(win.getComputedStyle(el).borderTopLeftRadius) || 12; } catch (error) { radius = 12; }
          cap = { el: el, radius: clamp(radius, 0, 28), left: 0, width: 0, top: 0,
            docLeft: 0, docTop: 0, cols: 0, colW: 5, heights: null, scratch: null,
            depth: 10, hidden: false, chrome: false, seen: false, overlay: undefined, overlayCtx: null };
          caps.set(el, cap);
        }
        cap.left = r.left; cap.width = r.width; cap.top = r.top;
        cap.docLeft = r.left + scrollX; cap.docTop = r.top + scrollY;
        cap.seen = true; cap.chrome = chrome;
        cap.hidden = !chrome && r.top < headerBottom + 1;
        var nextCols = Math.round(r.width / 5) + 1;
        cap.depth = chrome ? clamp(r.width * 0.03, 4.5, 6.5) : clamp(r.width * 0.03, 9, 14);
        cap.colW = r.width / (nextCols - 1);
        if (nextCols !== cap.cols) {
          cap.heights = resample(cap.heights, cap.cols, nextCols);
          cap.scratch = new Float32Array(nextCols);
          cap.cols = nextCols;
        }
      }
      caps.forEach(function (cap, el) {
        if (!el.isConnected) {
          if (cap.overlay) cap.overlay.remove();
          caps.delete(el);
          return;
        }
        if (!cap.seen) cap.hidden = true;
      });
      surfaces.length = 0;
      caps.forEach(function (cap) { surfaces.push(cap); });
    }

    /* Верхняя кромка карточки с учётом скругления углов: в углах линия опускается. */
    function cornerAt(cap, i) {
      var dx = i * cap.colW, r = cap.radius, offset = 0;
      if (r > 0.5) {
        if (dx < r) {
          var a = r - dx;
          offset = r - Math.sqrt(Math.max(0, r * r - a * a));
        } else if (cap.width - dx < r) {
          var b = r - (cap.width - dx);
          offset = r - Math.sqrt(Math.max(0, r * r - b * b));
        }
      }
      return cap.top + offset;
    }
    function capBase(cap, i) { return cornerAt(cap, i) + 0.8; }
    function capAt(cap, i) { return cornerAt(cap, i) - cap.heights[i]; }

    /* Самая верхняя неполная шапка, которую снежинка или облачко пересекают сверху вниз. */
    function landOnSurface(x, oldY, newY) {
      var best = null, bestCol = 0, bestY = 1e9;
      for (var s = 0; s < surfaces.length; s++) {
        var cap = surfaces[s];
        if (cap.hidden || x < cap.left || x > cap.left + cap.width) continue;
        var ci = Math.round((x - cap.left) / cap.colW);
        if (ci < 0) ci = 0; else if (ci >= cap.cols) ci = cap.cols - 1;
        if (cap.heights[ci] >= cap.depth - 0.4) continue; // полная шапка пропускает лишний снег ниже
        var cy = capAt(cap, ci);
        if (oldY <= cy && newY >= cy && cy < bestY) { best = cap; bestCol = ci; bestY = cy; }
      }
      return best ? { cap: best, col: bestCol } : null;
    }

    function step(dt) {
      geometry();
      var clock = nowMs();
      var live = pointer.active && (clock - pointer.t) / 1000 < 0.16;
      var pvx = live ? clamp(pointer.vx, -1900, 1900) : 0;
      var pvy = live ? clamp(pointer.vy, -1900, 1900) : 0;
      var speed = Math.sqrt(pvx * pvx + pvy * pvy);

      if (pointer.active) {
        var power = live ? 2.2 + speed / 95 : 0.65;
        var radius = 42, radius2 = radius * radius;
        if (pointer.y > H - depth - 26) {
          var from = Math.max(0, Math.floor((pointer.x - radius) / colW));
          var to = Math.min(cols - 1, Math.ceil((pointer.x + radius) / colW));
          var removed = 0;
          for (var b = from; b <= to; b++) {
            var surface = H - heights[b];
            if (pointer.y < surface - 16) continue;
            var bdx = (b + 0.5) * colW - pointer.x, bdy = Math.max(0, pointer.y - surface);
            var bd2 = bdx * bdx + bdy * bdy;
            if (bd2 > radius2) continue;
            var take = heights[b] * Math.min(1, dt * power) * (1 - Math.sqrt(bd2) / radius);
            if (take > 0) { heights[b] -= take; removed += take; }
          }
          if (removed > 0.25) {
            var hit = clamp(Math.floor(pointer.x / colW), 0, cols - 1);
            burst(pointer.x, H - heights[hit], removed, pvx, pvy);
          }
        }
        for (var c = 0; c < surfaces.length; c++) {
          var edge = surfaces[c];
          if (edge.hidden || pointer.x < edge.left - 44 || pointer.x > edge.left + edge.width + 44) continue;
          if (pointer.y < edge.top - 44 || pointer.y > edge.top + 34) continue;
          var scraped = 0, cr = 40, cr2 = cr * cr;
          var cf = Math.max(0, Math.floor((pointer.x - cr - edge.left) / edge.colW));
          var ct = Math.min(edge.cols - 1, Math.ceil((pointer.x + cr - edge.left) / edge.colW));
          for (var j = cf; j <= ct; j++) {
            var top = edge.top - edge.heights[j];
            if (pointer.y < top - 16 || pointer.y > edge.top + 18) continue;
            var cdx = edge.left + j * edge.colW - pointer.x;
            var cdy = pointer.y < top ? top - pointer.y : pointer.y > edge.top + 2 ? pointer.y - (edge.top + 2) : 0;
            var cd2 = cdx * cdx + cdy * cdy;
            if (cd2 > cr2) continue;
            var cut = edge.heights[j] * Math.min(1, dt * power) * (1 - Math.sqrt(cd2) / cr);
            if (cut > 0) { edge.heights[j] -= cut; scraped += cut; }
          }
          if (scraped > 0.25) burst(pointer.x, edge.top, scraped, pvx, pvy);
        }
      }

      relaxPile(Math.min(0.18, dt * 6));
      for (var s = 0; s < surfaces.length; s++) {
        var cap = surfaces[s];
        relaxSurface(cap.heights, cap.scratch, cap.cols, cap.depth, Math.min(0.16, dt * 3.4));
        var swap = cap.heights; cap.heights = cap.scratch; cap.scratch = swap;
      }

      var gustRadius = 100, gustRadius2 = gustRadius * gustRadius, gust = Math.min(2700, 420 + speed * 2.4);
      for (var i = 0; i < flakes.length; i++) {
        var f = flakes[i];
        f.vx += (Math.cos(time * f.rate + f.phase) * f.sway - f.vx) * Math.min(1, dt * 1.4);
        f.vy += (f.speed - f.vy) * Math.min(1, dt * 1.6);
        if (pointer.active) {
          var dx = f.x - pointer.x, dy = f.y - pointer.y, d2 = dx * dx + dy * dy;
          if (d2 < gustRadius2) {
            var d = Math.sqrt(d2) || 0.01, fall = 1 - d / gustRadius;
            fall *= fall;
            f.vx += ((dx / d) * gust + pvx * 1.25) * fall * dt;
            f.vy += ((dy / d) * gust * 0.3 + pvy * 0.55) * fall * dt - (live ? 46 * fall * dt : 0);
          }
        }
        if (f.spin) f.rot += f.spin * dt;
        var oldY = f.y;
        f.x += (f.vx + Math.cos(time * f.rate + f.phase) * f.sway) * dt;
        f.y += f.vy * dt;
        if (f.x < -32) f.x += W + 64;
        else if (f.x > W + 32) f.x -= W + 64;
        if (f.y >= oldY) {
          var hitCap = landOnSurface(f.x, oldY, f.y);
          if (hitCap) {
            addCapMass(hitCap.cap, hitCap.col, 20 + f.r * 5);
            spawn(f, false);
            continue;
          }
        }
        var col = clamp(Math.floor(f.x / colW), 0, cols - 1);
        if (f.y >= H - heights[col] - f.r * 0.4) {
          if (col >= groundMin) {
            var mass = 2.2 + f.r * 0.9;
            heights[col] += mass;
            if (col > 0) heights[col - 1] += mass * 0.22;
            if (col < cols - 1) heights[col + 1] += mass * 0.22;
          }
          spawn(f, false);
        }
      }

      for (var p = puffs.length - 1; p >= 0; p--) {
        var u = puffs[p];
        u.vy += 740 * dt;
        u.vx *= Math.exp(-dt * 1.1);
        var fromY = u.y;
        u.x += u.vx * dt;
        u.y += u.vy * dt;
        if (u.y >= fromY) {
          var puffCap = landOnSurface(u.x, fromY, u.y);
          if (puffCap) {
            addCapMass(puffCap.cap, puffCap.col, u.mass * 4.2);
            puffs.splice(p, 1);
            continue;
          }
        }
        var pc = clamp(Math.floor(u.x / colW), 0, cols - 1);
        if (u.y >= H - heights[pc] - u.r) {
          if (pc >= groundMin) {
            heights[pc] += u.mass;
            if (pc > 0) heights[pc - 1] += u.mass * 0.2;
            if (pc < cols - 1) heights[pc + 1] += u.mass * 0.2;
          }
          puffs.splice(p, 1);
        } else if (u.x < -20 || u.x > W + 20 || u.y < -80) {
          puffs.splice(p, 1);
        }
      }
    }

    function relaxPile(factor) {
      scratch[0] = Math.min(heights[0], depth);
      scratch[cols - 1] = Math.min(heights[cols - 1], depth);
      for (var i = 1; i < cols - 1; i++) {
        var next = heights[i] + ((heights[i - 1] + heights[i + 1]) * 0.5 - heights[i]) * factor;
        scratch[i] = next > depth ? depth : next < 0 ? 0 : next;
      }
      var swap = heights; heights = scratch; scratch = swap;
    }

    function pileLine(connect) {
      var y0 = H - heights[0];
      if (connect) ctx.lineTo(0, y0);
      else ctx.moveTo(0, y0);
      var px = 0, py = y0;
      for (var i = 1; i < cols; i++) {
        var cx = i >= cols - 1 ? W : i * colW, cy = H - heights[i];
        ctx.quadraticCurveTo(px, py, (px + cx) * 0.5, (py + cy) * 0.5);
        px = cx; py = cy;
      }
      ctx.lineTo(W, py);
    }

    /* Пушистая шапка на верхней кромке: повторяет скругление углов, без контура,
       с мягкой тенью под основанием. */
    function drawCap(g, cap) {
      if (cap.hidden) return;
      var n = cap.cols, h = cap.heights, peak = 0;
      for (var i = 0; i < n; i++) if (h[i] > peak) peak = h[i];
      if (peak < 0.35) return;
      g.globalAlpha = 1;
      var bottom = cap.top + cap.radius + 2;
      var fill = g.createLinearGradient(0, cap.top - cap.depth, 0, bottom);
      fill.addColorStop(0, colors.top);
      fill.addColorStop(0.62, colors.top);
      fill.addColorStop(0.88, colors.mid);
      fill.addColorStop(1, colors.low);

      g.beginPath();
      for (var s = 0; s < n; s++) {
        var sx = cap.left + s * cap.colW, sy = capBase(cap, s) + 1.2;
        if (s === 0) g.moveTo(sx, sy);
        else {
          var spx = cap.left + (s - 1) * cap.colW, spy = capBase(cap, s - 1) + 1.2;
          g.quadraticCurveTo(spx, spy, (spx + sx) * 0.5, (spy + sy) * 0.5);
        }
      }
      g.strokeStyle = colors.shade;
      g.lineWidth = 2.2;
      g.lineCap = "round";
      g.stroke();

      g.beginPath();
      var x0 = cap.left, y0 = capAt(cap, 0);
      g.moveTo(x0, capBase(cap, 0));
      g.lineTo(x0, y0);
      var px = x0, py = y0;
      for (var a = 1; a < n; a++) {
        var ax = cap.left + a * cap.colW, ay = capAt(cap, a);
        g.quadraticCurveTo(px, py, (px + ax) * 0.5, (py + ay) * 0.5);
        px = ax; py = ay;
      }
      g.lineTo(px, py);
      for (var b = n - 1; b >= 0; b--) {
        var bx = cap.left + b * cap.colW, by = capBase(cap, b);
        if (b === n - 1) g.lineTo(bx, by);
        else {
          var nbx = cap.left + (b + 1) * cap.colW, nby = capBase(cap, b + 1);
          g.quadraticCurveTo(nbx, nby, (nbx + bx) * 0.5, (nby + by) * 0.5);
        }
      }
      g.closePath();
      g.fillStyle = fill;
      g.fill();

      if (cap.width >= 150) {
        g.fillStyle = colors.top;
        for (var k = 0; k < 3; k++) {
          var gi = Math.round((0.18 + k * 0.32) * (n - 1));
          if (h[gi] < 3) continue;
          g.globalAlpha = 0.12 + 0.34 * (0.5 + 0.5 * Math.sin(time * (0.9 + k * 0.31) + k * 2.1));
          g.fillRect(cap.left + gi * cap.colW - 0.8, capAt(cap, gi) + Math.min(3.5, h[gi] * 0.4), 1.6, 1.6);
        }
      }
      g.globalAlpha = 1;
    }

    function drawOverlay(cap) {
      if (cap.hidden) {
        if (cap.overlay && cap.overlay.style.display !== "none") cap.overlay.style.display = "none";
        return;
      }
      var g = capOverlay(cap), c = cap.overlay;
      if (!g || !c) return;
      var padTop = cap.depth + 3, cssH = padTop + cap.radius + 4;
      var bw = Math.max(1, Math.round(cap.width * dpr)), bh = Math.max(1, Math.round(cssH * dpr));
      if (c.width !== bw || c.height !== bh) {
        c.width = bw; c.height = bh;
        c.style.width = cap.width + "px"; c.style.height = cssH + "px";
      }
      if (c.style.display !== "block") c.style.display = "block";
      c.style.transform = "translate(" + cap.docLeft.toFixed(2) + "px," + (cap.docTop - padTop).toFixed(2) + "px)";
      var n = cap.cols, h = cap.heights, peak = 0;
      for (var i = 0; i < n; i++) if (h[i] > peak) peak = h[i];
      g.setTransform(1, 0, 0, 1, 0, 0);
      g.clearRect(0, 0, bw, bh);
      if (peak < 0.35) return;
      g.setTransform(dpr, 0, 0, dpr, -cap.left * dpr, (padTop - cap.top) * dpr);
      drawCap(g, cap);
    }

    function draw() {
      ctx.clearRect(0, 0, W, H);
      if (!gradient) {
        gradient = ctx.createLinearGradient(0, H - depth, 0, H);
        gradient.addColorStop(0, colors.top);
        gradient.addColorStop(0.58, colors.top);
        gradient.addColorStop(0.86, colors.mid);
        gradient.addColorStop(1, colors.low);
      }

      /* Нижний сугроб живёт только в рабочей области справа от боковой панели. */
      ctx.save();
      if (railRight > 0) {
        ctx.beginPath();
        ctx.rect(railRight + 1, 0, Math.max(0, W - railRight - 1), H);
        ctx.clip();
      }
      ctx.beginPath();
      ctx.moveTo(0, H);
      pileLine(true);
      ctx.lineTo(W, H);
      ctx.closePath();
      ctx.fillStyle = gradient;
      ctx.fill();

      ctx.fillStyle = colors.top;
      for (var s = 0; s < sparkles.length; s++) {
        var sp = sparkles[s];
        var sc = Math.min(cols - 1, Math.floor(sp.x * (cols - 1)));
        if (sc < groundMin || heights[sc] < 4) continue;
        ctx.globalAlpha = 0.1 + 0.38 * (0.5 + 0.5 * Math.sin(time * sp.speed + sp.phase));
        ctx.fillRect(sp.x * W - 0.7, H - heights[sc] * sp.h, 1.4, 1.4);
      }
      ctx.restore();

      ctx.globalAlpha = 1;
      for (var c = 0; c < surfaces.length; c++) {
        var cap = surfaces[c];
        if (cap.chrome) drawCap(ctx, cap);
        else drawOverlay(cap);
      }

      for (var f = 0; f < flakes.length; f++) {
        var flake = flakes[f];
        ctx.globalAlpha = flake.alpha;
        if (flake.layer === 2) {
          ctx.save();
          ctx.translate(flake.x, flake.y);
          ctx.rotate(flake.rot);
          ctx.drawImage(sprites.crystal, -flake.size * 0.5, -flake.size * 0.5, flake.size, flake.size);
          ctx.restore();
        } else {
          ctx.drawImage(sprites.soft, flake.x - flake.size * 0.5, flake.y - flake.size * 0.5, flake.size, flake.size);
        }
      }

      for (var p = 0; p < puffs.length; p++) {
        var u = puffs[p];
        ctx.globalAlpha = u.alpha;
        ctx.drawImage(sprites.soft, u.x - u.size * 0.5, u.y - u.size * 0.5, u.size, u.size);
      }
      ctx.globalAlpha = 1;
    }

    function frame(now) {
      raf = 0;
      if (stopped) return;
      raf = win.requestAnimationFrame(frame);
      if (!last) {
        last = now;
        geometry();
        draw();
        return;
      }
      var dt = (now - last) / 1000;
      last = now;
      if (!(dt > 0)) return;
      if (dt > 0.05) dt = 0.05;
      time += dt;
      step(dt);
      draw();
    }

    function play() {
      if (stopped || raf || doc.hidden) return;
      last = 0;
      raf = win.requestAnimationFrame(frame);
    }

    function pause() {
      if (!raf) return;
      win.cancelAnimationFrame(raf);
      raf = 0;
    }

    function onPointer(event) {
      var x = event.clientX, y = event.clientY;
      if (typeof x !== "number" || typeof y !== "number" || !isFinite(x) || !isFinite(y)) return;
      var now = nowMs();
      if (pointer.active) {
        var elapsed = now - pointer.t;
        if (elapsed >= 4 && elapsed < 250) {
          pointer.vx = (x - pointer.x) * 1000 / elapsed;
          pointer.vy = (y - pointer.y) * 1000 / elapsed;
        }
      }
      pointer.x = x; pointer.y = y; pointer.t = now; pointer.active = true;
    }

    function onLeave() { pointer.active = false; }

    function onResize() {
      if (measure(false)) {
        fitFlakes(false);
        if (!raf) draw();
      }
    }

    function onPalette() { readPalette(); if (!raf) draw(); }

    function onVisibility() {
      if (doc.hidden) pause();
      else play();
    }

    var observer = null;
    win.addEventListener("pointermove", onPointer, { passive: true });
    win.addEventListener("pointerdown", onPointer, { passive: true });
    win.addEventListener("pointercancel", onLeave, { passive: true });
    doc.documentElement.addEventListener("pointerleave", onLeave, { passive: true });
    win.addEventListener("blur", onLeave);
    win.addEventListener("resize", onResize, { passive: true });
    doc.addEventListener("visibilitychange", onVisibility);
    win.addEventListener("pagehide", pause);
    win.addEventListener("pageshow", play);
    doc.addEventListener("r2o-theme", onPalette);
    if (typeof win.MutationObserver === "function") {
      observer = new win.MutationObserver(onPalette);
      observer.observe(doc.documentElement, { attributes: true, attributeFilter: ["data-theme", "data-holiday"] });
    }

    measure(true);
    fitFlakes(true);
    if (!doc.hidden) play();

    return {
      stop: function () {
        stopped = true;
        pause();
        win.removeEventListener("pointermove", onPointer);
        win.removeEventListener("pointerdown", onPointer);
        win.removeEventListener("pointercancel", onLeave);
        doc.documentElement.removeEventListener("pointerleave", onLeave);
        win.removeEventListener("blur", onLeave);
        win.removeEventListener("resize", onResize);
        doc.removeEventListener("visibilitychange", onVisibility);
        win.removeEventListener("pagehide", pause);
        win.removeEventListener("pageshow", play);
        doc.removeEventListener("r2o-theme", onPalette);
        if (observer) observer.disconnect();
        caps.forEach(function (cap) { if (cap.overlay) cap.overlay.remove(); });
        caps.clear();
        surfaces.length = 0;
        flakes.length = 0;
        puffs.length = 0;
        canvas.remove();
        capLayer.remove();
      }
    };
  }

  /* Праздничный трек на Web Audio: собственная аранжировка в тёплом поп-звучании —
     ударные, бас, пэд, плек-аккорды, колокольчиковый лид, эхо и реверб, плюс
     звуковой эффект-перезвон при появлении. Без внешних файлов и чужих сэмплов.
     Запускается сразу, а если браузер блокирует автозапуск — с первым жестом. */
  function createMusic(win) {
    var Ctx = win.AudioContext || win.webkitAudioContext;
    if (!Ctx) return null;
    var ctx = null, master = null, comp = null, reverb = null, reverbGain = null, delay = null, delaySend = null, noise = null;
    var loopTimer = 0, closeTimer = 0, session = 0, started = false, onSound = null;
    var BEAT = 60 / 108, LOOP = 32 * BEAT;
    var HARMONY = [
      { beat: 0, len: 4, bass: 48, notes: [60, 64, 67, 71] },
      { beat: 4, len: 4, bass: 45, notes: [57, 60, 64, 67] },
      { beat: 8, len: 4, bass: 41, notes: [53, 57, 60, 64] },
      { beat: 12, len: 4, bass: 43, notes: [55, 59, 62, 65] },
      { beat: 16, len: 4, bass: 48, notes: [60, 64, 67, 71] },
      { beat: 20, len: 4, bass: 45, notes: [57, 60, 64, 67] },
      { beat: 24, len: 2, bass: 41, notes: [53, 57, 60, 64] },
      { beat: 26, len: 2, bass: 43, notes: [55, 59, 62, 65] },
      { beat: 28, len: 4, bass: 48, notes: [60, 64, 67, 71] }
    ];
    var LEAD = [
      [0, 76, .5], [.5, 79, .5], [1, 84, 1], [2, 83, .5], [2.5, 79, 1.5],
      [4, 81, .75], [4.75, 79, .75], [5.5, 76, 1.25],
      [8, 77, .5], [8.5, 81, .5], [9, 84, 1], [10, 81, .5], [10.5, 77, .75], [11.25, 79, .75],
      [12, 79, 1.25], [13.25, 74, .5], [14, 79, .5], [14.5, 81, .5], [15, 83, 1],
      [16, 84, .75], [16.75, 79, .75], [17.5, 76, .75], [18.25, 79, .75], [19, 84, 1],
      [20, 81, .75], [20.75, 76, .75], [21.5, 72, 1], [22.5, 74, .5], [23, 76, .5], [23.5, 79, .5],
      [24, 77, .5], [24.5, 81, .5], [25, 84, .5], [25.5, 81, .5],
      [26, 79, .5], [26.5, 83, .5], [27, 86, .5], [27.5, 83, .5],
      [28, 84, 1.5], [29.5, 79, .5], [30, 76, .5], [30.5, 72, 1.25]
    ];
    function freq(midi) { return 440 * Math.pow(2, (midi - 69) / 12); }

    function setup() {
      var length = Math.floor(ctx.sampleRate * 2.2);
      noise = ctx.createBuffer(1, length, ctx.sampleRate);
      var data = noise.getChannelData(0);
      for (var i = 0; i < length; i++) data[i] = Math.random() * 2 - 1;
      comp = ctx.createDynamicsCompressor();
      comp.threshold.value = -17; comp.knee.value = 16; comp.ratio.value = 3.2; comp.attack.value = 0.005; comp.release.value = 0.18;
      master = ctx.createGain();
      master.gain.setValueAtTime(0.0001, ctx.currentTime);
      master.connect(comp); comp.connect(ctx.destination);
      var irLen = Math.floor(ctx.sampleRate * 1.7), ir = ctx.createBuffer(2, irLen, ctx.sampleRate);
      for (var ch = 0; ch < 2; ch++) {
        var d = ir.getChannelData(ch), smooth = 0;
        for (var j = 0; j < irLen; j++) {
          var env = Math.pow(1 - j / irLen, 2.6);
          var raw = Math.random() * 2 - 1;
          smooth = smooth * 0.72 + raw * 0.28;
          d[j] = (raw * 0.62 + smooth * 0.55) * env * (j < 320 ? j / 320 : 1);
        }
      }
      reverb = ctx.createConvolver(); reverb.buffer = ir;
      reverbGain = ctx.createGain(); reverbGain.gain.value = 0.62;
      reverb.connect(reverbGain); reverbGain.connect(master);
      delay = ctx.createDelay(1.2); delay.delayTime.value = BEAT * 0.75;
      var feedback = ctx.createGain(); feedback.gain.value = 0.3;
      var damp = ctx.createBiquadFilter(); damp.type = "lowpass"; damp.frequency.value = 2400;
      delaySend = ctx.createGain(); delaySend.gain.value = 1;
      delaySend.connect(delay); delay.connect(damp); damp.connect(feedback); feedback.connect(delay);
      damp.connect(master);
      var delayVerb = ctx.createGain(); delayVerb.gain.value = 0.3; damp.connect(delayVerb); delayVerb.connect(reverb);
    }

    function panTo(node, pan) {
      if (!ctx.createStereoPanner) return node;
      var p = ctx.createStereoPanner(); p.pan.value = pan; node.connect(p); return p;
    }

    function tone(at, midi, dur, level, type, opts) {
      if (!ctx || !master) return;
      opts = opts || {};
      var osc = ctx.createOscillator(), amp = ctx.createGain();
      osc.type = type || "sine";
      osc.frequency.setValueAtTime(freq(midi), at);
      if (opts.detune) osc.detune.setValueAtTime(opts.detune, at);
      var attack = opts.attack || 0.01, release = opts.release || 0.22;
      amp.gain.setValueAtTime(0.0001, at);
      amp.gain.exponentialRampToValueAtTime(Math.max(0.0002, level), at + attack);
      amp.gain.exponentialRampToValueAtTime(0.0001, at + Math.max(attack + 0.035, dur + release));
      osc.connect(amp);
      var out = opts.pan ? panTo(amp, opts.pan) : amp;
      out.connect(master);
      if (opts.reverb) out.connect(reverb);
      if (opts.delay) out.connect(delaySend);
      osc.start(at); osc.stop(at + dur + release + 0.12);
    }

    function noiseBurst(at, dur, type, frequency, q, level, toReverb) {
      if (!ctx || !noise) return;
      var src = ctx.createBufferSource(), filter = ctx.createBiquadFilter(), amp = ctx.createGain();
      src.buffer = noise;
      filter.type = type; filter.frequency.setValueAtTime(frequency, at); filter.Q.value = q || 0.8;
      amp.gain.setValueAtTime(0.0001, at);
      amp.gain.exponentialRampToValueAtTime(Math.max(0.0002, level), at + 0.004);
      amp.gain.exponentialRampToValueAtTime(0.0001, at + dur);
      src.connect(filter); filter.connect(amp); amp.connect(master);
      if (toReverb) amp.connect(reverb);
      src.start(at, Math.random() * 0.5); src.stop(at + dur + 0.06);
    }

    function kick(at, vel) {
      var osc = ctx.createOscillator(), amp = ctx.createGain();
      osc.type = "sine";
      osc.frequency.setValueAtTime(148, at);
      osc.frequency.exponentialRampToValueAtTime(47, at + 0.12);
      amp.gain.setValueAtTime(0.0001, at);
      amp.gain.exponentialRampToValueAtTime(0.8 * vel, at + 0.006);
      amp.gain.exponentialRampToValueAtTime(0.0001, at + 0.29);
      osc.connect(amp); amp.connect(master);
      osc.start(at); osc.stop(at + 0.33);
      noiseBurst(at, 0.028, "highpass", 2600, 0.7, 0.06 * vel, false);
    }
    function clap(at, vel) {
      for (var i = 0; i < 3; i++) noiseBurst(at + i * 0.011, 0.026, "bandpass", 1650 + i * 380, 1.1, 0.15 * vel, true);
      noiseBurst(at + 0.028, 0.15, "bandpass", 1300, 0.8, 0.1 * vel, true);
    }
    function hat(at, open, vel) { noiseBurst(at, open ? 0.17 : 0.045, "highpass", 7800, 0.9, (open ? 0.06 : 0.046) * vel, false); }
    function jingle(at, vel) {
      noiseBurst(at, 0.11, "bandpass", 6200, 1.6, 0.05 * vel, true);
      noiseBurst(at + 0.016, 0.09, "highpass", 8600, 0.7, 0.022 * vel, false);
    }

    function padVoice(at, midi, dur, level, pan) {
      var a = ctx.createOscillator(), b = ctx.createOscillator(), filter = ctx.createBiquadFilter(), amp = ctx.createGain();
      a.type = "triangle"; b.type = "sine";
      a.frequency.setValueAtTime(freq(midi), at); b.frequency.setValueAtTime(freq(midi) * 1.004, at);
      filter.type = "lowpass"; filter.frequency.value = 900;
      amp.gain.setValueAtTime(0.0001, at);
      amp.gain.linearRampToValueAtTime(level, at + 0.3);
      amp.gain.setValueAtTime(level, at + Math.max(0.32, dur - 0.35));
      amp.gain.linearRampToValueAtTime(0.0001, at + dur + 0.3);
      a.connect(filter); b.connect(filter); filter.connect(amp);
      var out = pan ? panTo(amp, pan) : amp;
      out.connect(master); out.connect(reverb);
      a.start(at); b.start(at); a.stop(at + dur + 0.36); b.stop(at + dur + 0.36);
    }

    function bassVoice(at, midi, dur, level) {
      var a = ctx.createOscillator(), b = ctx.createOscillator(), filter = ctx.createBiquadFilter(), amp = ctx.createGain();
      a.type = "sawtooth"; b.type = "triangle";
      a.frequency.setValueAtTime(freq(midi), at); b.frequency.setValueAtTime(freq(midi), at);
      filter.type = "lowpass"; filter.Q.value = 1.1;
      filter.frequency.setValueAtTime(620, at);
      filter.frequency.exponentialRampToValueAtTime(230, at + Math.min(0.35, dur));
      amp.gain.setValueAtTime(0.0001, at);
      amp.gain.exponentialRampToValueAtTime(level, at + 0.012);
      amp.gain.exponentialRampToValueAtTime(0.0001, at + dur + 0.13);
      a.connect(filter); b.connect(filter); filter.connect(amp); amp.connect(master);
      a.start(at); b.start(at); a.stop(at + dur + 0.2); b.stop(at + dur + 0.2);
    }

    function stab(at, notes, level, pan) {
      notes.forEach(function (midi, index) {
        var p = (pan || 0) + (index - 1.5) * 0.13;
        tone(at + index * 0.004, midi, 0.2, level, "triangle", { attack: 0.006, release: 0.26, reverb: true, pan: p });
      });
      tone(at + 0.012, notes[notes.length - 1] + 12, 0.13, level * 0.42, "sine", { attack: 0.005, release: 0.18, reverb: true, pan: pan || 0 });
    }

    function lead(at, midi, dur, level) {
      tone(at, midi, dur, level, "sine", { attack: 0.008, release: 0.3, reverb: true, delay: true });
      tone(at, midi + 12, dur * 0.82, level * 0.32, "triangle", { attack: 0.006, release: 0.22, reverb: true, delay: true, pan: 0.14 });
      tone(at, midi + 19, dur * 0.48, level * 0.09, "sine", { attack: 0.005, release: 0.16, reverb: true, pan: -0.16 });
    }

    function bell(at, midi, level, pan) {
      tone(at, midi, 0.2, level, "sine", { attack: 0.004, release: 0.32, reverb: true, delay: true, pan: pan || 0 });
      tone(at, midi + 12, 0.1, level * 0.4, "triangle", { attack: 0.003, release: 0.18, reverb: true, pan: pan || 0 });
    }

    /* Звуковой эффект появления: восходящий перезвон с шлейфом эха. */
    function chime(start) {
      [84, 88, 91, 96, 100, 103].forEach(function (midi, index) {
        var at = start + index * 0.075;
        tone(at, midi, 0.34, 0.095 - index * 0.01, "sine", { attack: 0.004, release: 0.5, reverb: true, delay: true, pan: index % 2 ? 0.24 : -0.24 });
        tone(at, midi + 12, 0.18, 0.024, "triangle", { attack: 0.003, release: 0.3, reverb: true });
      });
      noiseBurst(start, 0.55, "highpass", 5200, 0.8, 0.028, true);
    }

    function riser(at, dur) {
      var src = ctx.createBufferSource(), filter = ctx.createBiquadFilter(), amp = ctx.createGain();
      src.buffer = noise;
      filter.type = "bandpass"; filter.Q.value = 0.9;
      filter.frequency.setValueAtTime(650, at);
      filter.frequency.exponentialRampToValueAtTime(5200, at + dur);
      amp.gain.setValueAtTime(0.0001, at);
      amp.gain.exponentialRampToValueAtTime(0.075, at + dur * 0.94);
      amp.gain.exponentialRampToValueAtTime(0.0001, at + dur + 0.03);
      src.connect(filter); filter.connect(amp); amp.connect(master); amp.connect(reverb);
      src.start(at, 0.1); src.stop(at + dur + 0.06);
    }

    function scheduleLoop(start) {
      var bar, step, t;
      for (bar = 0; bar < 8; bar++) {
        var barStart = start + bar * 4 * BEAT;
        for (step = 0; step < 16; step++) {
          t = barStart + step * 0.25 * BEAT;
          if (step === 0 || step === 8 || step === 10) kick(t, step === 0 ? 1 : 0.82);
          if (step === 14 && (bar === 3 || bar === 7)) kick(t, 0.62);
          if (step === 4 || step === 12) clap(t, 0.9);
          if (step % 2 === 0) {
            var open = step === 14 && (bar % 2 === 1);
            hat(t, open, step % 4 === 2 ? 0.95 : 0.62);
          } else {
            jingle(t, 0.55);
          }
        }
        jingle(barStart, 0.95);
        if (bar === 7) riser(start + 30 * BEAT, 2 * BEAT);
      }
      HARMONY.forEach(function (seg, segIndex) {
        var segStart = start + seg.beat * BEAT, segDur = seg.len * BEAT;
        seg.notes.forEach(function (midi, index) {
          padVoice(segStart, midi, segDur, 0.025, (index - 1.5) * 0.28);
        });
        if (seg.len === 4) {
          [[0, seg.bass, 0.85], [1.5, seg.bass, 0.38], [2, seg.bass + 12, 0.44], [2.75, seg.bass, 0.36], [3.25, seg.bass + 7, 0.5]]
            .forEach(function (note) { bassVoice(segStart + note[0] * BEAT, note[1], note[2] * BEAT, 0.15); });
          [[0.75, 0.036], [1.5, 0.028], [2.75, 0.034], [3.5, 0.026]].forEach(function (stabAt, index) {
            stab(segStart + stabAt[0] * BEAT, seg.notes, stabAt[1], (index % 2 ? 0.2 : -0.2));
          });
        } else {
          [[0, seg.bass, 0.85], [1, seg.bass, 0.4], [1.5, seg.bass + 12, 0.4]]
            .forEach(function (note) { bassVoice(segStart + note[0] * BEAT, note[1], note[2] * BEAT, 0.15); });
          [[0.75, 0.032], [1.5, 0.028]].forEach(function (stabAt, index) {
            stab(segStart + stabAt[0] * BEAT, seg.notes, stabAt[1], index ? 0.2 : -0.2);
          });
        }
        if (seg.beat >= 16) {
          [0.5, 1.25, 2.5, 3.25].forEach(function (local, index) {
            if (local >= seg.len) return;
            bell(segStart + local * BEAT, seg.notes[(index + segIndex) % seg.notes.length] + 24, 0.018, index % 2 ? 0.34 : -0.34);
          });
        }
      });
      LEAD.forEach(function (note) {
        lead(start + note[0] * BEAT, note[1], note[2] * BEAT, 0.13);
      });
    }

    function queue(start) {
      if (!ctx || !master) return;
      scheduleLoop(start);
      var next = start + LOOP;
      var mine = session;
      loopTimer = win.setTimeout(function () {
        if (mine !== session || !ctx) return;
        queue(next);
      }, Math.max(500, (next - ctx.currentTime - 0.7) * 1000));
    }

    function wake(mySession) {
      if (mySession !== session || started || !ctx || !master) return;
      if (ctx.state !== "running") return;
      started = true;
      var now = ctx.currentTime;
      try {
        master.gain.setValueAtTime(0.0001, now);
        master.gain.exponentialRampToValueAtTime(0.85, now + 0.3);
      } catch (error) { /* контекст закрыт */ }
      chime(now + 0.06);
      queue(now + 0.95);
      var callback = onSound;
      onSound = null;
      if (callback) callback();
    }
    function attempt(mySession) {
      if (mySession !== session || !ctx) return;
      if (ctx.state === "running") { wake(mySession); return; }
      try {
        var result = ctx.resume();
        if (result && typeof result.then === "function") {
          result.then(function () { wake(mySession); }, function () { /* жест ещё не получен */ });
        }
      } catch (error) { /* жест ещё не получен */ }
    }
    function stop(immediate) {
      session += 1;
      started = false;
      onSound = null;
      if (loopTimer) { win.clearTimeout(loopTimer); loopTimer = 0; }
      if (closeTimer) { win.clearTimeout(closeTimer); closeTimer = 0; }
      var dyingCtx = ctx, dyingMaster = master;
      ctx = null; master = null; reverb = null; reverbGain = null; delay = null; delaySend = null; noise = null;
      if (!dyingCtx) return;
      try {
        if (dyingMaster && !immediate) {
          var now = dyingCtx.currentTime;
          dyingMaster.gain.cancelScheduledValues(now);
          dyingMaster.gain.setValueAtTime(Math.max(0.0001, dyingMaster.gain.value || 0.0001), now);
          dyingMaster.gain.exponentialRampToValueAtTime(0.0001, now + 0.24);
        }
      } catch (error) { /* контекст уже закрыт */ }
      closeTimer = win.setTimeout(function () {
        closeTimer = 0;
        try { dyingCtx.close(); } catch (error) { /* уже закрыт */ }
      }, immediate ? 0 : 280);
    }
    function start(callback) {
      try {
        stop(true);
        ctx = new Ctx();
        setup();
        var mine = session;
        onSound = callback || null;
        attempt(mine);
        return true;
      } catch (error) {
        session += 1; started = false; onSound = null;
        ctx = null; master = null;
        return false;
      }
    }
    function unlock() {
      if (!ctx) return;
      attempt(session);
    }
    return {
      start: start, stop: stop, unlock: unlock,
      isPlaying: function () { return started && !!ctx && ctx.state === "running"; }
    };
  }

  function boot(win, doc) {
    if (!win || !doc || !doc.body || !doc.documentElement) return null;
    var root = doc.documentElement;
    var toggle = doc.getElementById("snow-toggle");
    var greeting = doc.getElementById("holiday-greeting");
    var pillIcon = doc.querySelector(".holiday-pill use");
    var favicon = doc.querySelector('link[rel~="icon"]');
    var baseIcon = favicon ? favicon.getAttribute("href") : "";
    var hello = doc.getElementById("ny-hello");
    var helloClose = doc.getElementById("ny-hello-close");
    var helloOk = doc.getElementById("ny-hello-ok");
    var helloSound = doc.getElementById("ny-hello-sound");
    var helloTitle = doc.getElementById("ny-hello-title");
    var helloText = doc.getElementById("ny-hello-text");
    var running = null, timer = 0, queries = [];
    var helloTimer = 0, greetedKey = null, musicOn = false, musicPending = false;
    var music = hello ? createMusic(win) : null;
    var season = false, snowOn = false;
    var chosen = storedChoice(win);
    var SOUND_STORE = "r2o.ui.greetingSound";

    function label(button, text) {
      button.setAttribute("aria-label", text);
      button.title = text;
    }

    function soundAllowed() {
      try { return win.localStorage.getItem(SOUND_STORE) !== "off"; } catch (error) { return true; }
    }

    function rememberSound(on) {
      try { win.localStorage.setItem(SOUND_STORE, on ? "on" : "off"); } catch (error) { /* выбор живёт до перезагрузки */ }
    }

    function updateSoundUI() {
      if (hello) {
        hello.classList.toggle("is-playing", musicOn);
        hello.dataset.sound = musicOn ? "on" : musicPending ? "pending" : "off";
      }
      if (!helloSound) return;
      var text = musicOn ? "Выключить музыку" : "Включить музыку";
      helloSound.setAttribute("aria-pressed", String(musicOn));
      helloSound.dataset.pending = String(musicPending && !musicOn);
      helloSound.setAttribute("aria-label", text);
      helloSound.title = musicPending && !musicOn ? "Музыка включится после первого клика или нажатия клавиши" : text;
      var span = helloSound.querySelector("span:last-child");
      if (span) span.textContent = text;
    }

    function stopMusic() {
      if (music) music.stop(false);
      musicOn = false;
      musicPending = false;
      updateSoundUI();
    }

    function startGreetingMusic() {
      if (!music || !hello || !hello.open) return;
      musicPending = true;
      updateSoundUI();
      var ok = music.start(function () {
        if (!hello || !hello.open) { if (music) music.stop(false); return; }
        musicOn = true;
        musicPending = false;
        updateSoundUI();
      });
      if (!ok) {
        musicOn = false; musicPending = false;
        updateSoundUI();
        return;
      }
      musicOn = music.isPlaying();
      if (musicOn) musicPending = false;
      updateSoundUI();
    }

    function hideHelloNow() {
      if (helloTimer) { win.clearTimeout(helloTimer); helloTimer = 0; }
      stopMusic();
      if (!hello) return;
      hello.classList.remove("is-leaving");
      if (hello.open) {
        if (typeof hello.close === "function") hello.close(); else hello.removeAttribute("open");
      }
    }

    function closeGreeting() {
      if (!hello || !hello.open) return;
      var reduced = typeof win.matchMedia === "function" && win.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reduced || hello.classList.contains("is-leaving")) { hideHelloNow(); return; }
      stopMusic();
      hello.classList.add("is-leaving");
      helloTimer = win.setTimeout(function () {
        helloTimer = 0;
        if (hello.open) hideHelloNow();
      }, 320);
    }

    function showGreeting(kind, key) {
      if (!hello) return;
      var copy = GREETINGS[kind];
      hello.dataset.kind = kind;
      if (helloTitle) helloTitle.textContent = copy.title;
      if (helloText) helloText.textContent = copy.text;
      if (helloTimer) { win.clearTimeout(helloTimer); helloTimer = 0; }
      hello.classList.remove("is-leaving");
      if (!hello.open) {
        if (typeof hello.showModal === "function") hello.showModal();
        else hello.setAttribute("open", "");
      }
      greetedKey = key;
      rememberGreeting(win, key);
      stopMusic();
      /* Музыка и звуковой эффект включены по умолчанию: пробуем запустить сразу,
         а если браузер ждёт жест — стартуем при первом касании или клавише. */
      if (music && soundAllowed()) startGreetingMusic();
    }

    function onHelloCancel(event) {
      if (!hello || !hello.open) return;
      event.preventDefault();
      closeGreeting();
    }

    function onHelloSound() {
      if (!music) return;
      if (musicOn) {
        rememberSound(false);
        stopMusic();
        return;
      }
      if (musicPending) {
        rememberSound(true);
        music.unlock();
        return;
      }
      rememberSound(true);
      if (hello && hello.open) startGreetingMusic();
    }

    function onUnlockGesture(event) {
      if (!musicPending || !hello || !hello.open || !music) return;
      if (event.type === "keydown" && event.key === "Escape") return;
      var target = event.target;
      if (target && target.closest && target.closest("#ny-hello-close, #ny-hello-ok, #ny-hello-sound")) return;
      music.unlock();
    }

    function refresh() {
      var now = new Date();
      season = active(now);
      if (season) {
        root.setAttribute("data-holiday", "newyear");
        /* До 31 декабря — снежинка и «С наступающим!», с 1 января — звезда и «С Новым годом!». */
        var december = now.getMonth() === START_MONTH;
        if (greeting) greeting.textContent = december ? "С наступающим!" : "С Новым годом!";
        if (pillIcon) pillIcon.setAttribute("href", december ? "#i-snowflake" : "#i-ny-star");
        if (favicon) favicon.setAttribute("href", "/assets/favicon-newyear.svg");
        snowOn = chosen !== null ? chosen : allowed(win);
        root.setAttribute("data-snow", snowOn ? "on" : "off");
        if (toggle) {
          var text = snowOn ? "Выключить снег" : "Включить снег";
          toggle.setAttribute("aria-pressed", String(snowOn));
          label(toggle, text);
        }
        /* Поздравление показывается один раз за декабрь и один раз за январь. */
        var monthKey = now.getMonth() + 1;
        var key = now.getFullYear() + "-" + (monthKey < 10 ? "0" : "") + monthKey;
        if (hello && greetedKey !== key && storedGreeting(win) !== key) {
          showGreeting(december ? "before" : "after", key);
        }
      } else {
        /* После 10 января тема гаснет сама: панель возвращается к обычным палитре,
           гирлянде, иконке и поведению без ручного переключателя. */
        root.removeAttribute("data-holiday");
        root.removeAttribute("data-snow");
        if (favicon && baseIcon) favicon.setAttribute("href", baseIcon);
        snowOn = false;
        hideHelloNow();
        greetedKey = null;
      }
      if (season && snowOn) {
        if (!running) running = create(win, doc);
      } else if (running) {
        running.stop();
        running = null;
      }
    }

    function onToggle() {
      if (!season) return;
      chosen = !snowOn;
      try { win.localStorage.setItem(SNOW_STORE, chosen ? "on" : "off"); } catch (error) { /* выбор живёт до перезагрузки */ }
      refresh();
    }

    function onVisible() {
      if (doc.hidden) {
        if (musicOn || musicPending) stopMusic();
        return;
      }
      refresh();
      if (hello && hello.open && !musicOn && !musicPending && soundAllowed()) startGreetingMusic();
    }
    if (typeof win.matchMedia === "function") {
      ["(prefers-reduced-motion: reduce)", "(prefers-contrast: more)", "(forced-colors: active)"].forEach(function (text) {
        var query = win.matchMedia(text);
        if (query.addEventListener) query.addEventListener("change", refresh);
        else if (query.addListener) query.addListener(refresh);
        queries.push(query);
      });
    }
    if (!music && helloSound) helloSound.hidden = true;
    if (toggle) toggle.addEventListener("click", onToggle);
    if (helloClose) helloClose.addEventListener("click", closeGreeting);
    if (helloOk) helloOk.addEventListener("click", closeGreeting);
    if (helloSound) helloSound.addEventListener("click", onHelloSound);
    if (hello) hello.addEventListener("cancel", onHelloCancel);
    doc.addEventListener("pointerdown", onUnlockGesture, { passive: true });
    doc.addEventListener("keydown", onUnlockGesture);
    doc.addEventListener("touchstart", onUnlockGesture, { passive: true });
    doc.addEventListener("visibilitychange", onVisible);
    timer = win.setInterval(refresh, CHECK_MS);
    updateSoundUI();
    refresh();
    return {
      sync: refresh,
      stop: function () {
        if (running) { running.stop(); running = null; }
        win.clearInterval(timer);
        hideHelloNow();
        doc.removeEventListener("visibilitychange", onVisible);
        if (toggle) toggle.removeEventListener("click", onToggle);
        if (helloClose) helloClose.removeEventListener("click", closeGreeting);
        if (helloOk) helloOk.removeEventListener("click", closeGreeting);
        if (helloSound) helloSound.removeEventListener("click", onHelloSound);
        if (hello) hello.removeEventListener("cancel", onHelloCancel);
        doc.removeEventListener("pointerdown", onUnlockGesture);
        doc.removeEventListener("keydown", onUnlockGesture);
        doc.removeEventListener("touchstart", onUnlockGesture);
        queries.forEach(function (query) {
          if (query.removeEventListener) query.removeEventListener("change", refresh);
          else if (query.removeListener) query.removeListener(refresh);
        });
      }
    };
  }

  var api = {
    active: active, allowed: allowed, SURFACE_SELECTOR: SURFACE_SELECTOR,
    relaxSurface: relaxSurface, addCapMass: addCapMass
  };
  if (typeof module === "object" && module.exports) module.exports = api;
  if (global && global.document && global.document.body) boot(global, global.document);
})(typeof window !== "undefined" ? window : this);
