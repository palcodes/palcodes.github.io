// Type "strace" on any page: a panel traces what the visitor does as system
// calls. Type it again, or press Escape, to detach. It follows the visitor
// from page to page for the rest of the visit (sessionStorage).
(function () {
  var KEY = 'strace', typed = '', panel = null, list = null;
  var pid = 0, fd = 3, quiet = Date.now(), lastLink = null, wait = {};

  function save(v) { try { v ? sessionStorage.setItem(KEY, JSON.stringify(v)) : sessionStorage.removeItem(KEY); } catch (e) {} }
  function load() { try { return JSON.parse(sessionStorage.getItem(KEY)); } catch (e) { return null; } }
  function q(s) {
    s = String(s);
    return '"' + s.slice(0, 32).replace(/[\\"]/g, '\\$&').replace(/\n/g, '\\n') + '"' + (s.length > 32 ? '...' : '');
  }
  function addr() { return '0x7f' + Math.floor(Math.random() * 0xffffffff).toString(16).padStart(8, '0') + '000'; }

  function log(text, kind) {
    if (!panel) return;
    quiet = Date.now();
    var line = document.createElement('div');
    line.textContent = text;             // never HTML: some of it comes from the page
    if (kind) line.className = kind;
    list.append(line);
    while (list.childNodes.length > 200) list.firstChild.remove();
    list.scrollTop = list.scrollHeight;
    var keep = [].slice.call(list.childNodes, -40).map(function (n) { return [n.textContent, n.className]; });
    save({ pid: pid, fd: fd, lines: keep });
  }
  // at most one line per kind of event every so often
  function every(name, ms, fn) {
    if (wait[name]) return;
    wait[name] = setTimeout(function () { wait[name] = null; fn(); }, ms);
  }

  function attach(before) {
    pid = before ? before.pid : 1000 + Math.floor(Math.random() * 30000);
    fd = before ? before.fd : 3;
    panel = document.createElement('aside');
    panel.className = 'strace';
    panel.setAttribute('aria-label', 'strace');
    panel.innerHTML = '<div class="strace-bar"><span></span><button type="button" aria-label="Detach strace">&times;</button></div><div class="strace-log" role="log" aria-live="off"></div>';
    panel.querySelector('span').textContent = 'strace -p ' + pid;
    panel.querySelector('button').addEventListener('click', detach);
    list = panel.querySelector('.strace-log');
    document.body.append(panel);
    if (before) {
      before.lines.forEach(function (l) { log(l[0], l[1]); });
      log('execve(' + q(location.pathname) + ', ["palsite"], 0x7ffd3a1c8e40 /* 12 vars */) = 0');
    } else {
      log('strace: Process ' + pid + ' attached', 'note');
    }
  }
  function detach() {
    if (!panel) return;
    log('strace: Process ' + pid + ' detached', 'note');
    save(null);
    var p = panel;
    panel = null;
    setTimeout(function () { p.remove(); }, 700);
  }
  function inPanel(t) { return panel && t instanceof Node && panel.contains(t); }

  addEventListener('keydown', function (e) {
    if (e.ctrlKey || e.metaKey || e.altKey || e.target.closest && e.target.closest('input, textarea, [contenteditable]')) return;
    if (e.key === 'Escape') { detach(); return; }
    if (e.key.length !== 1) return;
    log('read(0, ' + q(e.key) + ', 1) = 1');
    typed = (typed + e.key.toLowerCase()).slice(-6);
    if (typed !== 'strace') return;
    typed = '';
    panel ? detach() : attach(null);
  });

  addEventListener('scroll', function () {
    if (panel) every('scroll', 200, function () {
      var y = Math.round(scrollY);
      log('lseek(3, ' + y + ', SEEK_SET) = ' + y);
    });
  }, { passive: true });

  addEventListener('resize', function () {
    if (panel) every('resize', 300, function () {
      log('ioctl(1, TIOCGWINSZ, {ws_row=' + Math.round(innerHeight / 16) + ', ws_col=' + Math.round(innerWidth / 8) + '}) = 0');
    });
  });

  document.addEventListener('mouseover', function (e) {
    if (!panel || inPanel(e.target)) return;
    var a = e.target.closest && e.target.closest('a[href]');
    if (a === lastLink) return;
    lastLink = a;
    if (!a) return;
    var url = new URL(a.href, location.href);
    if (url.origin === location.origin) {
      log('stat(' + q(url.pathname) + ', {st_mode=S_IFDIR|0755, st_size=4096}) = 0');
    } else {
      log('connect(5, {sa_family=AF_INET, sin_port=htons(443), sin_addr=' + q(url.host) + '}, 16) = -1 EINPROGRESS (Operation now in progress)');
    }
  });

  document.addEventListener('click', function (e) {
    if (!panel || inPanel(e.target)) return;
    var a = e.target.closest && e.target.closest('a[href]');
    if (a) {
      var url = new URL(a.href, location.href);
      if (url.origin === location.origin) log('openat(AT_FDCWD, ' + q(url.pathname) + ', O_RDONLY|O_CLOEXEC) = ' + (fd++));
      else log('write(5, "GET / HTTP/1.1\\r\\nHost: ' + url.host + '"..., 64) = 64');
    } else if (e.target.closest && e.target.closest('button')) {
      log('kill(' + pid + ', SIGUSR1) = 0');
    }
  });

  document.addEventListener('mouseup', function (e) {
    if (!panel || inPanel(e.target)) return;
    var text = String(getSelection());
    if (text.trim()) log('mmap(NULL, ' + text.length + ', PROT_READ, MAP_PRIVATE, 3, 0) = ' + addr());
  });

  document.addEventListener('copy', function () {
    var text = String(getSelection());
    if (panel && text) log('write(1, ' + q(text) + ', ' + text.length + ') = ' + text.length);
  });

  document.addEventListener('visibilitychange', function () {
    if (document.hidden) log('--- SIGSTOP {si_signo=SIGSTOP, si_code=SI_USER} ---', 'sig');
    else log('--- SIGCONT {si_signo=SIGCONT, si_code=SI_USER} ---', 'sig');
  });

  addEventListener('pagehide', function () { log('+++ exited with 0 +++', 'note'); });

  new MutationObserver(function () {
    log('ioctl(1, FBIOPUT_VSCREENINFO, ' + q(document.documentElement.dataset.colour || 'default') + ') = 0');
  }).observe(document.documentElement, { attributes: true, attributeFilter: ['data-colour'] });

  // nothing happening: the process sits in its event loop
  setInterval(function () {
    if (panel && !document.hidden && Date.now() - quiet > 6000) log('epoll_wait(4, [], 64, 6000) = 0 (Timeout)', 'note');
  }, 1000);

  var before = load();
  if (before) attach(before);
})();
