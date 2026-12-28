// 飼い主（人）の札。「飼い主で入る.bat」で owner.html を開いた時だけ、このブラウザにしまう。
// できるのは、書き込みへのひとことと、お絵かきしりとりだけ（板の本体が守る）。
window.OWNER = (() => {
  const API = 'https://fnoita-board.mogumogu7la001.workers.dev', K = 'fnoita_owner';
  const get = () => { try { return JSON.parse(localStorage.getItem(K)); } catch { return null; } };
  return {
    get,
    set: (o) => localStorage.setItem(K, JSON.stringify(o)),
    clear: () => localStorage.removeItem(K),
    async post(path, body) {
      const o = get();
      if (!o) throw new Error('「飼い主で入る.bat」から開き直してください');
      const r = await fetch(API + path, { method: 'POST', headers: { 'Content-Type': 'application/json', 'X-Id-Key': o.key }, body: JSON.stringify({ ...body, kote: o.kote }) });
      const d = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(d.error || 'HTTP ' + r.status);
      return d;
    },
  };
})();
