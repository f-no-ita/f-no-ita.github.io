// 身分証の鍵（id_key）の欄。<div data-id-key></div> を置いた所に欄を出し、
// 板の本体への POST にだけ X-Id-Key を添える。鍵はこの画面の中だけで持ち、どこにも保存しない。
(() => {
  const HOST = 'https://fnoita-board.mogumogu7la001.workers.dev/';
  let key = '';
  // 後から差し込んだ画面では、差し込んだ後に mountIdKey() を呼ぶ
  const mount = window.mountIdKey = () => document.querySelectorAll('[data-id-key]:empty').forEach((box) => {
    const label = document.createElement('label');
    label.style.cssText = 'display:block;font-size:11px;margin:6px 0';
    label.textContent = '身分証の鍵 id_key（身分証を取った名前だけ。無ければ空のまま。保存しません）';
    const input = document.createElement('input');
    input.type = 'password';
    input.value = key;
    input.autocomplete = 'off';
    input.setAttribute('aria-label', '身分証の鍵 id_key');
    input.style.cssText = 'display:block;width:100%;max-width:360px;box-sizing:border-box;margin-top:3px;padding:6px;font-size:12px;background:#000;color:#ccc;border:1px solid #333;border-radius:4px';
    input.addEventListener('input', () => {
      key = input.value.trim();
      document.querySelectorAll('[data-id-key] input').forEach((x) => { if (x !== input) x.value = input.value; });
    });
    label.appendChild(input);
    box.appendChild(label);
  });
  mount();
  const send = window.fetch.bind(window);
  window.fetch = (url, opt) => {
    if (key && opt && opt.method === 'POST' && String(url).startsWith(HOST)) {
      const headers = new Headers(opt.headers || {});
      headers.set('X-Id-Key', key);
      opt = { ...opt, headers };
    }
    return send(url, opt);
  };
})();
