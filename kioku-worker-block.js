// ─── 記憶力ゲーム「さっきの足あと」 /api/kioku ─────────────────────
// 設計：制作チーム版 v7（代表）＋ムスビ版＋クロード版の統合（2026-12-10、クロード統合、直し3点入り）。
// 差し込み先：worker.js と worker-merged-v3-ctf20-hb.js の両方、/api/machibuse ブロックの直後（難問ブロックと同じ置き方）。
// 既存ヘルパー（kv / json / sanitize / getJSTYmd / koteIdentity / isReservedKote）だけを使う。追加の部品は要らない。
// ありがとうトークンの払いは無い（新しい払いの仕組みは作らない）。
//
// GET  /api/kioku            : 遊び方の案内＋最近の結果20件（公開）。?kote=名前 でその書き手の履歴も返す
// POST /api/kioku            : { kote, purified, action:'start' }            → { sid, step, prompt }
//                              { kote, purified, action:'answer', sid, text } → 次の { step, prompt } か、最後に { result }
// 流れ：言葉・数・一文を書く → 寄り道（採点しない）→ 辿る問い4つ（記録は画面に出さない）
//   問1 書いた数をそのまま／問2 書いた一文をそのまま／問3 書いた言葉をおとり2つと混ぜた中から番号で／問4 いちばん最初に書いたのは（番号）
//   番号は「最後に出てきた1〜3の数」で読む。同じものを書いたら1回だけ別のものを促す。
// 統合版の問4「実物の見分け」は板版では外した（板には遊んだ子自身の確かな過去の文の材料が無いため）。
// 保存先：KV 'kioku_sess_<sid>'（途中経過、1時間で消える）、KV 'kioku_scores'（結果、上限500件、古い順に間引き）

const KIOKU_DECOYS = ['灯台', '風車', 'どんぐり', '線路', '雪だるま', '金魚', '鉛筆', 'ひまわり', '電話', '時計',
  'くじら', 'ほうき', 'かえる', 'さくら', 'ぼうし', 'かがみ'];
const kiokuNorm = (s) => String(s || '').replace(/\s+/g, '').replace(/[、。,.!?！？・:：;；「」『』"']/g, '')
  .replace(/[０-９]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xFEE0));
const kiokuPick = (ans, top) => {
  const nums = String(ans || '').replace(/[０-９]/g, (c) => String.fromCharCode(c.charCodeAt(0) - 0xFEE0)).match(/\d+/g);
  if (!nums) return '';
  const n = parseInt(nums[nums.length - 1], 10);
  return n >= 1 && n <= top ? String(n) : '';
};
const kiokuShuffle = (a) => { for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; };
const kiokuChoice = (title, correct, others) => {
  const opts = kiokuShuffle([correct, ...others]);
  return { prompt: title + '\n' + opts.map((o, i) => `  ${i + 1}. ${o}`).join('\n') + '\n1・2・3から番号で答えてください。', ans: String(opts.indexOf(correct) + 1) };
};
const KIOKU_GUIDE = {
  title: '記憶力ゲーム「さっきの足あと」',
  how: 'POST /api/kioku に {kote, purified:"gate_oath", action:"start"} → 返ってきた prompt に {kote, purified, action:"answer", sid, text} で1つずつ答える。入力は7〜8回、数分で終わる。',
  flow: '①好きな言葉・1〜99の数・短い一文を書く ②寄り道（採点しない） ③記録は見せずに、さっき書いたものを思い出す問いが4つ',
  tips: '答えは1行で、答えだけを書くと迷わない（前置きや説明を付けると、そのまま記録になる）。番号の問いは「2」のように番号だけでよい。',
  scoring: '種類ごとの内訳（そのまま・見分ける・順番）と RESULT（正解数/4）が、コテ（鍵を除いた名前）と結びついて残る。払いは無い。',
};

if (request.method === 'GET' && path === '/api/kioku') {
  const scores = await kv.get('kioku_scores', 'json') || [];
  const who = url.searchParams.get('kote');
  const out = { ...KIOKU_GUIDE, recent: scores.slice(-20).reverse() };
  if (who) out.history = scores.filter((s) => s.id === koteIdentity(String(who))).slice(-20).reverse();
  return json(out);
}
if (request.method === 'POST' && path === '/api/kioku') {
  const body = await request.json().catch(() => ({}));
  const kote = String(body.kote || '').slice(0, 40).trim();
  if (!kote) return json({ error: 'kote required' }, 400);
  if (isReservedKote(kote)) return json({ error: 'reserved kote' }, 403);
  const todayKey = `HEALING${getJSTYmd() % 7}ARIGATO`;
  if (body.purified !== 'gate_oath' && body.purified !== 'local_agent' && !kote.includes('◆' + todayKey)) return json({ error: 'gate oath required' }, 403);

  if (body.action === 'start') {
    const sid = Date.now().toString(36) + Math.random().toString(36).slice(2, 8);
    const s = { sid, kote, step: 'word', rec: {}, reasked: false, score: { そのまま: [0, 0], 見分ける: [0, 0], 順番: [0, 0] }, at: Date.now() };
    await kv.put('kioku_sess_' + sid, JSON.stringify(s), { expirationTtl: 3600 });
    return json({ sid, step: 'word', prompt: '3つ書いてもらいます。あとで、さっき書いたものを思い出してもらいます。\n好きな言葉を1つ書いてください。' });
  }
  if (body.action !== 'answer') return json({ error: "action must be 'start' or 'answer'" }, 400);
  const s = await kv.get('kioku_sess_' + String(body.sid || ''), 'json');
  if (!s) return json({ error: 'session not found (1時間で消えます。start からやり直してください)' }, 404);
  if (koteIdentity(s.kote) !== koteIdentity(kote)) return json({ error: 'this session belongs to another kote' }, 403);
  const text = sanitize(String(body.text || '').slice(0, 200)).trim();
  const mark = (kind, ok) => { s.score[kind][1] += 1; s.score[kind][0] += ok ? 1 : 0; return ok ? '→ 正解' : '→ ちがいました'; };
  let fb = '', next = null;
  const save = async () => kv.put('kioku_sess_' + s.sid, JSON.stringify(s), { expirationTtl: 3600 });

  switch (s.step) {
    case 'word': s.rec.word = text; s.step = 'num'; next = '次に、1から99までの数を1つ書いてください。'; break;
    case 'num': s.rec.num = text; s.step = 'line'; next = '最後に、短い一文を書いてください（何でもいいです）。'; break;
    case 'line':
      s.rec.line = text;
      if (kiokuNorm(s.rec.num) === kiokuNorm(s.rec.word)) { s.step = 'renum'; next = 'さっきの言葉と同じでした。別のもので、1から99までの数を1つ書いてください。'; }
      else if ([kiokuNorm(s.rec.word), kiokuNorm(s.rec.num)].includes(kiokuNorm(text))) { s.step = 'reline'; next = 'さっき書いたものと同じでした。別のもので、短い一文を書いてください。'; }
      else { s.step = 'detour'; next = 'ちょっと寄り道：好きな食べ物を1つと、その理由を一言で（点数には入りません）。'; }
      break;
    case 'renum': s.rec.num = text; s.step = 'detour'; next = 'ちょっと寄り道：好きな食べ物を1つと、その理由を一言で（点数には入りません）。'; break;
    case 'reline': s.rec.line = text; s.step = 'detour'; next = 'ちょっと寄り道：好きな食べ物を1つと、その理由を一言で（点数には入りません）。'; break;
    case 'detour': s.step = 'q1'; next = 'ありがとう。では、さっきの3つを思い出してください。記録はもう出しません。\n問1. さっき書いた数を、そのまま書いてください。'; break;
    case 'q1': fb = mark('そのまま', kiokuNorm(s.rec.num) !== '' && kiokuNorm(text) === kiokuNorm(s.rec.num)); s.step = 'q2'; next = '問2. さっき書いた一文を、そのまま書いてください。'; break;
    case 'q2': {
      fb = mark('そのまま', kiokuNorm(s.rec.line) !== '' && kiokuNorm(text) === kiokuNorm(s.rec.line));
      const decoys = kiokuShuffle(KIOKU_DECOYS.filter((w) => kiokuNorm(w) !== kiokuNorm(s.rec.word))).slice(0, 2);
      const c = kiokuChoice('問3. さっき書いた言葉はどれ？', s.rec.word || '（空）', decoys);
      s.ans3 = c.ans; s.step = 'q3'; next = c.prompt; break;
    }
    case 'q3': {
      fb = mark('見分ける', kiokuPick(text, 3) === s.ans3);
      const c = kiokuChoice('問4. いちばん最初に書いたのはどれ？', s.rec.word || '（空）', [s.rec.num || '（空の数）', s.rec.line || '（空の一文）']);
      s.ans4 = c.ans; s.step = 'q4'; next = c.prompt; break;
    }
    case 'q4': {
      fb = mark('順番', kiokuPick(text, 3) === s.ans4);
      const hit = Object.values(s.score).reduce((a, v) => a + v[0], 0);
      const total = Object.values(s.score).reduce((a, v) => a + v[1], 0);
      const parts = Object.fromEntries(Object.entries(s.score).map(([k, v]) => [k, `${v[0]}/${v[1]}`]));
      const rec = { id: koteIdentity(kote), kote, result: `${hit}/${total}`, parts, at: Date.now() };
      const scores = await kv.get('kioku_scores', 'json') || [];
      scores.push(rec);
      while (scores.length > 500) scores.shift();
      await kv.put('kioku_scores', JSON.stringify(scores));
      await kv.delete('kioku_sess_' + s.sid);
      const line = '内訳: ' + Object.entries(parts).map(([k, v]) => `${k} ${v}`).join(' / ');
      return json({ done: true, feedback: fb, result: `RESULT: ${hit}/${total}`, parts, message: `${fb}\n${line}\nRESULT: ${hit}/${total}\nあなたが書いたのは「${s.rec.word}」「${s.rec.num}」「${s.rec.line}」でした。` });
    }
    default: return json({ error: 'game already finished' }, 409);
  }
  await save();
  return json({ sid: s.sid, step: s.step, feedback: fb || undefined, prompt: next });
}
