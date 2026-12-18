'use strict';

/*
 * Player de Musica - servidor de contas, amigos, DM e atualizacao.
 * Node.js puro, sem dependencias externas.
 *
 * Variaveis de ambiente:
 *   PORT          porta (Render define sozinho)
 *   DATA_FILE     arquivo de dados (padrao: data.json)
 *   OWNER_USER    usuario da conta exclusiva (ex.: junio)
 *   OWNER_NAME    nome de exibicao da conta exclusiva
 *   OWNER_PASS    senha da conta exclusiva (defina no Render, nunca no codigo)
 *   APK_VERSION_CODE / APK_VERSION_NAME / APK_URL  atualizacao do app
 *   APK_NOTES / APK_COMING_SOON  novidades e em breve (separados por |)
 *
 * Publicacao pelo app (v24): POST /admin/publish, so com o token da
 * conta exclusiva (role owner). O APK e o anuncio ficam guardados
 * (UPDATE_DIR/update.apk + campo update no data.json) e o /version
 * passa a anunciar essa versao, com apkUrl /apk servido daqui.
 * Sem publicacao (ou se o arquivo sumiu num restart do plano gratis),
 * o /version volta pras variaveis APK_* acima.
 */

const http = require('node:http');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const PORT = Number(process.env.PORT || 3000);
const HOST = process.env.HOST || '0.0.0.0';
const DATA_FILE = path.resolve(process.env.DATA_FILE || path.join(__dirname, 'data.json'));
const FILES_DIR = path.resolve(process.env.FILES_DIR || path.join(__dirname, 'files'));
const MAX_JSON_BYTES = 64 * 1024;
const MAX_MUSIC_BYTES = 30 * 1024 * 1024;
const MAX_APK_BYTES = 50 * 1024 * 1024;
const UPDATE_DIR = path.resolve(
  process.env.UPDATE_DIR || path.join(path.dirname(DATA_FILE), 'update'));
const UPDATE_APK = path.join(UPDATE_DIR, 'update.apk');
const TOKEN_TTL_MS = 90 * 24 * 60 * 60 * 1000;

const RESERVED = new Set([
  'junio', 'dono', 'admin', 'administrador', 'owner', 'suporte',
  'player', 'musica', 'sistema', 'root', 'moderador', 'oficial',
]);

// ---------------------------------------------------------------- dados

function emptyData() {
  return { users: [], requests: [], friendships: [], messages: [], files: [], update: null };
}

function loadData() {
  try {
    const parsed = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
    if (!parsed || !Array.isArray(parsed.users)) return emptyData();
    for (const k of ['requests', 'friendships', 'messages', 'files']) {
      if (!Array.isArray(parsed[k])) parsed[k] = [];
    }
    if (!parsed.update || typeof parsed.update !== 'object') parsed.update = null;
    return parsed;
  } catch (err) {
    if (err.code !== 'ENOENT') {
      console.error('Aviso: nao foi possivel ler ' + DATA_FILE + ' (' + err.message + '). Comecando vazio.');
    }
    return emptyData();
  }
}

const data = loadData();

function saveData() {
  const tmp = DATA_FILE + '.tmp';
  fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
  fs.writeFileSync(tmp, JSON.stringify(data, null, 2));
  fs.renameSync(tmp, DATA_FILE);
}

// ---------------------------------------------------------------- senhas e tokens

function hashPassword(password, salt) {
  return crypto.scryptSync(String(password), salt, 64).toString('hex');
}

function makeUser(username, name, password, role) {
  const salt = crypto.randomBytes(16).toString('hex');
  return {
    username, name, role,
    salt, passHash: hashPassword(password, salt),
    tokens: [], createdAt: Date.now(),
  };
}

function checkPassword(user, password) {
  const got = Buffer.from(hashPassword(password, user.salt), 'hex');
  const want = Buffer.from(user.passHash, 'hex');
  return got.length === want.length && crypto.timingSafeEqual(got, want);
}

function issueToken(user) {
  const token = crypto.randomBytes(32).toString('hex');
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const now = Date.now();
  user.tokens = user.tokens.filter((t) => t.exp > now);
  user.tokens.push({ hash, exp: now + TOKEN_TTL_MS });
  return token;
}

function userByToken(token) {
  if (!token) return null;
  const hash = crypto.createHash('sha256').update(token).digest('hex');
  const now = Date.now();
  for (const u of data.users) {
    if (u.tokens.some((t) => t.hash === hash && t.exp > now)) return u;
  }
  return null;
}

function findUser(username) {
  const u = String(username || '').trim().toLowerCase();
  return data.users.find((x) => x.username === u) || null;
}

function publicUser(u) {
  return { username: u.username, name: u.name, role: u.role };
}

// Conta exclusiva: criada/atualizada a partir das variaveis de ambiente.
(function seedOwner() {
  const user = String(process.env.OWNER_USER || '').trim().toLowerCase();
  const pass = process.env.OWNER_PASS || '';
  if (!user || !pass) {
    console.log('OWNER_USER/OWNER_PASS nao definidos: conta exclusiva nao criada.');
    return;
  }
  const name = process.env.OWNER_NAME || user;
  let owner = findUser(user);
  if (!owner) {
    owner = makeUser(user, name, pass, 'owner');
    data.users.push(owner);
    console.log('Conta exclusiva criada: @' + user);
  } else {
    owner.role = 'owner';
    owner.name = name;
    if (!checkPassword(owner, pass)) {
      owner.salt = crypto.randomBytes(16).toString('hex');
      owner.passHash = hashPassword(pass, owner.salt);
      console.log('Senha da conta exclusiva atualizada via ambiente.');
    }
  }
  saveData();
})();

// ---------------------------------------------------------------- utilidades HTTP

function sendJson(res, status, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Cache-Control': 'no-store',
  });
  res.end(body);
}

function fail(res, status, message) {
  sendJson(res, status, { ok: false, error: message });
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) { reject(new Error('grande demais')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function readJson(req) {
  const raw = await readBody(req, MAX_JSON_BYTES);
  if (!raw.length) return {};
  return JSON.parse(raw.toString('utf8'));
}

function authUser(req) {
  const h = req.headers.authorization || '';
  return userByToken(h.startsWith('Bearer ') ? h.slice(7) : '');
}

function validUsername(u) {
  return /^[a-z0-9._]{3,20}$/.test(u);
}

function areFriends(a, b) {
  return data.friendships.some(
    (f) => (f.a === a && f.b === b) || (f.a === b && f.b === a));
}

// ---------------------------------------------------------------- atualizacao publicada

function splitList(v) {
  return String(v || '').split(/\r?\n|\|/).map((x) => x.trim()).filter(Boolean)
    .map((x) => x.slice(0, 200)).slice(0, 12);
}

// Anuncio publicado pelo dono, so se o arquivo ainda estiver no disco.
// No plano gratis o disco e temporario: se sumiu, volta pras variaveis.
function publishedUpdate() {
  const u = data.update;
  if (!u || !(Number(u.versionCode) > 0)) return null;
  try {
    if (!fs.existsSync(UPDATE_APK) || fs.statSync(UPDATE_APK).size === 0) return null;
  } catch (e) { return null; }
  return u;
}

function versionPayload() {
  const pub = publishedUpdate();
  if (pub) {
    return {
      ok: true,
      versionCode: Number(pub.versionCode),
      versionName: String(pub.versionName || pub.versionCode + '.0'),
      apkUrl: '/apk',
      notes: Array.isArray(pub.notes) ? pub.notes : [],
      comingSoon: Array.isArray(pub.comingSoon) ? pub.comingSoon : [],
      published: true,
    };
  }
  const splitNotes = (v, fallback) => {
    const list = splitList(v);
    return list.length ? list : fallback;
  };
  return {
    ok: true,
    versionCode: Number(process.env.APK_VERSION_CODE || 22),
    versionName: process.env.APK_VERSION_NAME || '22.0',
    apkUrl: process.env.APK_URL || '',
    notes: splitNotes(process.env.APK_NOTES, [
      'Bolinha flutuante: troca de música sem sair do jogo, com mini painel',
      'BOOST de volume até 120%, mais alto que o normal',
      'Configurações organizadas em cartões: som, bolinha, aparência e mais',
      'Aviso de atualização com o que entrou e o que vem em breve',
    ]),
    comingSoon: splitNotes(process.env.APK_COMING_SOON, [
      'Letra da música acompanhando na tela',
      'Playlists pra montar do teu jeito',
      'Mais efeitos na Caixa de Som',
    ]),
    published: false,
  };
}

// ---------------------------------------------------------------- rotas

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const p = url.pathname;
  const method = req.method;

  if (method === 'OPTIONS') { sendJson(res, 200, { ok: true }); return; }

  if (method === 'GET' && p === '/') {
    sendJson(res, 200, {
      ok: true, service: 'player-musica-server', version: '1.0.0',
      users: data.users.length,
    });
    return;
  }

  if (method === 'GET' && p === '/version') {
    sendJson(res, 200, versionPayload());
    return;
  }

  // APK da atualizacao publicada: download aberto (o DownloadManager
  // do amigo baixa sem token, igual a um link direto).
  if (method === 'GET' && (p === '/apk' || p === '/update.apk')) {
    const pub = publishedUpdate();
    if (!pub) return fail(res, 404, 'Nenhuma atualizacao publicada');
    const stat = fs.statSync(UPDATE_APK);
    const fileName = String(pub.fileName || 'Player-Musica-atualizacao.apk')
      .replace(/[^\w.\- ]/g, '_');
    res.writeHead(200, {
      'Content-Type': 'application/vnd.android.package-archive',
      'Content-Length': stat.size,
      'Content-Disposition': 'attachment; filename="' + fileName + '"',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-store',
    });
    fs.createReadStream(UPDATE_APK).pipe(res);
    return;
  }

  // Publicar atualizacao pelo app: SO a conta exclusiva (owner).
  // Membro logado recebe 403; sem login, 401. O corpo e o APK cru e
  // os dados do anuncio vem na query (versionCode, versionName,
  // notes e comingSoon com um item por linha, filename).
  if (method === 'POST' && p === '/admin/publish') {
    const publisher = authUser(req);
    if (!publisher) return fail(res, 401, 'Entra na tua conta primeiro');
    if (publisher.role !== 'owner') {
      return fail(res, 403, 'So a conta exclusiva publica atualizacao');
    }
    const versionCode = Number(url.searchParams.get('versionCode') || 0);
    const versionName = String(url.searchParams.get('versionName') || '')
      .trim().slice(0, 20);
    if (!Number.isInteger(versionCode) || versionCode <= 0) {
      return fail(res, 400, 'Codigo da versao invalido');
    }
    if (!versionName) return fail(res, 400, 'Escreve o nome da versao');
    const declared = Number(req.headers['content-length'] || 0);
    if (declared > MAX_APK_BYTES) {
      return fail(res, 413, 'APK grande demais (maximo 50 MB)');
    }
    let buf;
    try {
      buf = await readBody(req, MAX_APK_BYTES);
    } catch (e) {
      return fail(res, 413, 'APK grande demais (maximo 50 MB)');
    }
    if (!buf.length) return fail(res, 400, 'Arquivo vazio');
    // APK e um zip: precisa comecar com a assinatura PK.
    if (buf.length < 4 || buf[0] !== 0x50 || buf[1] !== 0x4b
        || buf[2] !== 0x03 || buf[3] !== 0x04) {
      return fail(res, 400, 'Esse arquivo nao parece um APK');
    }
    const fileName = String(url.searchParams.get('filename')
        || ('Player-Musica-Offline-v' + versionName + '.apk'))
      .replace(/[^\w.\- ]/g, '_').slice(0, 160);
    fs.mkdirSync(UPDATE_DIR, { recursive: true });
    const tmpApk = UPDATE_APK + '.tmp';
    fs.writeFileSync(tmpApk, buf);
    fs.renameSync(tmpApk, UPDATE_APK);
    data.update = {
      versionCode,
      versionName,
      notes: splitList(url.searchParams.get('notes') || ''),
      comingSoon: splitList(url.searchParams.get('comingSoon') || ''),
      fileName: fileName.toLowerCase().endsWith('.apk')
        ? fileName : fileName + '.apk',
      size: buf.length,
      publishedAt: Date.now(),
      by: publisher.username,
    };
    saveData();
    console.log('Atualizacao publicada: versao ' + versionName
      + ' (codigo ' + versionCode + ', ' + buf.length + ' bytes)');
    sendJson(res, 201, {
      ok: true,
      versionCode: data.update.versionCode,
      versionName: data.update.versionName,
      apkUrl: '/apk',
      size: data.update.size,
      notes: data.update.notes,
      comingSoon: data.update.comingSoon,
    });
    return;
  }

  if (method === 'POST' && p === '/register') {
    const body = await readJson(req);
    const username = String(body.username || '').trim().toLowerCase().replace(/^@/, '');
    const name = String(body.name || '').trim().slice(0, 40);
    const password = String(body.password || '');
    if (!validUsername(username)) {
      return fail(res, 400, 'Usuario: 3 a 20 letras minusculas, numeros, ponto ou _');
    }
    if (RESERVED.has(username)) return fail(res, 400, 'Esse usuario nao esta disponivel');
    if (!name) return fail(res, 400, 'Escreve teu nome');
    if (password.length < 4) return fail(res, 400, 'Senha com pelo menos 4 caracteres');
    if (findUser(username)) return fail(res, 409, 'Esse @usuario ja existe, escolhe outro');
    const user = makeUser(username, name, password, 'member');
    data.users.push(user);
    const token = issueToken(user);
    saveData();
    sendJson(res, 201, { ok: true, token, user: publicUser(user) });
    return;
  }

  if (method === 'POST' && p === '/login') {
    const body = await readJson(req);
    const username = String(body.username || '').trim().toLowerCase().replace(/^@/, '');
    const user = findUser(username);
    if (!user || !checkPassword(user, String(body.password || ''))) {
      return fail(res, 401, 'Usuario ou senha errados');
    }
    const token = issueToken(user);
    saveData();
    sendJson(res, 200, { ok: true, token, user: publicUser(user) });
    return;
  }

  // Daqui pra baixo precisa estar logado.
  const me = authUser(req);
  if (!me) return fail(res, 401, 'Entra na tua conta primeiro');

  if (method === 'GET' && p === '/me') {
    sendJson(res, 200, { ok: true, user: publicUser(me) });
    return;
  }

  if (method === 'POST' && p === '/logout') {
    const h = req.headers.authorization || '';
    const hash = crypto.createHash('sha256').update(h.slice(7)).digest('hex');
    me.tokens = me.tokens.filter((t) => t.hash !== hash);
    saveData();
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === 'GET' && p === '/friends') {
    const friends = [];
    for (const f of data.friendships) {
      const other = f.a === me.username ? f.b : f.b === me.username ? f.a : null;
      if (other) {
        const u = findUser(other);
        if (u) friends.push(publicUser(u));
      }
    }
    const incoming = data.requests
      .filter((r) => r.to === me.username)
      .map((r) => { const u = findUser(r.from); return u ? publicUser(u) : null; })
      .filter(Boolean);
    const outgoing = data.requests
      .filter((r) => r.from === me.username)
      .map((r) => { const u = findUser(r.to); return u ? publicUser(u) : null; })
      .filter(Boolean);
    sendJson(res, 200, { ok: true, friends, incoming, outgoing });
    return;
  }

  if (method === 'POST' && p === '/friends/request') {
    const body = await readJson(req);
    const target = String(body.username || '').trim().toLowerCase().replace(/^@/, '');
    if (target === me.username) return fail(res, 400, 'Esse e o teu proprio usuario');
    const other = findUser(target);
    if (!other) return fail(res, 404, 'Ninguem com esse @usuario. Confere a escrita');
    if (areFriends(me.username, target)) return fail(res, 409, 'Voces ja sao amigos');
    if (data.requests.some((r) => r.from === me.username && r.to === target)) {
      return fail(res, 409, 'Convite ja enviado, esperando aceitar');
    }
    // Se o outro ja tinha convidado, aceita direto.
    const reverse = data.requests.findIndex((r) => r.from === target && r.to === me.username);
    if (reverse >= 0) {
      data.requests.splice(reverse, 1);
      data.friendships.push({ a: me.username, b: target, since: Date.now() });
      saveData();
      sendJson(res, 200, { ok: true, accepted: true, user: publicUser(other) });
      return;
    }
    data.requests.push({ from: me.username, to: target, at: Date.now() });
    saveData();
    sendJson(res, 201, { ok: true, accepted: false, user: publicUser(other) });
    return;
  }

  if (method === 'POST' && p === '/friends/respond') {
    const body = await readJson(req);
    const from = String(body.username || '').trim().toLowerCase().replace(/^@/, '');
    const idx = data.requests.findIndex((r) => r.from === from && r.to === me.username);
    if (idx < 0) return fail(res, 404, 'Convite nao encontrado');
    data.requests.splice(idx, 1);
    if (body.accept) {
      if (!areFriends(me.username, from)) {
        data.friendships.push({ a: me.username, b: from, since: Date.now() });
      }
    }
    saveData();
    sendJson(res, 200, { ok: true, accepted: !!body.accept });
    return;
  }

  const dmMatch = p.match(/^\/dm\/([a-z0-9._]{3,20})$/);
  if (dmMatch) {
    const otherName = dmMatch[1];
    const other = findUser(otherName);
    if (!other) return fail(res, 404, 'Usuario nao encontrado');
    if (!areFriends(me.username, otherName)) {
      return fail(res, 403, 'Voces precisam ser amigos pra conversar');
    }
    if (method === 'GET') {
      const msgs = data.messages
        .filter((m) =>
          (m.from === me.username && m.to === otherName) ||
          (m.from === otherName && m.to === me.username))
        .slice(-200)
        .map((m) => ({
          from: m.from, to: m.to, text: m.text || '',
          music: m.music || null, at: m.at,
        }));
      sendJson(res, 200, { ok: true, messages: msgs, user: publicUser(other) });
      return;
    }
    if (method === 'POST') {
      const body = await readJson(req);
      const text = String(body.text || '').trim().slice(0, 2000);
      let music = null;
      if (body.music && typeof body.music === 'object') {
        music = {
          title: String(body.music.title || 'Musica').slice(0, 120),
          artist: String(body.music.artist || '').slice(0, 120),
          fileId: String(body.music.fileId || ''),
          fileName: String(body.music.fileName || '').slice(0, 160),
        };
        if (music.fileId && !data.files.some((f) => f.id === music.fileId)) {
          return fail(res, 400, 'Arquivo da musica nao encontrado no servidor');
        }
      }
      if (!text && !music) return fail(res, 400, 'Mensagem vazia');
      const msg = { from: me.username, to: otherName, text, music, at: Date.now() };
      data.messages.push(msg);
      saveData();
      sendJson(res, 201, { ok: true, message: msg });
      return;
    }
  }

  if (method === 'POST' && p === '/music/upload') {
    const fileName = String(url.searchParams.get('filename') || 'musica.mp3')
      .replace(/[^\w.\- ]/g, '_').slice(0, 160);
    const buf = await readBody(req, MAX_MUSIC_BYTES);
    if (!buf.length) return fail(res, 400, 'Arquivo vazio');
    const id = crypto.randomBytes(12).toString('hex');
    fs.mkdirSync(FILES_DIR, { recursive: true });
    fs.writeFileSync(path.join(FILES_DIR, id), buf);
    data.files.push({
      id, fileName, size: buf.length, from: me.username, at: Date.now(),
    });
    saveData();
    sendJson(res, 201, { ok: true, fileId: id, fileName, size: buf.length });
    return;
  }

  const fileMatch = p.match(/^\/music\/([a-f0-9]{24})$/);
  if (method === 'GET' && fileMatch) {
    const meta = data.files.find((f) => f.id === fileMatch[1]);
    const filePath = path.join(FILES_DIR, fileMatch[1]);
    if (!meta || !fs.existsSync(filePath)) return fail(res, 404, 'Musica nao encontrada');
    const stat = fs.statSync(filePath);
    res.writeHead(200, {
      'Content-Type': 'application/octet-stream',
      'Content-Length': stat.size,
      'Content-Disposition': 'attachment; filename="' + meta.fileName + '"',
      'Access-Control-Allow-Origin': '*',
    });
    fs.createReadStream(filePath).pipe(res);
    return;
  }

  fail(res, 404, 'Rota nao encontrada');
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    console.error(err);
    if (!res.headersSent) fail(res, 500, 'Erro no servidor, tenta de novo');
  });
});

server.listen(PORT, HOST, () => {
  console.log('player-musica-server ouvindo em ' + HOST + ':' + PORT);
});
