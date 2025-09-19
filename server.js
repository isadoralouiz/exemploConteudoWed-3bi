// server.js - API Express CRUD com armazenamento em JSON e autenticação JWT
require('dotenv').config();
const express = require('express');
const fs = require('fs').promises;
const path = require('path');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const helmet = require('helmet');
const cors = require('cors');

const app = express();
app.use(helmet());
app.use(cors());
app.use(express.json());

/* --- Config --- */
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret';
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || '1h';
const DATA_DIR = process.env.DATA_DIR || './data';
const USERS_FILE = path.join(DATA_DIR, 'users.json');
const ITEMS_FILE = path.join(DATA_DIR, 'items.json');

/* --- Helpers de arquivo (simples) --- */
async function ensureDataFiles() {
  await fs.mkdir(DATA_DIR, { recursive: true });
  try {
    await fs.access(USERS_FILE);
  } catch {
    await fs.writeFile(USERS_FILE, JSON.stringify([] , null, 2));
  }
  try {
    await fs.access(ITEMS_FILE);
  } catch {
    await fs.writeFile(ITEMS_FILE, JSON.stringify([] , null, 2));
  }
}

async function readJson(filePath) {
  const txt = await fs.readFile(filePath, 'utf8');
  return JSON.parse(txt || '[]');
}

async function writeJson(filePath, data) {
  // escreve de forma simples; para produção, usar lock/DB/atomic write
  await fs.writeFile(filePath, JSON.stringify(data, null, 2));
}

/* --- Autenticação JWT --- */
function generateToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}

async function verifyToken(req, res, next) {
  const authHeader = req.headers['authorization'];
  if (!authHeader) return res.status(401).json({ error: 'Token não fornecido' });

  const parts = authHeader.split(' ');
  if (parts.length !== 2 || parts[0] !== 'Bearer') {
    return res.status(401).json({ error: 'Formato do token inválido' });
  }
  const token = parts[1];

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = decoded; // colocar dados úteis no objeto req
    next();
  } catch (err) {
    return res.status(401).json({ error: 'Token inválido ou expirado' });
  }
}

/* --- Rotas de Autenticação --- */

// Register: cria um usuário (email + senha)
app.post('/auth/register', async (req, res) => {
  const { email, password, name } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email e password são obrigatórios' });

  await ensureDataFiles();
  const users = await readJson(USERS_FILE);
  if (users.find(u => u.email === email)) {
    return res.status(409).json({ error: 'Usuário já existe' });
  }

  const hashed = await bcrypt.hash(password, 10);
  const newUser = { id: uuidv4(), email, password: hashed, name: name || null, createdAt: new Date().toISOString() };
  users.push(newUser);
  await writeJson(USERS_FILE, users);

  // Não devolver a senha
  const token = generateToken({ id: newUser.id, email: newUser.email });
  res.status(201).json({ user: { id: newUser.id, email: newUser.email, name: newUser.name }, token });
});

// Login: retorna JWT
app.post('/auth/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'email e password são obrigatórios' });

  await ensureDataFiles();
  const users = await readJson(USERS_FILE);
  const user = users.find(u => u.email === email);
  if (!user) return res.status(401).json({ error: 'Credenciais inválidas' });

  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(401).json({ error: 'Credenciais inválidas' });

  const token = generateToken({ id: user.id, email: user.email });
  res.json({ user: { id: user.id, email: user.email, name: user.name }, token });
});

/* --- Rotas de CRUD (exemplo: items) --- */
/* Estrutura item: { id, title, description, createdAt, updatedAt } */

// GET /items - lista todos (protegido)
app.get('/items', verifyToken, async (req, res) => {
  await ensureDataFiles();
  const items = await readJson(ITEMS_FILE);
  res.json(items);
});

// GET /items/:id - obtém 1 item (protegido)
app.get('/items/:id', verifyToken, async (req, res) => {
  const id = req.params.id;
  const items = await readJson(ITEMS_FILE);
  const item = items.find(i => i.id === id);
  if (!item) return res.status(404).json({ error: 'Item não encontrado' });
  res.json(item);
});

// POST /items - cria item (protegido)
app.post('/items', verifyToken, async (req, res) => {
  const { title, description } = req.body;
  if (!title) return res.status(400).json({ error: 'title é obrigatório' });

  const items = await readJson(ITEMS_FILE);
  const newItem = {
    id: uuidv4(),
    title,
    description: description || '',
    createdAt: new Date().toISOString(),
    updatedAt: new Date().toISOString(),
    ownerId: req.user.id // opcional: vincular com usuário logado
  };
  items.push(newItem);
  await writeJson(ITEMS_FILE, items);
  res.status(201).json(newItem);
});

// PUT /items/:id - atualiza item (protegido)
app.put('/items/:id', verifyToken, async (req, res) => {
  const id = req.params.id;
  const { title, description } = req.body;
  const items = await readJson(ITEMS_FILE);
  const idx = items.findIndex(i => i.id === id);
  if (idx === -1) return res.status(404).json({ error: 'Item não encontrado' });

  // opcional: verificar se ownerId === req.user.id
  // if (items[idx].ownerId !== req.user.id) return res.status(403).json({ error: 'Não autorizado' });

  items[idx] = {
    ...items[idx],
    title: title ?? items[idx].title,
    description: description ?? items[idx].description,
    updatedAt: new Date().toISOString()
  };
  await writeJson(ITEMS_FILE, items);
  res.json(items[idx]);
});

// DELETE /items/:id - remove item (protegido)
app.delete('/items/:id', verifyToken, async (req, res) => {
  const id = req.params.id;
  const items = await readJson(ITEMS_FILE);
  const idx = items.findIndex(i => i.id === id);
  if (idx === -1) return res.status(404).json({ error: 'Item não encontrado' });

  // opcional: verificar ownerId
  // if (items[idx].ownerId !== req.user.id) return res.status(403).json({ error: 'Não autorizado' });

  const removed = items.splice(idx, 1);
  await writeJson(ITEMS_FILE, items);
  res.json({ deleted: removed[0] });
});

/* --- Health check --- */
app.get('/', (req, res) => {
  res.send({ status: 'ok', time: new Date().toISOString() });
});

/* --- Start --- */
ensureDataFiles().then(() => {
  app.listen(PORT, () => {
    console.log(`API rodando em http://localhost:${PORT} (NODE_ENV=${process.env.NODE_ENV || 'development'})`);
  });
}).catch(err => {
  console.error('Erro ao garantir arquivos de dados:', err);
  process.exit(1);
});
