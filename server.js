const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { createClient } = require('@supabase/supabase-js');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

const SECRET = process.env.JWT_SECRET;

// 连接 Supabase
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_KEY
);

// 注册
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;

  const { data: existing } = await supabase
    .from('users')
    .select('username')
    .eq('username', username)
    .single();

  if (existing) return res.status(400).json({ error: '用户名已存在' });

  const hashed = await bcrypt.hash(password, 10);
  await supabase.from('users').insert({ username, password: hashed });
  res.json({ message: '注册成功' });
});

// 登录
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;

  const { data: user } = await supabase
    .from('users')
    .select('*')
    .eq('username', username)
    .single();

  if (!user) return res.status(400).json({ error: '用户不存在' });

  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(400).json({ error: '密码错误' });

  const token = jwt.sign({ username }, SECRET);
  res.json({ token });
});

// 验证token
function auth(req, res, next) {
  const token = req.headers.authorization;
  if (!token) return res.status(401).json({ error: '请先登录' });
  try {
    req.user = jwt.verify(token, SECRET);
    next();
  } catch {
    res.status(401).json({ error: 'token无效' });
  }
}

// 获取任务
app.get('/api/todos', auth, async (req, res) => {
  const { data: todos } = await supabase
    .from('todos')
    .select('*')
    .eq('username', req.user.username);
  res.json(todos);
});

// 添加任务
app.post('/api/todos', auth, async (req, res) => {
  const { data: todo } = await supabase
    .from('todos')
    .insert({ text: req.body.text, username: req.user.username })
    .select()
    .single();
  res.json(todo);
});

// 删除任务
app.delete('/api/todos/:id', auth, async (req, res) => {
  await supabase.from('todos').delete().eq('id', req.params.id);
  res.json({ success: true });
});

app.listen(3001, () => {
  console.log('服务器运行在 http://localhost:3001');
});
