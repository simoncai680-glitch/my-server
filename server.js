const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();
app.use(cors());
app.use(express.json());

const SECRET = 'my_secret_key';

// 存储用户和待办事项
let users = [];
let todos = [];

// 注册
app.post('/api/register', async (req, res) => {
  const { username, password } = req.body;

  if (users.find(u => u.username === username)) {
    return res.status(400).json({ error: '用户名已存在' });
  }

  const hashed = await bcrypt.hash(password, 10);
  users.push({ username, password: hashed });
  res.json({ message: '注册成功' });
});

// 登录
app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = users.find(u => u.username === username);

  if (!user) return res.status(400).json({ error: '用户不存在' });

  const match = await bcrypt.compare(password, user.password);
  if (!match) return res.status(400).json({ error: '密码错误' });

  const token = jwt.sign({ username }, SECRET);
  res.json({ token });
});

// 验证token中间件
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

// 获取待办事项
app.get('/api/todos', auth, (req, res) => {
  const userTodos = todos.filter(t => t.username === req.user.username);
  res.json(userTodos);
});

// 添加待办事项
app.post('/api/todos', auth, (req, res) => {
  const todo = {
    id: Date.now(),
    text: req.body.text,
    username: req.user.username
  };
  todos.push(todo);
  res.json(todo);
});

// 删除待办事项
app.delete('/api/todos/:id', auth, (req, res) => {
  todos = todos.filter(t => t.id !== Number(req.params.id));
  res.json({ success: true });
});

app.listen(3001, () => {
  console.log('服务器运行在 http://localhost:3001');
});