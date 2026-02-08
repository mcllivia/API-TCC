require('dotenv').config();
const express = require('express');
const cors = require('cors');
const mysql = require('mysql2');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');

const app = express();

// ✅ Permitir requisições do Ionic
app.use(cors());
app.use(express.json());

// 🔹 CONEXÃO COM MYSQL
const db = mysql.createConnection({
  host: 'localhost',       // seu host
  user: 'root',            // seu usuário
  password: 'root',            // sua senha
  database: 'banco_tcc'
});

// 🔹 TESTAR CONEXÃO
db.connect(err => {
  if (err) throw err;
  console.log('Conectado ao banco MySQL!');
});

// ============================
//      ROTA DE REGISTRO
// ============================
app.post('/auth/register', async (req, res) => {
  const { nome, cpf, email, telefone, senha } = req.body;

  // verifica se CPF já existe
  db.query('SELECT * FROM usuarios WHERE cpf = ?', [cpf], async (err, results) => {
    if (err) return res.status(500).json({ message: err.message });
    if (results.length > 0) return res.status(400).json({ message: 'CPF já cadastrado' });

    // criptografar senha
    const hash = await bcrypt.hash(senha, 10);

    // inserir usuário
    db.query(
      'INSERT INTO usuarios (nome, cpf, email, telefone, senha) VALUES (?, ?, ?, ?, ?)',
      [nome, cpf, email, telefone, hash],
      (err, results) => {
        if (err) return res.status(500).json({ message: err.message });
        res.json({ message: 'Cadastro realizado com sucesso!' });
      }
    );
  });
});

// ============================
//      ROTA DE LOGIN
// ============================
app.post('/auth/login', (req, res) => {
  const { usuario, senha } = req.body;

  // buscar usuário pelo CPF
  db.query('SELECT * FROM usuarios WHERE cpf = ?', [usuario], async (err, results) => {
    if (err) return res.status(500).json({ message: err.message });
    if (results.length === 0) return res.status(400).json({ message: 'Usuário não encontrado' });

    const user = results[0];

    // verificar senha
    const valid = await bcrypt.compare(senha, user.senha);
    if (!valid) return res.status(400).json({ message: 'Senha incorreta' });

    // gerar token JWT
    const token = jwt.sign(
      { id: user.id, cpf: user.cpf },
      process.env.JWT_SECRET,
      { expiresIn: process.env.JWT_EXPIRES_IN || '1d' }
    );

    res.json({ success: true, token });
  });
});

// ============================
//      RODAR SERVER
// ============================
const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Servidor rodando na porta ${PORT}`));
