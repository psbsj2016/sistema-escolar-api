const express = require('express');
const router = express.Router();
const connectDB = require('../config/db');
const jwt = require('jsonwebtoken');

const obterDadosUtilizador = async (database, req) => {
    let base = null;
    const alvo = req.usuario || req.user || req.tokenData;

    if (alvo && alvo.escolaId) {
        base = {
            id: alvo.id || alvo.userId,
            escolaId: alvo.escolaId,
            nome: alvo.nome || alvo.login || '',
            tipo: alvo.tipo || ''
        };
    } else if (req.escolaId) {
        base = {
            id: req.userId || req.id,
            escolaId: req.escolaId,
            nome: req.usuarioNome || req.login || '',
            tipo: req.usuarioTipo || req.tipo || ''
        };
    } else {
        try {
            const token = req.cookies?.token_acesso || req.headers.authorization?.split(' ')[1];
            if (token) {
                const decoded = jwt.verify(token, process.env.JWT_SECRET);
                base = {
                    id: decoded.id,
                    escolaId: decoded.escolaId,
                    nome: decoded.nome || decoded.login || '',
                    tipo: decoded.tipo || ''
                };
            }
        } catch (e) {}
    }

    if (!base || !base.escolaId) return null;

    // Fallback: busca nome e cargo reais no banco se o token for anterior à atualização
    if ((!base.nome || !base.tipo) && base.id) {
        const u = await database.collection('usuarios').findOne(
            { id: base.id },
            { projection: { nome: 1, login: 1, tipo: 1 } }
        );
        if (u) {
            if (!base.nome) base.nome = u.nome || u.login || 'Membro da Equipa';
            if (!base.tipo) base.tipo = u.tipo || 'Equipe';
        }
    }

    return {
        id: base.id,
        escolaId: base.escolaId,
        nome: base.nome || 'Membro da Equipa',
        tipo: base.tipo || 'Equipe'
    };
};

// 🔍 1. LISTAR OS LOGS (Restrito à Gestão)
router.get('/', async (req, res) => {
    try {
        const database = await connectDB();
        const user = await obterDadosUtilizador(database, req);

        if (!user || !user.escolaId) {
            return res.status(401).json({ error: 'Acesso negado: Login inválido.' });
        }
        if (user.tipo !== 'Gestor' && user.tipo !== 'Secretaria') {
            return res.status(403).json({ error: 'Acesso restrito à gestão.' });
        }

        const filtro = { escolaId: user.escolaId };
        if (req.query.acao) {
            filtro.acao = String(req.query.acao).trim();
        }
        const limite = Math.min(500, Math.max(1, parseInt(req.query.limit, 10) || 150));

        const logs = await database.collection('auditoria')
            .find(filtro, { projection: { _id: 0 } })
            .sort({ data: -1 })
            .limit(limite)
            .toArray();

        res.status(200).json(logs);
    } catch (error) {
        console.error("Erro GET Auditoria:", error);
        res.status(500).json({ error: 'Erro ao buscar histórico de auditoria.' });
    }
});

// 📝 2. GRAVAR UM LOG
router.post('/', async (req, res) => {
    try {
        const acao = String(req.body?.acao || '').trim().slice(0, 120);
        const detalhes = String(req.body?.detalhes || '').trim().slice(0, 1000);
        if (!acao) {
            return res.status(400).json({ error: 'O campo ação é obrigatório.' });
        }

        const database = await connectDB();
        const user = await obterDadosUtilizador(database, req);

        if (!user || !user.escolaId) {
            return res.status(401).json({ error: 'Acesso negado.' });
        }

        const novoLog = {
            escolaId: user.escolaId,
            usuarioId: user.id,
            usuarioNome: user.nome,
            usuarioTipo: user.tipo,
            acao,
            detalhes,
            data: new Date().toISOString()
        };

        await database.collection('auditoria').insertOne(novoLog);
        res.status(201).json({ success: true });
    } catch (error) {
        console.error("Erro POST Auditoria:", error);
        res.status(500).json({ error: 'Erro ao registar log de auditoria.' });
    }
});

module.exports = router;