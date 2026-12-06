const express = require('express');
const router = express.Router();
const connectDB = require('../config/db');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { filtroTenant } = require('../middlewares/auth');

const escapeRegex = (str) => String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

async function exigirGestor(database, req, res) {
    let tipo = req.usuario?.tipo || req.user?.tipo || req.tokenData?.tipo || req.usuarioTipo || req.tipo;
    if (!tipo && req.userId) {
        const u = await database.collection('usuarios').findOne({ id: req.userId }, { projection: { tipo: 1 } });
        tipo = u?.tipo || '';
    }
    if (tipo !== 'Gestor') {
        res.status(403).json({ error: 'Acesso negado. Apenas o Gestor pode gerir utilizadores da equipa.' });
        return false;
    }
    return true;
}

router.put('/atualizar-conta', async (req, res) => {
    try {
        const { novoLogin, novoEmail, senhaAtual, novaSenha } = req.body || {};
        if (!senhaAtual) return res.status(400).json({ error: 'Informe a senha atual.' });
        if (novaSenha && String(novaSenha).length < 6) {
            return res.status(400).json({ error: 'A nova senha deve ter pelo menos 6 caracteres.' });
        }

        const database = await connectDB();
        const user = await database.collection('usuarios').findOne({ id: req.userId, escolaId: req.escolaId });
        if (!user) return res.status(404).json({ error: 'Usuário não encontrado.' });

        const senhaValida = await bcrypt.compare(String(senhaAtual), user.senha);
        if (!senhaValida) return res.status(401).json({ error: 'Senha atual incorreta.' });

        const emailAntigo = String(user.email || user.login || '').toLowerCase().trim();
        const loginLimpo = String(novoLogin || user.login).trim();
        const emailFinal = String(novoEmail || novoLogin || user.email || user.login).toLowerCase().trim();

        // Impede conflito com login de outro utilizador
        const duplicado = await database.collection('usuarios').findOne({
            login: new RegExp(`^${escapeRegex(loginLimpo)}$`, 'i'),
            id: { $ne: user.id }
        });
        if (duplicado) {
            return res.status(409).json({ error: 'Este login já está em uso por outra conta.' });
        }

        const updateData = { login: loginLimpo, email: emailFinal };
        if (novaSenha) updateData.senha = await bcrypt.hash(String(novaSenha), 10);

        await database.collection('usuarios').updateOne({ id: req.userId }, { $set: updateData });

        if (user.isDono || user.tipo === 'Gestor' || !user.tipo) {
            await database.collection('escola').updateOne(
                { escolaId: req.escolaId },
                { $set: { email: emailFinal } }
            );
            if (emailAntigo) {
                await database.collection('ativacoes').updateOne(
                    { email: emailAntigo },
                    { $set: { email: emailFinal } }
                );
            }
        }

        res.json({ success: true, novoLogin: loginLimpo, novoEmail: emailFinal });
    } catch (error) {
        console.error('Erro ao atualizar conta:', error);
        res.status(500).json({ error: 'Erro interno ao atualizar conta.' });
    }
});

router.get('/', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestor(database, req, res))) return;
        const data = await database.collection('usuarios').find({ escolaId: req.escolaId }).toArray();
        res.json(data.map(({ _id, senha, ...rest }) => rest));
    } catch (error) {
        res.status(500).json({ error: 'Erro ao listar usuários.' });
    }
});

router.post('/', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestor(database, req, res))) return;

        const { _id, isDono, escolaId, senha, ...body } = req.body || {};
        const loginLimpo = String(body.login || '').trim();
        const nomeLimpo = String(body.nome || '').trim();

        if (!nomeLimpo || !loginLimpo) {
            return res.status(400).json({ error: 'Nome e login são obrigatórios.' });
        }
        if (!senha || String(senha).length < 6) {
            return res.status(400).json({ error: 'A senha deve ter pelo menos 6 caracteres.' });
        }

        const jaExiste = await database.collection('usuarios').findOne({
            login: new RegExp(`^${escapeRegex(loginLimpo)}$`, 'i')
        });
        if (jaExiste) {
            return res.status(409).json({ error: 'Este login já está cadastrado no sistema.' });
        }

        const tiposPermitidos = ['Gestor', 'Secretaria', 'Professor'];
        const tipoFinal = tiposPermitidos.includes(body.tipo) ? body.tipo : 'Professor';

        const novoUsuario = {
            ...body,
            nome: nomeLimpo,
            login: loginLimpo,
            tipo: tipoFinal,
            isDono: false,
            id: crypto.randomUUID(),
            escolaId: req.escolaId,
            senha: await bcrypt.hash(String(senha), 10)
        };

        await database.collection('usuarios').insertOne(novoUsuario);
        delete novoUsuario.senha;
        delete novoUsuario._id;
        res.json(novoUsuario);
    } catch (error) {
        console.error('Erro POST /usuarios:', error);
        res.status(500).json({ error: 'Erro ao criar usuário.' });
    }
});

router.put('/:id', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestor(database, req, res))) return;

        const { _id, id, escolaId, isDono, senha, ...body } = req.body || {};
        const updateData = { ...body };

        if (updateData.login) {
            updateData.login = String(updateData.login).trim();
            const duplicado = await database.collection('usuarios').findOne({
                login: new RegExp(`^${escapeRegex(updateData.login)}$`, 'i'),
                id: { $ne: req.params.id }
            });
            if (duplicado) {
                return res.status(409).json({ error: 'Este login já está em uso.' });
            }
        }

        if (senha) {
            if (String(senha).length < 6) {
                return res.status(400).json({ error: 'A senha deve ter pelo menos 6 caracteres.' });
            }
            updateData.senha = await bcrypt.hash(String(senha), 10);
        }

        const resultado = await database.collection('usuarios').updateOne(
            { id: req.params.id, ...filtroTenant(req) },
            { $set: updateData }
        );
        if (resultado.matchedCount === 0) return res.status(404).json({ error: 'Usuário não encontrado.' });

        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao atualizar usuário.' });
    }
});

router.delete('/:id', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestor(database, req, res))) return;

        if (String(req.params.id) === String(req.userId)) {
            return res.status(400).json({ error: 'Não é possível excluir a própria conta logada.' });
        }

        const alvo = await database.collection('usuarios').findOne({ id: req.params.id, ...filtroTenant(req) });
        if (!alvo) return res.status(404).json({ error: 'Usuário não encontrado.' });
        if (alvo.isDono) return res.status(403).json({ error: 'A conta principal do dono da escola não pode ser removida.' });

        await database.collection('usuarios').deleteOne({ id: req.params.id, ...filtroTenant(req) });
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao excluir usuário.' });
    }
});

module.exports = router;