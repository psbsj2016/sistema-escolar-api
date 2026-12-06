const express = require('express');
const router = express.Router();
const webpush = require('web-push');
const crypto = require('crypto');
const connectDB = require('../config/db');
const jwt = require('jsonwebtoken');

let vapidConfigurado = false;
if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) {
    webpush.setVapidDetails(
        process.env.VAPID_SUBJECT || 'mailto:contato@sistemaptt.com.br',
        process.env.VAPID_PUBLIC_KEY,
        process.env.VAPID_PRIVATE_KEY
    );
    vapidConfigurado = true;
} else {
    console.warn('⚠️ [PUSH] Chaves VAPID ausentes — envios Push desativados neste ambiente.');
}

// 🛡️ Middleware para identificar o usuário autenticado
const verificarToken = (req, res, next) => {
    const segredo = process.env.JWT_SECRET;
    if (!segredo) return res.status(500).json({ error: 'Erro de configuração no servidor.' });

    const authHeader = req.headers.authorization ? req.headers.authorization.split(' ')[1] : null;
    const token = (req.cookies && req.cookies.token_acesso) ? req.cookies.token_acesso : authHeader;
    if (!token) return res.status(401).json({ error: 'Acesso negado.' });

    try {
        req.usuario = jwt.verify(token, segredo);
        next();
    } catch (e) {
        res.status(401).json({ error: 'Token inválido.' });
    }
};

// 🔒 Impede contas de Aluno de listar, salvar, apagar ou disparar comunicados da equipe
const exigirEquipe = (req, res, next) => {
    if (!req.usuario || req.usuario.tipo === 'Aluno') {
        return res.status(403).json({ error: 'Acesso negado. Ação permitida apenas para a equipe da escola.' });
    }
    if (!req.usuario.escolaId) {
        return res.status(403).json({ error: 'Instituição não identificada no token.' });
    }
    next();
};

// 📡 ROTA 1: Entregar a Chave Pública ao Frontend
router.get('/public-key', (req, res) => {
    if (!vapidConfigurado) return res.status(503).json({ error: 'Notificações Push não configuradas.' });
    res.status(200).json({ publicKey: process.env.VAPID_PUBLIC_KEY });
});

// 💾 ROTA 2: Guardar o aparelho e o cargo na base de dados
router.post('/subscribe', verificarToken, async (req, res) => {
    try {
        const subscription = req.body;
        if (!subscription || typeof subscription.endpoint !== 'string' || !subscription.endpoint.startsWith('http')) {
            return res.status(400).json({ error: 'Dados de subscrição Push inválidos.' });
        }

        const database = await connectDB();
        await database.collection('push_subscriptions').updateOne(
            { endpoint: subscription.endpoint },
            {
                $set: {
                    userId: req.usuario.id,
                    escolaId: req.usuario.escolaId,
                    tipo: req.usuario.tipo || 'Gestor',
                    subscription,
                    dataRegistro: new Date().toISOString()
                }
            },
            { upsert: true }
        );

        res.status(201).json({ success: true, message: 'Aparelho registado para notificações!' });
    } catch (error) {
        console.error('Erro ao subscrever push:', error);
        res.status(500).json({ error: 'Erro ao guardar subscrição no servidor.' });
    }
});

// 🚀 ROTA 3: Testar Push no próprio aparelho
router.post('/teste', verificarToken, async (req, res) => {
    try {
        if (!vapidConfigurado) return res.status(503).json({ error: 'Notificações Push não configuradas no servidor.' });

        const database = await connectDB();
        const inscricoes = await database.collection('push_subscriptions').find({
            userId: req.usuario.id,
            escolaId: req.usuario.escolaId
        }).toArray();

        if (inscricoes.length === 0) {
            return res.status(404).json({ error: 'Nenhum aparelho registado. Ative as notificações primeiro.' });
        }

        const payload = JSON.stringify({
            title: '🎉 Notificações Ativas!',
            body: 'O seu aparelho está conectado ao radar de alertas do Sistema PTT.',
            url: req.usuario.tipo === 'Aluno' ? '/workspace.html' : '/'
        });

        for (const inscricao of inscricoes) {
            await webpush.sendNotification(inscricao.subscription, payload).catch(err => {
                if (err.statusCode === 410 || err.statusCode === 404) {
                    database.collection('push_subscriptions').deleteOne({ _id: inscricao._id });
                }
            });
        }

        res.status(200).json({ success: true, message: 'Notificação enviada!' });
    } catch (error) {
        console.error('Erro no teste push:', error);
        res.status(500).json({ error: 'Falha ao enviar notificação.' });
    }
});

// ============================================================================
// 🗂️ MENSAGENS SALVAS (RESTRITO À EQUIPE E ISOLADO POR ESCOLA)
// ============================================================================
router.get('/avisos-salvos', verificarToken, exigirEquipe, async (req, res) => {
    try {
        const database = await connectDB();
        const salvos = await database.collection('workspace_avisos_salvos')
            .find({ escolaId: req.usuario.escolaId }, { projection: { _id: 0 } })
            .sort({ dataCriacao: -1 })
            .limit(50)
            .toArray();

        res.status(200).json(salvos);
    } catch (error) {
        res.status(500).json({ error: 'Erro ao carregar mensagens salvas.' });
    }
});

router.post('/avisos-salvos', verificarToken, exigirEquipe, async (req, res) => {
    try {
        const { titulo, mensagem } = req.body || {};
        if (!titulo || !mensagem) {
            return res.status(400).json({ error: 'Preencha o título e a mensagem para salvar.' });
        }

        const database = await connectDB();
        const escolaId = req.usuario.escolaId;
        const tituloLimpo = String(titulo).trim();
        const msgLimpa = String(mensagem).trim();

        const existente = await database.collection('workspace_avisos_salvos').findOne({
            escolaId,
            titulo: tituloLimpo,
            mensagem: msgLimpa
        });

        if (existente) {
            await database.collection('workspace_avisos_salvos').updateOne(
                { id: existente.id, escolaId },
                { $set: { dataCriacao: new Date().toISOString() } }
            );
            return res.status(200).json({ success: true, message: 'Mensagem atualizada na sua lista!' });
        }

        const novoModelo = {
            id: 'msg_salva_' + crypto.randomUUID(),
            escolaId,
            titulo: tituloLimpo,
            mensagem: msgLimpa,
            dataCriacao: new Date().toISOString()
        };

        await database.collection('workspace_avisos_salvos').insertOne(novoModelo);
        delete novoModelo._id;
        res.status(201).json({ success: true, item: novoModelo, message: '💾 Mensagem guardada para uso futuro!' });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao guardar mensagem.' });
    }
});

router.delete('/avisos-salvos/:id', verificarToken, exigirEquipe, async (req, res) => {
    try {
        const database = await connectDB();
        const resultado = await database.collection('workspace_avisos_salvos').deleteOne({
            id: req.params.id,
            escolaId: req.usuario.escolaId
        });
        if (resultado.deletedCount === 0) {
            return res.status(404).json({ error: 'Mensagem salva não encontrada.' });
        }
        res.status(200).json({ success: true });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao excluir mensagem salva.' });
    }
});

// ============================================================================
// 🎓 ROTA 4: ENVIAR AVISO PARA O WORKSPACE DO ALUNO + PUSH (ISOLADO POR ESCOLA)
// ============================================================================
router.post('/enviar-aviso-aluno', verificarToken, exigirEquipe, async (req, res) => {
    try {
        const { alvoUserId, alunoRefId, nomeDestino, nomesListaFrontend, titulo, mensagem, salvarMensagem } = req.body || {};
        if (!titulo || !mensagem) {
            return res.status(400).json({ error: 'Preencha o título e a mensagem do aviso.' });
        }

        const database = await connectDB();
        const escolaId = req.usuario.escolaId;
        const remetenteNome = req.usuario.nome || req.usuario.login || 'Coordenação';
        const tituloLimpo = String(titulo).trim();
        const mensagemLimpa = String(mensagem).trim();

        // 🧹 Limpeza restrita apenas à escola atual
        try {
            await database.collection('notificacoes').deleteMany({ escolaId, tipo: 'aviso_workspace_aluno' });
        } catch (e) {}

        // 💾 1. Salva modelo na galeria da escola, se marcado
        if (salvarMensagem !== false) {
            try {
                const jaSalva = await database.collection('workspace_avisos_salvos').findOne({
                    escolaId,
                    titulo: tituloLimpo,
                    mensagem: mensagemLimpa
                });
                if (jaSalva) {
                    await database.collection('workspace_avisos_salvos').updateOne(
                        { id: jaSalva.id, escolaId },
                        { $set: { dataCriacao: new Date().toISOString() } }
                    );
                } else {
                    await database.collection('workspace_avisos_salvos').insertOne({
                        id: 'msg_salva_' + crypto.randomUUID(),
                        escolaId,
                        titulo: tituloLimpo,
                        mensagem: mensagemLimpa,
                        dataCriacao: new Date().toISOString()
                    });
                }
            } catch (e) {}
        }

        // 🎯 2. Identifica destinatários apenas dentro da própria escola
        const destinatariosParaGravar = new Set();

        if (Array.isArray(nomesListaFrontend)) {
            nomesListaFrontend.forEach(n => {
                if (n && String(n).trim()) destinatariosParaGravar.add(String(n).trim());
            });
        }

        if (alvoUserId && alvoUserId !== 'TODOS') {
            const criterios = [{ id: String(alvoUserId) }];
            if (alunoRefId) criterios.push({ alunoRefId: String(alunoRefId) });
            const contaUser = await database.collection('usuarios').findOne({
                escolaId,
                $or: criterios
            });

            if (contaUser) {
                const nomePrincipal = contaUser.nome ? contaUser.nome.trim() : (contaUser.login ? contaUser.login.trim() : '');
                if (nomePrincipal) destinatariosParaGravar.add(nomePrincipal);
                if (contaUser.login && contaUser.login.trim() !== nomePrincipal) {
                    destinatariosParaGravar.add(contaUser.login.trim());
                }
            }
            if (destinatariosParaGravar.size === 0 && nomeDestino) {
                destinatariosParaGravar.add(String(nomeDestino).trim());
            }
        } else {
            const [alunosEscola, usuariosAlunos] = await Promise.all([
                database.collection('alunos').find({ escolaId }, { projection: { id: 1, status: 1 } }).toArray(),
                database.collection('usuarios').find({
                    escolaId,
                    $or: [{ tipo: 'Aluno' }, { alunoRefId: { $exists: true, $ne: null } }]
                }, { projection: { nome: 1, login: 1, alunoRefId: 1 } }).toArray()
            ]);

            const idsInativos = new Set(
                alunosEscola
                    .filter(a => {
                        const st = String(a.status || 'Ativo').trim().toLowerCase();
                        return st.includes('cancel') || st.includes('tranc') || st.includes('exclu') || st.includes('inativ') || st.includes('desist');
                    })
                    .map(a => String(a.id))
            );

            usuariosAlunos.forEach(u => {
                if (u.alunoRefId && idsInativos.has(String(u.alunoRefId))) return;
                const nomePrincipal = u.nome ? u.nome.trim() : (u.login ? u.login.trim() : '');
                if (nomePrincipal) destinatariosParaGravar.add(nomePrincipal);
            });
        }

        const listaNomes = Array.from(destinatariosParaGravar);
        if (listaNomes.length === 0) {
            return res.status(404).json({ error: 'Nenhum aluno com acesso ativo no Workspace foi encontrado.' });
        }

        // 📥 3. Grava exclusivamente em 'workspace_notificacoes' da escola
        const agoraIso = new Date().toISOString();
        const notificacoesWorkspace = listaNomes.map(destNome => ({
            id: 'notif_coord_' + Date.now() + '_' + Math.random().toString(36).substring(2, 8),
            escolaId,
            destinatarioNome: destNome,
            remetenteNome,
            tituloAviso: tituloLimpo,
            textoAvisoPuro: mensagemLimpa,
            mensagem: ` enviou um comunicado: <strong>"${tituloLimpo}"</strong> — ${mensagemLimpa}`,
            origem: 'aviso_coordenacao',
            origemId: 'feed',
            destinoNome: tituloLimpo,
            lida: false,
            data: agoraIso
        }));

        await database.collection('workspace_notificacoes').insertMany(notificacoesWorkspace);

        // 📡 4. Dispara SSE restrito à escola atual
        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'NOVA_NOTIFICACAO',
                destinatarios: listaNomes,
                escolaId
            });
        }

        // 📲 5. Dispara Web Push EXCLUSIVAMENTE para alunos da escola atual
        let enviadosPush = 0;
        if (vapidConfigurado) {
            const filtroPush = (alvoUserId && alvoUserId !== 'TODOS')
                ? { userId: String(alvoUserId), escolaId }
                : { tipo: 'Aluno', escolaId };

            const aparelhosAlunos = await database.collection('push_subscriptions').find(filtroPush).toArray();
            if (aparelhosAlunos.length > 0) {
                const payload = JSON.stringify({
                    title: tituloLimpo,
                    body: mensagemLimpa,
                    url: '/workspace.html'
                });

                for (const ap of aparelhosAlunos) {
                    try {
                        await webpush.sendNotification(ap.subscription, payload);
                        enviadosPush++;
                    } catch (err) {
                        if (err.statusCode === 410 || err.statusCode === 404) {
                            await database.collection('push_subscriptions').deleteOne({ _id: ap._id });
                        }
                    }
                }
            }
        }

        res.status(200).json({
            success: true,
            enviadosWorkspace: listaNomes.length,
            enviadosPush,
            message: `🚀 Aviso entregue no Workspace para ${listaNomes.length} aluno(s)!`
        });
    } catch (error) {
        console.error('Erro ao enviar aviso para aluno:', error);
        res.status(500).json({ error: 'Erro ao enviar aviso para o aluno.' });
    }
});

module.exports = router;