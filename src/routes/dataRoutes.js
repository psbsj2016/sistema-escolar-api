const express = require('express');
const router = express.Router();
const connectDB = require('../config/db');
const { filtroTenant } = require('../middlewares/auth');
const backupService = require('../services/backupService');
const crypto = require('crypto');
const { z } = require('zod');

const COLECOES_OK = [
    'alunos', 'turmas', 'cursos', 'financeiro', 'eventos',
    'chamadas', 'avaliacoes', 'planejamentos', 'estoques',
    'contratos', 'notificacoes', 'certificados'
];

const escapeRegex = (str) => String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// 🔐 Hash determinístico para Certificados de Conclusão (mesma fórmula usada no validador público)
function gerarHashCertificado({ codigo, escolaId, nomeAluno, cpfAluno, curso, cargaHoraria, dataInicio, dataFim }) {
    const base = [
        String(codigo || '').trim().toUpperCase(),
        String(escolaId || '').trim(),
        String(nomeAluno || '').trim().toUpperCase(),
        String(cpfAluno || '').replace(/[^a-zA-Z0-9]/g, '').toUpperCase(),
        String(curso || '').trim().toUpperCase(),
        String(cargaHoraria || '').trim(),
        String(dataInicio || '').trim(),
        String(dataFim || '').trim()
    ].join('|');
    return crypto.createHash('sha256').update(base, 'utf8').digest('hex');
}

// 🛡️ REGRAS DE VALIDAÇÃO (ZOD)
const validacoes = {
    alunos: z.object({
        nome: z.string().min(2, "O nome deve ter pelo menos 2 letras")
    }).passthrough(),

    financeiro: z.object({
        valor: z.number().or(z.string()),
        status: z.enum(['Pago', 'Pendente', 'Cancelado'])
    }).passthrough(),

    turmas: z.object({
        nome: z.string().min(1, "O nome da turma é obrigatório")
    }).passthrough(),

    cursos: z.object({
        nome: z.string().min(1, "O nome do curso é obrigatório")
    }).passthrough(),

    eventos: z.object({
        data: z.string().min(8, "Data inválida"),
        descricao: z.string().optional()
    }).passthrough(),

    estoques: z.object({
        nome: z.string().min(1, "O nome do item é obrigatório"),
        quantidade: z.number().or(z.string())
    }).passthrough(),

    certificados: z.object({
        codigo: z.string().min(4, "Código do certificado inválido"),
        nomeAluno: z.string().min(2, "Nome do aluno obrigatório"),
        curso: z.string().min(1, "Curso obrigatório")
    }).passthrough(),

    chamadas: z.object({}).passthrough(),
    avaliacoes: z.object({}).passthrough(),
    planejamentos: z.object({}).passthrough(),
    contratos: z.object({}).passthrough(),
    notificacoes: z.object({}).passthrough()
};

async function exigirGestorData(database, req, res) {
    let tipo = req.usuario?.tipo || req.user?.tipo || req.tokenData?.tipo || req.usuarioTipo || req.tipo;
    if (!tipo && req.userId) {
        const u = await database.collection('usuarios').findOne({ id: req.userId }, { projection: { tipo: 1 } });
        tipo = u?.tipo || '';
    }
    if (tipo !== 'Gestor') {
        res.status(403).json({ error: 'Ação permitida apenas para o Gestor.' });
        return false;
    }
    return true;
}

// --- NOTIFICAÇÕES ---
router.get('/sistema/notificacoes/nao-lidas', async (req, res) => {
    try {
        const database = await connectDB();
        const notificacoes = await database.collection('notificacoes')
            .find({ ...filtroTenant(req), lida: false }).sort({ dataCriacao: -1 }).toArray();
        res.json(notificacoes.map(({ _id, ...rest }) => rest));
    } catch (error) { res.status(500).json({ error: 'Erro ao buscar notificações.' }); }
});

router.put('/sistema/notificacoes/lida/:id', async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('notificacoes').updateOne(
            { id: req.params.id, ...filtroTenant(req) }, { $set: { lida: true } }
        );
        res.json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao marcar como lida.' }); }
});

// 💉 VACINA DE HIGIENIZAÇÃO
router.get('/sistema/higienizar-turmas', async (req, res) => {
    try {
        const database = await connectDB();
        const resultado = await database.collection('alunos').updateMany(
            { ...filtroTenant(req) },
            { $unset: { turmas: "", turmaId: "", turmaNome: "" } }
        );
        res.json({
            success: true,
            mensagem: `Higiene concluída com sucesso! ${resultado.modifiedCount} fichas de alunos foram limpas de turmas fantasmas.`
        });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao aplicar a vacina de limpeza.' });
    }
});

// 🕵️ AUDITORIA PROFUNDA DE CONTRATOS
router.get('/sistema/logs-validacao-contratos', async (req, res) => {
    try {
        const database = await connectDB();
        const logs = await database.collection('logs_validacao_contratos')
            .find(filtroTenant(req))
            .sort({ dataUTC: -1 })
            .limit(500)
            .toArray();
        res.json(logs.map(({ _id, ...rest }) => rest));
    } catch (error) {
        res.status(500).json({ error: 'Erro ao carregar logs de verificação.' });
    }
});

// ============================================================================
// 💾 ROTAS DE BACKUP AUTOMÁTICO / MANUAL + CONFIGURAÇÃO E OAUTH (EXCLUSIVO GESTOR)
// ============================================================================
router.get('/sistema/backups', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestorData(database, req, res))) return;
        const [backups, config] = await Promise.all([
            backupService.listarBackupsEscola(req.escolaId),
            backupService.obterConfigBackupEscola(req.escolaId)
        ]);
        res.json({ backups, config });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao listar backups.' });
    }
});

router.put('/sistema/backups/config', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestorData(database, req, res))) return;
        const config = await backupService.salvarConfigBackupEscola(req.escolaId, req.body || {});
        res.json({ success: true, config });
    } catch (error) {
        res.status(500).json({ error: error.message || 'Erro ao salvar configuração de backup.' });
    }
});

router.post('/sistema/backups/gerar', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestorData(database, req, res))) return;
        const resumo = await backupService.gerarBackupEscola(req.escolaId, 'manual');
        res.json({ success: true, backup: resumo });
    } catch (error) {
        console.error('Erro ao gerar backup:', error);
        res.status(500).json({ error: error.message || 'Erro ao gerar backup na nuvem.' });
    }
});

router.get('/sistema/backups/:id/download', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestorData(database, req, res))) return;
        const backup = await backupService.obterBackupPorId(req.escolaId, req.params.id);
        if (!backup) return res.status(404).json({ error: 'Backup não encontrado.' });

        const dataCurta = String(backup.dataCriacao || '').slice(0, 10) || 'snapshot';
        res.setHeader('Content-Type', 'application/json; charset=utf-8');
        res.setHeader('Content-Disposition', `attachment; filename="backup_${req.escolaId}_${dataCurta}.json"`);
        res.json(backup);
    } catch (error) {
        res.status(500).json({ error: 'Erro ao baixar backup.' });
    }
});

router.delete('/sistema/backups/:id', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestorData(database, req, res))) return;
        const ok = await backupService.excluirBackupPorId(req.escolaId, req.params.id);
        if (!ok) return res.status(404).json({ error: 'Backup não encontrado.' });
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao excluir backup.' });
    }
});

router.get('/sistema/backups/oauth/:provider/iniciar', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestorData(database, req, res))) return;
        const url = backupService.gerarUrlConexaoOAuth(req.params.provider, req.escolaId, req.userId);
        res.json({ success: true, url });
    } catch (error) {
        res.status(400).json({ error: error.message || 'Erro ao iniciar conexão com a nuvem.' });
    }
});

router.get('/sistema/backups/oauth/:provider/callback', async (req, res) => {
    const provider = String(req.params.provider || '').toLowerCase();
    const { code, state, error } = req.query || {};
    const htmlResposta = (sucesso, mensagem) => `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><title>Conexão de Backup</title></head><body style="font-family:Arial,sans-serif;text-align:center;padding:40px;background:#f8fafc;color:#1e293b;">
        <div style="max-width:420px;margin:0 auto;background:#fff;padding:28px;border-radius:14px;box-shadow:0 10px 25px rgba(0,0,0,0.08);">
            <div style="font-size:42px;margin-bottom:10px;">${sucesso ? '✅' : '⚠️'}</div>
            <h2 style="margin:0 0 10px 0;">${sucesso ? 'Conta Conectada!' : 'Não foi possível conectar'}</h2>
            <p style="font-size:14px;color:#475569;">${String(mensagem || '').replace(/</g, '&lt;')}</p>
        </div>
        <script>
            try { if (window.opener) window.opener.postMessage({ type: 'BACKUP_OAUTH_RESULT', provider: '${provider}', success: ${Boolean(sucesso)} }, '*'); } catch (e) {}
            setTimeout(() => { if (window.opener) window.close(); else window.location.href = '/#backup'; }, 1400);
        </script>
    </body></html>`;

    try {
        if (error) return res.status(400).send(htmlResposta(false, 'Autorização cancelada pelo usuário.'));
        if (!code || !state) return res.status(400).send(htmlResposta(false, 'Parâmetros de retorno ausentes.'));

        const info = await backupService.processarCallbackOAuth(provider, String(code), String(state), req.escolaId);
        res.send(htmlResposta(true, `Conta ${info.email || ''} vinculada com sucesso! Seus backups serão atualizados automaticamente.`));
    } catch (err) {
        res.status(400).send(htmlResposta(false, err.message || 'Erro ao concluir conexão.'));
    }
});

router.post('/sistema/backups/oauth/:provider/desconectar', async (req, res) => {
    try {
        const database = await connectDB();
        if (!(await exigirGestorData(database, req, res))) return;
        const config = await backupService.desconectarProvedorOAuth(req.escolaId, req.params.provider);
        res.json({ success: true, config });
    } catch (error) {
        res.status(400).json({ error: error.message || 'Erro ao desconectar conta.' });
    }
});

// ============================================================================
// ⚡ CRUD GENÉRICO COM FILTROS POR QUERY STRING PARA ESCALABILIDADE
// ============================================================================
router.get('/:collection', async (req, res) => {
    try {
        const col = req.params.collection;
        if (!COLECOES_OK.includes(col)) return res.status(403).json({ error: 'Coleção não permitida.' });

        const database = await connectDB();
        const query = { ...filtroTenant(req) };

        // Filtros seguros e opcionais (100% retrocompatível quando não enviados)
        if (req.query.status) query.status = String(req.query.status).trim();
        if (req.query.tipo) query.tipo = String(req.query.tipo).trim();
        if (req.query.idAluno) query.idAluno = String(req.query.idAluno).trim();
        if (req.query.idCarne) query.idCarne = String(req.query.idCarne).trim();
        if (req.query.turma) query.turma = String(req.query.turma).trim();
        if (req.query.curso) query.curso = String(req.query.curso).trim();

        const anoQ = String(req.query.ano || '').replace(/\D/g, '');
        const mesQ = String(req.query.mes || '').replace(/\D/g, '').padStart(2, '0');
        if (anoQ.length === 4) {
            const prefixoData = req.query.mes ? `${anoQ}-${mesQ}` : `${anoQ}-`;
            const campoData = col === 'financeiro'
                ? 'vencimento'
                : ((col === 'chamadas' || col === 'eventos') ? 'data' : 'dataCriacao');
            query[campoData] = { $regex: `^${escapeRegex(prefixoData)}` };
        }

        let cursor = database.collection(col).find(query);
        const limitNum = parseInt(req.query.limit, 10);
        if (Number.isFinite(limitNum) && limitNum > 0) {
            cursor = cursor.limit(Math.min(limitNum, 2000));
        }

        const data = await cursor.toArray();
        res.json(data.map(({ _id, ...rest }) => rest));
    } catch (error) {
        console.error(`Erro GET /${req.params.collection}:`, error);
        res.status(500).json({ error: 'Erro ao consultar dados.' });
    }
});

router.get('/:collection/:id', async (req, res) => {
    try {
        if (!COLECOES_OK.includes(req.params.collection)) return res.status(403).json({ error: 'Coleção não permitida.' });
        const database = await connectDB();
        const data = await database.collection(req.params.collection).findOne({ id: req.params.id, ...filtroTenant(req) });
        if (data) delete data._id;
        res.json(data || {});
    } catch (error) {
        res.status(500).json({ error: 'Erro ao consultar registro.' });
    }
});

router.post('/:collection', async (req, res) => {
    try {
        const col = req.params.collection;
        if (!COLECOES_OK.includes(col)) return res.status(403).json({ error: 'Coleção não permitida.' });

        let dadosValidados = req.body;
        if (validacoes[col]) {
            const resultado = validacoes[col].safeParse(req.body);
            if (!resultado.success) {
                return res.status(400).json({
                    error: 'Dados inválidos detectados pelo sistema de segurança.',
                    detalhes: resultado.error.issues
                });
            }
            dadosValidados = resultado.data;
        }

        const database = await connectDB();
        const body = { ...dadosValidados, id: req.body.id || crypto.randomUUID(), escolaId: req.escolaId };

        // 🔐 Carimbo de integridade SHA-256 para Certificados de Conclusão
        if (col === 'certificados') {
            body.codigo = String(body.codigo).trim().toUpperCase();
            body.dataCriacao = body.dataEmissao || new Date().toISOString();
            body.status = 'Valido';
            body.hashSha256 = gerarHashCertificado(body);

            await database.collection('certificados').updateOne(
                { codigo: body.codigo, escolaId: req.escolaId },
                { $set: body },
                { upsert: true }
            );
            return res.json(body);
        }

        await database.collection(col).insertOne(body);
        delete body._id;
        res.json(body);
    } catch (error) {
        console.error(`Erro POST /${req.params.collection}:`, error);
        res.status(500).json({ error: 'Erro ao salvar registro.' });
    }
});

// 🔄 ROTA DE EDIÇÃO COM CASCATA DE TURMA E PROTEÇÃO DO ID
router.put('/:collection/:id', async (req, res) => {
    try {
        const col = req.params.collection;
        if (!COLECOES_OK.includes(col)) return res.status(403).json({ error: 'Coleção não permitida.' });

        const database = await connectDB();
        const { _id, id, escolaId, ...body } = req.body || {};

        let nomeAntigo = null;
        let nomeNovo = body.nome;
        let precisaDeCascata = false;

        if (col === 'turmas' && nomeNovo && typeof nomeNovo === 'string') {
            const turmaOriginal = await database.collection('turmas').findOne({ id: req.params.id, ...filtroTenant(req) });
            if (turmaOriginal && turmaOriginal.nome) {
                nomeAntigo = String(turmaOriginal.nome).trim();
                nomeNovo = String(nomeNovo).trim();
                if (nomeAntigo !== '' && nomeAntigo !== nomeNovo) {
                    precisaDeCascata = true;
                }
            }
        }

        const resultado = await database.collection(col).updateOne(
            { id: req.params.id, ...filtroTenant(req) },
            { $set: body }
        );
        if (resultado.matchedCount === 0) return res.status(404).json({ error: 'Registro não encontrado.' });

        if (precisaDeCascata) {
            try {
                const eid = req.escolaId;
                await database.collection('alunos').updateMany({ escolaId: eid, turma: nomeAntigo }, { $set: { turma: nomeNovo } });
                await database.collection('alunos').updateMany({ $and: [{ turmas: nomeAntigo }, { turmas: { $type: "array" } }], escolaId: eid }, { $set: { "turmas.$": nomeNovo } });
                await database.collection('eventos').updateMany({ escolaId: eid, turmaNome: nomeAntigo }, { $set: { turmaNome: nomeNovo } });
                await database.collection('workspace_avaliacoes').updateMany({ escolaId: eid, destinoNome: nomeAntigo }, { $set: { destinoNome: nomeNovo } });
                await database.collection('workspace_entregas').updateMany({ escolaId: eid, turmaNome: nomeAntigo }, { $set: { turmaNome: nomeNovo } });
                await database.collection('workspace_notificacoes').updateMany({ escolaId: eid, destinoNome: nomeAntigo }, { $set: { destinoNome: nomeNovo } });

                const colecoesMistas = ['workspace_materiais', 'workspace_posts'];
                for (const colMista of colecoesMistas) {
                    await database.collection(colMista).updateMany({ $and: [{ destinoNome: nomeAntigo }, { destinoNome: { $type: "string" } }], escolaId: eid }, { $set: { destinoNome: nomeNovo } });
                    await database.collection(colMista).updateMany({ $and: [{ destinoNome: nomeAntigo }, { destinoNome: { $type: "array" } }], escolaId: eid }, { $set: { "destinoNome.$": nomeNovo } });
                }

                if (global.workspaceStream) {
                    global.workspaceStream.emit('evento_realtime', { type: 'SALA_UPDATE', turmaId: req.params.id, escolaId: eid || 'DEFAULT' });
                }
            } catch (errCascata) {
                console.error("🚨 Erro na Cascata:", errCascata);
            }
        }

        res.json({ success: true, ...body });
    } catch (error) {
        console.error(`Erro PUT /${req.params.collection}:`, error);
        res.status(500).json({ error: 'Erro ao atualizar registro.' });
    }
});

router.delete('/:collection/:id', async (req, res) => {
    try {
        if (!COLECOES_OK.includes(req.params.collection)) return res.status(403).json({ error: 'Coleção não permitida.' });
        const database = await connectDB();
        const resultado = await database.collection(req.params.collection).deleteOne({ id: req.params.id, ...filtroTenant(req) });
        if (resultado.deletedCount === 0) return res.status(404).json({ error: 'Registro não encontrado.' });
        res.json({ success: true });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao excluir registro.' });
    }
});

module.exports = router;