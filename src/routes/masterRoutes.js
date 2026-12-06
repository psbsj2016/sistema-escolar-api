const express = require('express');
const router = express.Router();
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const bcrypt = require('bcrypt');
const connectDB = require('../config/db');
const { Resend } = require('resend');

const resend = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;

// 🛡️ Middleware de Segurança do Master (sem segredo fixo no código)
const verifyMaster = (req, res, next) => {
    const segredo = process.env.JWT_SECRET;
    if (!segredo) {
        console.error('❌ [MASTER] Variável JWT_SECRET não configurada.');
        return res.status(500).json({ error: 'Erro de configuração de segurança no servidor.' });
    }

    const authHeader = req.headers['authorization'];
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
        return res.status(403).json({ error: 'Não autorizado.' });
    }

    try {
        jwt.verify(authHeader.split(' ')[1], segredo, (err, decoded) => {
            if (err || !decoded || !decoded.master) return res.status(401).json({ error: 'Acesso negado.' });
            next();
        });
    } catch (e) {
        return res.status(500).json({ error: 'Erro interno de validação.' });
    }
};

async function localizarEscolaPorEmail(database, targetEmail) {
    const emailEscapado = targetEmail.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const regexEmail = new RegExp(`^${emailEscapado}$`, 'i');

    const usuario = await database.collection('usuarios').findOne({
        $or: [{ login: regexEmail }, { email: regexEmail }]
    });

    const escolaId = usuario && usuario.escolaId ? usuario.escolaId : null;
    const criterios = [{ email: regexEmail }];
    if (escolaId) criterios.push({ escolaId });
    if (usuario && usuario.id) criterios.push({ donoId: usuario.id });

    const docsEscola = await database.collection('escola').find({ $or: criterios }).toArray();
    let escolaUnificada = null;

    if (docsEscola.length > 0) {
        escolaUnificada = {};
        docsEscola.forEach(d => { escolaUnificada = { ...escolaUnificada, ...d }; });
    }

    const filtroAtualizacao = escolaId ? { escolaId } : { email: targetEmail };
    return {
        escola: escolaUnificada,
        escolaId: escolaId || (escolaUnificada ? escolaUnificada.escolaId : null),
        filtroAtualizacao
    };
}

function calcularEstadoValidade(escola, ativacao) {
    const agora = new Date();
    const planoRef = (escola && escola.plano) ? escola.plano : (ativacao && ativacao.plano ? ativacao.plano : 'Pendente');
    const diasPadrao = planoRef === 'Teste' ? 7 : 30;

    let dataExpStr = (escola && escola.dataExpiracao)
        ? escola.dataExpiracao
        : (ativacao && ativacao.dataExpiracao ? ativacao.dataExpiracao : null);

    if (!dataExpStr) {
        const dataBaseStr = (ativacao && ativacao.dataAtivacao)
            ? ativacao.dataAtivacao
            : (escola && escola.dataCriacao ? escola.dataCriacao : null);
        if (dataBaseStr) {
            const dBase = new Date(dataBaseStr);
            if (!isNaN(dBase.getTime())) {
                dataExpStr = new Date(dBase.getTime() + (diasPadrao * 24 * 60 * 60 * 1000)).toISOString();
            }
        }
    }

    let diasRestantes = null;
    if (dataExpStr) {
        const dExp = new Date(dataExpStr);
        if (!isNaN(dExp.getTime())) {
            // ✅ Divisor correto: 86.400.000 ms (1 dia exato)
            diasRestantes = Math.ceil((dExp.getTime() - agora.getTime()) / (1000 * 60 * 60 * 24));
        }
    }

    return { dataExpiracao: dataExpStr, diasRestantes };
}

// ==========================================
// 1. LOGIN MASTER
// ==========================================
router.post('/login', async (req, res) => {
    try {
        const senhaDigitada = req.body.senha;
        const senhaEnv = process.env.SENHA_DONO_HASH;
        const segredo = process.env.JWT_SECRET;

        if (!senhaDigitada) return res.status(400).json({ error: 'Senha não fornecida.' });
        if (!senhaEnv) return res.status(500).json({ error: 'A variável SENHA_DONO_HASH não está configurada no servidor.' });
        if (!segredo) return res.status(500).json({ error: 'A variável JWT_SECRET não está configurada no servidor.' });

        let senhaValida = false;
        if (String(senhaEnv).startsWith('$2')) {
            senhaValida = await bcrypt.compare(String(senhaDigitada), String(senhaEnv));
        } else {
            senhaValida = (String(senhaDigitada) === String(senhaEnv));
        }

        if (senhaValida) {
            const token = jwt.sign({ master: true }, segredo, { expiresIn: '2h' });
            return res.json({ success: true, token });
        }
        res.status(401).json({ error: 'Senha incorreta.' });
    } catch (error) {
        console.error('🚨 Erro Crítico no login master:', error.message);
        res.status(500).json({ error: 'Erro interno no login master.' });
    }
});

// ==========================================
// 2. LISTAR TODAS AS ESCOLAS
// ==========================================
router.get('/ativacoes', verifyMaster, async (req, res) => {
    try {
        const database = await connectDB();

        const [ativacoes, escolas, usuarios, alunos] = await Promise.all([
            database.collection('ativacoes').find({}).toArray(),
            database.collection('escola').find({}).toArray(),
            database.collection('usuarios').find({}, { projection: { id: 1, escolaId: 1, login: 1, email: 1, tipo: 1, alunoRefId: 1 } }).toArray(),
            database.collection('alunos').find({}, { projection: { escolaId: 1, status: 1 } }).toArray()
        ]);

        const contagemAlunosPorEscola = {};
        alunos.forEach(al => {
            if (!al.escolaId) return;
            const st = al.status ? al.status : 'Ativo';
            if (st === 'Ativo') {
                contagemAlunosPorEscola[al.escolaId] = (contagemAlunosPorEscola[al.escolaId] || 0) + 1;
            }
        });

        const contagemEquipaPorEscola = {};
        usuarios.forEach(u => {
            if (!u.escolaId) return;
            const ehAlunoWS = u.tipo === 'Aluno' || Boolean(u.alunoRefId);
            if (!ehAlunoWS) {
                contagemEquipaPorEscola[u.escolaId] = (contagemEquipaPorEscola[u.escolaId] || 0) + 1;
            }
        });

        const listaFinal = [];
        const emailsProcessados = new Set();

        for (const a of ativacoes) {
            if (!a.email) continue;
            const email = String(a.email).toLowerCase().trim();
            const user = usuarios.find(u =>
                (u.login && String(u.login).toLowerCase().trim() === email) ||
                (u.email && String(u.email).toLowerCase().trim() === email)
            );
            const escola = escolas.find(e =>
                (e.email && String(e.email).toLowerCase().trim() === email) ||
                (user && user.escolaId && e.escolaId === user.escolaId)
            );

            let statusFinal = a.status ? a.status : 'Pendente';
            if (statusFinal === 'Ativo') statusFinal = 'Verificado';
            if (escola && escola.plano === 'Bloqueado') statusFinal = 'Bloqueado';

            const planoAtual = (escola && escola.plano) ? escola.plano : (a.plano ? a.plano : 'Pendente');
            const { dataExpiracao, diasRestantes } = calcularEstadoValidade(escola, a);
            const escId = (escola && escola.escolaId) ? escola.escolaId : (user ? user.escolaId : null);

            listaFinal.push({
                email,
                nomeEscola: (escola && escola.nome && escola.nome !== 'Escola') ? escola.nome : '',
                escolaId: escId || '',
                alunosAtivos: escId ? (contagemAlunosPorEscola[escId] || 0) : 0,
                equipaAtiva: escId ? (contagemEquipaPorEscola[escId] || 1) : 1,
                status: statusFinal,
                pinAtivacao: a.pinAtivacao ? a.pinAtivacao : '',
                plano: planoAtual,
                dataExpiracao,
                diasRestantes
            });
            emailsProcessados.add(email);
        }

        for (const e of escolas) {
            if (!e.email) continue;
            const email = String(e.email).toLowerCase().trim();
            if (!emailsProcessados.has(email)) {
                const { dataExpiracao, diasRestantes } = calcularEstadoValidade(e, null);
                const escId = e.escolaId || null;
                listaFinal.push({
                    email,
                    nomeEscola: (e.nome && e.nome !== 'Escola') ? e.nome : '',
                    escolaId: escId || '',
                    alunosAtivos: escId ? (contagemAlunosPorEscola[escId] || 0) : 0,
                    equipaAtiva: escId ? (contagemEquipaPorEscola[escId] || 1) : 1,
                    status: e.plano === 'Bloqueado' ? 'Bloqueado' : 'Verificado',
                    pinAtivacao: '',
                    plano: e.plano ? e.plano : 'Essencial',
                    dataExpiracao,
                    diasRestantes
                });
                emailsProcessados.add(email);
            }
        }

        res.json(listaFinal);
    } catch (error) {
        console.error('🚨 Erro Crítico ao puxar ativações:', error.message);
        res.status(500).json({ error: 'Erro interno ao carregar dados.' });
    }
});

// ==========================================
// 3. GERAR PIN OU ATIVAR DIRETAMENTE
// ==========================================
router.post('/gerar-pin', verifyMaster, async (req, res) => {
    try {
        const { email, plano, diasValidade, modoAtivacao } = req.body;
        if (!email || !plano) return res.status(400).json({ error: 'Dados incompletos.' });

        const database = await connectDB();
        const targetEmail = String(email).toLowerCase().trim();
        const dias = parseInt(diasValidade, 10) || (plano === 'Teste' ? 7 : 30);
        const modo = modoAtivacao || 'pin';

        const { escola: escolaExistente, escolaId, filtroAtualizacao } = await localizarEscolaPorEmail(database, targetEmail);
        const agora = new Date();

        const prefix = String(plano).substring(0, 3).toUpperCase();
        const randomCode = crypto.randomBytes(3).toString('hex').toUpperCase();
        const pin = `${prefix}-${randomCode}`;

        if (modo === 'direto') {
            let baseData = agora;
            if (escolaExistente && escolaExistente.dataExpiracao && escolaExistente.plano !== 'Teste' && escolaExistente.plano !== 'Bloqueado') {
                const expAtual = new Date(escolaExistente.dataExpiracao);
                if (!isNaN(expAtual.getTime()) && expAtual > agora) {
                    baseData = expAtual;
                }
            }
            const novaDataExp = new Date(baseData.getTime() + (dias * 24 * 60 * 60 * 1000)).toISOString();
            const agoraIso = agora.toISOString();

            const historicoExistente = (escolaExistente && Array.isArray(escolaExistente.historicoLicencas)) ? escolaExistente.historicoLicencas : [];
            const novoRegistoHistorico = {
                id: 'LIC-' + Date.now().toString().slice(-6),
                data: agoraIso,
                plano,
                diasAdicionados: dias,
                pin: 'ATIVAÇÃO DIRETA',
                novaExpiracao: novaDataExp,
                origem: 'Ativação Direta (Master)'
            };
            const historicoAtualizado = [novoRegistoHistorico, ...historicoExistente].slice(0, 20);

            await database.collection('ativacoes').updateOne(
                { email: targetEmail },
                {
                    $set: {
                        email: targetEmail,
                        plano,
                        diasValidade: dias,
                        pinAtivacao: '',
                        ultimoPinGerado: pin,
                        status: 'Ativo',
                        dataAtivacao: agoraIso,
                        dataExpiracao: novaDataExp
                    }
                },
                { upsert: true }
            );

            const dadosEscola = {
                email: targetEmail,
                plano,
                status: 'Ativo',
                dataAtivacao: agoraIso,
                dataExpiracao: novaDataExp,
                historicoLicencas: historicoAtualizado
            };
            if (escolaId) dadosEscola.escolaId = escolaId;

            await database.collection('escola').updateOne(filtroAtualizacao, { $set: dadosEscola }, { upsert: true });

            if (escolaId) {
                await database.collection('escola').deleteMany({ email: targetEmail, escolaId: { $ne: escolaId } });
                if (global.escolaEmitter) global.escolaEmitter.emit('atualizacao-escola', escolaId);
            }

            if (resend) {
                try {
                    const dataBr = new Date(novaDataExp).toLocaleDateString('pt-BR', { timeZone: 'America/Sao_Paulo' });
                    await resend.emails.send({
                        from: 'Sistema PTT <contato@sistemaptt.com.br>',
                        to: targetEmail,
                        subject: `💎 Plano ${plano} Ativado com Sucesso!`,
                        html: `<div style="font-family:sans-serif; max-width:500px; margin:0 auto; padding:20px; border:1px solid #e2e8f0; border-radius:12px;">
                            <h2 style="color:#2563eb; margin-top:0;">🎉 Assinatura Atualizada!</h2>
                            <p>O plano da sua instituição foi atualizado diretamente para <b>${plano}</b> (+${dias} dias).</p>
                            <p><b>Nova validade:</b> ${dataBr}</p>
                            <p style="font-size:12px; color:#64748b;">Não é necessário digitar nenhum código. Basta aceder ao seu painel normalmente!</p>
                        </div>`
                    });
                } catch (eMail) {}
            }

            return res.json({ success: true, modo: 'direto', pin, plano, dias, dataExpiracao: novaDataExp });
        }

        await database.collection('ativacoes').updateOne(
            { email: targetEmail },
            {
                $set: {
                    email: targetEmail,
                    plano,
                    diasValidade: dias,
                    pinAtivacao: pin,
                    ultimoPinGerado: pin,
                    status: 'Aguardando Ativação'
                }
            },
            { upsert: true }
        );

        if (resend) {
            try {
                await resend.emails.send({
                    from: 'Sistema PTT <contato@sistemaptt.com.br>',
                    to: targetEmail,
                    subject: `🔑 Sua Chave PIN do Plano ${plano} Chegou!`,
                    html: `<div style="font-family:sans-serif; max-width:500px; margin:0 auto; padding:20px; border:1px solid #e2e8f0; border-radius:12px; text-align:center;">
                        <h2 style="color:#1e293b; margin-top:0;">🔑 Chave de Ativação (${plano})</h2>
                        <p>Utilize o PIN abaixo no menu <b>"💎 Meu Plano"</b> (ou no cadastro inicial) para liberar <b>+${dias} dias</b> de acesso:</p>
                        <div style="background:#0f172a; color:#10b981; font-size:28px; font-weight:bold; letter-spacing:3px; padding:15px; border-radius:8px; margin:20px 0;">${pin}</div>
                        <p style="font-size:12px; color:#64748b;">Os dias são somados automaticamente à sua validade atual.</p>
                    </div>`
                });
            } catch (eMail) {}
        }

        res.json({ success: true, modo: 'pin', pin, plano, dias });
    } catch (error) {
        console.error('🚨 Erro ao gerar PIN / atualizar plano:', error.message);
        res.status(500).json({ error: 'Erro ao processar atualização de plano.' });
    }
});

// ==========================================
// 4. BLOQUEAR CONTA
// ==========================================
router.post('/bloquear', verifyMaster, async (req, res) => {
    try {
        const { email } = req.body;
        if (!email) return res.status(400).json({ error: 'E-mail obrigatório.' });

        const database = await connectDB();
        const target = String(email).toLowerCase().trim();
        const { escola: escolaAtual, escolaId, filtroAtualizacao } = await localizarEscolaPorEmail(database, target);

        const planoAnterior = (escolaAtual && escolaAtual.plano && escolaAtual.plano !== 'Bloqueado')
            ? escolaAtual.plano
            : 'Profissional';

        await database.collection('ativacoes').updateOne(
            { email: target },
            { $set: { status: 'Bloqueado', planoAnterior } }
        );

        const dadosBloqueio = { email: target, plano: 'Bloqueado', status: 'Bloqueado', planoAnterior };
        if (escolaId) dadosBloqueio.escolaId = escolaId;

        await database.collection('escola').updateOne(filtroAtualizacao, { $set: dadosBloqueio });

        if (escolaId && global.escolaEmitter) {
            global.escolaEmitter.emit('atualizacao-escola', escolaId);
        }

        res.json({ success: true });
    } catch (error) {
        console.error('🚨 Erro ao bloquear conta:', error.message);
        res.status(500).json({ error: 'Erro ao bloquear conta.' });
    }
});

// ==========================================
// 4.1 DESBLOQUEAR / REATIVAR CONTA
// ==========================================
router.post('/desbloquear', verifyMaster, async (req, res) => {
    try {
        const { email, diasExtras } = req.body;
        if (!email) return res.status(400).json({ error: 'E-mail obrigatório.' });

        const database = await connectDB();
        const target = String(email).toLowerCase().trim();
        const { escola, escolaId, filtroAtualizacao } = await localizarEscolaPorEmail(database, target);
        const ativacao = await database.collection('ativacoes').findOne({ email: target });

        const planoRestaurado = (escola && escola.planoAnterior)
            ? escola.planoAnterior
            : ((ativacao && ativacao.plano && ativacao.plano !== 'Bloqueado') ? ativacao.plano : 'Profissional');

        const agora = new Date();
        let novaDataExp = (escola && escola.dataExpiracao) ? new Date(escola.dataExpiracao) : agora;
        const diasSomar = parseInt(diasExtras, 10) || 30;
        let diasEfetivamenteAdicionados = 0;

        if (isNaN(novaDataExp.getTime()) || novaDataExp <= agora) {
            novaDataExp = new Date(agora.getTime() + (diasSomar * 24 * 60 * 60 * 1000));
            diasEfetivamenteAdicionados = diasSomar;
        }

        const novaDataExpIso = novaDataExp.toISOString();
        const agoraIso = agora.toISOString();

        const historicoExistente = (escola && Array.isArray(escola.historicoLicencas)) ? escola.historicoLicencas : [];
        const novoRegistoHistorico = {
            id: 'LIC-' + Date.now().toString().slice(-6),
            data: agoraIso,
            plano: planoRestaurado,
            diasAdicionados: diasEfetivamenteAdicionados,
            pin: 'REATIVAÇÃO',
            novaExpiracao: novaDataExpIso,
            origem: diasEfetivamenteAdicionados > 0 ? 'Reativação com extensão (Master)' : 'Desbloqueio mantendo validade (Master)'
        };
        const historicoAtualizado = [novoRegistoHistorico, ...historicoExistente].slice(0, 20);

        await database.collection('ativacoes').updateOne(
            { email: target },
            {
                $set: {
                    status: 'Ativo',
                    plano: planoRestaurado,
                    dataAtivacao: agoraIso,
                    dataExpiracao: novaDataExpIso
                }
            },
            { upsert: true }
        );

        const dadosDesbloqueio = {
            email: target,
            plano: planoRestaurado,
            status: 'Ativo',
            dataExpiracao: novaDataExpIso,
            historicoLicencas: historicoAtualizado
        };
        if (escolaId) dadosDesbloqueio.escolaId = escolaId;

        await database.collection('escola').updateOne(filtroAtualizacao, { $set: dadosDesbloqueio }, { upsert: true });

        if (escolaId) {
            await database.collection('escola').deleteMany({ email: target, escolaId: { $ne: escolaId } });
            if (global.escolaEmitter) global.escolaEmitter.emit('atualizacao-escola', escolaId);
        }

        res.json({ success: true, plano: planoRestaurado, dataExpiracao: novaDataExpIso, diasAdicionados: diasEfetivamenteAdicionados });
    } catch (error) {
        console.error('🚨 Erro ao desbloquear conta:', error.message);
        res.status(500).json({ error: 'Erro ao desbloquear conta.' });
    }
});

// ==========================================
// 5. OBLITERAR CONTA (LIMPEZA COMPLETA DE TODAS AS COLEÇÕES)
// ==========================================
router.post('/excluir-conta', verifyMaster, async (req, res) => {
    try {
        const { email } = req.body;
        if (!email) return res.status(400).json({ error: 'E-mail obrigatório.' });

        const target = String(email).toLowerCase().trim();
        const database = await connectDB();
        const { escolaId } = await localizarEscolaPorEmail(database, target);

        if (escolaId) {
            // Remove biometria vinculada aos usuários desta escola antes de apagar os usuários
            const usuariosDaEscola = await database.collection('usuarios')
                .find({ escolaId }, { projection: { id: 1 } })
                .toArray();
            const userIds = usuariosDaEscola.map(u => u.id).filter(Boolean);
            if (userIds.length > 0) {
                await database.collection('biometria').deleteMany({ userId: { $in: userIds } });
            }

            const colecoes = [
                'alunos', 'turmas', 'cursos', 'financeiro', 'eventos',
                'chamadas', 'avaliacoes', 'planejamentos', 'usuarios',
                'estoques', 'contratos', 'certificados', 'notificacoes',
                'auditoria', 'logs_emails', 'logs_validacao_contratos',
                'backups_automaticos', 'push_subscriptions',
                'password_resets', 'otp_contratos',
                'workspace_posts', 'workspace_notificacoes', 'workspace_entregas',
                'workspace_materiais', 'workspace_avaliacoes', 'workspace_video_aulas',
                'workspace_biblioteca', 'workspace_arena', 'workspace_avisos_salvos'
            ];

            await Promise.all(
                colecoes.map(col => database.collection(col).deleteMany({ escolaId }))
            );
            await database.collection('escola').deleteMany({ escolaId });
        }

        await database.collection('escola').deleteMany({ email: target });
        await database.collection('usuarios').deleteMany({ login: target });
        await database.collection('ativacoes').deleteOne({ email: target });

        res.json({ success: true, message: 'Conta e todos os registros vinculados foram obliterados.' });
    } catch (error) {
        console.error('🚨 Erro ao excluir conta:', error.message);
        res.status(500).json({ error: 'Erro ao excluir conta.' });
    }
});

// ==========================================
// 6. NOTIFICAÇÕES MASTER
// ==========================================
router.get('/notificacoes', verifyMaster, async (req, res) => {
    try {
        const database = await connectDB();
        const notificacoes = [];

        const [ativacoes, escolas] = await Promise.all([
            database.collection('ativacoes').find({}).toArray(),
            database.collection('escola').find({}).toArray()
        ]);

        escolas.forEach(escola => {
            if (!escola.email || escola.plano === 'Bloqueado') return;
            const email = String(escola.email).toLowerCase().trim();
            const ativ = ativacoes.find(a => a.email && String(a.email).toLowerCase().trim() === email);
            const { diasRestantes } = calcularEstadoValidade(escola, ativ);

            if (diasRestantes !== null) {
                if (diasRestantes <= 5 && diasRestantes >= 0) {
                    notificacoes.push({
                        tipo: 'aviso',
                        titulo: 'Renovação Próxima',
                        mensagem: `O plano <b>${escola.plano || 'Ativo'}</b> de ${email} vence em ${diasRestantes} dia(s).`
                    });
                } else if (diasRestantes < 0) {
                    notificacoes.push({
                        tipo: 'perigo',
                        titulo: 'Plano Vencido',
                        mensagem: `O acesso de ${email} (${escola.plano || 'Plano'}) venceu há ${Math.abs(diasRestantes)} dia(s).`
                    });
                }
            }
        });

        const pendentes = ativacoes.filter(a => ['Pendente', 'Aguardando', 'Aguardando Ativação'].includes(a.status));
        pendentes.forEach(p => {
            notificacoes.push({
                tipo: 'info',
                titulo: p.pinAtivacao ? 'Aguardando Uso do PIN' : 'Novo Cliente',
                mensagem: p.pinAtivacao
                    ? `A escola ${p.email} possui o PIN <b>${p.pinAtivacao}</b> pendente de ativação.`
                    : `A escola ${p.email} pediu acesso e aguarda a geração do PIN.`
            });
        });

        res.json(notificacoes);
    } catch (error) {
        console.error('🚨 Erro ao carregar notificações:', error.message);
        res.status(500).json({ error: 'Erro ao carregar alertas.' });
    }
});

module.exports = router;