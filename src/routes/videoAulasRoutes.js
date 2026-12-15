// src/routes/videoAulasRoutes.js - Motor Multi-Tenant Blindado de Vídeo-Aulas, Playlists, Lives, Portaria e ICE/TURN
const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const connectDB = require('../config/db');
const { filtroTenant } = require('../middlewares/auth');
const multer = require('multer');
const { v2: cloudinary } = require('cloudinary');
const fs = require('fs');
const os = require('os');

// ⚙️ PARÂMETROS AJUSTÁVEIS
const LIMITE_MB_VIDEO = 800;
const PASTA_NUVEM_VIDEOS = 'workspace_video_aulas';
const JANELA_PRESENCA_LIVE_MS = 65 * 1000;
const VALIDADE_LINK_EXTERNO_MS = 30 * 24 * 60 * 60 * 1000; // 30 dias (1 mês)

// ⏳ Invalida automaticamente links externos após 30 dias, preservando 100% dos leads, histórico e presença
async function invalidarLinksExternosExpirados(db, escolaId = null) {
    try {
        const agoraIso = new Date().toISOString();
        const filtro = {
            aceitaExternos: true,
            linkExternoExpiraEm: { $ne: null, $lt: agoraIso }
        };
        if (escolaId) filtro.escolaId = String(escolaId).trim();
        await db.collection('workspace_video_lives').updateMany(
            filtro,
            {
                $set: {
                    aceitaExternos: false,
                    linkExternoExpirado: true,
                    linkExternoInvalidadoEm: agoraIso
                }
            }
        );
    } catch (e) {}
}

// Rotina automática de fundo (a cada 6 horas) para expirar links vencidos mesmo sem acesso
const _timerExpiracaoExternos = setInterval(() => {
    connectDB().then(db => invalidarLinksExternosExpirados(db)).catch(() => {});
}, 6 * 60 * 60 * 1000);
if (typeof _timerExpiracaoExternos.unref === 'function') _timerExpiracaoExternos.unref();

async function verificarLinkExternoValido(db, live) {
    if (!live) return { valido: false, expirado: false, erro: 'Transmissão não encontrada.' };
    const agoraMs = Date.now();
    const expMs = live.linkExternoExpiraEm ? new Date(live.linkExternoExpiraEm).getTime() : 0;
    if (live.linkExternoExpirado || (expMs > 0 && agoraMs > expMs)) {
        if (live.aceitaExternos || !live.linkExternoExpirado) {
            const agoraIso = new Date(agoraMs).toISOString();
            await db.collection('workspace_video_lives').updateOne(
                { id: live.id, escolaId: live.escolaId },
                { $set: { aceitaExternos: false, linkExternoExpirado: true, linkExternoInvalidadoEm: agoraIso } }
            ).catch(() => {});
        }
        return { valido: false, expirado: true, erro: 'Este link externo atingiu o prazo de 30 dias e expirou.' };
    }
    if (!live.aceitaExternos) {
        return { valido: false, expirado: false, erro: 'Esta transmissão não aceita convidados externos.' };
    }
    return { valido: true, expirado: false };
}

// 🔒 Filtra o objeto da Live enviado ao Convidado Externo (não expõe dados de outros alunos/leads)
function sanitizarLiveParaConvidado(live, guestId) {
    if (!live) return null;
    const gId = String(guestId || '');
    const autorizados = Array.isArray(live.alunosAutorizados) ? live.alunosAutorizados.map(String) : [];
    const pedidos = Array.isArray(live.pedidosEntrada) ? live.pedidosEntrada : [];
    return {
        id: live.id,
        escolaId: live.escolaId,
        titulo: live.titulo,
        assunto: live.assunto,
        destino: live.destino,
        destinoNome: live.destinoNome,
        professorNome: live.professorNome,
        codigoSala: live.codigoSala,
        tokenCriptografado: live.tokenCriptografado,
        dataAgendada: live.dataAgendada || null,
        ativa: Boolean(live.ativa),
        lousaProjetada: Boolean(live.lousaProjetada),
        aceitaExternos: Boolean(live.aceitaExternos),
        linkExternoExpiraEm: live.linkExternoExpiraEm || null,
        alunosAutorizados: autorizados.includes(gId) ? [gId] : [],
        pedidosEntrada: pedidos.filter(p => String(p.userId) === gId),
        enqueteAtiva: live.enqueteAtiva || null,
        chatMensagens: Array.isArray(live.chatMensagens) ? live.chatMensagens : [],
        mensagemFixada: live.mensagemFixada || null,
        cronometroAtivo: live.cronometroAtivo || null,
        faixaDestaque: live.faixaDestaque || null,
        iniciadaEm: live.iniciadaEm || null,
        inicioUsoEm: live.inicioUsoEm || null,
        encerradaEm: live.encerradaEm || null
    };
}

// 🔒 Fila de lock em memória por sala para eliminar condição de corrida em participantesAtivos e enquetes
const _locksLive = new Map();
function executarComLockLive(chave, fn) {
    const k = String(chave || 'default');
    const anterior = _locksLive.get(k) || Promise.resolve();
    const atual = anterior.then(fn, fn);
    _locksLive.set(k, atual.finally(() => {
        if (_locksLive.get(k) === atual) _locksLive.delete(k);
    }));
    return atual;
}

function extrairPublicIdCloudinary(url) {
    try {
        const s = String(url || '');
        if (!s.includes('res.cloudinary.com') || !s.includes('/upload/')) return null;
        const depoisUpload = s.split('/upload/')[1].split('?')[0];
        const semVersao = depoisUpload.replace(/^v\d+\//, '');
        return semVersao.replace(/\.[^/.]+$/, '');
    } catch (e) {
        return null;
    }
}

function extrairMiniaturaYoutube(url) {
    const m = String(url || '').match(/(?:youtube\.com\/(?:watch\?v=|embed\/|shorts\/)|youtu\.be\/)([a-zA-Z0-9_-]{11})/i);
    return m ? `https://img.youtube.com/vi/${m[1]}/hqdefault.jpg` : null;
}

function extrairMiniaturaCloudinary(url) {
    const s = String(url || '').trim();
    if (!s || !s.includes('res.cloudinary.com') || !s.includes('/video/upload/')) return null;
    const [prefixo, restoRaw] = s.split('/video/upload/');
    if (!restoRaw) return null;
    const caminhoSemQuery = restoRaw.split('?')[0].replace(/^(?:[^/]*,[^/]*\/)+/, '');
    const caminhoJpg = /\.[a-z0-9]{2,5}$/i.test(caminhoSemQuery)
        ? caminhoSemQuery.replace(/\.[a-z0-9]{2,5}$/i, '.jpg')
        : `${caminhoSemQuery}.jpg`;
    return `${prefixo}/video/upload/so_auto,f_jpg,q_auto,w_640,c_fill/${caminhoJpg}`;
}

// 🧹 Remove participantes cujo último sinal de vida (heartbeat) já expirou
function limparParticipantesExpirados(lista, agoraMs = Date.now()) {
    if (!Array.isArray(lista)) return [];
    return lista.filter(p => {
        if (!p || !p.peerId) return false;
        const ultimo = Number(p.ultimoSinalMs || 0);
        return ultimo > 0 && (agoraMs - ultimo) <= JANELA_PRESENCA_LIVE_MS;
    });
}

// 🛡️ Filtro de Alunos Ativos + Assinantes WorkSpace
const ehAlunoAtivo = (aluno) => {
    if (!aluno) return false;
    const st = String(aluno.status || 'Ativo').trim().toLowerCase();
    if (st.includes('cancel') || st.includes('tranc') || st.includes('exclu') || st.includes('inativ') || st.includes('desist')) {
        return false;
    }
    return st === 'ativo' || st === '' || st === 'assinante workspace';
};

const normalizarTexto = (str) => String(str || '').normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().trim();

// 🔒 Sempre lê o escolaId real do token JWT autenticado (nunca confia em query/body!)
function obterEscolaIdSeguro(req) {
    return String(req.escolaId || '').trim();
}

// 🎯 Busca estritamente a live solicitada por ID/código; só recorre a ativa:true quando não houver identificador
function montarFiltroBuscaLive(escolaId, liveId, codigoSala, autorIdFallback = '') {
    const criteriosId = [];
    if (liveId) criteriosId.push({ id: String(liveId).trim() });
    if (codigoSala) criteriosId.push({ codigoSala: String(codigoSala).trim() });
    if (criteriosId.length > 0) {
        return { escolaId, $or: criteriosId };
    }
    const autorLimpo = String(autorIdFallback || '').trim();
    return autorLimpo ? { escolaId, ativa: true, autorId: autorLimpo } : { escolaId, ativa: true };
}

// 🔐 Gerador de Token Único Criptografado para Links Diretos de Live
const gerarTokenLiveCriptografado = (escolaId, destino) => {
    const semente = `${escolaId}_${destino}_${Date.now()}_${crypto.randomBytes(8).toString('hex')}`;
    const segredoLive = process.env.JWT_SECRET;
    if (!segredoLive) throw new Error('JWT_SECRET não configurado no servidor.');
    const hash = crypto.createHmac('sha256', segredoLive).update(semente).digest('hex').slice(0, 22);
    return `lvk_${hash}`;
};

// ⏱️ Proteção contra Timeout em Uploads Grandes (15 minutos)
router.use((req, res, next) => {
    req.setTimeout(900000, () => {
        if (!res.headersSent) {
            res.status(408).json({ error: 'Tempo limite esgotado durante o envio do vídeo.' });
        }
        req.destroy();
    });
    next();
});

// ☁️ Configuração Cloudinary
cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET
});

const storage = multer.diskStorage({
    destination: function (req, file, cb) {
        cb(null, os.tmpdir());
    },
    filename: function (req, file, cb) {
        const nomeSeguro = String(file.originalname || 'video.webm')
            .normalize("NFD")
            .replace(/[\u0300-\u036f]/g, "")
            .replace(/[^a-zA-Z0-9.\-_]/g, '_');
        cb(null, `vid_${Date.now()}_${nomeSeguro}`);
    }
});

const uploadVideo = multer({
    storage: storage,
    limits: { fileSize: LIMITE_MB_VIDEO * 1024 * 1024, files: 2 }
});

// 🔒 Middleware de Autenticação + Garantia de Escola no JWT (suporta ConvidadoLive já filtrado no auth.js)
const verificarToken = async (req, res, next) => {
    const token = req.headers?.['x-guest-live-token']
        || req.cookies?.token_acesso
        || req.headers.authorization?.split(' ')[1]
        || req.cookies?.token_convidado_live;
    if (!token || !req.escolaId) {
        return res.status(401).json({ error: 'Acesso negado. Faça login novamente.' });
    }
    next();
};

const gerarSlugAssunto = (texto) => {
    return String(texto || 'geral')
        .normalize("NFD")
        .replace(/[\u0300-\u036f]/g, "")
        .toLowerCase()
        .trim()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'geral';
};

// 🛡️ Verifica estritamente pelo JWT + Banco de Dados se o utilizador é Professor, Gestor ou Secretaria
async function verificarSeEhProfessorOuGestor(db, req) {
    try {
        if (req.isConvidadoLive) return false;
        const tipoJwt = String(req.userTipo || '').trim().toLowerCase();
        if (tipoJwt === 'aluno' || tipoJwt === 'convidadolive') return false;
        const idToken = String(req.userId || '').trim();
        if (!idToken) return false;

        const u = await db.collection('usuarios').findOne({ id: idToken, ...filtroTenant(req) });
        if (u) {
            const tipoLimpo = String(u.tipo || 'Gestor').trim().toLowerCase();
            if (tipoLimpo === 'aluno' || u.alunoRefId) return false;
            return true;
        }
        return ['professor', 'gestor', 'secretaria'].includes(tipoJwt);
    } catch (e) {
        return false;
    }
}

// 🎯 Descobre TODAS as turmas e IDs vinculados ao aluno (unifica matrículas renovadas/duplicadas pelo ID, CPF, e-mail ou nome)
async function obterIdentidadeCompletaAluno(db, userId, alunoRefId, escolaId) {
    const chavesTurma = new Set();
    const todosIds = new Set();
    try {
        const idsBusca = [userId, alunoRefId].filter(x => x && x !== 'undefined' && x !== 'null').map(String);
        idsBusca.forEach(id => todosIds.add(id));
        if (idsBusca.length === 0 || !escolaId) return { turmasNorm: [], todosIds: Array.from(todosIds) };

        const contaUser = await db.collection('usuarios').findOne({
            escolaId,
            $or: [{ id: { $in: idsBusca } }, { alunoRefId: { $in: idsBusca } }]
        });

        const idsFicha = new Set(idsBusca);
        if (contaUser?.alunoRefId) {
            idsFicha.add(String(contaUser.alunoRefId));
            todosIds.add(String(contaUser.alunoRefId));
        }
        if (contaUser?.id) {
            idsFicha.add(String(contaUser.id));
            todosIds.add(String(contaUser.id));
        }

        const fichasIniciais = await db.collection('alunos').find({
            escolaId,
            id: { $in: Array.from(idsFicha) }
        }).toArray();

        const nomesBusca = new Set();
        const emailsBusca = new Set();
        const cpfsBusca = new Set();

        const registrarChavesPessoa = (obj) => {
            if (!obj) return;
            if (obj.nome && String(obj.nome).trim()) nomesBusca.add(String(obj.nome).trim());
            if (obj.email && String(obj.email).trim().includes('@')) emailsBusca.add(String(obj.email).trim().toLowerCase());
            if (obj.login && String(obj.login).trim().includes('@')) emailsBusca.add(String(obj.login).trim().toLowerCase());
            const cpfDig = String(obj.cpf || '').replace(/\D/g, '');
            if (cpfDig.length === 11) cpfsBusca.add(cpfDig);
        };

        registrarChavesPessoa(contaUser);
        fichasIniciais.forEach(registrarChavesPessoa);

        // Busca TODAS as fichas da mesma pessoa nesta escola (evita que matrícula antiga esconda a renovada)
        const criteriosExtras = [{ id: { $in: Array.from(idsFicha) } }];
        nomesBusca.forEach(n => {
            criteriosExtras.push({ nome: new RegExp(`^\\s*${n.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*$`, 'i') });
        });
        emailsBusca.forEach(em => {
            criteriosExtras.push({ email: new RegExp(`^\\s*${em.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*$`, 'i') });
        });

        let todasFichasPessoa = await db.collection('alunos').find({
            escolaId,
            $or: criteriosExtras
        }).toArray();

        // Se achou mais fichas pelo CPF (mesmo com variação de nome/acento), inclui também
        if (cpfsBusca.size > 0) {
            const todasEscola = await db.collection('alunos').find({ escolaId }).project({ id: 1, cpf: 1, status: 1, turma: 1, turmaId: 1, turmas: 1 }).toArray();
            todasEscola.forEach(a => {
                const dig = String(a.cpf || '').replace(/\D/g, '');
                if (dig && cpfsBusca.has(dig) && !todasFichasPessoa.some(x => String(x.id) === String(a.id))) {
                    todasFichasPessoa.push(a);
                }
            });
        }

        // Prioriza sempre fichas ATIVAS; só usa inativas se o aluno não tiver nenhuma ativa
        const fichasAtivas = todasFichasPessoa.filter(ehAlunoAtivo);
        const fichasUsadas = fichasAtivas.length > 0 ? fichasAtivas : todasFichasPessoa;

        fichasUsadas.forEach(f => {
            if (f.id) todosIds.add(String(f.id));
        });

        const extrairValor = (v) => {
            if (!v) return;
            if (Array.isArray(v)) v.forEach(extrairValor);
            else if (typeof v === 'object') {
                if (v.id) chavesTurma.add(normalizarTexto(v.id));
                if (v.nome) chavesTurma.add(normalizarTexto(v.nome));
            } else {
                chavesTurma.add(normalizarTexto(v));
            }
        };

        if (contaUser) {
            extrairValor(contaUser.turma);
            extrairValor(contaUser.turmaId);
            extrairValor(contaUser.turmas);
        }
        fichasUsadas.forEach(f => {
            extrairValor(f.turma);
            extrairValor(f.turmaId);
            extrairValor(f.turmas);
        });

        if (chavesTurma.size > 0) {
            const todasTurmas = await db.collection('turmas').find({ escolaId }).project({ id: 1, nome: 1 }).toArray();
            todasTurmas.forEach(t => {
                const idNorm = normalizarTexto(t.id);
                const nomeNorm = normalizarTexto(t.nome);
                if (chavesTurma.has(idNorm) || chavesTurma.has(nomeNorm)) {
                    if (idNorm) chavesTurma.add(idNorm);
                    if (nomeNorm) chavesTurma.add(nomeNorm);
                }
            });
        }
    } catch (e) {}

    return {
        turmasNorm: Array.from(chavesTurma).filter(Boolean),
        todosIds: Array.from(todosIds).filter(Boolean)
    };
}

async function obterTurmasDoAluno(db, userId, alunoRefId, escolaId) {
    const info = await obterIdentidadeCompletaAluno(db, userId, alunoRefId, escolaId);
    return info.turmasNorm;
}

// 🔒 Verifica se um vídeo ou Live está liberado para o aluno (por Turma OU por Convite Direto do Professor!)
function itemLiberadoParaTurmasDoAluno(item, turmasDoAlunoNorm, userIdsAluno = []) {
    if (!item) return false;

    const convidados = Array.isArray(item.alunosConvidados) ? item.alunosConvidados.map(String) : [];
    const idsLimpos = (Array.isArray(userIdsAluno) ? userIdsAluno : []).filter(Boolean).map(String);
    if (convidados.length > 0 && idsLimpos.some(id => convidados.includes(id))) {
        return true;
    }

    const destNorm = normalizarTexto(item.destino || '');
    const destNomeNorm = normalizarTexto(item.destinoNome || '');

    if (destNorm === 'global' || destNorm === 'todas as turmas' || destNorm === 'publico geral') {
        return true;
    }
    if (!Array.isArray(turmasDoAlunoNorm) || turmasDoAlunoNorm.length === 0) {
        return false;
    }
    return (destNorm && turmasDoAlunoNorm.includes(destNorm)) || (destNomeNorm && turmasDoAlunoNorm.includes(destNomeNorm));
}

// ============================================================================
// 1. ASSINATURA DIRETA CLOUDINARY + UPLOAD DE VÍDEO-AULAS
// ============================================================================
router.get('/assinatura-upload', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeUpload = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeUpload) return res.status(403).json({ success: false, error: 'Apenas Professores e Gestores podem enviar vídeo-aulas.' });

        const cloudName = process.env.CLOUDINARY_CLOUD_NAME;
        const apiKey = process.env.CLOUDINARY_API_KEY;
        const apiSecret = process.env.CLOUDINARY_API_SECRET;

        if (!cloudName || !apiKey || !apiSecret) {
            return res.status(500).json({ success: false, error: 'Credenciais do Cloudinary não configuradas no servidor.' });
        }

        const timestamp = Math.round(new Date().getTime() / 1000);
        const paramsToSign = { timestamp, folder: PASTA_NUVEM_VIDEOS };
        const signature = cloudinary.utils.api_sign_request(paramsToSign, apiSecret);

        res.status(200).json({ success: true, cloudName, apiKey, timestamp, signature, folder: PASTA_NUVEM_VIDEOS });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Falha ao autorizar upload na nuvem.' });
    }
});

router.post('/upload-video', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeUpload = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeUpload) return res.status(403).json({ error: 'Apenas Professores e Gestores podem enviar vídeo-aulas.' });
    } catch (e) {
        return res.status(500).json({ error: 'Erro ao verificar permissão de upload.' });
    }

    const processador = uploadVideo.single('video');
    processador(req, res, async (err) => {
        if (res.headersSent) return;
        if (err) {
            if (err.code === 'LIMIT_FILE_SIZE') return res.status(400).json({ error: `O vídeo excede o limite de ${LIMITE_MB_VIDEO}MB.` });
            return res.status(500).json({ error: 'Falha ao receber o ficheiro de vídeo no servidor.' });
        }
        if (!req.file) return res.status(400).json({ error: 'Nenhum ficheiro de vídeo recebido.' });

        const caminhoTemp = req.file.path;
        try {
            const nomeOriginal = req.file.originalname || `aula_${Date.now()}.mp4`;
            const nomeSeguro = String(nomeOriginal).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-zA-Z0-9.\-_]/g, '_');
            const publicId = `aula_${Date.now()}_${nomeSeguro.split('.')[0]}`;

            const resultado = await cloudinary.uploader.upload(caminhoTemp, {
                folder: PASTA_NUVEM_VIDEOS,
                resource_type: 'video',
                public_id: publicId
            });

            const miniaturaAuto = extrairMiniaturaCloudinary(resultado.secure_url);

            res.status(200).json({
                success: true,
                url: resultado.secure_url,
                miniatura: miniaturaAuto,
                duracaoSegundos: resultado.duration ? Math.round(resultado.duration) : 0,
                nomeOriginal: req.file.originalname
            });
        } catch (erroUpload) {
            res.status(500).json({ error: 'Erro ao guardar o vídeo na nuvem: ' + (erroUpload.message || 'Falha desconhecida') });
        } finally {
            if (caminhoTemp && fs.existsSync(caminhoTemp)) {
                try { fs.unlinkSync(caminhoTemp); } catch (e) {}
            }
        }
    });
});

// ============================================================================
// 2. LISTAR CATÁLOGO COMPLETO (ISOLAMENTO ESTRITO POR ESCOLA + TURMA)
// ============================================================================
router.get('/catalogo', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaIdSeguro(req);
        const userId = String(req.userId || '').trim();
        const alunoRefId = String(req.query.alunoRefId || '').trim();

        const isGestorOuProf = await verificarSeEhProfessorOuGestor(db, req);

        // Encerra automaticamente lives desta escola que ultrapassaram 4 horas
        const limiteQuatroHorasAtras = new Date(Date.now() - 4 * 60 * 60 * 1000).toISOString();
        await db.collection('workspace_video_lives').updateMany(
            { escolaId, ativa: true, inicioUsoEm: { $lt: limiteQuatroHorasAtras } },
            { $set: { ativa: false, encerradaEm: new Date().toISOString(), motivoEncerramento: 'Limite de 4h atingido' } }
        );

        const todosVideosEscola = await db.collection('workspace_video_aulas')
            .find({ escolaId })
            .sort({ assuntoSlug: 1, ordem: 1, dataCriacao: -1 })
            .toArray();

        let minhasTurmasNorm = [];
        let meusIdsVinculados = [userId, alunoRefId].filter(Boolean).map(String);
        let videos = todosVideosEscola;

        if (!isGestorOuProf) {
            const identidadeAluno = await obterIdentidadeCompletaAluno(db, userId, alunoRefId, escolaId);
            minhasTurmasNorm = identidadeAluno.turmasNorm;
            meusIdsVinculados = identidadeAluno.todosIds;
            videos = todosVideosEscola.filter(v => itemLiberadoParaTurmasDoAluno(v, minhasTurmasNorm));
        }

        // 🔒 Privacidade do Caderno e Progresso: entrega apenas os dados do próprio usuário
        const chaveUserDoc = String(userId || '').replace(/\./g, '_');
        videos = videos.map(v => {
            const { anotacoesPorAluno, progressoPorAluno, ...restoVideo } = v;
            const minhaNota = (chaveUserDoc && anotacoesPorAluno && anotacoesPorAluno[chaveUserDoc])
                ? String(anotacoesPorAluno[chaveUserDoc].texto || '')
                : '';
            const meuProg = (chaveUserDoc && progressoPorAluno && progressoPorAluno[chaveUserDoc])
                ? { [chaveUserDoc]: progressoPorAluno[chaveUserDoc] }
                : {};
            let capaAjustada = restoVideo.miniatura || null;
            if (!capaAjustada || (capaAjustada.includes('res.cloudinary.com') && capaAjustada.includes('/video/upload/') && !capaAjustada.includes('so_auto'))) {
                capaAjustada = extrairMiniaturaCloudinary(restoVideo.urlVideo) || extrairMiniaturaYoutube(restoVideo.urlVideo) || capaAjustada;
            }
            return { ...restoVideo, miniatura: capaAjustada, progressoPorAluno: meuProg, minhaAnotacao: minhaNota };
        });

        const mapaAssuntos = {};
        videos.forEach(v => {
            const nomeAssunto = String(v.assunto || 'Aulas Gerais').trim();
            const slug = v.assuntoSlug || gerarSlugAssunto(nomeAssunto);
            if (!mapaAssuntos[slug]) {
                mapaAssuntos[slug] = { slug, assunto: nomeAssunto, capa: v.miniatura || null, totalVideos: 0, videos: [] };
            }
            if (!mapaAssuntos[slug].capa && v.miniatura) mapaAssuntos[slug].capa = v.miniatura;
            mapaAssuntos[slug].videos.push(v);
            mapaAssuntos[slug].totalVideos = mapaAssuntos[slug].videos.length;
        });

        Object.values(mapaAssuntos).forEach(pl => {
            pl.videos.sort((a, b) => (Number(a.ordem) || 999) - (Number(b.ordem) || 999));
        });

        const livesAtivas = await db.collection('workspace_video_lives')
            .find({ ativa: true, escolaId })
            .sort({ inicioUsoEm: -1, criadaEm: -1 })
            .toArray();

        const liveAtivaParaUsuario = livesAtivas.find(lv => {
            if (isGestorOuProf) {
                return !lv.autorId || String(lv.autorId) === userId;
            }
            return itemLiberadoParaTurmasDoAluno(lv, minhasTurmasNorm, meusIdsVinculados);
        }) || null;

        // 🔒 BLINDADO: Apenas turmas da própria escola do gestor/professor!
        const turmasEscola = isGestorOuProf
            ? await db.collection('turmas').find(filtroTenant(req)).project({ id: 1, nome: 1 }).toArray()
            : [];

        const historicoLives = isGestorOuProf
            ? await db.collection('workspace_video_lives').find({ escolaId }).sort({ criadaEm: -1 }).limit(60).toArray()
            : [];

        const livesAgendadas = isGestorOuProf
            ? historicoLives.filter(lv => !lv.ativa && !lv.encerradaEm)
            : [];

        res.status(200).json({
            success: true,
            permissaoGestao: isGestorOuProf,
            minhasTurmas: minhasTurmasNorm,
            meusIdsVinculados: meusIdsVinculados,
            videos: videos,
            sequencias: Object.values(mapaAssuntos),
            liveAtiva: liveAtivaParaUsuario,
            livesAgendadas: livesAgendadas,
            turmas: turmasEscola,
            historicoLives: historicoLives
        });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Erro ao carregar catálogo de vídeo-aulas.' });
    }
});

// ============================================================================
// 3. PUBLICAR, EDITAR E APAGAR VÍDEO-AULAS (COM ANEXO DE APOIO E LIMPEZA CLOUDINARY)
// ============================================================================
router.post('/videos', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podePublicar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podePublicar) return res.status(403).json({ error: 'Apenas Professores e Gestores podem publicar vídeo-aulas.' });

        const b = req.body || {};
        if (!b.titulo || !b.urlVideo) return res.status(400).json({ error: 'O título e o vídeo são obrigatórios.' });

        const escolaId = obterEscolaIdSeguro(req);
        const assuntoLimpo = String(b.assunto || 'Aulas Gerais').trim();
        const assuntoSlug = gerarSlugAssunto(assuntoLimpo);
        const urlVideoLimpa = String(b.urlVideo).trim();

        let ordemSequencia = parseInt(b.ordem, 10);
        if (!ordemSequencia || isNaN(ordemSequencia)) {
            const qtdNoAssunto = await db.collection('workspace_video_aulas').countDocuments({ escolaId, assuntoSlug });
            ordemSequencia = qtdNoAssunto + 1;
        }

        const miniaturaFinal = b.miniatura || extrairMiniaturaCloudinary(urlVideoLimpa) || extrairMiniaturaYoutube(urlVideoLimpa) || null;

        const novoVideo = {
            id: 'vid_' + crypto.randomUUID(),
            escolaId: escolaId,
            titulo: String(b.titulo).trim(),
            descricao: String(b.descricao || '').trim(),
            assunto: assuntoLimpo,
            assuntoSlug: assuntoSlug,
            ordem: ordemSequencia,
            urlVideo: urlVideoLimpa,
            miniatura: miniaturaFinal,
            duracaoSegundos: Number(b.duracaoSegundos) || 0,
            materialUrl: b.materialUrl ? String(b.materialUrl).trim() : null,
            materialNome: b.materialNome ? String(b.materialNome).trim() : null,
            destino: b.destino || 'global',
            destinoNome: b.destinoNome || 'Todas as Turmas',
            autorId: String(req.userId || b.autorId || ''),
            autorNome: b.autorNome || 'Professor',
            isGravacaoLive: Boolean(b.isGravacaoLive),
            visualizacoes: 0,
            likes: [],
            concluidosPor: [],
            progressoPorAluno: {},
            anotacoesPorAluno: {},
            comentarios: [],
            dataCriacao: new Date().toISOString()
        };

        await db.collection('workspace_video_aulas').insertOne(novoVideo);

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'VIDEO_AULA_NOVA',
                video: {
                    id: novoVideo.id,
                    titulo: novoVideo.titulo,
                    assunto: novoVideo.assunto,
                    destino: novoVideo.destino,
                    destinoNome: novoVideo.destinoNome,
                    autorId: novoVideo.autorId,
                    autorNome: novoVideo.autorNome
                },
                escolaId: escolaId
            });
        }

        res.status(201).json({ success: true, video: novoVideo });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao guardar a vídeo-aula.' });
    }
});

router.put('/videos/:id', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeEditar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeEditar) return res.status(403).json({ error: 'Apenas Professores e Gestores podem editar vídeo-aulas.' });

        const escolaId = obterEscolaIdSeguro(req);
        const videoId = req.params.id;
        const existente = await db.collection('workspace_video_aulas').findOne({ id: videoId, escolaId });
        if (!existente) return res.status(404).json({ error: 'Vídeo-aula não encontrada.' });

        const b = req.body || {};
        const tituloLimpo = String(b.titulo || '').trim();
        if (!tituloLimpo) return res.status(400).json({ error: 'O título da aula é obrigatório.' });

        const assuntoLimpo = String(b.assunto || existente.assunto || 'Aulas Gerais').trim();
        const assuntoSlug = gerarSlugAssunto(assuntoLimpo);
        const ordemParsed = parseInt(b.ordem, 10);
        const ordemFinal = (!isNaN(ordemParsed) && ordemParsed >= 1) ? ordemParsed : (existente.ordem || 1);

        const camposAtualizados = {
            titulo: tituloLimpo,
            descricao: b.descricao !== undefined ? String(b.descricao).trim() : (existente.descricao || ''),
            assunto: assuntoLimpo,
            assuntoSlug: assuntoSlug,
            ordem: ordemFinal,
            destino: b.destino || existente.destino || 'global',
            destinoNome: b.destinoNome || existente.destinoNome || 'Todas as Turmas',
            atualizadoEm: new Date().toISOString()
        };

        if (b.materialUrl !== undefined) {
            camposAtualizados.materialUrl = b.materialUrl ? String(b.materialUrl).trim() : null;
            camposAtualizados.materialNome = b.materialNome ? String(b.materialNome).trim() : null;
        }

        const urlFinalEdit = (b.urlVideo && String(b.urlVideo).trim())
            ? String(b.urlVideo).trim()
            : (existente.urlVideo || '');

        if (b.urlVideo && String(b.urlVideo).trim()) {
            if (existente.urlVideo && urlFinalEdit !== existente.urlVideo) {
                const publicIdAntigo = extrairPublicIdCloudinary(existente.urlVideo);
                if (publicIdAntigo) {
                    cloudinary.uploader.destroy(publicIdAntigo, { resource_type: 'video' }).catch(() => {});
                }
            }
            camposAtualizados.urlVideo = urlFinalEdit;
            if (b.duracaoSegundos !== undefined && Number(b.duracaoSegundos) > 0) {
                camposAtualizados.duracaoSegundos = Number(b.duracaoSegundos);
            }
        }

        if (b.miniatura !== undefined) {
            camposAtualizados.miniatura = b.miniatura
                ? String(b.miniatura).trim()
                : (extrairMiniaturaCloudinary(urlFinalEdit) || extrairMiniaturaYoutube(urlFinalEdit) || null);
        } else if (!existente.miniatura && urlFinalEdit) {
            camposAtualizados.miniatura = extrairMiniaturaCloudinary(urlFinalEdit) || extrairMiniaturaYoutube(urlFinalEdit) || null;
        }

        await db.collection('workspace_video_aulas').updateOne(
            { id: videoId, escolaId },
            { $set: camposAtualizados }
        );

        const videoAtualizado = { ...existente, ...camposAtualizados };

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'VIDEO_AULA_NOVA',
                atualizado: true,
                video: {
                    id: videoAtualizado.id,
                    titulo: videoAtualizado.titulo,
                    assunto: videoAtualizado.assunto,
                    destino: videoAtualizado.destino,
                    destinoNome: videoAtualizado.destinoNome
                },
                escolaId: escolaId
            });
        }

        res.status(200).json({ success: true, video: videoAtualizado });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao atualizar a vídeo-aula.' });
    }
});

router.delete('/videos/:id', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeApagar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeApagar) return res.status(403).json({ error: 'Sem permissão.' });

        const escolaId = obterEscolaIdSeguro(req);
        const video = await db.collection('workspace_video_aulas').findOne({ id: req.params.id, escolaId });
        if (video && video.urlVideo) {
            const publicId = extrairPublicIdCloudinary(video.urlVideo);
            if (publicId) {
                cloudinary.uploader.destroy(publicId, { resource_type: 'video' }).catch(() => {});
            }
        }

        await db.collection('workspace_video_aulas').deleteOne({ id: req.params.id, escolaId });
        res.status(200).json({ success: true });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao remover vídeo-aula.' });
    }
});

// ============================================================================
// 4. INTERATIVIDADE (COMENTÁRIOS C/ MODERAÇÃO, LIKES, CONCLUSÃO E PROGRESSO)
// ============================================================================
router.post('/videos/:id/interagir', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaIdSeguro(req);
        const videoId = req.params.id;
        const { acao, autorNome, textoComentario, comentarioId, tempoAtual, duracaoTotal, textoAnotacao } = req.body || {};
        const userId = String(req.userId || req.body?.userId || '').trim();
        const isProf = await verificarSeEhProfessorOuGestor(db, req);

        const video = await db.collection('workspace_video_aulas').findOne({ id: videoId, escolaId });
        if (!video) return res.status(404).json({ error: 'Vídeo não encontrado.' });

        if (acao === 'view') {
            await db.collection('workspace_video_aulas').updateOne({ id: videoId, escolaId }, { $inc: { visualizacoes: 1 } });
            return res.status(200).json({ success: true });
        }
        if (acao === 'progresso' && userId) {
            const seg = Math.max(0, Math.floor(Number(tempoAtual) || 0));
            const dur = Math.max(0, Math.floor(Number(duracaoTotal) || Number(video.duracaoSegundos) || 0));
            const chave = `progressoPorAluno.${userId.replace(/\./g, '_')}`;
            const updateObj = {
                [chave]: { seg, duracao: dur, atualizadoEm: new Date().toISOString() }
            };
            if (dur > 0 && !video.duracaoSegundos) updateObj.duracaoSegundos = dur;
            await db.collection('workspace_video_aulas').updateOne({ id: videoId, escolaId }, { $set: updateObj });
            return res.status(200).json({ success: true, seg, duracao: dur });
        }
        if (acao === 'anotacao' && userId) {
            const textoLimpo = String(textoAnotacao || '').slice(0, 8000);
            const chave = `anotacoesPorAluno.${userId.replace(/\./g, '_')}`;
            await db.collection('workspace_video_aulas').updateOne(
                { id: videoId, escolaId },
                { $set: { [chave]: { texto: textoLimpo, atualizadoEm: new Date().toISOString() } } }
            );
            return res.status(200).json({ success: true, minhaAnotacao: textoLimpo });
        }
        if (acao === 'like' && userId) {
            let likes = Array.isArray(video.likes) ? [...video.likes] : [];
            if (likes.includes(userId)) likes = likes.filter(id => id !== userId);
            else likes.push(userId);
            await db.collection('workspace_video_aulas').updateOne({ id: videoId, escolaId }, { $set: { likes } });
            return res.status(200).json({ success: true, likes });
        }
        if (acao === 'concluir' && userId) {
            let concluidos = Array.isArray(video.concluidosPor) ? [...video.concluidosPor] : [];
            if (concluidos.includes(userId)) concluidos = concluidos.filter(id => id !== userId);
            else concluidos.push(userId);
            await db.collection('workspace_video_aulas').updateOne({ id: videoId, escolaId }, { $set: { concluidosPor: concluidos } });
            return res.status(200).json({ success: true, concluidosPor: concluidos });
        }
        if (acao === 'comentar' && textoComentario) {
            const novoCom = {
                id: 'com_' + crypto.randomUUID(),
                autorId: userId,
                autorNome: autorNome || (isProf ? 'Professor' : 'Aluno'),
                autorRole: isProf ? 'professor' : 'aluno',
                texto: String(textoComentario).trim(),
                data: new Date().toISOString()
            };
            await db.collection('workspace_video_aulas').updateOne({ id: videoId, escolaId }, { $push: { comentarios: novoCom } });
            return res.status(201).json({ success: true, comentario: novoCom });
        }
        if (acao === 'apagar_comentario' && comentarioId) {
            const comAlvo = (video.comentarios || []).find(c => String(c.id) === String(comentarioId));
            if (!comAlvo) return res.status(404).json({ error: 'Comentário não encontrado.' });
            if (!isProf && String(comAlvo.autorId) !== userId) {
                return res.status(403).json({ error: 'Sem permissão para excluir este comentário.' });
            }
            await db.collection('workspace_video_aulas').updateOne(
                { id: videoId, escolaId },
                { $pull: { comentarios: { id: String(comentarioId) } } }
            );
            return res.status(200).json({ success: true, comentarioId });
        }
        res.status(400).json({ error: 'Ação inválida.' });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao registar interação.' });
    }
});

// ============================================================================
// 5. AGENDAMENTO DE LINK CRIPTOGRAFADO, PORTARIA COM ACEITE E HISTÓRICO DE LIVES
// ============================================================================
router.post('/live/gerar-link', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeCriar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeCriar) return res.status(403).json({ error: 'Apenas Professores e Gestores podem gerar links de live.' });

        const b = req.body || {};
        const escolaId = obterEscolaIdSeguro(req);
        const destino = b.destino || 'global';
        const destinoNome = b.destinoNome || 'Todas as Turmas';
        const tituloLimpo = String(b.titulo || 'Aula Ao Vivo').trim();
        const dataAgendada = b.dataAgendada ? String(b.dataAgendada).trim() : null;
        const tokenCriptografado = gerarTokenLiveCriptografado(escolaId, destino);
        const codigoSalaMeet = `PlayClass_${escolaId}_${tokenCriptografado}`.replace(/[^a-zA-Z0-9_]/g, '');
        const agoraIso = new Date().toISOString();
        const aceitaExternos = Boolean(b.aceitaExternos);
        const linkExternoExpiraEm = aceitaExternos ? new Date(Date.now() + VALIDADE_LINK_EXTERNO_MS).toISOString() : null;

        const registoLive = {
            id: 'live_' + crypto.randomUUID(),
            escolaId: escolaId,
            titulo: tituloLimpo,
            assunto: String(b.assunto || 'Aulas Ao Vivo Gravadas').trim(),
            destino: destino,
            destinoNome: destinoNome,
            professorNome: b.professorNome || 'Professor',
            autorId: String(req.userId || b.autorId || ''),
            codigoSala: codigoSalaMeet,
            tokenCriptografado: tokenCriptografado,
            dataAgendada: dataAgendada,
            aceitaExternos: aceitaExternos,
            linkExternoExpiraEm: linkExternoExpiraEm,
            linkExternoExpirado: false,
            ativa: false,
            alunosAutorizados: [],
            pedidosEntrada: [],
            historicoPresenca: {},
            enqueteAtiva: null,
            chatMensagens: [],
            mensagemFixada: null,
            cronometroAtivo: null,
            faixaDestaque: null,
            duracaoMaximaHoras: 4,
            criadaEm: agoraIso,
            inicioUsoEm: null,
            encerradaEm: null
        };

        await db.collection('workspace_video_lives').insertOne(registoLive);

        let sessaoSalaAcessos = null;
        const linkCompletoFinal = b.linkCompleto
            ? String(b.linkCompleto).trim()
            : (b.urlBaseWorkspace ? `${String(b.urlBaseWorkspace).trim()}#live-${tokenCriptografado}` : '');

        if (b.criarNaSalaAcessos && linkCompletoFinal) {
            const dataParaSalaAcessos = dataAgendada || new Date(Date.now() + 3600000).toISOString().slice(0, 16);
            sessaoSalaAcessos = {
                id: 'av_' + crypto.randomUUID(),
                titulo: tituloLimpo,
                tipo: 'online',
                tempo: null,
                dataAgendada: dataParaSalaAcessos,
                linkSala: linkCompletoFinal,
                questoes: [],
                instrucoes: '',
                escolaId: escolaId,
                autorNome: b.professorNome || 'Professor',
                destino: destino,
                destinoNome: destinoNome,
                tentativas: 1,
                liveTokenRef: tokenCriptografado,
                dataCriacao: agoraIso,
                ultimaAtualizacao: agoraIso,
                status: 'ativa'
            };
            await db.collection('workspace_avaliacoes').insertOne(sessaoSalaAcessos);

            try {
                const alunosBrutos = await db.collection('alunos').find({ escolaId }).toArray();
                const alunos = alunosBrutos.filter(ehAlunoAtivo);
                const alunosAlvo = destino === 'global'
                    ? alunos
                    : alunos.filter(a => {
                        const minhasTurmas = [];
                        const addT = (v) => {
                            if (!v) return;
                            if (Array.isArray(v)) v.forEach(addT);
                            else if (typeof v === 'object') { addT(v.id); addT(v.nome); }
                            else minhasTurmas.push(normalizarTexto(v));
                        };
                        addT(a.turmas); addT(a.turma); addT(a.turmaId);
                        return minhasTurmas.includes(normalizarTexto(destino)) || minhasTurmas.includes(normalizarTexto(destinoNome));
                    });

                if (alunosAlvo.length > 0) {
                    const nomesDestinatarios = [];
                    const notificacoesArray = alunosAlvo.map(aluno => {
                        const nomeAluno = aluno.nome || aluno.login;
                        if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                        return {
                            id: 'notif_' + crypto.randomUUID(),
                            escolaId: escolaId,
                            destinatarioNome: nomeAluno,
                            remetenteNome: b.professorNome || 'Professor',
                            mensagem: `agendou o link da aula online: "${tituloLimpo}"`,
                            origem: 'online',
                            origemId: sessaoSalaAcessos.id,
                            destinoNome: destinoNome,
                            dataEvento: dataParaSalaAcessos,
                            lida: false,
                            data: agoraIso
                        };
                    }).filter(n => n.destinatarioNome);

                    if (notificacoesArray.length > 0) {
                        await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                        if (global.workspaceStream) {
                            global.workspaceStream.emit('evento_realtime', {
                                type: 'NOVA_NOTIFICACAO',
                                destinatarios: nomesDestinatarios,
                                escolaId: escolaId
                            });
                            global.workspaceStream.emit('evento_realtime', {
                                type: 'SALA_UPDATE',
                                turmaId: sessaoSalaAcessos.id,
                                escolaId: escolaId
                            });
                        }
                    }
                }
            } catch (errNoti) {}
        }

        res.status(201).json({ success: true, live: registoLive, sessaoSalaAcessos });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao gerar link criptografado da live.' });
    }
});

// 🔴 Inicia efetivamente a Sala Ao Vivo (estritamente na escola do professor!)
router.post('/live/iniciar', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeCriarLive = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeCriarLive) return res.status(403).json({ error: 'Apenas Professores e Gestores podem iniciar uma transmissão.' });

        const b = req.body || {};
        const escolaId = obterEscolaIdSeguro(req);
        const agoraIso = new Date().toISOString();
        const expiraEm = new Date(Date.now() + 4 * 60 * 60 * 1000).toISOString();

        const autorIdAtual = String(req.userId || b.autorId || '').trim();
        // Encerra apenas live anterior do MESMO professor (permite aulas simultâneas de professores diferentes!)
        await db.collection('workspace_video_lives').updateMany(
            autorIdAtual ? { escolaId, ativa: true, autorId: autorIdAtual } : { escolaId, ativa: true },
            { $set: { ativa: false, encerradaEm: agoraIso } }
        );

        let liveAtivada = null;

        if (b.liveId || b.tokenCriptografado) {
            const filtroPrevia = b.liveId
                ? { id: b.liveId, escolaId }
                : { tokenCriptografado: b.tokenCriptografado, escolaId };
            const previa = await db.collection('workspace_video_lives').findOne(filtroPrevia);
            if (previa) {
                const aceitaExtFinal = b.aceitaExternos !== undefined ? Boolean(b.aceitaExternos) : Boolean(previa.aceitaExternos);
                const expiraExtFinal = aceitaExtFinal
                    ? (previa.linkExternoExpiraEm && !previa.linkExternoExpirado
                        ? previa.linkExternoExpiraEm
                        : new Date(Date.now() + VALIDADE_LINK_EXTERNO_MS).toISOString())
                    : (previa.linkExternoExpiraEm || null);
                const camposUpdate = {
                    titulo: String(b.titulo || previa.titulo || 'Aula Ao Vivo').trim(),
                    assunto: String(b.assunto || previa.assunto || 'Aulas Ao Vivo Gravadas').trim(),
                    destino: b.destino || previa.destino || 'global',
                    destinoNome: b.destinoNome || previa.destinoNome || 'Todas as Turmas',
                    aceitaExternos: aceitaExtFinal,
                    linkExternoExpiraEm: expiraExtFinal,
                    linkExternoExpirado: aceitaExtFinal ? false : Boolean(previa.linkExternoExpirado),
                    ativa: true,
                    alunosAutorizados: Array.isArray(previa.alunosAutorizados) ? previa.alunosAutorizados : [],
                    pedidosEntrada: Array.isArray(previa.pedidosEntrada) ? previa.pedidosEntrada : [],
                    participantesAtivos: [],
                    inicioUsoEm: previa.inicioUsoEm || agoraIso,
                    iniciadaEm: agoraIso,
                    encerradaEm: null,
                    expiraEm: expiraEm
                };
                await db.collection('workspace_video_lives').updateOne({ id: previa.id, escolaId }, { $set: camposUpdate });
                liveAtivada = { ...previa, ...camposUpdate };
            }
        }

        if (!liveAtivada) {
            const destino = b.destino || 'global';
            const tokenCriptografado = gerarTokenLiveCriptografado(escolaId, destino);
            const codigoSalaMeet = `PlayClass_${escolaId}_${tokenCriptografado}`.replace(/[^a-zA-Z0-9_]/g, '');
            const aceitaExternosNova = Boolean(b.aceitaExternos);
            const linkExternoExpiraNova = aceitaExternosNova ? new Date(Date.now() + VALIDADE_LINK_EXTERNO_MS).toISOString() : null;

            liveAtivada = {
                id: 'live_' + crypto.randomUUID(),
                escolaId: escolaId,
                titulo: String(b.titulo || 'Aula Ao Vivo').trim(),
                assunto: String(b.assunto || 'Aulas Ao Vivo Gravadas').trim(),
                destino: destino,
                destinoNome: b.destinoNome || 'Todas as Turmas',
                professorNome: b.professorNome || 'Professor',
                autorId: String(req.userId || b.autorId || ''),
                codigoSala: codigoSalaMeet,
                tokenCriptografado: tokenCriptografado,
                dataAgendada: b.dataAgendada || null,
                aceitaExternos: aceitaExternosNova,
                linkExternoExpiraEm: linkExternoExpiraNova,
                linkExternoExpirado: false,
                ativa: true,
                alunosAutorizados: [],
                pedidosEntrada: [],
                participantesAtivos: [],
                historicoPresenca: {},
                enqueteAtiva: null,
                chatMensagens: [],
                mensagemFixada: null,
                cronometroAtivo: null,
                faixaDestaque: null,
                duracaoMaximaHoras: 4,
                criadaEm: agoraIso,
                inicioUsoEm: agoraIso,
                iniciadaEm: agoraIso,
                encerradaEm: null,
                expiraEm: expiraEm
            };
            await db.collection('workspace_video_lives').insertOne(liveAtivada);
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'VIDEO_LIVE_STATUS',
                ativa: true,
                live: liveAtivada,
                escolaId: escolaId
            });
        }

        res.status(201).json({ success: true, live: liveAtivada });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao iniciar sala ao vivo.' });
    }
});

// 🙋‍♂️ PORTARIA DA LIVE (PARTE A): Aluno pede permissão para entrar na chamada ao vivo da sua escola
router.post('/live/pedir-entrada', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaIdSeguro(req);
        const b = req.body || {};
        const userId = String(req.userId || b.userId || '').trim();
        const alunoRefId = String(b.alunoRefId || '').trim();
        const userName = String(b.userName || 'Aluno').trim();
        const liveId = b.liveId || '';
        const codigoSala = b.codigoSala || '';

        if (!userId) return res.status(400).json({ error: 'Utilizador não identificado.' });

        const live = await db.collection('workspace_video_lives').findOne(
            montarFiltroBuscaLive(escolaId, liveId, codigoSala)
        );

        if (!live || !live.ativa) {
            return res.status(404).json({ success: false, error: 'Nenhuma transmissão ativa encontrada neste momento.' });
        }

        const autorizados = Array.isArray(live.alunosAutorizados) ? live.alunosAutorizados.map(String) : [];
        let avatarAluno = null;
        let nomeFinalPedido = userName;
        let dadosExtraExterno = {};

        if (req.isConvidadoLive) {
            if (String(live.id) !== String(req.guestLiveId) && String(live.codigoSala) !== String(req.guestSalaCodigo)) {
                return res.status(403).json({ success: false, error: 'Acesso restrito à transmissão convidada.' });
            }
            const chkExt = await verificarLinkExternoValido(db, live);
            if (!chkExt.valido) {
                return res.status(403).json({ success: false, linkExpirado: chkExt.expirado, error: chkExt.erro });
            }
            if (autorizados.includes(userId)) {
                return res.status(200).json({ success: true, status: 'autorizado', live: sanitizarLiveParaConvidado(live, userId) });
            }
            nomeFinalPedido = req.usuarioNome || userName;
            dadosExtraExterno = {
                isExterno: true,
                email: req.guestEmail || '',
                whatsapp: req.guestWhatsapp || ''
            };
        } else {
            const { turmasNorm: minhasTurmasNorm, todosIds: meusIdsAluno } = await obterIdentidadeCompletaAluno(db, userId, alunoRefId, escolaId);
            if (!itemLiberadoParaTurmasDoAluno(live, minhasTurmasNorm, meusIdsAluno)) {
                return res.status(403).json({
                    success: false,
                    error: `Esta transmissão pertence exclusivamente à turma "${live.destinoNome || 'selecionada'}".`
                });
            }
            if (meusIdsAluno.some(id => autorizados.includes(id))) {
                return res.status(200).json({ success: true, status: 'autorizado', live });
            }
            const contaUser = await db.collection('usuarios').findOne({
                escolaId,
                $or: [{ id: userId }, ...(alunoRefId ? [{ alunoRefId: alunoRefId }] : [])]
            });
            if (contaUser && contaUser.avatar) avatarAluno = contaUser.avatar;
            if (contaUser && contaUser.nome) nomeFinalPedido = contaUser.nome;
        }

        const pedidosAtuais = Array.isArray(live.pedidosEntrada) ? [...live.pedidosEntrada] : [];
        const jaPediu = pedidosAtuais.some(p => String(p.userId) === userId);

        const novoPedido = {
            userId: userId,
            alunoRefId: req.isConvidadoLive ? '' : alunoRefId,
            userName: nomeFinalPedido,
            avatar: avatarAluno,
            ...dadosExtraExterno,
            horario: new Date().toISOString()
        };

        if (!jaPediu) {
            pedidosAtuais.push(novoPedido);
            await db.collection('workspace_video_lives').updateOne(
                { id: live.id, escolaId },
                { $set: { pedidosEntrada: pedidosAtuais } }
            );
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'VIDEO_LIVE_EVENTO',
                subtipo: 'PEDIDO_ENTRADA',
                salaCodigo: live.codigoSala,
                liveId: live.id,
                pedido: novoPedido,
                pedidosEntrada: pedidosAtuais,
                escolaId: escolaId
            });
        }

        res.status(200).json({ success: true, status: 'aguardando', pedido: novoPedido });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Erro ao solicitar entrada na aula.' });
    }
});

// 👨‍🏫 PORTARIA DA LIVE (PARTE B): Professor Aceita, Recusa ou Aceita Todos os alunos
router.post('/live/responder-entrada', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeGerir = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeGerir) return res.status(403).json({ error: 'Apenas o Professor pode autorizar a entrada.' });

        const escolaId = obterEscolaIdSeguro(req);
        const { liveId, codigoSala, alunoId, acao } = req.body || {};
        const live = await db.collection('workspace_video_lives').findOne(
            montarFiltroBuscaLive(escolaId, liveId, codigoSala, req.userId)
        );

        if (!live) return res.status(404).json({ error: 'Sala ao vivo não encontrada.' });

        let autorizados = Array.isArray(live.alunosAutorizados) ? [...live.alunosAutorizados.map(String)] : [];
        let pedidos = Array.isArray(live.pedidosEntrada) ? [...live.pedidosEntrada] : [];
        let alunosLiberadosAgora = [];

        if (acao === 'aceitar_todos') {
            pedidos.forEach(p => {
                if (p.userId && !autorizados.includes(String(p.userId))) autorizados.push(String(p.userId));
                if (p.alunoRefId && !autorizados.includes(String(p.alunoRefId))) autorizados.push(String(p.alunoRefId));
                if (p.userId) alunosLiberadosAgora.push(String(p.userId));
            });
            pedidos = [];
        } else if (acao === 'aceitar' && alunoId) {
            const alvoStr = String(alunoId);
            const pedidoAlvo = pedidos.find(p => String(p.userId) === alvoStr || String(p.alunoRefId) === alvoStr);
            if (!autorizados.includes(alvoStr)) autorizados.push(alvoStr);
            if (pedidoAlvo?.alunoRefId && !autorizados.includes(String(pedidoAlvo.alunoRefId))) {
                autorizados.push(String(pedidoAlvo.alunoRefId));
            }
            pedidos = pedidos.filter(p => String(p.userId) !== alvoStr && String(p.alunoRefId) !== alvoStr);
            alunosLiberadosAgora.push(alvoStr);
        } else if (acao === 'recusar' && alunoId) {
            const alvoStr = String(alunoId);
            pedidos = pedidos.filter(p => String(p.userId) !== alvoStr && String(p.alunoRefId) !== alvoStr);
        }

        await db.collection('workspace_video_lives').updateOne(
            { id: live.id, escolaId },
            { $set: { alunosAutorizados: autorizados, pedidosEntrada: pedidos } }
        );

        if (alunosLiberadosAgora.length > 0) {
            db.collection('leads_lives').updateMany(
                { escolaId, liveId: live.id, id: { $in: alunosLiberadosAgora } },
                { $set: { aprovadoNaPortaria: true, aprovadoEm: new Date().toISOString() } }
            ).catch(() => {});
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'VIDEO_LIVE_EVENTO',
                subtipo: 'RESPOSTA_ENTRADA',
                salaCodigo: live.codigoSala,
                liveId: live.id,
                acao: acao,
                alunoId: alunoId ? String(alunoId) : null,
                alunosLiberadosAgora: alunosLiberadosAgora,
                alunosAutorizados: autorizados,
                pedidosEntrada: pedidos,
                escolaId: escolaId
            });
        }

        res.status(200).json({
            success: true,
            alunosAutorizados: autorizados,
            pedidosEntrada: pedidos
        });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao responder solicitação de entrada.' });
    }
});

// ⏹️ Encerra a Sala Ao Vivo e devolve o Resumo Pós-Live (duração, presença e chat)
router.post('/live/encerrar', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeEncerrar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeEncerrar) return res.status(403).json({ error: 'Apenas o Professor ou Gestor pode encerrar a transmissão.' });

        const escolaId = obterEscolaIdSeguro(req);
        const { liveId } = req.body || {};
        const agoraMs = Date.now();
        const agoraIso = new Date(agoraMs).toISOString();

        const autorIdAtual = String(req.userId || '').trim();
        const filtroBusca = liveId
            ? { id: liveId, escolaId }
            : (autorIdAtual ? { escolaId, ativa: true, autorId: autorIdAtual } : { escolaId, ativa: true });
        const liveAlvo = await db.collection('workspace_video_lives').findOne(filtroBusca);

        if (liveAlvo) {
            await db.collection('workspace_video_lives').updateOne(
                { id: liveAlvo.id, escolaId },
                { $set: { ativa: false, encerradaEm: agoraIso, pedidosEntrada: [], participantesAtivos: [], cronometroAtivo: null, faixaDestaque: null } }
            );
        } else {
            await db.collection('workspace_video_lives').updateMany(
                filtroBusca,
                { $set: { ativa: false, encerradaEm: agoraIso, pedidosEntrada: [], participantesAtivos: [], cronometroAtivo: null, faixaDestaque: null } }
            );
        }

        let resumo = null;
        if (liveAlvo) {
            const inicioRef = liveAlvo.inicioUsoEm || liveAlvo.iniciadaEm || liveAlvo.criadaEm || agoraIso;
            const inicioMs = new Date(inicioRef).getTime();
            const duracaoSeg = isNaN(inicioMs) ? 0 : Math.max(0, Math.floor((agoraMs - inicioMs) / 1000));
            const presencaLista = (liveAlvo.historicoPresenca && typeof liveAlvo.historicoPresenca === 'object')
                ? Object.values(liveAlvo.historicoPresenca).sort((a, b) => (b.tempoTotalSeg || 0) - (a.tempoTotalSeg || 0))
                : [];
            const chatMensagens = Array.isArray(liveAlvo.chatMensagens) ? liveAlvo.chatMensagens : [];
            resumo = {
                id: liveAlvo.id,
                titulo: liveAlvo.titulo || 'Aula Ao Vivo',
                destinoNome: liveAlvo.destinoNome || 'Todas as Turmas',
                iniciadaEm: inicioRef,
                encerradaEm: agoraIso,
                duracaoSeg,
                totalParticipantes: presencaLista.length,
                presencaLista,
                totalMensagensChat: chatMensagens.length,
                chatMensagens
            };
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'VIDEO_LIVE_STATUS',
                ativa: false,
                live: null,
                liveId: liveAlvo?.id || liveId || null,
                codigoSala: liveAlvo?.codigoSala || null,
                escolaId: escolaId
            });
        }

        res.status(200).json({ success: true, encerradaEm: agoraIso, resumo });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao encerrar transmissão.' });
    }
});

// 📜 Consultar Histórico de Lives (APENAS DA PRÓPRIA ESCOLA!)
router.get('/live/historico', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeVer = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeVer) return res.status(403).json({ error: 'Acesso restrito.' });

        const escolaId = obterEscolaIdSeguro(req);
        await invalidarLinksExternosExpirados(db, escolaId);

        const historicoBruto = await db.collection('workspace_video_lives')
            .find({ escolaId })
            .sort({ criadaEm: -1, iniciadaEm: -1 })
            .limit(80)
            .toArray();

        const liveIds = historicoBruto.map(h => h.id).filter(Boolean);
        const contagemLeads = {};
        if (liveIds.length > 0) {
            const leadsDocs = await db.collection('leads_lives')
                .find({ escolaId, liveId: { $in: liveIds } })
                .project({ liveId: 1 })
                .toArray();
            leadsDocs.forEach(l => {
                const k = String(l.liveId || '');
                if (k) contagemLeads[k] = (contagemLeads[k] || 0) + 1;
            });
        }

        const historico = historicoBruto.map(h => ({
            ...h,
            totalLeads: contagemLeads[h.id] || 0
        }));

        res.status(200).json({ success: true, historico });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao carregar histórico de lives.' });
    }
});

// 🗑️ Excluir registo do Histórico de Lives (APENAS DA PRÓPRIA ESCOLA!)
router.delete('/live/historico/:id', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeApagar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeApagar) return res.status(403).json({ error: 'Sem permissão.' });

        const escolaId = obterEscolaIdSeguro(req);
        await db.collection('workspace_video_lives').deleteOne({ id: req.params.id, escolaId });
        res.status(200).json({ success: true });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao apagar item do histórico.' });
    }
});

// 🎯 Listar Leads externos capturados em uma Live (preservados mesmo após expiração de 30 dias)
router.get('/live/:liveId/leads', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeVer = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeVer) return res.status(403).json({ error: 'Acesso restrito.' });

        const escolaId = obterEscolaIdSeguro(req);
        const liveId = String(req.params.liveId || '').trim();
        const leads = await db.collection('leads_lives')
            .find({ escolaId, liveId })
            .sort({ ultimaEntradaEm: -1, criadoEm: -1 })
            .toArray();

        res.status(200).json({ success: true, leads });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Erro ao carregar leads da live.' });
    }
});

// 🔐 Validar Acesso via Link Criptografado (#live-lvk_...) com Bloqueio Estrito de Escola e Turma
router.get('/live/acesso/:token', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaIdSeguro(req);
        const tokenLimpo = String(req.params.token || '').trim();
        const userId = String(req.userId || '').trim();
        const alunoRefId = String(req.query.alunoRefId || '').trim();

        const live = await db.collection('workspace_video_lives').findOne({
            escolaId,
            $or: [{ tokenCriptografado: tokenLimpo }, { id: tokenLimpo }, { codigoSala: tokenLimpo }]
        });

        if (!live) {
            return res.status(404).json({ success: false, error: 'Link de transmissão inválido ou pertencente a outra instituição.' });
        }

        if (req.isConvidadoLive) {
            if (String(live.id) !== String(req.guestLiveId)) {
                return res.status(403).json({ success: false, error: 'Acesso restrito à transmissão convidada.' });
            }
            const chkExt = await verificarLinkExternoValido(db, live);
            if (!chkExt.valido) {
                return res.status(403).json({ success: false, linkExpirado: chkExt.expirado, error: chkExt.erro });
            }
            const encerrada = Boolean(!live.ativa && live.encerradaEm);
            return res.status(200).json({ success: true, live: sanitizarLiveParaConvidado(live, userId), encerrada });
        }

        const isGestorOuProf = await verificarSeEhProfessorOuGestor(db, req);
        if (!isGestorOuProf) {
            const { turmasNorm: minhasTurmasNorm, todosIds: meusIdsAluno } = await obterIdentidadeCompletaAluno(db, userId, alunoRefId, escolaId);
            if (!itemLiberadoParaTurmasDoAluno(live, minhasTurmasNorm, meusIdsAluno)) {
                return res.status(403).json({
                    success: false,
                    bloqueadoPorTurma: true,
                    error: `Acesso restrito: Esta transmissão é exclusiva para a turma "${live.destinoNome || 'selecionada'}".`
                });
            }
        }

        const encerrada = Boolean(!live.ativa && live.encerradaEm);
        res.status(200).json({ success: true, live, encerrada });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Erro ao validar link da live.' });
    }
});

// ============================================================================
// 6. CANAL EM TEMPO REAL (CHAT PERSISTENTE, FIXAR, REAÇÕES, CRONÔMETRO, FAIXA, MODERAÇÃO E ENQUETE)
// ============================================================================
router.post('/live/evento', verificarToken, async (req, res) => {
    try {
        const b = req.body || {};
        const escolaId = obterEscolaIdSeguro(req);
        const db = await connectDB();

        const isProfEvento = await verificarSeEhProfessorOuGestor(db, req);
        const subtipo = String(b.subtipo || 'CHAT').trim();
        const eventosExclusivosProf = new Set([
            'PROJETAR_LOUSA', 'SILENCIAR_TODOS', 'SILENCIAR_ALUNO', 'REMOVER_ALUNO',
            'ENQUETE_NOVA', 'ENQUETE_ENCERRAR', 'CHAT_FIXAR', 'TIMER_LIVE',
            'FAIXA_DESTAQUE', 'ABAIXAR_TODAS_MAOS'
        ]);
        if (eventosExclusivosProf.has(subtipo) && !isProfEvento) {
            return res.status(403).json({ error: 'Ação restrita ao Professor ou Gestor.' });
        }

        if (req.isConvidadoLive) {
            if (!b.salaCodigo || String(b.salaCodigo).trim() !== String(req.guestSalaCodigo)) {
                return res.status(403).json({ error: 'Acesso restrito à sala autorizada.' });
            }
            const liveCheck = await db.collection('workspace_video_lives').findOne({ id: req.guestLiveId, escolaId, ativa: true });
            const chkExt = await verificarLinkExternoValido(db, liveCheck);
            const auts = Array.isArray(liveCheck?.alunosAutorizados) ? liveCheck.alunosAutorizados.map(String) : [];
            if (!liveCheck || !chkExt.valido || !auts.includes(String(req.userId))) {
                return res.status(403).json({ error: 'Aguarde a aprovação do professor na portaria.' });
            }
        }

        const autorIdSeguro = (isProfEvento && b.autorId) ? String(b.autorId).trim() : String(req.userId || '').trim();
        const autorNomeLimpo = b.autorNome || req.usuarioNome || 'Participante';
        const autorRoleFinal = isProfEvento ? (b.autorRole || 'professor') : 'aluno';
        const imagemUrlLimpa = (b.imagemUrl && /^(https?:\/\/|\/)/i.test(String(b.imagemUrl).trim()))
            ? String(b.imagemUrl).trim()
            : null;
        const replyToLimpo = (b.replyTo && typeof b.replyTo === 'object') ? {
            id: String(b.replyTo.id || '').slice(0, 80),
            autorNome: String(b.replyTo.autorNome || '').slice(0, 80),
            texto: String(b.replyTo.texto || '').slice(0, 140),
            temImagem: Boolean(b.replyTo.temImagem)
        } : null;

        const eventoIdFinal = b.id || ('ev_' + crypto.randomUUID());
        let enqueteAtualizada = b.enquete || null;
        let mensagemFixadaFinal = b.mensagemFixada || null;
        let cronometroFinal = b.cronometro || null;
        let faixaFinal = b.faixa || null;
        let reacoesMsgFinal = null;

        if (b.salaCodigo) {
            await executarComLockLive(b.salaCodigo, async () => {
                const live = await db.collection('workspace_video_lives').findOne({ codigoSala: b.salaCodigo, escolaId, ativa: true });
                if (!live) return;

                const agoraMs = Date.now();
                const agoraIso = new Date(agoraMs).toISOString();
                const updates = {};

                if (subtipo === 'CHAT') {
                    const txtLimpo = String(b.texto || '').trim().slice(0, 2000);
                    if (txtLimpo || imagemUrlLimpa) {
                        const listaChat = Array.isArray(live.chatMensagens) ? [...live.chatMensagens] : [];
                        if (!listaChat.some(m => String(m.id) === String(eventoIdFinal))) {
                            listaChat.push({
                                id: eventoIdFinal,
                                autorId: autorIdSeguro,
                                autorNome: autorNomeLimpo,
                                autorRole: autorRoleFinal,
                                texto: txtLimpo,
                                imagemUrl: imagemUrlLimpa,
                                replyTo: replyToLimpo,
                                reacoes: {},
                                horario: agoraIso
                            });
                            updates.chatMensagens = listaChat.slice(-200);
                        }
                    }
                } else if (subtipo === 'CHAT_REACAO' && b.msgId && b.emoji) {
                    const msgIdAlvo = String(b.msgId).trim();
                    const emojiAlvo = String(b.emoji).trim().slice(0, 8);
                    const uidReacao = String(req.userId || autorIdSeguro);
                    const listaChat = Array.isArray(live.chatMensagens) ? [...live.chatMensagens] : [];
                    const idx = listaChat.findIndex(m => String(m.id) === msgIdAlvo);
                    if (idx !== -1 && uidReacao) {
                        const reacoes = { ...(listaChat[idx].reacoes || {}) };
                        const listaAtual = Array.isArray(reacoes[emojiAlvo]) ? [...reacoes[emojiAlvo]] : [];
                        if (listaAtual.includes(uidReacao)) {
                            const filtrada = listaAtual.filter(id => id !== uidReacao);
                            if (filtrada.length > 0) reacoes[emojiAlvo] = filtrada;
                            else delete reacoes[emojiAlvo];
                        } else {
                            listaAtual.push(uidReacao);
                            reacoes[emojiAlvo] = listaAtual;
                        }
                        listaChat[idx] = { ...listaChat[idx], reacoes };
                        reacoesMsgFinal = reacoes;
                        updates.chatMensagens = listaChat;
                    }
                } else if (subtipo === 'CHAT_FIXAR') {
                    if (b.mensagemFixada && (b.mensagemFixada.texto || b.mensagemFixada.imagemUrl)) {
                        mensagemFixadaFinal = {
                            id: String(b.mensagemFixada.id || ('pin_' + agoraMs)),
                            autorNome: String(b.mensagemFixada.autorNome || autorNomeLimpo).slice(0, 80),
                            texto: String(b.mensagemFixada.texto || '').slice(0, 300),
                            imagemUrl: (b.mensagemFixada.imagemUrl && /^(https?:\/\/|\/)/i.test(String(b.mensagemFixada.imagemUrl)))
                                ? String(b.mensagemFixada.imagemUrl)
                                : null,
                            fixadaEm: agoraIso
                        };
                    } else {
                        mensagemFixadaFinal = null;
                    }
                    updates.mensagemFixada = mensagemFixadaFinal;
                } else if (subtipo === 'TIMER_LIVE') {
                    if (b.cronometro && Number(b.cronometro.duracaoSeg) > 0) {
                        const durSeg = Math.min(7200, Math.max(5, Math.floor(Number(b.cronometro.duracaoSeg))));
                        cronometroFinal = {
                            id: 'tmr_' + agoraMs,
                            titulo: String(b.cronometro.titulo || 'Atividade Cronometrada').trim().slice(0, 80),
                            duracaoSeg: durSeg,
                            terminaEmMs: agoraMs + (durSeg * 1000),
                            criadoPor: autorNomeLimpo
                        };
                    } else {
                        cronometroFinal = null;
                    }
                    updates.cronometroAtivo = cronometroFinal;
                } else if (subtipo === 'FAIXA_DESTAQUE') {
                    const txtFaixa = String(b.faixa?.texto || '').trim().slice(0, 260);
                    if (txtFaixa) {
                        faixaFinal = {
                            texto: txtFaixa,
                            subtitulo: String(b.faixa?.subtitulo || '').trim().slice(0, 140),
                            atualizadaEm: agoraIso
                        };
                    } else {
                        faixaFinal = null;
                    }
                    updates.faixaDestaque = faixaFinal;
                } else if (subtipo === 'ABAIXAR_TODAS_MAOS') {
                    updates.participantesAtivos = limparParticipantesExpirados(live.participantesAtivos, agoraMs)
                        .map(p => ({ ...p, maoLevantada: false }));
                } else if (subtipo === 'PROJETAR_LOUSA') {
                    updates.lousaProjetada = Boolean(b.lousaAtiva);
                } else if (subtipo === 'ENQUETE_NOVA' && b.enquete) {
                    const opcoesLimpas = (Array.isArray(b.enquete.opcoes) ? b.enquete.opcoes : [])
                        .map(t => String(t || '').trim())
                        .filter(Boolean)
                        .slice(0, 4);
                    if (opcoesLimpas.length >= 2) {
                        enqueteAtualizada = {
                            id: 'poll_' + crypto.randomUUID(),
                            pergunta: String(b.enquete.pergunta || 'Enquete Rápida').trim(),
                            opcoes: opcoesLimpas,
                            votos: {},
                            criadaPor: autorNomeLimpo,
                            criadaEm: agoraIso
                        };
                        updates.enqueteAtiva = enqueteAtualizada;
                    }
                } else if (subtipo === 'ENQUETE_VOTO' && live.enqueteAtiva) {
                    const idxOp = parseInt(b.opcaoIndex, 10);
                    const uidVoto = String(req.userId || autorIdSeguro);
                    if (!isNaN(idxOp) && idxOp >= 0 && idxOp < (live.enqueteAtiva.opcoes || []).length && uidVoto) {
                        enqueteAtualizada = {
                            ...live.enqueteAtiva,
                            votos: { ...(live.enqueteAtiva.votos || {}), [uidVoto]: idxOp }
                        };
                        updates.enqueteAtiva = enqueteAtualizada;
                    }
                } else if (subtipo === 'ENQUETE_ENCERRAR') {
                    enqueteAtualizada = null;
                    updates.enqueteAtiva = null;
                } else if (subtipo === 'REMOVER_ALUNO' && b.alvoId) {
                    const alvoStr = String(b.alvoId).trim();
                    updates.participantesAtivos = limparParticipantesExpirados(live.participantesAtivos, agoraMs)
                        .filter(p => String(p.userId) !== alvoStr && String(p.peerId) !== alvoStr);
                    updates.alunosAutorizados = (live.alunosAutorizados || []).map(String).filter(id => id !== alvoStr);
                    updates.alunosConvidados = (live.alunosConvidados || []).map(String).filter(id => id !== alvoStr);
                } else if (subtipo === 'SILENCIAR_TODOS') {
                    updates.participantesAtivos = limparParticipantesExpirados(live.participantesAtivos, agoraMs)
                        .map(p => (p.role === 'professor' ? p : { ...p, micAtivo: false }));
                } else if (['STATUS_MIC', 'STATUS_CAM', 'MAO_LEVANTADA', 'SAIU_ALUNO'].includes(subtipo)) {
                    let lista = limparParticipantesExpirados(live.participantesAtivos, agoraMs);
                    const peerIdStr = String(b.peerId || '').trim();
                    const nomeNorm = normalizarTexto(b.autorNome || b.nome || '');

                    if (subtipo === 'SAIU_ALUNO') {
                        lista = lista.filter(p =>
                            !(autorIdSeguro && String(p.userId) === autorIdSeguro) &&
                            !(peerIdStr && String(p.peerId) === peerIdStr) &&
                            !(nomeNorm && !autorIdSeguro && !peerIdStr && normalizarTexto(p.nome) === nomeNorm)
                        );
                    } else {
                        lista = lista.map(p => {
                            const mesmo = (autorIdSeguro && String(p.userId) === autorIdSeguro) ||
                                          (peerIdStr && String(p.peerId) === peerIdStr) ||
                                          (nomeNorm && !autorIdSeguro && !peerIdStr && normalizarTexto(p.nome) === nomeNorm);
                            if (!mesmo) return p;
                            return {
                                ...p,
                                micAtivo: subtipo === 'STATUS_MIC' ? (b.texto === 'ATIVO' || Boolean(b.micAtivo)) : Boolean(p.micAtivo),
                                camAtiva: subtipo === 'STATUS_CAM' ? (b.texto === 'ATIVA' || Boolean(b.camAtiva)) : Boolean(p.camAtiva),
                                maoLevantada: subtipo === 'MAO_LEVANTADA'
                                    ? (b.maoLevantada !== undefined ? Boolean(b.maoLevantada) : b.texto !== 'ABAIXADA')
                                    : Boolean(p.maoLevantada),
                                ultimoSinalMs: agoraMs
                            };
                        });
                    }
                    updates.participantesAtivos = lista;
                }

                if (Object.keys(updates).length > 0) {
                    await db.collection('workspace_video_lives').updateOne(
                        { id: live.id, escolaId },
                        { $set: updates }
                    );
                }
            });
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'VIDEO_LIVE_EVENTO',
                id: eventoIdFinal,
                salaCodigo: b.salaCodigo || '',
                subtipo: subtipo,
                autorId: autorIdSeguro,
                autorNome: autorNomeLimpo,
                autorRole: autorRoleFinal,
                alvoId: b.alvoId ? String(b.alvoId) : null,
                alvoNome: b.alvoNome ? String(b.alvoNome) : null,
                peerId: b.peerId || '',
                texto: b.texto || '',
                emoji: b.emoji || '',
                msgId: b.msgId ? String(b.msgId) : null,
                replyTo: replyToLimpo,
                reacoesAtualizadas: reacoesMsgFinal,
                mensagemFixada: mensagemFixadaFinal,
                cronometroAtivo: cronometroFinal,
                faixaDestaque: faixaFinal,
                imagemUrl: imagemUrlLimpa,
                enquete: enqueteAtualizada,
                lousaAtiva: Boolean(b.lousaAtiva),
                micAtivo: Boolean(b.micAtivo),
                camAtiva: Boolean(b.camAtiva),
                maoLevantada: b.maoLevantada !== undefined ? Boolean(b.maoLevantada) : (subtipo === 'MAO_LEVANTADA' && b.texto !== 'ABAIXADA'),
                horario: new Date().toISOString(),
                escolaId: escolaId
            });
        }

        res.status(200).json({
            success: true,
            enquete: enqueteAtualizada,
            reacoes: reacoesMsgFinal,
            mensagemFixada: mensagemFixadaFinal,
            cronometroAtivo: cronometroFinal,
            faixaDestaque: faixaFinal
        });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao transmitir evento na live.' });
    }
});

// 👥 REGISTO OFICIAL DE PRESENÇA COM LOCK E CONTADOR DE PERMANÊNCIA NO HISTÓRICO
router.post('/live/presenca', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaIdSeguro(req);
        const b = req.body || {};
        const acao = String(b.acao || 'entrar').toLowerCase();
        const userId = String(req.userId || b.userId || '').trim();
        const peerId = String(b.peerId || '').trim();
        const nome = String(b.nome || 'Participante').trim();
        const isProfPresenca = await verificarSeEhProfessorOuGestor(db, req);
        const role = isProfPresenca ? String(b.role || 'professor').toLowerCase() : 'aluno';
        const chaveLock = String(b.codigoSala || b.liveId || escolaId);

        const resultado = await executarComLockLive(chaveLock, async () => {
            const live = await db.collection('workspace_video_lives').findOne(
                montarFiltroBuscaLive(escolaId, b.liveId, b.codigoSala)
            );

            if (!live || !live.ativa) {
                return { ok: false, participantes: [] };
            }

            if (req.isConvidadoLive) {
                if (String(live.id) !== String(req.guestLiveId)) {
                    return { ok: false, bloqueado: true, participantes: [] };
                }
                const chkExt = await verificarLinkExternoValido(db, live);
                const auts = Array.isArray(live.alunosAutorizados) ? live.alunosAutorizados.map(String) : [];
                if (!chkExt.valido || !auts.includes(String(userId))) {
                    return { ok: false, bloqueado: true, participantes: [] };
                }
                if (acao === 'entrar') {
                    db.collection('leads_lives').updateOne(
                        { escolaId, liveId: live.id, id: String(userId) },
                        { $set: { participou: true, ultimaParticipacaoEm: new Date().toISOString() } }
                    ).catch(() => {});
                }
            }

            const agoraMs = Date.now();
            const agoraIso = new Date(agoraMs).toISOString();
            const listaAnterior = Array.isArray(live.participantesAtivos) ? live.participantesAtivos : [];
            let participantes = limparParticipantesExpirados(listaAnterior, agoraMs);
            const houveExpiracao = participantes.length !== listaAnterior.length;
            const historicoPresenca = (live.historicoPresenca && typeof live.historicoPresenca === 'object')
                ? { ...live.historicoPresenca }
                : {};

            const mesmoParticipante = (p) => {
                if (userId && p.userId && String(p.userId) === userId) return true;
                if (peerId && p.peerId && String(p.peerId) === peerId) return true;
                return false;
            };

            const chaveHist = String(userId || peerId).replace(/\./g, '_');
            const regAntigo = historicoPresenca[chaveHist];
            const existente = participantes.find(mesmoParticipante);
            const deltaSeg = (existente && existente.ultimoSinalMs)
                ? Math.min(60, Math.max(0, Math.round((agoraMs - Number(existente.ultimoSinalMs)) / 1000)))
                : 0;

            if (chaveHist) {
                historicoPresenca[chaveHist] = {
                    userId: userId || peerId,
                    nome: nome,
                    role: role,
                    isExterno: Boolean(req.isConvidadoLive || regAntigo?.isExterno),
                    email: req.guestEmail || regAntigo?.email || '',
                    whatsapp: req.guestWhatsapp || regAntigo?.whatsapp || '',
                    entrouEm: regAntigo?.entrouEm || existente?.entrouEm || agoraIso,
                    ultimaVezEm: agoraIso,
                    tempoTotalSeg: (Number(regAntigo?.tempoTotalSeg) || 0) + deltaSeg
                };
            }

            if (acao === 'sair') {
                participantes = participantes.filter(p => !mesmoParticipante(p));
            } else if (peerId) {
                const registroAtualizado = {
                    userId: userId || peerId,
                    peerId: peerId,
                    nome: nome,
                    role: role,
                    micAtivo: b.micAtivo !== undefined ? Boolean(b.micAtivo) : Boolean(existente?.micAtivo),
                    camAtiva: b.camAtiva !== undefined ? Boolean(b.camAtiva) : Boolean(existente?.camAtiva),
                    maoLevantada: b.maoLevantada !== undefined ? Boolean(b.maoLevantada) : Boolean(existente?.maoLevantada),
                    entrouEm: existente?.entrouEm || agoraIso,
                    ultimoSinalMs: agoraMs
                };

                participantes = participantes.filter(p => !mesmoParticipante(p));
                participantes.push(registroAtualizado);
            }

            await db.collection('workspace_video_lives').updateOne(
                { id: live.id, escolaId },
                { $set: { participantesAtivos: participantes, historicoPresenca } }
            );

            const deveNotificarSala = (acao !== 'heartbeat') || houveExpiracao;
            if (deveNotificarSala && global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'VIDEO_LIVE_EVENTO',
                    subtipo: 'LISTA_PARTICIPANTES',
                    salaCodigo: live.codigoSala,
                    liveId: live.id,
                    acao: acao,
                    atorUserId: userId,
                    atorPeerId: peerId,
                    participantes: participantes,
                    escolaId: escolaId
                });
            }

            return { ok: true, participantes };
        });

        res.status(200).json({ success: resultado.ok, participantes: resultado.participantes });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Erro ao atualizar presença na live.' });
    }
});

// 📋 Consulta rápida da lista atual de participantes ativos na sala
router.get('/live/participantes', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaIdSeguro(req);
        const { liveId, codigoSala } = req.query || {};
        const live = await db.collection('workspace_video_lives').findOne(
            montarFiltroBuscaLive(escolaId, liveId, codigoSala)
        );

        if (!live || !live.ativa) {
            return res.status(200).json({ success: true, participantes: [] });
        }

        const participantes = limparParticipantesExpirados(live.participantesAtivos, Date.now());
        res.status(200).json({ success: true, participantes });
    } catch (error) {
        res.status(500).json({ success: false, participantes: [] });
    }
});

// ============================================================================
// 7. CONVITE DIRETO DE ALUNOS PARA A LIVE (ESTRITAMENTE DA PRÓPRIA ESCOLA!)
// ============================================================================
router.get('/live/alunos-convidaveis', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeConvidar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeConvidar) return res.status(403).json({ error: 'Apenas Professores e Gestores podem convidar alunos.' });

        const filtro = filtroTenant(req);
        const alunosBrutos = await db.collection('alunos').find(filtro).toArray();
        const alunosAtivos = alunosBrutos.filter(ehAlunoAtivo);
        const usuarios = await db.collection('usuarios').find(filtro).toArray();

        const agoraMs = Date.now();
        const JANELA_ONLINE_MS = 35 * 1000;
        const mapaUnicos = new Map();

        const obterChavePessoa = (aluno, contaUser) => {
            const cpfDig = String(aluno?.cpf || '').replace(/\D/g, '');
            if (cpfDig.length === 11) return `cpf_${cpfDig}`;
            const em = String(aluno?.email || contaUser?.email || contaUser?.login || '').trim().toLowerCase();
            if (em && em.includes('@')) return `email_${em}`;
            const nm = normalizarTexto(contaUser?.nome || aluno?.nome || contaUser?.login || '');
            if (nm) return `nome_${nm}`;
            return `id_${String(contaUser?.id || aluno?.id)}`;
        };

        alunosAtivos.forEach(aluno => {
            const cpfAluno = String(aluno.cpf || '').replace(/\D/g, '');
            const emailAluno = String(aluno.email || '').trim().toLowerCase();
            const nomeAlunoNorm = normalizarTexto(aluno.nome || '');

            const contaUser = usuarios.find(u =>
                (u.alunoRefId && String(u.alunoRefId) === String(aluno.id)) ||
                (u.id && String(u.id) === String(aluno.id)) ||
                (emailAluno && (String(u.email || '').trim().toLowerCase() === emailAluno || String(u.login || '').trim().toLowerCase() === emailAluno)) ||
                (nomeAlunoNorm && String(u.tipo || '').toLowerCase() === 'aluno' && normalizarTexto(u.nome || '') === nomeAlunoNorm)
            );

            const ultimoAcesso = contaUser?.ultimoAcesso || null;
            const isOnline = Boolean(ultimoAcesso && !isNaN(new Date(ultimoAcesso).getTime()) && (agoraMs - new Date(ultimoAcesso).getTime()) <= JANELA_ONLINE_MS);

            const chavePessoa = obterChavePessoa(aluno, contaUser);
            const nomeFinal = String(contaUser?.nome || aluno.nome || contaUser?.login || 'Aluno').trim();
            const turmasLista = Array.isArray(aluno.turmas) && aluno.turmas.length > 0
                ? aluno.turmas.filter(Boolean).map(String)
                : [aluno.turma || contaUser?.turma || ''].filter(Boolean).map(String);

            if (mapaUnicos.has(chavePessoa)) {
                const prev = mapaUnicos.get(chavePessoa);
                const turmasUnidas = Array.from(new Set([...(prev._turmas || []), ...turmasLista])).filter(Boolean);
                prev._turmas = turmasUnidas;
                prev.turma = turmasUnidas.join(', ') || 'Sem turma';
                if (contaUser?.id && (!prev._temContaUser || isOnline)) {
                    prev.userId = String(contaUser.id);
                    prev._temContaUser = true;
                }
                if (isOnline) prev.isOnline = true;
                if (!prev.avatar && (contaUser?.avatar || aluno.avatar)) prev.avatar = contaUser?.avatar || aluno.avatar;
            } else {
                mapaUnicos.set(chavePessoa, {
                    userId: contaUser?.id ? String(contaUser.id) : String(aluno.id),
                    alunoRefId: String(aluno.id),
                    nome: nomeFinal,
                    _turmas: turmasLista,
                    _temContaUser: Boolean(contaUser?.id),
                    turma: turmasLista.join(', ') || 'Sem turma',
                    avatar: contaUser?.avatar || aluno.avatar || null,
                    isOnline: isOnline,
                    ultimoAcesso: ultimoAcesso
                });
            }
        });

        usuarios.forEach(u => {
            if (String(u.tipo || '').toLowerCase() !== 'aluno') return;
            const idChave = String(u.id || '');
            if (!idChave) return;
            if (u.alunoRefId && alunosBrutos.some(a => String(a.id) === String(u.alunoRefId) && !ehAlunoAtivo(a))) return;

            const jaExiste = Array.from(mapaUnicos.values()).some(x => x.userId === idChave);
            if (jaExiste) return;

            const ultimoAcesso = u.ultimoAcesso || null;
            const isOnline = Boolean(ultimoAcesso && !isNaN(new Date(ultimoAcesso).getTime()) && (agoraMs - new Date(ultimoAcesso).getTime()) <= JANELA_ONLINE_MS);
            const chavePessoa = obterChavePessoa(null, u);

            if (!mapaUnicos.has(chavePessoa)) {
                mapaUnicos.set(chavePessoa, {
                    userId: idChave,
                    alunoRefId: u.alunoRefId ? String(u.alunoRefId) : '',
                    nome: String(u.nome || u.login || 'Aluno').trim(),
                    turma: u.turma || 'Aluno',
                    avatar: u.avatar || null,
                    isOnline: isOnline,
                    ultimoAcesso: ultimoAcesso
                });
            }
        });

        const listaOrdenada = Array.from(mapaUnicos.values()).map(({ _turmas, _temContaUser, ...resto }) => resto).sort((a, b) => {
            if (a.isOnline !== b.isOnline) return a.isOnline ? -1 : 1;
            return a.nome.localeCompare(b.nome, 'pt-BR');
        });

        res.status(200).json({ success: true, alunos: listaOrdenada });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Erro ao listar alunos para convite.' });
    }
});

router.post('/live/convidar-aluno', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const podeConvidar = await verificarSeEhProfessorOuGestor(db, req);
        if (!podeConvidar) return res.status(403).json({ error: 'Apenas Professores e Gestores podem convidar alunos.' });

        const escolaId = obterEscolaIdSeguro(req);
        const { liveId, codigoSala, alunoUserId, alunoRefId, alunoNome, professorNome } = req.body || {};
        if (!alunoUserId && !alunoRefId) {
            return res.status(400).json({ error: 'Selecione um aluno válido para convidar.' });
        }

        const live = await db.collection('workspace_video_lives').findOne(
            montarFiltroBuscaLive(escolaId, liveId, codigoSala, req.userId)
        );

        if (!live || !live.ativa) {
            return res.status(404).json({ error: 'Nenhuma aula ao vivo ativa encontrada neste momento.' });
        }

        // Resolve TODOS os IDs vinculados a esse aluno (incluindo matrícula renovada/antiga)
        const { todosIds } = await obterIdentidadeCompletaAluno(db, alunoUserId, alunoRefId, escolaId);
        const idsConvidado = Array.from(new Set([alunoUserId, alunoRefId, ...todosIds].filter(Boolean).map(String)));
        const convidadosAtuais = Array.isArray(live.alunosConvidados) ? live.alunosConvidados.map(String) : [];
        const autorizadosAtuais = Array.isArray(live.alunosAutorizados) ? live.alunosAutorizados.map(String) : [];

        const novosConvidados = Array.from(new Set([...convidadosAtuais, ...idsConvidado]));
        const novosAutorizados = Array.from(new Set([...autorizadosAtuais, ...idsConvidado]));

        await db.collection('workspace_video_lives').updateOne(
            { id: live.id, escolaId },
            { $set: { alunosConvidados: novosConvidados, alunosAutorizados: novosAutorizados } }
        );

        const payloadConvite = {
            type: 'CONVITE_LIVE_DIRETO',
            escolaId: escolaId,
            destinatarioIds: idsConvidado,
            destinatarioNome: String(alunoNome || '').trim(),
            liveId: live.id,
            tokenCriptografado: live.tokenCriptografado || live.codigoSala || live.id,
            tituloLive: live.titulo || 'Aula Ao Vivo',
            professorNome: professorNome || live.professorNome || 'Professor',
            destinoNome: live.destinoNome || 'Aula Ao Vivo',
            horario: new Date().toISOString()
        };

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', payloadConvite);
        }

        res.status(200).json({
            success: true,
            alunosConvidados: novosConvidados,
            alunosAutorizados: novosAutorizados
        });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao enviar convite direto ao aluno.' });
    }
});

// ============================================================================
// 🌐 SERVIDORES ICE / TURN (DESTRAVA CONEXÕES ALUNO ↔ ALUNO NO 4G/5G)
// ============================================================================
const STUN_PADRAO_LIVE = [
    { urls: 'stun:stun.l.google.com:19302' },
    { urls: 'stun:stun1.l.google.com:19302' },
    { urls: 'stun:stun2.l.google.com:19302' },
    { urls: 'stun:stun3.l.google.com:19302' },
    { urls: 'stun:stun4.l.google.com:19302' }
];
let cacheIceTurn = { servers: null, expiraEm: 0 };

router.get('/live/ice-servers', verificarToken, async (req, res) => {
    try {
        const agora = Date.now();
        if (cacheIceTurn.servers && agora < cacheIceTurn.expiraEm) {
            return res.status(200).json({ success: true, iceServers: cacheIceTurn.servers, turnAtivo: true });
        }

        let iceServers = [...STUN_PADRAO_LIVE];
        let turnAtivo = false;

        const meteredKey = String(process.env.METERED_API_KEY || '').trim();
        const meteredApp = String(process.env.METERED_APP_NAME || '').trim();
        if (meteredKey && meteredApp) {
            try {
                const urlMetered = `https://${encodeURIComponent(meteredApp)}.metered.live/api/v1/turn/credentials?apiKey=${encodeURIComponent(meteredKey)}`;
                const resp = await fetch(urlMetered, { signal: AbortSignal.timeout(3500) });
                if (resp.ok) {
                    const listaTurn = await resp.json();
                    if (Array.isArray(listaTurn) && listaTurn.length > 0) {
                        iceServers = [...STUN_PADRAO_LIVE, ...listaTurn];
                        turnAtivo = true;
                        cacheIceTurn = { servers: iceServers, expiraEm: agora + 10 * 60 * 1000 };
                    }
                }
            } catch (errMetered) {
                console.warn('⚠️ Aviso Metered TURN (usando fallback STUN):', errMetered.message);
            }
        }

        if (!turnAtivo && process.env.TURN_URL && process.env.TURN_USERNAME && process.env.TURN_CREDENTIAL) {
            const urlsTurn = String(process.env.TURN_URL).split(',').map(u => u.trim()).filter(Boolean);
            if (urlsTurn.length > 0) {
                iceServers.push({
                    urls: urlsTurn,
                    username: String(process.env.TURN_USERNAME).trim(),
                    credential: String(process.env.TURN_CREDENTIAL).trim()
                });
                turnAtivo = true;
                cacheIceTurn = { servers: iceServers, expiraEm: agora + 10 * 60 * 1000 };
            }
        }

        res.status(200).json({ success: true, iceServers, turnAtivo });
    } catch (error) {
        res.status(200).json({ success: true, iceServers: STUN_PADRAO_LIVE, turnAtivo: false });
    }
});

module.exports = router;