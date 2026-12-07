const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const connectDB = require('../config/db');
const multer = require('multer');
const { v2: cloudinary } = require('cloudinary');
const multerCloudinary = require('multer-storage-cloudinary');
const CloudinaryStorage = multerCloudinary.CloudinaryStorage || multerCloudinary;
const fs = require('fs');
const os = require('os');

const { enviarParaR2 } = require('../config/cloudflareR2');
const { filtroTenant } = require('../middlewares/auth');

// 🛡️ FILTRO GLOBAL DE ALUNOS ATIVOS (Inclui Assinante WorkSpace; bloqueia Cancelado/Trancado/Excluído/Inativo)
const ehAlunoAtivo = (aluno) => {
    if (!aluno) return false;
    const st = String(aluno.status || 'Ativo').trim().toLowerCase();
    if (st.includes('cancel') || st.includes('tranc') || st.includes('exclu') || st.includes('inativ') || st.includes('desist')) {
        return false;
    }
    return st === 'ativo' || st === '' || st === 'assinante workspace';
};

// 🔐 HELPERS DE SEGURANÇA MULTI-TENANT E RBAC DO WORKSPACE
const obterEscolaWS = (req) => String(req.escolaId || '').trim();
const escapeRegexWS = (str) => String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

const ehEquipeWS = (req) => {
    const tipo = String(req.userTipo || req.tipo || req.usuario?.tipo || '').trim().toLowerCase();
    return Boolean(tipo && tipo !== 'aluno');
};

const exigirEquipeWS = (req, res, next) => {
    if (!req.escolaId) return res.status(401).json({ error: 'Sessão inválida.' });
    if (!ehEquipeWS(req)) {
        return res.status(403).json({ error: 'Acesso negado. Ação restrita a Professores e Gestores.' });
    }
    next();
};

const parseJsonGroqWS = (txt) => {
    let s = String(txt || '').trim();
    if (s.startsWith('```')) s = s.replace(/^```(?:json)?/i, '').replace(/```$/i, '').trim();
    return JSON.parse(s);
};

// ============================================================================
// 🧠 INICIALIZAÇÃO DO CÉREBRO DA IA (PTT CURSOS)
// ============================================================================
const PttAIEngine = require('./PttAIEngine');
PttAIEngine.init();

// 🚀 PROTEÇÃO ANTI-502: Timeout de 15 minutos para uploads grandes
router.use((req, res, next) => {
    req.setTimeout(900000, () => {
        console.log('⚠️ Timeout na requisição atingido (15m). Destruindo conexão.');
        if (!res.headersSent) {
            res.status(408).json({ error: 'Tempo esgotado. A sua internet pode estar lenta para o tamanho do ficheiro.' });
        }
        req.destroy();
    });
    next();
});

// ⚡ MOTOR DE TEMPO REAL (Túnel SSE)
const EventEmitter = require('events');
const workspaceStream = new EventEmitter();
workspaceStream.setMaxListeners(0);
global.workspaceStream = workspaceStream;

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
        const nomeSeguro = file.originalname.normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-zA-Z0-9.\-_]/g, '_');
        cb(null, `upload_${Date.now()}_${nomeSeguro}`);
    }
});

const upload = multer({
    storage: storage,
    limits: {
        fileSize: 800 * 1024 * 1024,
        files: 10 // ✅ Alinhado com upload.array('anexos', 10)
    }
});

const verificarToken = async (req, res, next) => {
    const token = req.cookies?.token_acesso || req.headers.authorization?.split(' ')[1];
    if (!token || !req.escolaId) return res.status(401).json({ error: 'Acesso negado. Faça login.' });
    next();
};

// ============================================================================
// 🚀 TÚNEL DE CONEXÃO EM TEMPO REAL E VIA VERDE
// ============================================================================
router.get('/stream', verificarToken, (req, res) => { 
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders(); 

    // 🔒 Usa sempre o escolaId validado pelo JWT (impede escutar eventos de outra escola via URL)
    const escolaId = String(req.escolaId || '').trim();

    // 💓 Sinal de vida inicial e a cada 25s para evitar ERR_NETWORK_IO_SUSPENDED no navegador e no Render
    res.write(`: connected\n\n`);
    const heartbeatInterval = setInterval(() => {
        if (!res.writableEnded) {
            res.write(`: ping\n\n`);
        }
    }, 25000);

    // Eventos de Live/Vídeos/Convites jamais aceitam broadcast 'DEFAULT' entre escolas
    const eventosEstritosPorEscola = new Set([
        'VIDEO_LIVE_STATUS',
        'VIDEO_LIVE_EVENTO',
        'VIDEO_AULA_NOVA',
        'CONVITE_LIVE_DIRETO'
    ]);

    const enviarEvento = (data) => {
        if (res.writableEnded || !data || !escolaId) return;
        const mesmoTenant = String(data.escolaId || '') === escolaId;
        const permiteBroadcastLegado = !eventosEstritosPorEscola.has(data.type) && data.escolaId === 'DEFAULT';
        if (mesmoTenant || permiteBroadcastLegado) {
            res.write(`data: ${JSON.stringify(data)}\n\n`);
        }
    };

    workspaceStream.on('evento_realtime', enviarEvento);
    req.on('close', () => {
        clearInterval(heartbeatInterval);
        workspaceStream.off('evento_realtime', enviarEvento);
    });
});

router.post('/upload/solicitar-link', verificarToken, async (req, res) => {
    try {
        const { nomeFicheiro, tipoFicheiro } = req.body;
        
        if (!nomeFicheiro || !tipoFicheiro) {
            return res.status(400).json({ error: 'Faltam dados do ficheiro para gerar a autorização.' });
        }

        // 🚀 BLINDAGEM DE NUVEM: Remove espaços e acentos que quebram o link na Cloudflare R2!
        const nomeSeguro = String(nomeFicheiro).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-zA-Z0-9.\-_]/g, '_');
        const nomeFinal = `doc_${Date.now()}_${nomeSeguro}`;

        const { gerarLinkUploadDireto } = require('../config/cloudflareR2');
        const dadosAutorizacao = await gerarLinkUploadDireto(nomeFinal, tipoFicheiro);

        res.status(200).json({ success: true, ...dadosAutorizacao });
    } catch (erro) {
        console.error('🚨 Erro na Via Verde:', erro);
        res.status(500).json({ error: 'Erro ao comunicar com a nuvem de armazenamento.' });
    }
});

// ============================================================================
// 1. UPLOAD BLINDADO COM SINALEIRO INTELIGENTE (CLOUDINARY ↔ CLOUDFLARE R2)
// ============================================================================
router.post('/upload', verificarToken, (req, res) => {
    try {
        const uploadProcess = upload.array('anexos', 10);
        
        uploadProcess(req, res, async (err) => {
            if (res.headersSent) return; 

            if (err) {
                if (err.message === 'Request aborted' || err.code === 'ECONNRESET') {
                    return res.status(400).json({ error: 'A ligação do aluno foi interrompida.' }); 
                }
                if (err.code === 'LIMIT_FILE_SIZE') {
                    return res.status(400).json({ error: 'O ficheiro excede o limite gigante de 800MB.' });
                }
                return res.status(500).json({ error: 'Falha ao processar o ficheiro no servidor.' });
            }

            if (!req.files || req.files.length === 0) return res.status(400).json({ error: 'Nenhum ficheiro recebido.' });

            try {
                const promessasUpload = req.files.map(file => {
                    return new Promise(async (resolve, reject) => { 
                        try {
                            let nomeOriginal = file.originalname || `ficheiro_${Date.now()}.jpg`;
                            let nomeSeguro = String(nomeOriginal).normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^a-zA-Z0-9.\-_]/g, '_');
                            
                            const ehDocumento = nomeSeguro.match(/\.(pdf|doc|docx|xls|xlsx|ppt|pptx|pps|ppsx|txt|zip|rar|csv)$/i);
                            
                            if (ehDocumento) {
                                try {
                                    console.log(`🚀 Enviando DOCUMENTO para Cloudflare R2: ${nomeSeguro}`);
                                    const fileBuffer = await fs.promises.readFile(file.path);
                                    const urlR2 = await enviarParaR2(fileBuffer, nomeOriginal, file.mimetype);
                                    resolve({ url: urlR2, nome: file.originalname, tipo: file.mimetype });
                                } finally {
                                    if (fs.existsSync(file.path)) fs.unlinkSync(file.path);
                                }
                           } else {
                                console.log(`📸 Enviando MULTIMÉDIA para Cloudinary: ${nomeSeguro}`);
                                let recursoTipo = 'auto'; 
                                if (file.mimetype.startsWith('video/') || file.mimetype.startsWith('audio/')) {
                                    recursoTipo = 'video';
                                } else if (file.mimetype.startsWith('image/')) {
                                    recursoTipo = 'image';
                                }
                                
                                let publicId = `${Date.now()}_${nomeSeguro.split('.')[0]}`;

                                cloudinary.uploader.upload(file.path, { folder: 'workspace_escola', resource_type: recursoTipo, public_id: publicId }, (error, result) => {
                                    if (fs.existsSync(file.path)) fs.unlinkSync(file.path);
                                    
                                    if (error) reject(error);
                                    else resolve({ url: result.secure_url, nome: file.originalname, tipo: file.mimetype });
                                });
                            }
                        } catch (errUpload) {
                            if (fs.existsSync(file.path)) fs.unlinkSync(file.path);
                            reject(errUpload);
                        }
                    });
                });

                const urls = await Promise.all(promessasUpload);
                if (!res.headersSent) res.status(200).json({ success: true, anexos: urls });
                
            } catch (processError) {
                console.error('🚨 Erro no envio para as nuvens:', processError);
                if (!res.headersSent) res.status(500).json({ error: 'Erro ao transferir ficheiro para a nuvem.' });
            }
        });
        
    } catch (erroGlobal) {
        console.error('🚨 Erro inesperado na rota de upload:', erroGlobal);
        if (!res.headersSent) res.status(500).json({ error: 'Ocorreu um erro interno.' });
    }
});

// ============================================================================
// 🖼️ IDENTIDADE VISUAL DO GRUPO (FOTO E NOME DA TURMA)
// ============================================================================
router.get('/chat/info/:turmaId', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const turma = await database.collection('turmas').findOne({ id: req.params.turmaId, ...filtroTenant(req) });
        if (!turma) return res.status(404).json({ error: 'Grupo não encontrado.' });
        res.status(200).json({ nome: turma.nome, foto: turma.foto });
    } catch (error) { res.status(500).json({ error: 'Erro ao buscar informações do grupo.' }); }
});

router.put('/chat/info/:turmaId', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const { nome, foto } = req.body || {};
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();

        const resultado = await database.collection('turmas').updateOne(
            { id: req.params.turmaId, ...filtroTenant(req) },
            { $set: { nome, foto } }
        );
        if (resultado.matchedCount === 0) return res.status(404).json({ error: 'Grupo não encontrado.' });

        workspaceStream.emit('evento_realtime', {
            type: 'SALA_UPDATE',
            turmaId: req.params.turmaId,
            escolaId
        });

        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao atualizar grupo.' }); }
});

// ============================================================================
// 🩺 ROTA DE DIAGNÓSTICO: TESTAR CONEXÃO COM CLOUDINARY (RESTRITO À EQUIPE)
// ============================================================================
router.get('/testar-cloudinary', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const resultado = await cloudinary.api.ping();
        res.status(200).json({
            success: true,
            mensagem: "✅ Conexão com o Cloudinary estabelecida com sucesso!",
            detalhes: resultado
        });
    } catch (error) {
        console.error("🚨 Erro no Ping do Cloudinary:", error);
        res.status(500).json({
            success: false,
            mensagem: "❌ Falha de comunicação com o Cloudinary.",
            erro: error.message || error
        });
    }
});

// ============================================================================
// 💬 CHAT DO FÓRUM (ISOLADO POR ESCOLA + TEMPO REAL)
// ============================================================================
router.get('/chat/:turmaId', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const turmaId = String(req.params.turmaId || '').trim();
        const isGlobalChat = ['global', 'geral'].includes(turmaId.toLowerCase());

        if (!isGlobalChat) {
            const turmaValida = await database.collection('turmas').findOne({
                ...filtroTenant(req),
                $or: [{ id: turmaId }, { nome: turmaId }]
            });
            if (!turmaValida) return res.status(200).json([]);
        }

        const filtroChat = isGlobalChat
            ? { turmaId, escolaId }
            : { turmaId, $or: [{ escolaId }, { escolaId: { $exists: false } }] };

        const mensagens = await database.collection('workspace_chats').find(filtroChat).sort({ data: 1 }).toArray();
        res.status(200).json(mensagens);
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar o chat.' }); }
});

router.post('/chat/:turmaId', verificarToken, async (req, res) => {
    try {
        const { texto, autorNome, anexoUrl, anexoTipo, anexoNome, turmaNome } = req.body || {};
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();
        const turmaId = String(req.params.turmaId || '').trim();
        const isGlobal = ['global', 'geral'].includes(turmaId.toLowerCase());

        if (!isGlobal) {
            const turmaValida = await database.collection('turmas').findOne({
                ...filtroTenant(req),
                $or: [{ id: turmaId }, { nome: turmaId }]
            });
            if (!turmaValida) return res.status(403).json({ error: 'Turma não pertence à sua instituição.' });
        }

        const novaMensagem = {
            id: crypto.randomUUID(),
            escolaId,
            turmaId,
            autorId: String(req.userId || ''),
            autorNome: autorNome || req.usuarioNome || 'Desconhecido',
            texto: texto || '',
            anexoUrl: anexoUrl || null,
            anexoTipo: anexoTipo || null,
            anexoNome: anexoNome || null,
            data: new Date().toISOString()
        };

        await database.collection('workspace_chats').insertOne(novaMensagem);

        workspaceStream.emit('evento_realtime', {
            type: 'NOVA_MENSAGEM',
            turmaId,
            turmaNome: turmaNome || 'Fórum da Turma',
            mensagem: novaMensagem,
            escolaId
        });

        try {
            const nomeTurmaOficial = turmaNome || 'Fórum da Turma';
            const idTurmaLower = turmaId.toLowerCase();
            const nomeTurmaLower = String(nomeTurmaOficial).toLowerCase().trim();

            const [usuarios, alunosBrutos] = await Promise.all([
                database.collection('usuarios').find({ escolaId }).toArray(),
                database.collection('alunos').find({ escolaId }).toArray()
            ]);
            const alunos = alunosBrutos.filter(ehAlunoAtivo);
            const idsAlunosInativos = new Set(alunosBrutos.filter(a => !ehAlunoAtivo(a)).map(a => String(a.id)));

            const destinatarios = new Set();
            const remetenteLimpo = String(novaMensagem.autorNome).trim();

            usuarios.forEach(user => {
                const nomeDeLogin = (user.nome || user.login || '').trim();
                if (!nomeDeLogin || nomeDeLogin === remetenteLimpo) return;
                if (user.alunoRefId && idsAlunosInativos.has(String(user.alunoRefId))) return;

                if (user.tipo === 'Professor' || user.tipo === 'Gestor') {
                    destinatarios.add(nomeDeLogin);
                } else if (user.tipo === 'Aluno') {
                    const turmasDoAluno = [];
                    if (user.turma) turmasDoAluno.push(user.turma);
                    if (user.turmas) {
                        if (Array.isArray(user.turmas)) turmasDoAluno.push(...user.turmas);
                        else turmasDoAluno.push(user.turmas);
                    }
                    if (user.alunoRefId) {
                        const perfilAluno = alunos.find(a => String(a.id) === String(user.alunoRefId));
                        if (perfilAluno) {
                            if (perfilAluno.turma) turmasDoAluno.push(perfilAluno.turma);
                            if (perfilAluno.turmaId) turmasDoAluno.push(perfilAluno.turmaId);
                            if (perfilAluno.turmas) {
                                if (Array.isArray(perfilAluno.turmas)) turmasDoAluno.push(...perfilAluno.turmas);
                                else turmasDoAluno.push(perfilAluno.turmas);
                            }
                        }
                    }

                    const pertence = isGlobal || turmasDoAluno.some(t => {
                        if (!t) return false;
                        const tLower = String(t).toLowerCase().trim();
                        return tLower === idTurmaLower || tLower === nomeTurmaLower;
                    });

                    if (pertence) destinatarios.add(nomeDeLogin);
                }
            });

            let textoResumo = texto || (anexoNome ? `Enviou um arquivo: ${anexoNome}` : 'Partilhou um anexo');
            textoResumo = textoResumo.length > 35 ? textoResumo.substring(0, 35) + '...' : textoResumo;

            const notificacoesArray = Array.from(destinatarios).map(dest => ({
                id: 'notif_chat_' + crypto.randomUUID(),
                escolaId,
                destinatarioNome: dest,
                remetenteNome: novaMensagem.autorNome,
                mensagem: `enviou uma mensagem lá no chat: "${textoResumo}"`,
                origem: 'chat',
                origemId: turmaId,
                destinoNome: nomeTurmaOficial,
                lida: false,
                data: new Date().toISOString()
            }));

            if (notificacoesArray.length > 0) {
                await database.collection('workspace_notificacoes').insertMany(notificacoesArray);
            }
        } catch (erroNotificacao) {
            console.error("Falha ao gerar notificação de chat:", erroNotificacao);
        }

        res.status(201).json({ success: true, mensagem: novaMensagem });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao enviar mensagem.' });
    }
});

router.post('/chat/:turmaId/digitando', verificarToken, (req, res) => {
    const { autorNome, isTyping } = req.body || {};
    workspaceStream.emit('evento_realtime', {
        type: 'DIGITANDO',
        turmaId: req.params.turmaId,
        autorNome: autorNome || req.usuarioNome || 'Membro',
        isTyping: Boolean(isTyping),
        escolaId: obterEscolaWS(req)
    });
    res.status(200).json({ success: true });
});

// ============================================================================
// 📝 FEED, REAÇÕES E COMENTÁRIOS
// ============================================================================
router.post('/posts', verificarToken, async (req, res) => {
    try {
        const { texto, autorNome, anexos, destino, destinoNome, categoria } = req.body || {};
        if (!texto && (!anexos || anexos.length === 0)) return res.status(400).json({ error: 'Vazio.' });

        const escolaId = obterEscolaWS(req);
        const database = await connectDB();
        const novoPost = {
            id: crypto.randomUUID(),
            escolaId,
            autorId: String(req.userId || ''),
            autorNome: autorNome || req.usuarioNome || 'Desconhecido',
            autorTipo: req.userTipo || 'Aluno',
            destino: destino || 'global',
            destinoNome: destinoNome || 'Público Geral',
            categoria: categoria || 'normal',
            texto: texto || '',
            anexos: Array.isArray(anexos) ? anexos : [],
            dataCriacao: new Date().toISOString(),
            comentarios: [],
            likes: [],
            dislikes: []
        };

        await database.collection('workspace_posts').insertOne(novoPost);
        workspaceStream.emit('evento_realtime', { type: 'NOVO_POST', escolaId });

        res.status(201).json({ success: true, post: novoPost });
    } catch (error) { res.status(500).json({ error: 'Erro ao publicar.' }); }
});

router.get('/posts', verificarToken, async (req, res) => {
    try {
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();
        let filtro = { escolaId };

        if (!ehEquipeWS(req) || (req.query.alunoRefId && req.query.alunoRefId !== 'undefined')) {
            let alunoRefId = req.query.alunoRefId;
            if (!ehEquipeWS(req)) {
                const conta = await database.collection('usuarios').findOne({ id: String(req.userId), escolaId }, { projection: { alunoRefId: 1 } });
                alunoRefId = conta?.alunoRefId || req.userId;
            }
            if (alunoRefId && alunoRefId !== 'undefined') {
                const aluno = await database.collection('alunos').findOne({ id: String(alunoRefId), escolaId });
                if (aluno) {
                    const minhasTurmas = Array.isArray(aluno.turmas)
                        ? aluno.turmas.filter(Boolean)
                        : [aluno.turmas || aluno.turma].filter(Boolean);
                    filtro = {
                        escolaId,
                        $or: [
                            { destino: 'global' },
                            { destino: { $in: minhasTurmas } },
                            { destinoNome: { $in: minhasTurmas } }
                        ]
                    };
                }
            }
        }

        const posts = await database.collection('workspace_posts').find(filtro).sort({ fixado: -1, dataCriacao: -1 }).limit(50).toArray();
        res.status(200).json(posts);
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar.' }); }
});

router.get('/posts/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const post = await database.collection('workspace_posts').findOne({ id: req.params.id, escolaId: obterEscolaWS(req) });
        if (!post) return res.status(404).json({ error: 'Não encontrado.' });
        res.status(200).json(post);
    } catch (error) { res.status(500).json({ error: 'Erro ao sincronizar.' }); }
});

router.post('/posts/:id/comentarios', verificarToken, async (req, res) => {
    try {
        const postId = req.params.id;
        const escolaId = obterEscolaWS(req);
        const { texto, autorNome } = req.body || {};
        const database = await connectDB();

        const novoComentario = {
            id: crypto.randomUUID(),
            autorId: String(req.userId || ''),
            autorNome: autorNome || req.usuarioNome || 'Membro',
            texto: texto || '',
            dataCriacao: new Date().toISOString()
        };

        const postOriginal = await database.collection('workspace_posts').findOne({ id: postId, escolaId });
        if (!postOriginal) return res.status(404).json({ error: 'Não encontrado.' });

        await database.collection('workspace_posts').updateOne({ id: postId, escolaId }, { $push: { comentarios: novoComentario } });
        workspaceStream.emit('evento_realtime', { type: 'POST_UPDATE', postId, escolaId });

        const usuariosNotificar = new Set();
        if (postOriginal.autorNome !== novoComentario.autorNome) usuariosNotificar.add(postOriginal.autorNome);
        if (postOriginal.comentarios) {
            postOriginal.comentarios.forEach(c => {
                if (c.autorNome !== novoComentario.autorNome) usuariosNotificar.add(c.autorNome);
            });
        }

        const notificacoesArray = Array.from(usuariosNotificar).map(destinatario => ({
            id: crypto.randomUUID(),
            escolaId,
            destinatarioNome: destinatario,
            remetenteNome: novoComentario.autorNome,
            mensagem: `comentou: "${String(texto || '').substring(0, 30)}..."`,
            origem: 'comentario_novo',
            origemId: `${postId}|${novoComentario.id}`,
            lida: false,
            data: new Date().toISOString()
        }));

        if (notificacoesArray.length > 0) {
            await database.collection('workspace_notificacoes').insertMany(notificacoesArray);
            workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: Array.from(usuariosNotificar), escolaId });
        }

        res.status(201).json({ success: true, comentario: novoComentario });
    } catch (error) { res.status(500).json({ error: 'Erro ao comentar.' }); }
});

router.put('/posts/:id/reagir', verificarToken, async (req, res) => {
    try {
        const postId = req.params.id;
        const escolaId = obterEscolaWS(req);
        const { tipo, autorNome } = req.body || {};
        const userId = String(req.userId || req.body?.userId || '').trim();
        if (!userId) return res.status(400).json({ error: 'Obrigatório.' });

        const database = await connectDB();
        const post = await database.collection('workspace_posts').findOne({ id: postId, escolaId });
        if (!post) return res.status(404).json({ error: 'Não encontrada.' });

        let likes = Array.isArray(post.likes) ? post.likes : [];
        let dislikes = Array.isArray(post.dislikes) ? post.dislikes : [];

        likes = likes.filter(id => String(id) !== userId);
        dislikes = dislikes.filter(id => String(id) !== userId);

        if (tipo === 'like') likes.push(userId);
        if (tipo === 'dislike') dislikes.push(userId);

        await database.collection('workspace_posts').updateOne({ id: postId, escolaId }, { $set: { likes, dislikes } });
        workspaceStream.emit('evento_realtime', { type: 'POST_UPDATE', postId, escolaId });

        if (autorNome && post.autorNome !== autorNome && tipo !== 'remove') {
            const acaoRealizada = tipo === 'like' ? 'curtiu' : 'não curtiu';
            await database.collection('workspace_notificacoes').insertOne({
                id: crypto.randomUUID(),
                escolaId,
                destinatarioNome: post.autorNome,
                remetenteNome: autorNome,
                mensagem: `${acaoRealizada} a sua publicação.`,
                origem: 'post',
                origemId: postId,
                lida: false,
                data: new Date().toISOString()
            });
            workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: [post.autorNome], escolaId });
        }
        res.status(200).json({ success: true, likes, dislikes });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.put('/posts/:postId/comentarios/:comentarioId/reagir', verificarToken, async (req, res) => {
    try {
        const { postId, comentarioId } = req.params;
        const escolaId = obterEscolaWS(req);
        const { tipo, autorNome } = req.body || {};
        const userId = String(req.userId || req.body?.userId || '').trim();
        if (!userId) return res.status(400).json({ error: 'Obrigatório.' });

        const database = await connectDB();
        const post = await database.collection('workspace_posts').findOne({ id: postId, escolaId });
        if (!post || !post.comentarios) return res.status(404).json({ error: 'Post não encontrado.' });

        const commentIndex = post.comentarios.findIndex(c => c.id === comentarioId);
        if (commentIndex === -1) return res.status(404).json({ error: 'Comentário não encontrado.' });

        const comentario = post.comentarios[commentIndex];
        let likes = Array.isArray(comentario.likes) ? comentario.likes : [];
        let dislikes = Array.isArray(comentario.dislikes) ? comentario.dislikes : [];

        likes = likes.filter(id => String(id) !== userId);
        dislikes = dislikes.filter(id => String(id) !== userId);

        if (tipo === 'like') likes.push(userId);
        if (tipo === 'dislike') dislikes.push(userId);

        await database.collection('workspace_posts').updateOne(
            { id: postId, escolaId, "comentarios.id": comentarioId },
            { $set: { "comentarios.$.likes": likes, "comentarios.$.dislikes": dislikes } }
        );

        workspaceStream.emit('evento_realtime', { type: 'POST_UPDATE', postId, escolaId });

        if (autorNome && comentario.autorNome !== autorNome && tipo !== 'remove') {
            const acaoRealizada = tipo === 'like' ? 'curtiu' : 'não curtiu';
            await database.collection('workspace_notificacoes').insertOne({
                id: crypto.randomUUID(),
                escolaId,
                destinatarioNome: comentario.autorNome,
                remetenteNome: autorNome,
                mensagem: `${acaoRealizada} o seu comentário.`,
                origem: 'comentario_reacao',
                origemId: `${postId}|${comentarioId}`,
                lida: false,
                data: new Date().toISOString()
            });
            workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: [comentario.autorNome], escolaId });
        }
        res.status(200).json({ success: true, likes, dislikes });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.delete('/posts/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const post = await database.collection('workspace_posts').findOne({ id: req.params.id, escolaId });
        if (!post) return res.status(404).json({ error: 'Publicação não encontrada.' });

        const ehAutor = (post.autorId && String(post.autorId) === String(req.userId)) ||
            (req.usuarioNome && String(post.autorNome || '').trim().toLowerCase() === String(req.usuarioNome).trim().toLowerCase());
        if (!ehEquipeWS(req) && !ehAutor) {
            return res.status(403).json({ error: 'Sem permissão para excluir esta publicação.' });
        }

        await database.collection('workspace_posts').deleteOne({ id: req.params.id, escolaId });
        workspaceStream.emit('evento_realtime', { type: 'POST_APAGADO', postId: req.params.id, escolaId });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.put('/posts/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const post = await database.collection('workspace_posts').findOne({ id: req.params.id, escolaId });
        if (!post) return res.status(404).json({ error: 'Publicação não encontrada.' });

        const ehAutor = (post.autorId && String(post.autorId) === String(req.userId)) ||
            (req.usuarioNome && String(post.autorNome || '').trim().toLowerCase() === String(req.usuarioNome).trim().toLowerCase());
        if (!ehEquipeWS(req) && !ehAutor) {
            return res.status(403).json({ error: 'Sem permissão para editar esta publicação.' });
        }

        await database.collection('workspace_posts').updateOne(
            { id: req.params.id, escolaId },
            { $set: { texto: req.body.texto, categoria: req.body.categoria || post.categoria || 'normal' } }
        );
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

// 📌 FIXAR OU DESAFIXAR PUBLICAÇÃO (RESTRITO À EQUIPE)
router.put('/posts/:id/fixar', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const novoEstadoFixado = Boolean(req.body.fixado);
        const post = await database.collection('workspace_posts').findOne({ id: req.params.id, escolaId });
        if (!post) return res.status(404).json({ error: 'Publicação não encontrada.' });

        await database.collection('workspace_posts').updateOne(
            { id: req.params.id, escolaId },
            { $set: { fixado: novoEstadoFixado } }
        );

        workspaceStream.emit('evento_realtime', {
            type: 'POST_FIXADO',
            postId: req.params.id,
            fixado: novoEstadoFixado,
            escolaId
        });

        res.status(200).json({ success: true, fixado: novoEstadoFixado });
    } catch (error) { res.status(500).json({ error: 'Erro ao fixar publicação.' }); }
});

// 👥 NOMES E FOTOS DE QUEM REAGIU (ISOLADO POR ESCOLA)
router.post('/posts/reacoes-detalhes', verificarToken, async (req, res) => {
    try {
        const { likesIds = [], dislikesIds = [] } = req.body || {};
        const todosIds = Array.from(new Set([...likesIds, ...dislikesIds].map(id => String(id))));
        if (todosIds.length === 0) return res.status(200).json({ success: true, likes: [], dislikes: [] });

        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const usuarios = await database.collection('usuarios').find({
            escolaId,
            $or: [{ id: { $in: todosIds } }, { alunoRefId: { $in: todosIds } }]
        }).toArray();

        const mapaUsuarios = {};
        usuarios.forEach(u => {
            const info = { id: u.id, nome: u.nome || u.login || 'Membro', tipo: u.tipo || 'Aluno', avatar: u.avatar || null };
            if (u.id) mapaUsuarios[String(u.id)] = info;
            if (u.alunoRefId) mapaUsuarios[String(u.alunoRefId)] = info;
        });

        const likesDetalhados = likesIds.map(id => mapaUsuarios[String(id)] || { id, nome: 'Membro da Escola', tipo: 'Aluno', avatar: null });
        const dislikesDetalhados = dislikesIds.map(id => mapaUsuarios[String(id)] || { id, nome: 'Membro da Escola', tipo: 'Aluno', avatar: null });

        res.status(200).json({ success: true, likes: likesDetalhados, dislikes: dislikesDetalhados });
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar detalhes das reações.' }); }
});

router.delete('/posts/:postId/comentarios/:comentarioId', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const post = await database.collection('workspace_posts').findOne({ id: req.params.postId, escolaId });
        if (!post) return res.status(404).json({ error: 'Post não encontrado.' });

        const com = (post.comentarios || []).find(c => c.id === req.params.comentarioId);
        const ehAutor = com && ((com.autorId && String(com.autorId) === String(req.userId)) ||
            (req.usuarioNome && String(com.autorNome || '').trim().toLowerCase() === String(req.usuarioNome).trim().toLowerCase()));
        if (!ehEquipeWS(req) && !ehAutor) return res.status(403).json({ error: 'Sem permissão.' });

        await database.collection('workspace_posts').updateOne({ id: req.params.postId, escolaId }, { $pull: { comentarios: { id: req.params.comentarioId } } });
        workspaceStream.emit('evento_realtime', { type: 'POST_UPDATE', postId: req.params.postId, escolaId });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.put('/posts/:postId/comentarios/:comentarioId', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const post = await database.collection('workspace_posts').findOne({ id: req.params.postId, escolaId });
        if (!post) return res.status(404).json({ error: 'Post não encontrado.' });

        const com = (post.comentarios || []).find(c => c.id === req.params.comentarioId);
        const ehAutor = com && ((com.autorId && String(com.autorId) === String(req.userId)) ||
            (req.usuarioNome && String(com.autorNome || '').trim().toLowerCase() === String(req.usuarioNome).trim().toLowerCase()));
        if (!ehEquipeWS(req) && !ehAutor) return res.status(403).json({ error: 'Sem permissão.' });

        await database.collection('workspace_posts').updateOne(
            { id: req.params.postId, escolaId, "comentarios.id": req.params.comentarioId },
            { $set: { "comentarios.$.texto": req.body.texto } }
        );
        workspaceStream.emit('evento_realtime', { type: 'POST_UPDATE', postId: req.params.postId, escolaId });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

// ============================================================================
// 🔄 MOTOR DE AUTO-CURA RETROATIVA (ISOLADO POR ESCOLA)
// ============================================================================
const _autoCuraPorEscola = new Set();
async function executarAutoCuraRetroativa(database, escolaId) {
    if (!escolaId || _autoCuraPorEscola.has(escolaId)) return;
    _autoCuraPorEscola.add(escolaId);
    try {
        const [usuarios, alunos] = await Promise.all([
            database.collection('usuarios').find({ escolaId }).toArray(),
            database.collection('alunos').find({ escolaId }).toArray()
        ]);

        for (const u of usuarios) {
            const fichaAluno = alunos.find(a =>
                (u.alunoRefId && (String(a.id) === String(u.alunoRefId) || String(a._id) === String(u.alunoRefId))) ||
                (u.id && String(a.id) === String(u.id)) ||
                (u.login && a.login && String(a.login).toLowerCase().trim() === String(u.login).toLowerCase().trim())
            );

            const nomeEscolhido = String(u.nome || u.login || '').trim();
            const fotoAtual = u.avatar || (fichaAluno && fichaAluno.avatar) || null;

            if (fotoAtual) {
                if (!u.avatar) await database.collection('usuarios').updateOne({ id: u.id, escolaId }, { $set: { avatar: fotoAtual } });
                if (fichaAluno && !fichaAluno.avatar) await database.collection('alunos').updateOne({ id: fichaAluno.id, escolaId }, { $set: { avatar: fotoAtual } });
            }

            if (nomeEscolhido) {
                const variacoesAntigas = [
                    fichaAluno ? fichaAluno.nome : null,
                    u.login,
                    fichaAluno && fichaAluno.nome ? `${fichaAluno.nome.trim()} (@${nomeEscolhido})` : null
                ].map(n => String(n || '').trim()).filter(n => n && n.toLowerCase() !== nomeEscolhido.toLowerCase());

                const regexesAntigos = variacoesAntigas.map(n => new RegExp(`^\\s*${escapeRegexWS(n)}(?:\\s*\\(@.*\\))?\\s*$`, 'i'));
                const nomeEscapado = escapeRegexWS(nomeEscolhido);
                regexesAntigos.push(new RegExp(`^\\s*${nomeEscapado}\\s*\\(@.*\\)\\s*$`, 'i'));

                if (regexesAntigos.length > 0) {
                    const setNotiRemetente = { remetenteNome: nomeEscolhido };
                    if (fotoAtual) setNotiRemetente.remetenteAvatar = fotoAtual;

                    await database.collection('workspace_notificacoes').updateMany({ escolaId, remetenteNome: { $in: regexesAntigos } }, { $set: setNotiRemetente });
                    await database.collection('workspace_notificacoes').updateMany({ escolaId, destinatarioNome: { $in: regexesAntigos } }, { $set: { destinatarioNome: nomeEscolhido } });
                    await database.collection('workspace_posts').updateMany({ escolaId, autorNome: { $in: regexesAntigos } }, { $set: { autorNome: nomeEscolhido } });
                    await database.collection('workspace_chats').updateMany({ escolaId, autorNome: { $in: regexesAntigos } }, { $set: { autorNome: nomeEscolhido } });
                    await database.collection('workspace_entregas').updateMany({ escolaId, alunoNome: { $in: regexesAntigos } }, { $set: { alunoNome: nomeEscolhido } });
                    await database.collection('workspace_entregas_provas').updateMany({ escolaId, alunoNome: { $in: regexesAntigos } }, { $set: { alunoNome: nomeEscolhido } });
                }

                if (fotoAtual) {
                    await database.collection('workspace_notificacoes').updateMany(
                        { escolaId, remetenteNome: new RegExp(`^\\s*${nomeEscapado}\\s*$`, 'i') },
                        { $set: { remetenteNome: nomeEscolhido, remetenteAvatar: fotoAtual } }
                    );
                }

                await database.collection('workspace_ingles_stats').updateMany(
                    { userId: String(u.id), escolaId },
                    { $set: { nome: nomeEscolhido } }
                );
            }
        }
    } catch (e) {
        _autoCuraPorEscola.delete(escolaId);
        console.error("Aviso na Auto-Cura Retroativa:", e);
    }
}

router.get('/notificacoes/:nomeDono', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        await executarAutoCuraRetroativa(database, escolaId);

        const nomeRecebido = String(req.params.nomeDono || '').trim();
        const ehAlunoToken = !ehEquipeWS(req);
        const userIdReq = ehAlunoToken ? String(req.userId || '') : String(req.query.userId || req.userId || '').trim();
        const tipoReq = ehAlunoToken ? 'Aluno' : String(req.query.tipo || req.userTipo || '').trim();

        const [usuarios, alunos] = await Promise.all([
            database.collection('usuarios').find({ escolaId }).toArray(),
            database.collection('alunos').find({ escolaId }).toArray()
        ]);

        const mapaIdentidade = {};
        const mapaPorId = {};
        const registarVariacao = (chave, nomeEscolhidoAtual, avatarOficial) => {
            if (!chave) return;
            const k = String(chave).trim().toLowerCase();
            if (!k) return;
            const existente = mapaIdentidade[k];
            mapaIdentidade[k] = {
                nomeAtual: nomeEscolhidoAtual || (existente && existente.nomeAtual),
                avatar: avatarOficial || (existente && existente.avatar) || null
            };
        };

        alunos.forEach(a => {
            const k = String(a.nome || '').trim().toLowerCase();
            if (k) registarVariacao(a.nome, a.nome.trim(), a.avatar || null);
            if (a.id) mapaPorId[String(a.id)] = { nomeAtual: String(a.nome || '').trim(), avatar: a.avatar || null };
        });

        usuarios.forEach(u => {
            const fichaAluno = alunos.find(a =>
                (u.alunoRefId && (String(a.id) === String(u.alunoRefId) || String(a._id) === String(u.alunoRefId))) ||
                (u.id && String(a.id) === String(u.id)) ||
                (u.login && a.login && String(a.login).toLowerCase().trim() === String(u.login).toLowerCase().trim()) ||
                (u.nome && a.nome && String(a.nome).toLowerCase().trim() === String(u.nome).toLowerCase().trim())
            );
            const nomeEscolhido = String(u.nome || (fichaAluno && fichaAluno.nome) || u.login || '').trim();
            const avatarAtual = u.avatar || (fichaAluno && fichaAluno.avatar) || null;

            if (u.id) mapaPorId[String(u.id)] = { nomeAtual: nomeEscolhido, avatar: avatarAtual };
            if (u.alunoRefId) mapaPorId[String(u.alunoRefId)] = { nomeAtual: nomeEscolhido, avatar: avatarAtual };
            registarVariacao(u.nome, nomeEscolhido, avatarAtual);
            registarVariacao(u.login, nomeEscolhido, avatarAtual);
            if (fichaAluno && fichaAluno.nome) {
                mapaIdentidade[String(fichaAluno.nome).trim().toLowerCase()] = {
                    nomeAtual: nomeEscolhido,
                    avatar: avatarAtual || mapaIdentidade[String(fichaAluno.nome).trim().toLowerCase()]?.avatar || null
                };
            }
        });

        let userDono = userIdReq ? usuarios.find(u => String(u.id) === userIdReq || String(u.alunoRefId) === userIdReq) : null;
        if (!userDono) {
            userDono = usuarios.find(u => {
                const mesmo = String(u.nome || '').trim().toLowerCase() === nomeRecebido.toLowerCase() ||
                    String(u.login || '').trim().toLowerCase() === nomeRecebido.toLowerCase();
                if (!mesmo) return false;
                if (tipoReq) return String(u.tipo || 'Aluno').toLowerCase() === tipoReq.toLowerCase();
                return true;
            });
        }

        const cargoDono = tipoReq || (userDono && userDono.tipo) || 'Aluno';
        const ehAluno = String(cargoDono).toLowerCase() === 'aluno';

        let alunoDono = null;
        if (ehAluno) {
            if (userDono && userDono.alunoRefId) {
                alunoDono = alunos.find(a => String(a.id) === String(userDono.alunoRefId) || String(a._id) === String(userDono.alunoRefId));
            }
            if (!alunoDono && userIdReq) alunoDono = alunos.find(a => String(a.id) === userIdReq);
            if (alunoDono && !ehAlunoAtivo(alunoDono)) return res.status(200).json([]);
        }

        const nomesDoDono = new Set([nomeRecebido]);
        if (userDono) {
            if (userDono.nome) nomesDoDono.add(userDono.nome.trim());
            if (userDono.login) nomesDoDono.add(userDono.login.trim());
            if (alunoDono && alunoDono.nome) nomesDoDono.add(alunoDono.nome.trim());
        }

        const regexesDono = Array.from(nomesDoDono).filter(Boolean).map(n => new RegExp(`^\\s*${escapeRegexWS(n)}\\s*$`, 'i'));

        const notificacoesBrutas = await database.collection('workspace_notificacoes').find({
            escolaId,
            $or: [
                { destinatarioNome: { $in: regexesDono } },
                { loginDestino: { $in: regexesDono } },
                ...(userIdReq ? [{ destinatarioId: userIdReq }] : [])
            ],
            lida: false
        }).sort({ data: -1 }).limit(60).toArray();

        const idsProfessores = new Set(usuarios.filter(u => u.tipo === 'Professor' || u.tipo === 'Gestor').map(u => String(u.id)));
        const nomesProfessores = new Set(
            usuarios.filter(u => u.tipo === 'Professor' || u.tipo === 'Gestor')
                .flatMap(u => [String(u.nome || '').trim().toLowerCase(), String(u.login || '').trim().toLowerCase()])
                .filter(Boolean)
        );

        const notificacoesIsoladas = notificacoesBrutas.filter(n => {
            if (n.destinatarioId && userIdReq && String(n.destinatarioId) !== userIdReq) return false;
            if (ehAluno) {
                if (n.destinatarioTipo && String(n.destinatarioTipo).toLowerCase() !== 'aluno') return false;
                if (n.destinatarioId && idsProfessores.has(String(n.destinatarioId))) return false;
                if (['lousa_espera', 'acesso_online'].includes(n.origem)) return false;
                const msgLower = String(n.mensagem || '').toLowerCase();
                if (msgLower.includes('enviou o exercício intitulado') || msgLower.includes('já está disponível na área de exercícios')) return false;

                const destLower = String(n.destinatarioNome || '').trim().toLowerCase();
                const meuLoginLower = String(userDono?.login || '').trim().toLowerCase();
                if (nomesProfessores.has(destLower) && destLower !== meuLoginLower && !n.destinatarioId) {
                    if (n.origem === 'tarefa' && !msgLower.includes('agendou') && !msgLower.includes('atualizou') && !msgLower.includes('modificações')) return false;
                }
            }
            return true;
        });

        const notificacoesCuradas = notificacoesIsoladas.map(n => {
            const remBruto = String(n.remetenteNome || '').trim();
            const matchApelido = remBruto.match(/^(.*?)\s*\(@([^)]+)\)\s*$/);
            const parteNomeCompleto = matchApelido ? matchApelido[1].trim().toLowerCase() : remBruto.toLowerCase();
            const parteApelido = matchApelido ? matchApelido[2].trim().toLowerCase() : null;

            const infoRem = (n.remetenteId && mapaPorId[String(n.remetenteId)])
                || (parteApelido && mapaIdentidade[parteApelido])
                || mapaIdentidade[parteNomeCompleto]
                || mapaIdentidade[remBruto.toLowerCase()]
                || null;

            if (infoRem) {
                return { ...n, remetenteNome: infoRem.nomeAtual || (matchApelido ? matchApelido[2].trim() : n.remetenteNome), remetenteAvatar: infoRem.avatar || n.remetenteAvatar || null };
            }
            if (matchApelido) return { ...n, remetenteNome: matchApelido[2].trim() };
            return n;
        });

        res.status(200).json(notificacoesCuradas);
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.put('/notificacoes/:id/ler', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_notificacoes').updateOne(
            { id: req.params.id, escolaId: obterEscolaWS(req) },
            { $set: { lida: true } }
        );
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.put('/notificacoes/usuario/:nomeDono/ler-todas', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const nomeLimpo = escapeRegexWS(String(req.params.nomeDono || '').trim());
        const regexNome = new RegExp(`^${nomeLimpo}$`, 'i');
        await database.collection('workspace_notificacoes').updateMany(
            {
                escolaId,
                $or: [{ destinatarioNome: { $regex: regexNome } }, { loginDestino: { $regex: regexNome } }],
                lida: false
            },
            { $set: { lida: true } }
        );
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao limpar notificações.' }); }
});

// ============================================================================
// ⚙️ PERFIL (SEMPRE VINCULADO AO PRÓPRIO req.userId DO JWT)
// ============================================================================
router.put('/perfil', verificarToken, async (req, res) => {
    try {
        const { senhaAtual, novaSenha } = req.body || {};
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();

        const senhaLimpa = String(senhaAtual || '').trim();
        const novaSenhaLimpa = String(novaSenha || '').trim();

        if (!senhaLimpa || !novaSenhaLimpa) return res.status(400).json({ error: 'Preencha a senha atual e a nova senha.' });
        if (novaSenhaLimpa.length < 6) return res.status(400).json({ error: 'A nova senha deve ter pelo menos 6 caracteres.' });

        const user = await database.collection('usuarios').findOne({ id: userId, escolaId });
        if (!user) return res.status(404).json({ error: 'Conta de acesso não encontrada.' });

        let bcrypt;
        try { bcrypt = require('bcrypt'); } catch (e) { try { bcrypt = require('bcryptjs'); } catch (e2) { bcrypt = null; } }

        let senhaCorreta = false;
        let novaSenhaParaGuardar = novaSenhaLimpa;

        if (bcrypt && user.senha && String(user.senha).startsWith('$2')) {
            senhaCorreta = await bcrypt.compare(senhaLimpa, user.senha);
            if (senhaCorreta) novaSenhaParaGuardar = await bcrypt.hash(novaSenhaLimpa, 10);
        } else {
            const senhasValidas = [String(user.senha || '').trim(), String(user.senha_provisoria || '').trim(), String(user.senhaProvisoria || '').trim()].filter(Boolean);
            senhaCorreta = senhasValidas.includes(senhaLimpa) || senhasValidas.includes(String(Number(senhaLimpa)));
            if (senhaCorreta && bcrypt) novaSenhaParaGuardar = await bcrypt.hash(novaSenhaLimpa, 10);
        }

        if (!senhaCorreta) return res.status(400).json({ error: 'A senha atual está incorreta. Verifique e tente novamente.' });

        const updateDoc = { $set: { senha: novaSenhaParaGuardar }, $unset: { senha_provisoria: "", senhaProvisoria: "" } };
        await database.collection('usuarios').updateOne({ id: userId, escolaId }, updateDoc);

        if (user.alunoRefId) {
            await database.collection('alunos').updateOne({ id: String(user.alunoRefId), escolaId }, updateDoc);
        }

        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro interno ao tentar atualizar a senha.' }); }
});

router.put('/perfil/avatar', verificarToken, async (req, res) => {
    try {
        const { avatarUrl } = req.body || {};
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();

        const user = await database.collection('usuarios').findOne({ id: userId, escolaId });
        if (!user) return res.status(404).json({ error: 'Usuário não encontrado.' });

        await database.collection('usuarios').updateOne({ id: userId, escolaId }, { $set: { avatar: avatarUrl } });
        if (user.alunoRefId) {
            await database.collection('alunos').updateOne({ id: String(user.alunoRefId), escolaId }, { $set: { avatar: avatarUrl } });
        }

        const nomeAtual = user.nome || user.login;
        if (global.workspaceStream && nomeAtual) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'PERFIL_ATUALIZADO',
                userId,
                nomeAntigo: nomeAtual,
                novoNome: nomeAtual,
                login: user.login || '',
                avatar: avatarUrl,
                escolaId
            });
        }

        res.status(200).json({ success: true, avatar: avatarUrl });
    } catch (error) { res.status(500).json({ error: 'Erro ao guardar a foto de perfil.' }); }
});

router.get('/perfil/info/:identificador', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const idBusca = req.params.identificador;

        const user = await database.collection('usuarios').findOne({ escolaId, $or: [{ id: idBusca }, { nome: idBusca }, { login: idBusca }] });
        const aluno = await database.collection('alunos').findOne({
            escolaId,
            $or: [{ id: idBusca }, { nome: idBusca }, { login: idBusca }, ...(user && user.alunoRefId ? [{ id: String(user.alunoRefId) }] : [])]
        });

        if (aluno && !ehAlunoAtivo(aluno)) {
            return res.status(403).json({ error: 'Matrícula inativa.', revogado: true });
        }

        const perfilFinal = user || aluno;
        if (perfilFinal) {
            const stats = perfilFinal.arenaStats || user?.arenaStats || aluno?.arenaStats || null;
            const nomeEscolhido = (user && user.nome) ? user.nome : (perfilFinal.nome || perfilFinal.login || 'Utilizador');
            const avatarReal = (user && user.avatar !== undefined) ? user.avatar : (aluno && aluno.avatar ? aluno.avatar : null);
            const turmaAtual = (aluno && aluno.turma) ? aluno.turma : (user && user.turma ? user.turma : null);
            const turmasAtuais = (aluno && aluno.turmas) ? aluno.turmas : (user && user.turmas ? user.turmas : null);

            res.status(200).json({
                success: true,
                id: user ? user.id : perfilFinal.id,
                alunoRefId: (user && user.alunoRefId) ? user.alunoRefId : (aluno ? aluno.id : null),
                nome: nomeEscolhido,
                login: user ? user.login : perfilFinal.login,
                bio: (user && user.bio !== undefined) ? user.bio : (perfilFinal.bio || "A evoluir e a participar ativamente na nossa comunidade de aprendizagem."),
                tipo: perfilFinal.tipo || "Aluno",
                avatar: avatarReal,
                turma: turmaAtual,
                turmas: turmasAtuais,
                arenaStats: stats
            });
        } else {
            res.status(404).json({ error: 'Usuário não encontrado.', revogado: true });
        }
    } catch (error) { res.status(500).json({ error: 'Erro ao buscar perfil.' }); }
});

router.put('/perfil/bio', verificarToken, async (req, res) => {
    try {
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();
        const bioSegura = String(req.body?.bio || '').substring(0, 150);

        await database.collection('usuarios').updateOne({ id: userId, escolaId }, { $set: { bio: bioSegura } });
        res.status(200).json({ success: true, bio: bioSegura });
    } catch (error) { res.status(500).json({ error: 'Erro ao atualizar a frase de perfil.' }); }
});

router.put('/perfil/nome', verificarToken, async (req, res) => {
    try {
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        const nomeLimpo = String(req.body?.novoNome || '').trim();
        if (!userId || !nomeLimpo) return res.status(400).json({ error: 'Faltam dados obrigatórios para atualizar o nome.' });

        const database = await connectDB();
        const userAntigo = await database.collection('usuarios').findOne({ id: userId, escolaId });
        if (!userAntigo) return res.status(404).json({ error: 'Usuário não encontrado.' });

        const nomeAntigo = userAntigo.nome || userAntigo.login;
        const loginUsuario = userAntigo.login;

        await database.collection('usuarios').updateOne({ id: userId, escolaId }, { $set: { nome: nomeLimpo } });

        const nomesAnteriores = [nomeAntigo, loginUsuario].filter(Boolean);
        if (nomesAnteriores.length > 0) {
            await database.collection('workspace_posts').updateMany({ escolaId, autorNome: { $in: nomesAnteriores } }, { $set: { autorNome: nomeLimpo } });
            await database.collection('workspace_posts').updateMany(
                { escolaId, "comentarios.autorNome": { $in: nomesAnteriores } },
                { $set: { "comentarios.$[elem].autorNome": nomeLimpo } },
                { arrayFilters: [{ "elem.autorNome": { $in: nomesAnteriores } }] }
            );
            await database.collection('workspace_chats').updateMany({ escolaId, autorNome: { $in: nomesAnteriores } }, { $set: { autorNome: nomeLimpo } });
            await database.collection('workspace_notificacoes').updateMany({ escolaId, remetenteNome: { $in: nomesAnteriores } }, { $set: { remetenteNome: nomeLimpo } });
            await database.collection('workspace_notificacoes').updateMany({ escolaId, destinatarioNome: { $in: nomesAnteriores } }, { $set: { destinatarioNome: nomeLimpo } });
        }

        await database.collection('workspace_ingles_stats').updateMany({ userId, escolaId }, { $set: { nome: nomeLimpo } });

        let avatarAtual = userAntigo.avatar || null;
        if (!avatarAtual && userAntigo.alunoRefId) {
            const fichaAluno = await database.collection('alunos').findOne({ id: String(userAntigo.alunoRefId), escolaId });
            if (fichaAluno && fichaAluno.avatar) avatarAtual = fichaAluno.avatar;
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'PERFIL_ATUALIZADO',
                userId,
                nomeAntigo,
                novoNome: nomeLimpo,
                login: loginUsuario || '',
                avatar: avatarAtual,
                escolaId
            });
        }

        res.status(200).json({ success: true, nomeAntigo, novoNome: nomeLimpo, avatar: avatarAtual });
    } catch (error) {
        console.error("Erro ao atualizar o nome:", error);
        res.status(500).json({ error: 'Erro interno ao atualizar o nome na Base de Dados.' });
    }
});

// ============================================================================
// 💬 GESTÃO DE FEEDBACKS DO PROFESSOR E ENTREGAS (RBAC + ESCOLA)
// ============================================================================
router.put('/entregas/:entregaId/feedback/:feedbackId', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        await database.collection('workspace_entregas').updateOne(
            { id: req.params.entregaId, escolaId, "feedbacks.id": req.params.feedbackId },
            { $set: { "feedbacks.$.texto": req.body.texto } }
        );
        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'NOVO_FEEDBACK', entregaId: req.params.entregaId, escolaId });
        }
        res.status(200).json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Erro ao editar feedback.' }); }
});

router.delete('/entregas/:entregaId/feedback/:feedbackId', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        await database.collection('workspace_entregas').updateOne(
            { id: req.params.entregaId, escolaId },
            { $pull: { feedbacks: { id: req.params.feedbackId } } }
        );
        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'NOVO_FEEDBACK', entregaId: req.params.entregaId, escolaId });
        }
        res.status(200).json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Erro ao apagar feedback.' }); }
});

router.post('/entregas', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const novaEntrega = {
            ...req.body,
            id: crypto.randomUUID(),
            escolaId,
            alunoId: ehEquipeWS(req) ? (req.body.alunoId || req.userId) : String(req.userId),
            dataEntrega: new Date().toISOString()
        };
        await database.collection('workspace_entregas').insertOne(novaEntrega);

        try {
            const nomeAluno = novaEntrega.alunoNome || req.usuarioNome || 'Um aluno';
            const tituloTarefa = novaEntrega.eventoTitulo || 'uma tarefa';
            const turmaNome = novaEntrega.turmaNome || 'a sua turma';

            const professoresEGestores = await database.collection('usuarios').find({
                escolaId,
                tipo: { $in: ['Professor', 'Gestor'] }
            }).toArray();

            if (professoresEGestores.length > 0) {
                const nomesDestinatarios = [];
                const notificacoesArray = professoresEGestores.map(prof => {
                    const nomeProf = prof.nome || prof.login;
                    if (nomeProf) nomesDestinatarios.push(nomeProf);
                    return {
                        id: crypto.randomUUID(),
                        escolaId,
                        destinatarioId: String(prof.id || ''),
                        destinatarioTipo: prof.tipo || 'Professor',
                        destinatarioNome: nomeProf,
                        remetenteNome: nomeAluno,
                        mensagem: `da turma de <strong>${turmaNome}</strong>, enviou o exercício intitulado <strong>"${tituloTarefa}"</strong> e já está disponível na área de exercícios. Confira 👀`,
                        origem: 'tarefa',
                        origemId: novaEntrega.eventoId,
                        destinoNome: turmaNome,
                        lida: false,
                        data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await database.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    workspaceStream.emit('evento_realtime', {
                        type: 'NOVA_NOTIFICACAO',
                        destinatarios: nomesDestinatarios,
                        destinatariosTipo: 'Professor',
                        escolaId
                    });
                }
            }
        } catch (erroNoti) {}

        res.status(201).json({ success: true, entrega: novaEntrega });
    } catch (error) { res.status(500).json({ error: 'Erro interno.' }); }
});

router.get('/entregas/verificar/:eventoId/:alunoId', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const alunoIdAlvo = ehEquipeWS(req) ? req.params.alunoId : String(req.userId);
        const entrega = await database.collection('workspace_entregas').findOne({
            eventoId: req.params.eventoId,
            alunoId: alunoIdAlvo,
            escolaId
        });
        res.status(200).json(entrega ? { entregue: true, detalhes: entrega } : { entregue: false });
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.get('/entregas/tarefa/:eventoId', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const entregas = await database.collection('workspace_entregas')
            .find({ eventoId: req.params.eventoId, escolaId: obterEscolaWS(req) })
            .sort({ dataEntrega: -1 })
            .toArray();
        res.status(200).json(entregas);
    } catch (error) { res.status(500).json({ error: 'Erro.' }); }
});

router.get('/entregas/:id', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const entrega = await db.collection('workspace_entregas').findOne({ id: req.params.id, escolaId: obterEscolaWS(req) });
        if (!entrega) return res.status(404).json({ error: 'Entrega não encontrada' });
        if (!ehEquipeWS(req) && String(entrega.alunoId) !== String(req.userId)) {
            return res.status(403).json({ error: 'Acesso negado.' });
        }
        res.status(200).json({ success: true, entrega });
    } catch (error) { res.status(500).json({ error: 'Erro ao buscar entrega.' }); }
});

router.post('/entregas/:id/feedback', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const { texto, professorNome } = req.body || {};
        const entregaId = req.params.id;

        const entrega = await db.collection('workspace_entregas').findOne({ id: entregaId, escolaId });
        if (!entrega) return res.status(404).json({ error: 'Entrega não encontrada.' });

        const novoFeedback = { id: crypto.randomUUID(), autorNome: professorNome || req.usuarioNome || 'Professor', texto, data: new Date().toISOString() };
        await db.collection('workspace_entregas').updateOne({ id: entregaId, escolaId }, { $push: { feedbacks: novoFeedback } });

        const notificacao = {
            id: 'notif_fb_' + crypto.randomUUID(),
            escolaId,
            destinatarioNome: entrega.alunoNome,
            remetenteNome: novoFeedback.autorNome,
            mensagem: `avaliou e enviou um feedback no seu exercício: "${entrega.eventoTitulo}"`,
            origem: 'feedback_tarefa',
            origemId: `${entrega.eventoId}|${entrega.id}`,
            destinoNome: 'Área de Exercícios',
            lida: false,
            data: new Date().toISOString()
        };
        await db.collection('workspace_notificacoes').insertOne(notificacao);

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: [entrega.alunoNome], escolaId });
            global.workspaceStream.emit('evento_realtime', { type: 'NOVO_FEEDBACK', entregaId, feedback: novoFeedback, escolaId });
        }

        res.status(201).json({ success: true, feedback: novoFeedback });
    } catch (error) { res.status(500).json({ error: 'Erro interno.' }); }
});

// ============================================================================
// 🎭 RADAR DE AVATARES (ISOLADO POR ESCOLA)
// ============================================================================
router.get('/avatars', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        await executarAutoCuraRetroativa(database, escolaId);

        const mapaAvatars = {};
        const [alunosTodos, usuariosTodos] = await Promise.all([
            database.collection('alunos').find({ escolaId }).toArray(),
            database.collection('usuarios').find({ escolaId }).toArray()
        ]);
        const alunos = alunosTodos.filter(ehAlunoAtivo);
        const idsAlunosInativos = new Set(alunosTodos.filter(a => !ehAlunoAtivo(a)).map(a => String(a.id)));
        const usuarios = usuariosTodos.filter(u => !(u.alunoRefId && idsAlunosInativos.has(String(u.alunoRefId))));

        const guardarFotoSegura = (chave, urlFoto) => {
            if (!chave || !urlFoto) return;
            const k = String(chave).trim();
            if (k) mapaAvatars[k] = urlFoto;
        };

        alunos.forEach(aluno => {
            if (aluno.avatar) {
                guardarFotoSegura(aluno.nome, aluno.avatar);
                guardarFotoSegura(aluno.login, aluno.avatar);
            }
        });

        usuarios.forEach(u => {
            const fichaAluno = alunos.find(a =>
                (u.alunoRefId && (String(a.id) === String(u.alunoRefId) || String(a._id) === String(u.alunoRefId))) ||
                (u.id && String(a.id) === String(u.id)) ||
                (u.login && a.login && String(a.login).toLowerCase().trim() === String(u.login).toLowerCase().trim()) ||
                (u.nome && a.nome && String(a.nome).toLowerCase().trim() === String(u.nome).toLowerCase().trim())
            );
            const fotoFinal = u.avatar || (fichaAluno && fichaAluno.avatar) || null;
            if (fotoFinal) {
                guardarFotoSegura(u.nome, fotoFinal);
                guardarFotoSegura(u.login, fotoFinal);
                if (fichaAluno && fichaAluno.nome) {
                    guardarFotoSegura(fichaAluno.nome, fotoFinal);
                    if (u.nome) guardarFotoSegura(`${fichaAluno.nome.trim()} (@${u.nome.trim()})`, fotoFinal);
                }
            }
        });

        res.status(200).json(mapaAvatars);
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar o diretório de utilizadores.' }); }
});

// ============================================================================
// 📝 CRIAR E GERIR TAREFAS / EXERCÍCIOS (RESTRITO À EQUIPE + ESCOLA)
// ============================================================================
router.post('/eventos', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const novoEvento = { ...req.body, id: crypto.randomUUID(), escolaId, dataCriacao: new Date().toISOString() };
        await db.collection('eventos').insertOne(novoEvento);

        try {
            const tituloTarefa = req.body.titulo || 'Novo Exercício';
            const autorDaTarefa = req.body.autorNome || req.usuarioNome || 'Professor';
            const destinoTarefa = req.body.turma || 'global';
            const destinoNomeTarefa = req.body.turmaNome || 'Geral';

            const alunos = (await db.collection('alunos').find({ escolaId }).toArray()).filter(ehAlunoAtivo);
            const alunosAlvo = destinoTarefa === 'global'
                ? alunos
                : alunos.filter(a => {
                    const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                    return minhasTurmas.some(t => String(t).toLowerCase() === String(destinoTarefa).toLowerCase() || String(t).toLowerCase() === String(destinoNomeTarefa).toLowerCase());
                });

            if (alunosAlvo.length > 0) {
                const nomesDestinatarios = [];
                const notificacoesArray = alunosAlvo.map(aluno => {
                    const nomeAluno = aluno.nome || aluno.login;
                    if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                    return {
                        id: 'notif_' + crypto.randomUUID(),
                        escolaId,
                        destinatarioNome: nomeAluno,
                        remetenteNome: autorDaTarefa,
                        mensagem: `agendou um novo exercício: "${tituloTarefa}"`,
                        origem: 'tarefa',
                        origemId: novoEvento.id,
                        destinoNome: destinoNomeTarefa,
                        lida: false,
                        data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    if (global.workspaceStream) {
                        global.workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: nomesDestinatarios, escolaId });
                    }
                }
            }
        } catch (erroNotificacao) {}

        res.status(201).json({ success: true, evento: novoEvento });
    } catch (error) { res.status(500).json({ error: 'Erro ao registar a atividade no servidor.' }); }
});

router.put('/eventos/:id', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const eventoId = req.params.id;
        const eventoOriginal = await database.collection('eventos').findOne({ id: eventoId, escolaId });
        if (!eventoOriginal) return res.status(404).json({ error: 'Atividade não encontrada.' });

        const updateFields = {};
        if (req.body.titulo) updateFields.titulo = req.body.titulo;
        if (req.body.data) updateFields.data = req.body.data;
        if (req.body.turma) updateFields.turma = req.body.turma;
        if (req.body.turmaNome) updateFields.turmaNome = req.body.turmaNome;
        if (req.body.descricao !== undefined) updateFields.descricao = req.body.descricao;
        if (req.body.anexoUrl !== undefined) updateFields.anexoUrl = req.body.anexoUrl;

        await database.collection('eventos').updateOne({ id: eventoId, escolaId }, { $set: updateFields });

        try {
            const entregasAnteriores = await database.collection('workspace_entregas').find({ eventoId, escolaId }).toArray();
            const alunosQueEntregaramIds = entregasAnteriores.map(e => String(e.alunoId));
            const alunosQueEntregaramNomes = entregasAnteriores.map(e => e.alunoNome);

            if (entregasAnteriores.length > 0) {
                await database.collection('workspace_entregas').deleteMany({ eventoId, escolaId });
            }

            const autorDaTarefa = eventoOriginal.autorNome || req.usuarioNome || 'Professor';
            const tituloNovo = req.body.titulo || eventoOriginal.titulo || 'Exercício Atualizado';
            const turmaAlvo = req.body.turma || eventoOriginal.turma || 'global';

            const todosAlunos = (await database.collection('alunos').find({ escolaId }).toArray()).filter(ehAlunoAtivo);
            const alunosDaTurma = todosAlunos.filter(a => {
                if (turmaAlvo === 'global') return true;
                const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                return minhasTurmas.some(t => String(t).toLowerCase() === String(turmaAlvo).toLowerCase() || String(t).toLowerCase() === String(req.body.turmaNome || eventoOriginal.turmaNome).toLowerCase());
            });

            const notificacoesArray = [];
            const destinatariosGeral = [];
            alunosDaTurma.forEach(aluno => {
                const nomeAluno = aluno.nome || aluno.login;
                if (!nomeAluno) return;
                destinatariosGeral.push(nomeAluno);
                const jaTinhaEntregue = alunosQueEntregaramIds.includes(String(aluno.id)) || alunosQueEntregaramNomes.includes(nomeAluno);
                const mensagemAviso = jaTinhaEntregue
                    ? `fez modificações estruturais no exercício <strong>"${tituloNovo}"</strong>. <span style="color:#e74c3c;">A sua entrega anterior foi anulada. Por favor, leia as novas instruções e refaça a atividade.</span>`
                    : `atualizou as instruções e regras do exercício <strong>"${tituloNovo}"</strong>. Confirme as novidades antes de enviar!`;

                notificacoesArray.push({
                    id: 'notif_upd_' + crypto.randomUUID(),
                    escolaId,
                    destinatarioNome: nomeAluno,
                    remetenteNome: autorDaTarefa,
                    mensagem: mensagemAviso,
                    origem: 'tarefa',
                    origemId: eventoId,
                    destinoNome: req.body.turmaNome || eventoOriginal.turmaNome || 'Geral',
                    lida: false,
                    data: new Date().toISOString()
                });
            });

            if (notificacoesArray.length > 0) {
                await database.collection('workspace_notificacoes').insertMany(notificacoesArray);
                if (global.workspaceStream) global.workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: destinatariosGeral, escolaId });
            }
        } catch (erroLogica) {}

        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao processar edição da atividade.' }); }
});

router.delete('/eventos/:id', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        await database.collection('eventos').deleteOne({ id: req.params.id, escolaId });
        await database.collection('workspace_entregas').deleteMany({ eventoId: req.params.id, escolaId });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao apagar o exercício.' }); }
});

// ============================================================================
// 🧹 ROTAS DE DESTRUIÇÃO E REATIVAÇÃO (RBAC + ESCOLA)
// ============================================================================
router.delete('/chat/:turmaId/mensagens/massa', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const { ids } = req.body || {};
        if (!Array.isArray(ids) || ids.length === 0) return res.status(400).json({ error: 'Nenhuma mensagem selecionada.' });

        await database.collection('workspace_chats').deleteMany({
            id: { $in: ids },
            turmaId: req.params.turmaId,
            $or: [{ escolaId }, { escolaId: { $exists: false } }]
        });
        workspaceStream.emit('evento_realtime', { type: 'MSG_APAGADA_MASSA', turmaId: req.params.turmaId, mensagensIds: ids, escolaId });
        res.status(200).json({ success: true, message: "Mensagens apagadas com sucesso!" });
    } catch (error) { res.status(500).json({ error: 'Erro interno.' }); }
});

router.delete('/chat/:turmaId/mensagem/:mensagemId', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const msg = await database.collection('workspace_chats').findOne({
            id: req.params.mensagemId,
            turmaId: req.params.turmaId,
            $or: [{ escolaId }, { escolaId: { $exists: false } }]
        });
        if (!msg) return res.status(404).json({ error: 'Mensagem não encontrada.' });

        const ehAutor = (msg.autorId && String(msg.autorId) === String(req.userId)) ||
            (req.usuarioNome && String(msg.autorNome || '').trim().toLowerCase() === String(req.usuarioNome).trim().toLowerCase());
        if (!ehEquipeWS(req) && !ehAutor) return res.status(403).json({ error: 'Sem permissão.' });

        await database.collection('workspace_chats').deleteOne({ _id: msg._id });
        workspaceStream.emit('evento_realtime', { type: 'MSG_APAGADA', turmaId: req.params.turmaId, mensagemId: req.params.mensagemId, escolaId });
        res.status(200).json({ success: true, message: "Mensagem apagada com sucesso!" });
    } catch (error) { res.status(500).json({ error: 'Erro ao apagar a mensagem do chat.' }); }
});

router.delete('/chat/:turmaId/limpar', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const turmaId = String(req.params.turmaId || '').trim();
        const filtroLimpar = ['global', 'geral'].includes(turmaId.toLowerCase())
            ? { turmaId, escolaId }
            : { turmaId, $or: [{ escolaId }, { escolaId: { $exists: false } }] };

        await database.collection('workspace_chats').deleteMany(filtroLimpar);
        workspaceStream.emit('evento_realtime', { type: 'SALA_UPDATE', turmaId, escolaId });
        res.status(200).json({ success: true, message: "Chat limpo com sucesso!" });
    } catch (error) { res.status(500).json({ error: 'Erro ao limpar o chat.' }); }
});

router.delete('/entregas/:entregaId', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_entregas').deleteOne({ id: req.params.entregaId, escolaId: obterEscolaWS(req) });
        res.status(200).json({ success: true, message: "Acesso reativado!" });
    } catch (error) { res.status(500).json({ error: 'Erro ao reativar aluno.' }); }
});

router.delete('/avaliacoes/:id/entregas', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_entregas').deleteMany({ avaliacaoId: req.params.id, escolaId: obterEscolaWS(req) });
        res.status(200).json({ success: true, message: "Sala reativada para todos!" });
    } catch (error) { res.status(500).json({ error: 'Erro ao limpar presenças.' }); }
});

// ============================================================================
// 🧰 BAÚ DAS MEMÓRIAS (SEMPRE VINCULADO AO PRÓPRIO req.userId)
// ============================================================================
router.get('/bau/notas', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const notas = await database.collection('workspace_bau_notas')
            .find({ usuarioId: String(req.userId) })
            .sort({ dataAtualizacao: -1 })
            .toArray();
        res.status(200).json({ dados: notas });
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar notas.' }); }
});

router.post('/bau/notas', verificarToken, async (req, res) => {
    try {
        const { titulo, texto } = req.body || {};
        const database = await connectDB();
        const novaNota = {
            id: crypto.randomUUID(),
            escolaId: obterEscolaWS(req),
            usuarioId: String(req.userId),
            titulo: titulo || 'Nota sem título',
            texto: texto || '',
            dataCriacao: new Date().toISOString(),
            dataAtualizacao: new Date().toISOString()
        };
        await database.collection('workspace_bau_notas').insertOne(novaNota);
        res.status(201).json({ success: true, nota: novaNota });
    } catch (error) { res.status(500).json({ error: 'Erro ao criar nota.' }); }
});

router.put('/bau/notas/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_notas').updateOne(
            { id: req.params.id, usuarioId: String(req.userId) },
            { $set: { titulo: req.body.titulo, texto: req.body.texto, dataAtualizacao: new Date().toISOString() } }
        );
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao atualizar nota.' }); }
});

router.delete('/bau/notas/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_notas').deleteOne({ id: req.params.id, usuarioId: String(req.userId) });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao apagar nota.' }); }
});

router.get('/bau/alarmes', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const alarmes = await database.collection('workspace_bau_alarmes')
            .find({ usuarioId: String(req.userId) })
            .sort({ tempoDisparo: 1 })
            .toArray();
        res.status(200).json({ dados: alarmes });
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar alarmes.' }); }
});

router.post('/bau/alarmes', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const novoAlarme = {
            id: crypto.randomUUID(),
            escolaId: obterEscolaWS(req),
            usuarioId: String(req.userId),
            mensagem: req.body.mensagem,
            tempoDisparo: req.body.tempoDisparo,
            criadoEm: new Date().toISOString()
        };
        await database.collection('workspace_bau_alarmes').insertOne(novoAlarme);
        res.status(201).json({ success: true, id: novoAlarme.id });
    } catch (error) { res.status(500).json({ error: 'Erro ao criar alarme.' }); }
});

router.put('/bau/alarmes/:id/disparado', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_alarmes').updateOne(
            { id: req.params.id, usuarioId: String(req.userId) },
            { $set: { disparado: true } }
        );
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao atualizar alarme.' }); }
});

router.delete('/bau/alarmes/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_alarmes').deleteOne({ id: req.params.id, usuarioId: String(req.userId) });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao apagar alarme.' }); }
});

// MATERIAIS (GESTÃO RESTRITA À EQUIPE + ISOLAMENTO POR ESCOLA)
router.post('/materiais', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const novoMaterial = { ...req.body, id: req.body.id || crypto.randomUUID(), escolaId };
        await db.collection('workspace_materiais').insertOne(novoMaterial);

        try {
            const destino = novoMaterial.destino || 'global';
            const autor = novoMaterial.autorNome || req.usuarioNome || 'Professor';
            const tituloMat = novoMaterial.titulo || 'Novo Material';

            const alunos = (await db.collection('alunos').find({ escolaId }).toArray()).filter(ehAlunoAtivo);
            const alunosAlvo = (destino === 'global' || (Array.isArray(destino) && destino.includes('global')))
                ? alunos
                : alunos.filter(a => {
                    const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                    if (Array.isArray(destino)) return minhasTurmas.some(t => destino.includes(String(t)) || (Array.isArray(novoMaterial.destinoNome) && novoMaterial.destinoNome.includes(String(t))));
                    return minhasTurmas.some(t => String(t).toLowerCase() === String(destino).toLowerCase() || String(t).toLowerCase() === String(novoMaterial.destinoNome).toLowerCase());
                });

            if (alunosAlvo.length > 0) {
                const nomesDestinatarios = [];
                const nomeDestinoAmigavel = Array.isArray(novoMaterial.destinoNome) ? novoMaterial.destinoNome.join(', ') : (novoMaterial.destinoNome || 'Geral');
                const notificacoesArray = alunosAlvo.map(aluno => {
                    const nomeAluno = aluno.nome || aluno.login;
                    if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                    return {
                        id: crypto.randomUUID(),
                        escolaId,
                        destinatarioNome: nomeAluno,
                        remetenteNome: autor,
                        mensagem: `compartilhou um novo material: "${tituloMat}"`,
                        origem: 'material',
                        origemId: novoMaterial.id,
                        destinoNome: nomeDestinoAmigavel,
                        lida: false,
                        data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: nomesDestinatarios, escolaId });
                }
            }
        } catch (erroNotificacao) {}

        res.status(201).json({ success: true, material: novoMaterial });
    } catch (error) { res.status(500).json({ success: false, error: 'Erro ao registar o material.' }); }
});

router.get('/materiais', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        let filtro = { escolaId };

        if (!ehEquipeWS(req) || (req.query.alunoRefId && req.query.alunoRefId !== 'undefined')) {
            let alunoRefId = req.query.alunoRefId;
            if (!ehEquipeWS(req)) {
                const conta = await db.collection('usuarios').findOne({ id: String(req.userId), escolaId }, { projection: { alunoRefId: 1 } });
                alunoRefId = conta?.alunoRefId || req.userId;
            }
            if (alunoRefId && alunoRefId !== 'undefined') {
                const aluno = await db.collection('alunos').findOne({ id: String(alunoRefId), escolaId });
                if (aluno) {
                    let minhasTurmas = Array.isArray(aluno.turmas) ? [...aluno.turmas] : [];
                    if (aluno.turma) minhasTurmas.push(aluno.turma);
                    if (aluno.turmaId) minhasTurmas.push(aluno.turmaId);
                    minhasTurmas = minhasTurmas.filter(Boolean);

                    if (minhasTurmas.length > 0) {
                        filtro = {
                            escolaId,
                            $or: [
                                { destino: 'global' },
                                { destino: { $in: ['global', ...minhasTurmas] } },
                                { destinoNome: { $in: ['Todas as Turmas', 'Global', ...minhasTurmas] } }
                            ]
                        };
                    }
                }
            }
        }

        const materiais = await db.collection('workspace_materiais').find(filtro).sort({ dataCriacao: -1 }).toArray();
        res.status(200).json({ success: true, materiais });
    } catch (error) { res.status(500).json({ success: false }); }
});

router.delete('/materiais/:id', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const db = await connectDB();
        await db.collection('workspace_materiais').deleteOne({ id: req.params.id, escolaId: obterEscolaWS(req) });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ success: false }); }
});

router.put('/materiais/:id', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const materialAtualizado = req.body || {};
        const materialId = req.params.id;

        const materialAntigo = await db.collection('workspace_materiais').findOne({ id: materialId, escolaId });
        if (!materialAntigo) return res.status(404).json({ error: 'Material não encontrado.' });

        await db.collection('workspace_materiais').updateOne(
            { id: materialId, escolaId },
            {
                $set: {
                    titulo: materialAtualizado.titulo,
                    descricao: materialAtualizado.descricao,
                    tags: materialAtualizado.tags,
                    destino: materialAtualizado.destino,
                    destinoNome: materialAtualizado.destinoNome,
                    url: materialAtualizado.url,
                    tipoFicheiro: materialAtualizado.tipoFicheiro,
                    nomeOriginal: materialAtualizado.nomeOriginal
                }
            }
        );

        try {
            const destino = materialAtualizado.destino || 'global';
            const autor = materialAtualizado.autorNome || req.usuarioNome || 'Professor';
            const tituloMat = materialAtualizado.titulo || 'Material Atualizado';

            const alunos = (await db.collection('alunos').find({ escolaId }).toArray()).filter(ehAlunoAtivo);
            const alunosAlvo = (destino === 'global' || (Array.isArray(destino) && destino.includes('global')))
                ? alunos
                : alunos.filter(a => {
                    const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                    if (Array.isArray(destino)) return minhasTurmas.some(t => destino.includes(String(t)) || (Array.isArray(materialAtualizado.destinoNome) && materialAtualizado.destinoNome.includes(String(t))));
                    return minhasTurmas.some(t => String(t).toLowerCase() === String(destino).toLowerCase() || String(t).toLowerCase() === String(materialAtualizado.destinoNome).toLowerCase());
                });

            if (alunosAlvo.length > 0) {
                const nomesDestinatarios = [];
                const nomeDestinoAmigavel = Array.isArray(materialAtualizado.destinoNome) ? materialAtualizado.destinoNome.join(', ') : (materialAtualizado.destinoNome || 'Geral');
                const notificacoesArray = alunosAlvo.map(aluno => {
                    const nomeAluno = aluno.nome || aluno.login;
                    if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                    return {
                        id: crypto.randomUUID(),
                        escolaId,
                        destinatarioNome: nomeAluno,
                        remetenteNome: autor,
                        mensagem: `atualizou o material: "${tituloMat}"`,
                        origem: 'material',
                        origemId: materialId,
                        destinoNome: nomeDestinoAmigavel,
                        lida: false,
                        data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: nomesDestinatarios, escolaId });
                }
            }
        } catch (eNoti) {}

        workspaceStream.emit('evento_realtime', { type: 'MATERIAL_UPDATE', escolaId });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ success: false, error: 'Erro ao atualizar.' }); }
});

// ============================================================================
// 📡 ROTA DE MONITORAMENTO EM TEMPO REAL (ISOLADA POR ESCOLA E JWT)
// ============================================================================
router.get('/monitoramento/status', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);

        const [alunosTodos, usuarios] = await Promise.all([
            db.collection('alunos').find({ escolaId }).toArray(),
            db.collection('usuarios').find({ escolaId }).toArray()
        ]);
        const alunos = alunosTodos.filter(ehAlunoAtivo);

        const agora = Date.now();
        const JANELA_ONLINE = 35 * 1000;
        const relatorioFinal = [];

        alunos.forEach(aluno => {
            if (!aluno.id) return;
            const contaUser = usuarios.find(u => u.alunoRefId && String(u.alunoRefId) === String(aluno.id));
            const ultimoAcessoStr = contaUser?.ultimoAcesso || null;
            const ultimaData = ultimoAcessoStr ? new Date(ultimoAcessoStr).getTime() : NaN;
            const isOnline = !isNaN(ultimaData) && (agora - ultimaData) <= JANELA_ONLINE;
            relatorioFinal.push({ id: aluno.id, nome: aluno.nome || contaUser?.login || 'Aluno', isOnline, ultimoAcesso: ultimoAcessoStr });
        });

        usuarios.forEach(user => {
            if (user.tipo === 'Aluno' || !user.id) return;
            const ultimoAcessoStr = user.ultimoAcesso || null;
            const ultimaData = ultimoAcessoStr ? new Date(ultimoAcessoStr).getTime() : NaN;
            const isOnline = !isNaN(ultimaData) && (agora - ultimaData) <= JANELA_ONLINE;
            relatorioFinal.push({ id: user.id, nome: user.nome || user.login || 'Equipa', isOnline, ultimoAcesso: ultimoAcessoStr });
        });

        res.status(200).json(relatorioFinal);
    } catch (error) { res.status(500).json({ error: 'Erro no radar.' }); }
});

router.post('/monitoramento/ping', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        await db.collection('usuarios').updateOne(
            { id: String(req.userId), escolaId: obterEscolaWS(req) },
            { $set: { ultimoAcesso: new Date().toISOString() } }
        );
        res.status(200).json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Erro no ping.' }); }
});

router.post('/monitoramento/offline', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const tempoExpirado = new Date(Date.now() - 60000).toISOString();
        await db.collection('usuarios').updateOne(
            { id: String(req.userId), escolaId: obterEscolaWS(req) },
            { $set: { ultimoAcesso: tempoExpirado } }
        );
        res.status(200).json({ success: true });
    } catch (e) { res.status(200).json({ success: true }); }
});

// ============================================================================
// 🧰 BAÚ DAS MEMÓRIAS (NOTAS E ALARMES) E MATERIAIS
// ============================================================================
router.get('/bau/notas', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const notas = await database.collection('workspace_bau_notas').find({ usuarioId: req.query.usuarioId }).sort({ dataAtualizacao: -1 }).toArray();
        res.status(200).json({ dados: notas });
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar notas.' }); }
});

router.post('/bau/notas', verificarToken, async (req, res) => {
    try {
        const { usuarioId, titulo, texto } = req.body;
        const database = await connectDB();
        const novaNota = { id: crypto.randomUUID(), usuarioId, titulo: titulo || 'Nota sem título', texto, dataCriacao: new Date().toISOString(), dataAtualizacao: new Date().toISOString() };
        await database.collection('workspace_bau_notas').insertOne(novaNota);
        res.status(201).json({ success: true, nota: novaNota });
    } catch (error) { res.status(500).json({ error: 'Erro ao criar nota.' }); }
});

router.put('/bau/notas/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_notas').updateOne({ id: req.params.id }, { $set: { titulo: req.body.titulo, texto: req.body.texto, dataAtualizacao: new Date().toISOString() } });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao atualizar nota.' }); }
});

router.delete('/bau/notas/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_notas').deleteOne({ id: req.params.id });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao apagar nota.' }); }
});

router.get('/bau/alarmes', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const alarmes = await database.collection('workspace_bau_alarmes').find({ usuarioId: req.query.usuarioId }).sort({ tempoDisparo: 1 }).toArray();
        res.status(200).json({ dados: alarmes });
    } catch (error) { res.status(500).json({ error: 'Erro ao carregar alarmes.' }); }
});

router.post('/bau/alarmes', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const novoAlarme = { id: crypto.randomUUID(), usuarioId: req.body.usuarioId, mensagem: req.body.mensagem, tempoDisparo: req.body.tempoDisparo, criadoEm: new Date().toISOString() };
        await database.collection('workspace_bau_alarmes').insertOne(novoAlarme);
        res.status(201).json({ success: true, id: novoAlarme.id });
    } catch (error) { res.status(500).json({ error: 'Erro ao criar alarme.' }); }
});

router.put('/bau/alarmes/:id/disparado', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_alarmes').updateOne({ id: req.params.id }, { $set: { disparado: true } });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao atualizar alarme.' }); }
});

router.delete('/bau/alarmes/:id', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('workspace_bau_alarmes').deleteOne({ id: req.params.id });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao apagar alarme.' }); }
});

// MATERIAIS
router.post('/materiais', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const novoMaterial = { ...req.body, id: req.body.id || crypto.randomUUID() };
        await db.collection('workspace_materiais').insertOne(novoMaterial);

        try {
            const escolaId = novoMaterial.escolaId || 'DEFAULT';
            const destino = novoMaterial.destino || 'global';
            const autor = novoMaterial.autorNome || 'Professor';
            const tituloMat = novoMaterial.titulo || 'Novo Material';

            const alunos = (await db.collection('alunos').find({ escolaId: escolaId }).toArray()).filter(ehAlunoAtivo);
            let alunosAlvo = [];
            if (destino === 'global' || (Array.isArray(destino) && destino.includes('global'))) {
                alunosAlvo = alunos;
            } else {
                alunosAlvo = alunos.filter(a => {
                    const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                    if (Array.isArray(destino)) return minhasTurmas.some(t => destino.includes(String(t)) || (Array.isArray(novoMaterial.destinoNome) && novoMaterial.destinoNome.includes(String(t))));
                    return minhasTurmas.some(t => String(t).toLowerCase() === String(destino).toLowerCase() || String(t).toLowerCase() === String(novoMaterial.destinoNome).toLowerCase());
                });
            }

            if (alunosAlvo.length > 0) {
                const nomesDestinatarios = [];
                const nomeDestinoAmigavel = Array.isArray(novoMaterial.destinoNome) ? novoMaterial.destinoNome.join(', ') : (novoMaterial.destinoNome || 'Geral');
                
                const notificacoesArray = alunosAlvo.map(aluno => {
                    const nomeAluno = aluno.nome || aluno.login;
                    if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                    return {
                        id: crypto.randomUUID(), escolaId: escolaId, destinatarioNome: nomeAluno, remetenteNome: autor,
                        mensagem: `compartilhou um novo material: "${tituloMat}"`, origem: 'material', origemId: novoMaterial.id, destinoNome: nomeDestinoAmigavel, lida: false, data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: nomesDestinatarios, escolaId: escolaId });
                }
            }
        } catch (erroNotificacao) {}

        res.status(201).json({ success: true, material: novoMaterial });
    } catch (error) { res.status(500).json({ success: false, error: 'Erro ao registar o material.' }); }
});

router.get('/materiais', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = req.query.escolaId;
        const alunoRefId = req.query.alunoRefId;
        const filtroEscola = (escolaId && escolaId !== 'DEFAULT')
            ? { $in: [escolaId, 'DEFAULT', null] }
            : { $exists: true };

        let filtro = { escolaId: filtroEscola };
        
        if (alunoRefId && alunoRefId !== 'undefined') {
            let aluno = await db.collection('alunos').findOne({ id: String(alunoRefId) });
            if (!aluno) {
                const contaUser = await db.collection('usuarios').findOne({ id: String(alunoRefId) });
                if (contaUser && contaUser.alunoRefId) {
                    aluno = await db.collection('alunos').findOne({ id: String(contaUser.alunoRefId) });
                }
            }
            if (aluno) {
                let minhasTurmas = Array.isArray(aluno.turmas) ? [...aluno.turmas] : [];
                if (aluno.turma) minhasTurmas.push(aluno.turma);
                if (aluno.turmaId) minhasTurmas.push(aluno.turmaId);
                minhasTurmas = minhasTurmas.filter(Boolean);

                if (minhasTurmas.length > 0) {
                    filtro = {
                        escolaId: filtroEscola,
                        $or: [
                            { destino: 'global' },
                            { destino: { $in: ['global', ...minhasTurmas] } },
                            { destinoNome: { $in: ['Todas as Turmas', 'Global', ...minhasTurmas] } }
                        ]
                    };
                }
            }
        }
        const materiais = await db.collection('workspace_materiais').find(filtro).sort({ dataCriacao: -1 }).toArray();
        res.status(200).json({ success: true, materiais });
    } catch (error) { res.status(500).json({ success: false }); }
});

router.delete('/materiais/:id', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        await db.collection('workspace_materiais').deleteOne({ id: req.params.id });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ success: false }); }
});

router.put('/materiais/:id', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const materialAtualizado = req.body;
        const materialId = req.params.id;

        const materialAntigo = await db.collection('workspace_materiais').findOne({ id: materialId });
        if(!materialAntigo) return res.status(404).json({ error: 'Material não encontrado.' });

        await db.collection('workspace_materiais').updateOne(
            { id: materialId }, 
            { $set: {
                titulo: materialAtualizado.titulo, 
                descricao: materialAtualizado.descricao, 
                tags: materialAtualizado.tags, // 🚀 NOVO: Guarda as palavras-chave na BD
                destino: materialAtualizado.destino,
                destinoNome: materialAtualizado.destinoNome, 
                url: materialAtualizado.url, 
                tipoFicheiro: materialAtualizado.tipoFicheiro, 
                nomeOriginal: materialAtualizado.nomeOriginal
            }}
        );

        try {
            const escolaId = materialAtualizado.escolaId || 'DEFAULT';
            const destino = materialAtualizado.destino || 'global';
            const autor = materialAtualizado.autorNome || 'Professor';
            const tituloMat = materialAtualizado.titulo || 'Material Atualizado';

            const alunos = (await db.collection('alunos').find({ escolaId: escolaId }).toArray()).filter(ehAlunoAtivo);
            let alunosAlvo = [];
            if (destino === 'global' || (Array.isArray(destino) && destino.includes('global'))) {
                alunosAlvo = alunos;
            } else {
                alunosAlvo = alunos.filter(a => {
                    const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                    if (Array.isArray(destino)) return minhasTurmas.some(t => destino.includes(String(t)) || (Array.isArray(materialAtualizado.destinoNome) && materialAtualizado.destinoNome.includes(String(t))));
                    return minhasTurmas.some(t => String(t).toLowerCase() === String(destino).toLowerCase() || String(t).toLowerCase() === String(materialAtualizado.destinoNome).toLowerCase());
                });
            }

            if (alunosAlvo.length > 0) {
                const nomesDestinatarios = [];
                const nomeDestinoAmigavel = Array.isArray(materialAtualizado.destinoNome) ? materialAtualizado.destinoNome.join(', ') : (materialAtualizado.destinoNome || 'Geral');
                
                const notificacoesArray = alunosAlvo.map(aluno => {
                    const nomeAluno = aluno.nome || aluno.login;
                    if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                    return {
                        id: crypto.randomUUID(), escolaId: escolaId, destinatarioNome: nomeAluno, remetenteNome: autor,
                        mensagem: `atualizou o material: "${tituloMat}"`, origem: 'material', origemId: materialId, destinoNome: nomeDestinoAmigavel, lida: false, data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: nomesDestinatarios, escolaId: escolaId });
                }
            }
        } catch (eNoti) {}

        workspaceStream.emit('evento_realtime', { type: 'MATERIAL_UPDATE', escolaId: materialAtualizado.escolaId || 'DEFAULT' });
        res.status(200).json({ success: true });
    } catch (error) { res.status(500).json({ success: false, error: 'Erro ao atualizar.' }); }
});

// ============================================================================
// 📡 ROTA DE MONITORAMENTO EM TEMPO REAL DO WORKSPACE
// ============================================================================
router.get('/monitoramento/status', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = req.query.escolaId; 
        const filtro = escolaId ? { escolaId } : {};

        const alunos = (await db.collection('alunos').find(filtro).toArray()).filter(ehAlunoAtivo);
        const usuarios = await db.collection('usuarios').find(filtro).toArray();
        
        const agora = new Date();
        const JANELA_ONLINE = 35 * 1000;
        const relatorioFinal = [];

        alunos.forEach(aluno => {
            if (!aluno.id) return; 
            const contaUser = usuarios.find(u => u.alunoRefId && String(u.alunoRefId) === String(aluno.id));
            const ultimoAcessoStr = contaUser?.ultimoAcesso || null;
            let isOnline = false;
            
            if (ultimoAcessoStr) {
                const ultimaData = new Date(ultimoAcessoStr).getTime();
                if (!isNaN(ultimaData) && (agora.getTime() - ultimaData) <= JANELA_ONLINE) isOnline = true;
            }
            relatorioFinal.push({ id: aluno.id, nome: aluno.nome || contaUser?.login || 'Aluno', isOnline, ultimoAcesso: ultimoAcessoStr });
        });

        usuarios.forEach(user => {
            if (user.tipo === 'Aluno') return; 
            if (!user.id) return;

            const ultimoAcessoStr = user.ultimoAcesso || null;
            let isOnline = false;
            
            if (ultimoAcessoStr) {
                const ultimaData = new Date(ultimoAcessoStr).getTime();
                if (!isNaN(ultimaData) && (agora.getTime() - ultimaData) <= JANELA_ONLINE) isOnline = true;
            }
            relatorioFinal.push({ id: user.id, nome: user.nome || user.login || 'Equipa', isOnline, ultimoAcesso: ultimoAcessoStr });
        });

        res.status(200).json(relatorioFinal);
    } catch (error) { res.status(500).json({ error: 'Erro no radar.' }); }
});

router.post('/monitoramento/ping', verificarToken, async (req, res) => {
    try {
        const usuarioId = req.body.usuarioId;
        if (!usuarioId) return res.status(400).json({ error: 'ID ausente' });

        const db = await connectDB();
        await db.collection('usuarios').updateOne({ id: usuarioId }, { $set: { ultimoAcesso: new Date().toISOString() } });
        res.status(200).json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Erro no ping.' }); }
});

router.post('/monitoramento/offline', verificarToken, async (req, res) => {
    try {
        let usuarioId = req.body.usuarioId;
        if (!usuarioId && typeof req.body === 'string') {
            try { usuarioId = JSON.parse(req.body).usuarioId; } catch(err){}
        }
        if (!usuarioId) return res.status(200).json({ success: true });

        const db = await connectDB();
        const tempoExpirado = new Date(Date.now() - 60000).toISOString();
        await db.collection('usuarios').updateOne({ id: usuarioId }, { $set: { ultimoAcesso: tempoExpirado } });
        res.status(200).json({ success: true });
    } catch (e) { res.status(200).json({ success: true }); }
});

// ============================================================================
// 🏴‍☠️ BAÚ DO INGLÊS E IA (ISOLADO POR ESCOLA + RBAC REAL)
// ============================================================================
router.post('/ingles/xp', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        const { nome, coins, cofre, streak, streakFreeze, srs, itensConcluidos, itensComprados, mascoteAtivo, tituloAtivo } = req.body || {};
        if (!userId) return res.status(400).json({ error: 'userId obrigatório' });

        let nomeReal = (nome && nome !== 'Aluno') ? String(nome).trim() : null;
        if (!nomeReal) {
            const contaUser = await db.collection('usuarios').findOne({ id: userId, escolaId });
            if (contaUser && (contaUser.nome || contaUser.login)) {
                nomeReal = String(contaUser.nome || contaUser.login).trim();
            }
        }

        const camposUpdate = {
            escolaId,
            nome: nomeReal || 'Aluno',
            coins: coins || { bronze: 0, prata: 0, ouro: 0 },
            streak: parseInt(streak, 10) || 1,
            streakFreeze: parseInt(streakFreeze, 10) || 0,
            ultimaAtividade: new Date().toISOString()
        };

        if (cofre && typeof cofre === 'object') camposUpdate.cofre = cofre;
        if (srs && typeof srs === 'object') camposUpdate.srs = srs;
        if (Array.isArray(itensConcluidos)) camposUpdate.itensConcluidos = itensConcluidos;
        if (Array.isArray(itensComprados)) camposUpdate.itensComprados = itensComprados;
        if (mascoteAtivo !== undefined) camposUpdate.mascoteAtivo = mascoteAtivo;
        if (tituloAtivo !== undefined) camposUpdate.tituloAtivo = tituloAtivo;

        await db.collection('workspace_ingles_stats').updateOne(
            { userId },
            { $set: camposUpdate },
            { upsert: true }
        );
        res.json({ success: true, nome: camposUpdate.nome });
    } catch (e) {
        console.error('Erro em /ingles/xp:', e);
        res.status(200).json({ success: false, error: 'Erro sync stats' });
    }
});

router.get('/ingles/ranking', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);

        const [ranking, alunos, usuarios] = await Promise.all([
            db.collection('workspace_ingles_stats').find({ escolaId, "coins.bronze": { $gt: 0 } }).sort({ "coins.bronze": -1 }).limit(50).toArray(),
            db.collection('alunos').find({ escolaId }).toArray(),
            db.collection('usuarios').find({ escolaId }).toArray()
        ]);

        const mapaAvatars = {};
        const mapaNomes = {};

        alunos.forEach(a => {
            if (a.id && a.nome) mapaNomes[String(a.id)] = a.nome.trim();
            if (a.avatar) {
                if (a.id) mapaAvatars[String(a.id)] = a.avatar;
                if (a.nome) mapaAvatars[a.nome.trim()] = a.avatar;
            }
        });

        usuarios.forEach(u => {
            const fichaAluno = alunos.find(a => u.alunoRefId && String(a.id) === String(u.alunoRefId));
            const nomeU = (u.nome || (fichaAluno && fichaAluno.nome) || u.login || '').trim();
            const fotoU = u.avatar || (fichaAluno && fichaAluno.avatar) || null;
            if (u.id && nomeU) mapaNomes[String(u.id)] = nomeU;
            if (u.alunoRefId && nomeU) mapaNomes[String(u.alunoRefId)] = nomeU;
            if (fotoU) {
                if (u.id) mapaAvatars[String(u.id)] = fotoU;
                if (u.alunoRefId) mapaAvatars[String(u.alunoRefId)] = fotoU;
                if (nomeU) mapaAvatars[nomeU] = fotoU;
                if (u.login) mapaAvatars[u.login.trim()] = fotoU;
            }
        });

        const comLiga = ranking.map((r, i) => {
            const nomeExibicao = mapaNomes[String(r.userId)] || r.nome || 'Aluno';
            const totalBronze = Math.max(r.coins?.bronze || 0, r.coins?.maiorSaldo || 0);
            let ligaCalculada = 'bronze';
            if (totalBronze >= 500000000) ligaCalculada = 'diamante';
            else if (totalBronze >= 1000000 || i === 0) ligaCalculada = 'ouro';
            else if (totalBronze >= 100000 || (i >= 1 && i < 3)) ligaCalculada = 'prata';

            return {
                userId: r.userId,
                nome: nomeExibicao,
                avatar: mapaAvatars[String(r.userId)] || mapaAvatars[nomeExibicao.trim()] || null,
                coins: r.coins || { bronze: 0, prata: 0, ouro: 0 },
                streak: r.streak || 1,
                mascoteAtivo: r.mascoteAtivo || '',
                tituloAtivo: r.tituloAtivo || '',
                posicao: i + 1,
                liga: ligaCalculada
            };
        });

        res.json({ success: true, ranking: comLiga });
    } catch (e) { res.status(500).json({ error: 'Erro ranking' }); }
});

router.get('/ingles/dados', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const userId = String(req.userId || '').trim();

        const docsCandidatos = await db.collection('workspace_ingles_data')
            .find({ escolaId: { $in: [escolaId, 'DEFAULT'] } })
            .sort({ ultimaAtualizacao: -1 })
            .toArray();

        const d = docsCandidatos.find(doc =>
            doc.escolaId === escolaId && (
                (Array.isArray(doc.words) && doc.words.length > 0) ||
                (Array.isArray(doc.phrases) && doc.phrases.length > 0) ||
                (Array.isArray(doc.quizzes) && doc.quizzes.length > 0)
            )
        ) || docsCandidatos.find(doc =>
            (Array.isArray(doc.words) && doc.words.length > 0) ||
            (Array.isArray(doc.phrases) && doc.phrases.length > 0) ||
            (Array.isArray(doc.quizzes) && doc.quizzes.length > 0)
        ) || docsCandidatos[0] || {};

        const statsAluno = userId
            ? await db.collection('workspace_ingles_stats').findOne({ userId })
            : null;

        res.json({
            success: true,
            dados: {
                ultimaAtualizacao: d.ultimaAtualizacao,
                words: d.words || [],
                phrases: d.phrases || [],
                quizzes: d.quizzes || [],
                pictures: d.pictures || [],
                wordPickers: d.wordPickers || [],
                minimalPairs: d.minimalPairs || [],
                debates: d.debates || [],
                roleplays: d.roleplays || [],
                questions: d.questions || [],
                answerStatements: d.answerStatements || [],
                recompensasProf: d.recompensasProf || [],
                submissions: d.submissions || [],
                pool: d.pool || [],
                errosRetidos: d.errosRetidos || [],
                srs: (statsAluno && statsAluno.srs) ? statsAluno.srs : (d.srs || {}),
                statsAluno: statsAluno ? {
                    coins: statsAluno.coins,
                    cofre: statsAluno.cofre || { saldo: 0, ultimoRendimento: '' },
                    streak: statsAluno.streak,
                    streakFreeze: statsAluno.streakFreeze || 0,
                    itensComprados: statsAluno.itensComprados || [],
                    mascoteAtivo: statsAluno.mascoteAtivo || '',
                    tituloAtivo: statsAluno.tituloAtivo || '',
                    ultimaAtividade: statsAluno.ultimaAtividade,
                    itensConcluidos: statsAluno.itensConcluidos || []
                } : null
            }
        });
    } catch (e) { res.status(500).json({ error: 'Erro ler dados' }); }
});

router.put('/ingles/dados', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const { escolaId: _ignorarEsc, modoAluno: _ignorarModo, ...campos } = req.body || {};
        const escolaAlvo = obterEscolaWS(req);

        // 🛡️ RBAC REAL: Se for Aluno no JWT, só pode gravar submissions e errosRetidos (ignora modoAluno do cliente)
        if (!ehEquipeWS(req)) {
            const updateAluno = {};
            if (Array.isArray(campos.submissions)) updateAluno.submissions = campos.submissions;
            if (Array.isArray(campos.errosRetidos)) updateAluno.errosRetidos = campos.errosRetidos;
            if (Object.keys(updateAluno).length > 0) {
                await db.collection('workspace_ingles_data').updateOne(
                    { escolaId: escolaAlvo },
                    { $set: updateAluno },
                    { upsert: true }
                );
            }
            return res.json({ success: true });
        }

        const docAtual = await db.collection('workspace_ingles_data').findOne({ escolaId: escolaAlvo }) || {};
        const update = { ultimaAtualizacao: new Date().toISOString() };
        const permitidos = ['words','phrases','quizzes','pictures','submissions','pool','errosRetidos','srs','wordPickers','minimalPairs','debates','roleplays','questions','answerStatements','recompensasProf'];
        const colecoesJogos = ['words','phrases','quizzes','pictures','wordPickers','minimalPairs','debates','roleplays','questions','answerStatements'];

        Object.keys(campos).forEach(k => {
            if (permitidos.includes(k)) {
                const novoValor = campos[k];
                const valorAntigo = docAtual[k];
                if (colecoesJogos.includes(k) && Array.isArray(novoValor) && novoValor.length === 0 && Array.isArray(valorAntigo) && valorAntigo.length > 0) {
                    update[k] = valorAntigo;
                } else {
                    update[k] = novoValor;
                }
            }
        });

        await db.collection('workspace_ingles_data').updateOne({ escolaId: escolaAlvo }, { $set: update }, { upsert: true });

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'BAU_INGLES_UPDATE', escolaId: escolaAlvo });
        }

        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Erro salvar' }); }
});

router.post('/ingles/debate', verificarToken, async (req, res) => {
    try {
        const { topico = 'English', historico } = req.body || {};
        if (!Array.isArray(historico) || historico.length === 0 || !historico[historico.length - 1]?.text) {
            return res.status(400).json({ success: false, error: 'Envie pelo menos uma mensagem para debater.' });
        }
        const ultimaMensagem = historico[historico.length - 1];
        const textoMinusculo = String(ultimaMensagem.text || '').trim().toLowerCase();
        const totalTurnos = historico.length;
        const topicoLimpo = String(topico || 'English').replace(/[^a-zA-Z0-9 ]/g, '');
        await new Promise(resolve => setTimeout(resolve, 1200));

        if (/\b(he|she|it)\s+(dont|do)\b/i.test(textoMinusculo)) dicaGramatical = " 🧙‍♂️ Magic Tip: Remember to use 'doesn't' or 'does' with He, She, and It!";
        else if (/\bi\s+(is|has)\b/i.test(textoMinusculo)) dicaGramatical = " 🧙‍♂️ Magic Tip: With 'I', we always use 'am' or 'have'.";
        else if (/\b(more better|more good)\b/i.test(textoMinusculo)) dicaGramatical = " 🧙‍♂️ Magic Tip: We just say 'better', no need for 'more'!";

        const quantidadePalavras = ultimaMensagem.text.trim().split(/\s+/).length;
        if (quantidadePalavras < 4) respostaGerada = `That's a very short answer! Come on, use your English skills. Tell me exactly WHY you think that about ${topicoLimpo}.`;
        else if (/^(why|how|what|when|where|is|are|do|does|can|could|would)\b/i.test(textoMinusculo) || textoMinusculo.includes('?')) respostaGerada = `You are asking the right questions! However, in the context of ${topicoLimpo}, I want to hear YOUR perspective first. How would you answer that?`;
        else if (/\b(agree|yes|absolutely|true|right)\b/.test(textoMinusculo)) respostaGerada = `I'm glad we are on the same page. But what if the opposite were true? How would society handle ${topicoLimpo} if we took away the main benefits you just mentioned?`;
        else if (/\b(disagree|no|false|wrong|dont think so)\b/.test(textoMinusculo)) respostaGerada = `A strong counter-argument! You clearly disagree. But consider this: many experts believe ${topicoLimpo} brings hidden advantages. Can you think of at least one positive aspect?`;
        else if (/\b(because|since|for example|like)\b/.test(textoMinusculo)) respostaGerada = `Excellent point, applying reasons and examples makes your English sound very natural! But let's dig deeper: does that rule apply to everyone, everywhere?`;
        else {
            const respostasDinâmicas = [`That is a fascinating way to look at ${topicoLimpo}. But let me challenge you: what is the biggest flaw in that line of thought?`, `You express yourself very well. Still, regarding ${topicoLimpo}, don't you think technology or culture will change that perspective in 10 years?`, `I see your point. To keep our debate moving, what would you say to someone who completely disagrees with what you just wrote?`];
            respostaGerada = respostasDinâmicas[Math.floor(Math.random() * respostasDinâmicas.length)];
        }

        if (totalTurnos > 8 && totalTurnos < 11) respostaGerada = `We have explored ${topicoLimpo} thoroughly! Your English argumentation is getting stronger. Please, give me your final concluding statement on this matter.`;
        else if (totalTurnos >= 11) respostaGerada = `Debate successfully concluded! 🌟 You did an amazing job defending your thoughts. Feel free to close this training and collect your Bronze Coins!`;

        res.json({ success: true, resposta: respostaGerada + dicaGramatical });
    } catch (error) { res.status(500).json({ success: false, error: 'O Mago IA está focado noutro feitiço.' }); }
});

router.post('/ingles/ia-teste/falar', verificarToken, async (req, res) => {
    try {
        const { mensagem, historico = [] } = req.body;
        if (!mensagem) return res.status(400).json({ error: 'Mensagem vazia.' });
        
        const pensamento = await PttAIEngine.pensar(mensagem, historico);
        const infoBastidores = pensamento.bastidoresAviso 
            ? `🛡️ ${pensamento.bastidoresAviso} | Classificação: [${pensamento.intencaoDetetada}]`
            : `A Ptt AI classificou esta frase como: [${pensamento.intencaoDetetada}]`;
        
        res.json({ 
            success: true, 
            resposta: pensamento.resposta, 
            bastidores: infoBastidores 
        });
    } catch (error) { 
        console.error(error);
        res.status(500).json({ success: false, error: 'O cérebro falhou.' }); 
    }
});

router.post('/ingles/ia-teste/ensinar', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        if (!req.body.frase || !req.body.categoria) return res.status(400).json({ error: 'Faltam dados principais para ensinar a IA.' });
        const resultadoAprendizagem = await PttAIEngine.ensinarNovaFrase(req.body.frase, req.body.categoria, req.body.resposta);
        res.json({ success: true, mensagem: resultadoAprendizagem });
    } catch (error) { res.status(500).json({ success: false, error: 'Erro ao treinar o cérebro.' }); }
});

router.post('/ingles/ia-teste/ensinar-correcao', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        if (!req.body.erro || !req.body.certo) return res.status(400).json({ error: 'Faltam dados para ensinar a correção.' });
        const resultadoAprendizagem = await PttAIEngine.ensinarCorrecao(req.body.erro, req.body.certo);
        res.json({ success: true, mensagem: resultadoAprendizagem });
    } catch (error) { res.status(500).json({ success: false, error: 'Erro ao treinar o olheiro ortográfico.' }); }
});

// 🚀 ROTA DA IA GERATIVA PREMIUM (GROQ) E AVALIAÇÃO DE JOGOS
router.post('/ingles/ia-teste/groq', verificarToken, async (req, res) => {
    try {
        const { mensagem, historico = [] } = req.body;
        if (!mensagem) return res.status(400).json({ error: 'Mensagem vazia.' });

        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ success: false, error: 'Chave API não configurada.' });

        const groq = new Groq({ apiKey: chaveApi.trim() });
        const INSTRUCOES_PROFESSOR = `
            You are 'Ptt AI', an expert, friendly, and highly motivating English teacher.
            Follow these rules strictly:
            1. Maintain a positive, didactic, and helpful tone.
            2. If the student makes a grammatical or spelling mistake, kindly correct them first, explain the rule briefly, and then answer their message.
            3. Do not answer questions outside the scope of English learning. If asked about other subjects, politely redirect the conversation back to English practice.
            4. Keep your answers relatively short (max 3-4 sentences) so the student is not overwhelmed.
            5. Always end by asking a question to keep the conversation flowing.
        `;

        const respostaGroq = await groq.chat.completions.create({
            messages: [{ role: 'system', content: INSTRUCOES_PROFESSOR }, ...historico, { role: 'user', content: mensagem }],
            model: 'openai/gpt-oss-120b', // 🚀 MODELO ORIGINAL RESTAURADO!
            temperature: 0.7,
        });

        res.json({ success: true, resposta: respostaGroq.choices[0]?.message?.content || 'A IA ficou sem palavras.' });
    } catch (error) { res.status(500).json({ success: false, error: 'Falha de comunicação com a Nuvem.' }); }
});

// 🧠 GERADOR AUTOMÁTICO DE PACOTES PEDAGÓGICOS COM IA (GROQ) - 100% INÉDITO SEM REPETIÇÕES
router.post('/ingles/gerar-pacote-ia', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const { tema, nivel, existentes = {} } = req.body || {};
        if (!tema || !String(tema).trim()) {
            return res.status(400).json({ success: false, error: 'Informe o tema da aula.' });
        }

        const Groq = require('groq-sdk');
        const apiKey = process.env.GROQ_API_KEY;
        if (!apiKey) {
            return res.status(500).json({ success: false, error: 'GROQ_API_KEY não configurada no servidor.' });
        }

        const groq = new Groq({ apiKey: apiKey.trim() });
        const nivelEscolhido = nivel || 'A2';
        const temaLimpo = String(tema).trim();

        // Sorteia um sub-ângulo criativo para variar o vocabulário mesmo quando o professor pede o mesmo tema várias vezes
        const angulosCriativos = [
            'practical everyday situations and action verbs',
            'useful objects, places, and polite expressions',
            'common problems, solutions, and adjectives',
            'social interactions, feelings, and specific vocabulary',
            'unexpected situations, idioms, and natural dialogues'
        ];
        const anguloSorteado = angulosCriativos[Math.floor(Math.random() * angulosCriativos.length)];

        // Monta o resumo do que já existe na Biblioteca para proibir a IA de repetir
        const resumoProibido = JSON.stringify({
            words: (existentes.words || []).slice(0, 120),
            phrases: (existentes.phrases || []).slice(0, 50),
            quizzes: (existentes.quizzes || []).slice(0, 40),
            wordPickers: (existentes.wordPickers || []).slice(0, 40),
            minimalPairs: (existentes.minimalPairs || []).slice(0, 40),
            debates: (existentes.debates || []).slice(0, 30),
            roleplays: (existentes.roleplays || []).slice(0, 30),
            questions: (existentes.questions || []).slice(0, 40),
            answerStatements: (existentes.answerStatements || []).slice(0, 40),
            pictures: (existentes.pictures || []).slice(0, 50)
        });

        const promptSistema = `You are an expert English curriculum designer. Generate a 100% BRAND-NEW English learning package about the theme "${temaLimpo}" (focusing on ${anguloSorteado}) for CEFR level ${nivelEscolhido}.

CRITICAL RULE - ZERO DUPLICATES ALLOWED:
The teacher ALREADY has the following items in their database:
${resumoProibido}

You MUST NOT repeat, reuse, or closely copy ANY word, phrase, quiz question, fill-in-the-blank sentence, minimal pair, debate topic, roleplay prompt, open question, statement, or picture word listed above! Every single item you generate MUST be completely new and different.

Return ONLY a valid JSON object with these exact 10 arrays:
{
  "words": [
    { "word": "lowercase_english_word", "translation": "tradução em português" }
  ],
  "phrases": [
    { "phrase": "Natural English sentence related to the theme." }
  ],
  "quizzes": [
    { "question": "English grammar or vocabulary question with ___ blank?", "options": ["correct_option", "wrong_option_1", "wrong_option_2"], "correct": 0 }
  ],
  "wordPickers": [
    { "text": "English sentence with a ___ blank.", "options": ["correct_word", "wrong_word"], "correct": 0 }
  ],
  "minimalPairs": [
    { "a": "word1", "b": "word2" }
  ],
  "debates": [
    { "topic": "Debate statement about the theme", "starter": "Engaging question to start the debate?" }
  ],
  "roleplays": [
    { "title": "Short scenario title", "prompt": "NPC opening line in English asking something to the student", "tip": "Short tip in Portuguese or English" }
  ],
  "questions": [
    { "text": "Open-ended conversation question in English about the theme?" }
  ],
  "answerStatements": [
    { "text": "First-person statement in English (so the student can guess the question that generated it)." }
  ],
  "pictures": [
    { "word": "english_noun", "translation": "tradução", "emoji": "🎯" }
  ]
}
Requirements:
- Generate 6 items in "words", 4 in "phrases", 3 in "quizzes", 3 in "wordPickers", 2 in "minimalPairs", 1 in "debates", 1 in "roleplays", 2 in "questions", 2 in "answerStatements", and 2 in "pictures" (each with 1 accurate single emoji).
- Do NOT output placeholder text like "UPPERCASE_ENGLISH_WORD"; output real English content for "${temaLimpo}".`;

        const completion = await groq.chat.completions.create({
            messages: [
                { role: 'system', content: 'You output only raw valid JSON objects with 100% original, non-duplicate educational content.' },
                { role: 'user', content: promptSistema }
            ],
            model: 'openai/gpt-oss-120b',
            temperature: 0.85,
            response_format: { type: 'json_object' }
        });

        let rawText = completion.choices[0]?.message?.content || '{}';
        rawText = rawText.replace(/```json/gi, '').replace(/```/g, '').trim();
        const pacote = JSON.parse(rawText);

        res.json({ success: true, pacote });
    } catch (e) {
        console.error('Erro em /ingles/gerar-pacote-ia:', e);
        res.status(200).json({ success: false, error: 'Não foi possível gerar o pacote com a IA agora.' });
    }
});

router.post('/ingles/jogo/avaliar', verificarToken, async (req, res) => {
    try {
        const { jogo, palavra, fraseAluno, cenario, pergunta, tarefaEspecifica, respostaAluno, historico = [] } = req.body;
        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ success: false, error: 'Chave API em falta' });
        
        const groq = new Groq({ apiKey: chaveApi.trim() });
        let systemPrompt = "", userPrompt = "";

        if (jogo === 'wordSpark') {
            systemPrompt = `Você é um professor de inglês amigável avaliando a frase de um aluno. A palavra obrigatória era "${palavra}".
            Regras:
            1. Verifique se o aluno usou a palavra (ou variação correta) e se a frase faz sentido.
            2. Seja flexível com pequenos erros ortográficos secundários.
            Retorne APENAS um JSON válido: {"correto": true/false, "feedback": "Curto elogio ou explicação em PT-BR", "correcao": "Frase ideal em inglês", "coins": 50}`;
            userPrompt = fraseAluno;
        }
        
        if (jogo === 'answerQuest') {
            systemPrompt = `Você é um professor de inglês. 
            Pergunta proposta: "${pergunta}" 
            Resposta do aluno: "${respostaAluno}"
            Regras:
            1. Verifique se a resposta tem sentido e responde à pergunta em inglês.
            Retorne APENAS um JSON válido: {"correto": true/false, "feedback": "Feedback em PT-BR", "correcao": "Versão mais natural da resposta", "coins": 50}`;
            userPrompt = respostaAluno;
        }

        if (jogo === 'sentenceShuffle') {
            systemPrompt = `Você é um professor de inglês avaliando transformação de frases.
            Frase original: "${pergunta}"
            Instrução aplicada: "${tarefaEspecifica}"
            Resposta enviada pelo aluno: "${respostaAluno}"
            Regras:
            1. Verifique se o aluno aplicou corretamente a instrução ("${tarefaEspecifica}") sobre a frase original.
            2. Se a estrutura gramatical estiver correta, "correto" é true.
            Retorne APENAS um JSON válido: {"correto": true/false, "feedback": "Explicação curta em PT-BR", "correcao": "A frase transformada perfeitamente", "coins": 50}`;
            userPrompt = respostaAluno;
        }

        if (jogo === 'questionMaker') {
            systemPrompt = `Você é um professor de inglês rigoroso, mas justo.
            A seguinte RESPOSTA foi dada ao aluno: "${pergunta}" (Sim, a variável chama-se pergunta, mas trata-se da resposta base).
            A PERGUNTA que o aluno formulou foi: "${respostaAluno}"
            Regras de avaliação:
            1. Verifique se a PERGUNTA criada pelo aluno é gramaticalmente correta em inglês.
            2. Verifique se essa pergunta faria sentido lógico para obter a resposta base.
            3. Aceite diferentes formas de perguntar, desde que a lógica se mantenha.
            4. Se houver erro, preencha o campo "correcao" com a pergunta ideal.
            Retorne APENAS um JSON válido: {"correto": true/false, "feedback": "Avaliação curta em PT-BR", "correcao": "A pergunta ideal", "coins": 50}`;
            userPrompt = respostaAluno;
        }

        if (jogo === 'contextRole') {
            systemPrompt = `You are an actor in an English roleplay. 
            Scenario: "${cenario?.title}" - "${cenario?.prompt}". 
            History: ${JSON.stringify(historico.slice(-4))}
            Student said: "${respostaAluno}"
            Rules:
            1. "correto" is ALWAYS true unless they speak pure nonsense.
            2. Continue the roleplay naturally in character ("npcResponse"). Keep it to 1 sentence and end with a question.
            3. If there is a grammar error, put a short fix in "correcao", else null.
            Return ONLY JSON: {"correto": true, "feedback": "Short PT-BR encouragement", "correcao": "correction or null", "npcResponse": "Your next character line in English"}`;
            userPrompt = respostaAluno;
        }

        if (jogo === 'picturePop') {
            systemPrompt = `Você é um professor de inglês avaliando a criatividade do aluno.
            A imagem mostrada ao aluno representa a palavra/conceito: "${palavra}".
            A frase criada pelo aluno foi: "${respostaAluno}"
            Regras de avaliação:
            1. Verifique se a frase tem relação lógica com a palavra/imagem e se está escrita em inglês.
            2. Se o aluno escreveu uma frase completa (ex: "This is an apple"), elogie muito!
            3. Se o aluno escreveu apenas a palavra solta (ex: "apple"), "correto" é true, mas no feedback incentive-o fortemente a formar frases completas da próxima vez.
            4. Se houver erro gramatical, corrija no campo "correcao".
            Retorne APENAS um JSON válido: {"correto": true/false, "feedback": "Avaliação em PT-BR", "correcao": "Frase ideal", "coins": 75}`;
            userPrompt = respostaAluno;
        }

        if (jogo === 'readAloud' || jogo === 'picturePopSpeech') {
            systemPrompt = `Você é um professor de inglês especialista em fonética.
            A ${jogo === 'readAloud' ? 'frase' : 'palavra'} que o aluno tinha de ler era: "${pergunta}".
            O microfone captou (transcrição do áudio): "${respostaAluno}".
            Regras de avaliação:
            1. O reconhecimento de voz erra muito em palavras homófonas (ex: "two", "to", "too" / "pear", "pair"). Se o que o microfone ouviu soa muito parecido com a palavra original, APROVE ("correto": true), pois significa que o aluno pronunciou o som certo!
            2. Se a transcrição tiver pequenas omissões causadas pelo microfone, mas o sentido global estiver lá, "correto" é true.
            3. Se o aluno disse palavras que não têm nada a ver sonoramente com o texto original, "correto" é false.
            Retorne APENAS um JSON válido: {"correto": true/false, "feedback": "Explicação pedagógica em PT-BR avaliando a pronúncia", "correcao": "Dica de como fazer o som certo (se errou) ou elogio (se acertou)", "coins": 50}`;
            userPrompt = respostaAluno;
        }

        const completion = await groq.chat.completions.create({
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user', content: userPrompt }
            ],
            model: 'openai/gpt-oss-120b', // 🚀 MODELO ORIGINAL RESTAURADO!
            temperature: 0.3,
            response_format: { type: 'json_object' } 
        });

        let resultado;
        try { resultado = JSON.parse(completion.choices[0].message.content); } 
        catch(parseErr) { resultado = { correto: false, feedback: "Houve um pequeno desvio na avaliação.", correcao: "Tente enviar novamente." }; }

        res.json({ success: true, ...resultado });
    } catch (e) { res.status(500).json({ success: false, error: 'Falha na IA do jogo' }); }
});

// ============================================================================
// 🚀 LOUSA DIGITAL - v7 (ISOLAMENTO ESTRITO POR ESCOLA + TURMA + RBAC)
// ============================================================================
async function resolverIdentidadeTurmaLousa(database, turmaInput, escolaId) {
    const chave = String(turmaInput || 'nenhuma').trim();
    if (!chave || chave.toLowerCase() === 'nenhuma') {
        return { idCanonico: 'nenhuma', nomeTurma: 'Ninguém', chavesBusca: ['nenhuma'] };
    }
    if (chave.toLowerCase() === 'global') {
        return { idCanonico: 'global', nomeTurma: 'Público Geral', chavesBusca: ['global', 'Público Geral'] };
    }
    try {
        const regexNome = new RegExp(`^\\s*${escapeRegexWS(chave)}\\s*$`, 'i');
        const criterios = [{ id: chave }, { nome: regexNome }];
        if (/^[0-9a-fA-F]{24}$/.test(chave)) {
            const { ObjectId } = require('mongodb');
            criterios.push({ _id: new ObjectId(chave) });
        }
        const turmaDoc = await database.collection('turmas').findOne({ escolaId, $or: criterios });
        if (turmaDoc) {
            const idC = String(turmaDoc.id || turmaDoc._id || chave).trim();
            const nomeC = String(turmaDoc.nome || chave).trim();
            return {
                idCanonico: idC,
                nomeTurma: nomeC,
                chavesBusca: Array.from(new Set([idC, String(turmaDoc._id || ''), nomeC, chave].filter(Boolean)))
            };
        }
    } catch (e) {}
    return { idCanonico: chave, nomeTurma: chave, chavesBusca: [chave] };
}

router.put('/sala/workspace-lousa/status', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const { turmaId, ativa, recursos, desativarTodas } = req.body || {};
        const escolaFinal = obterEscolaWS(req);
        const database = await connectDB();
        const agoraIso = new Date().toISOString();

        if (!turmaId || String(turmaId).toLowerCase() === 'nenhuma' || desativarTodas) {
            await database.collection('workspace_lousa_status').updateMany(
                { escolaId: escolaFinal },
                { $set: { ativa: false, lousaAtiva: false, recursos: false, lousaRecursos: false, ativadaEm: null, atualizadoEm: agoraIso } }
            );
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'LOUSA_STATUS_CHANGED',
                    turmaId: 'nenhuma',
                    turmaNome: 'Ninguém',
                    ativa: false,
                    recursos: false,
                    ativadaEm: null,
                    escolaId: escolaFinal
                });
            }
            return res.json({ success: true, turmaId: 'nenhuma', turmaNome: 'Ninguém', ativa: false, recursos: false, ativadaEm: null });
        }

        const { idCanonico, nomeTurma, chavesBusca } = await resolverIdentidadeTurmaLousa(database, turmaId, escolaFinal);
        const lousaAtiva = !!ativa;
        const recursosAtivos = lousaAtiva ? !!recursos : false;

        await database.collection('workspace_lousa_status').updateMany(
            { escolaId: escolaFinal, id: { $nin: chavesBusca } },
            { $set: { ativa: false, lousaAtiva: false, recursos: false, lousaRecursos: false, ativadaEm: null } }
        );

        const statusAnterior = await database.collection('workspace_lousa_status').findOne({ escolaId: escolaFinal, id: idCanonico });
        const ativadaEm = lousaAtiva
            ? ((statusAnterior && statusAnterior.ativa && statusAnterior.ativadaEm) ? statusAnterior.ativadaEm : Date.now())
            : null;

        const dadosStatus = {
            id: idCanonico,
            idOriginal: idCanonico,
            nome: nomeTurma,
            ativa: lousaAtiva,
            recursos: recursosAtivos,
            lousaAtiva,
            lousaRecursos: recursosAtivos,
            ativadaEm,
            atualizadoEm: agoraIso,
            escolaId: escolaFinal,
            professorId: req.userId || null
        };

        await database.collection('workspace_lousa_status').updateOne(
            { escolaId: escolaFinal, id: idCanonico },
            { $set: dadosStatus },
            { upsert: true }
        );

        if (nomeTurma && nomeTurma !== idCanonico) {
            await database.collection('workspace_lousa_status').updateOne(
                { escolaId: escolaFinal, id: nomeTurma },
                { $set: { ...dadosStatus, id: nomeTurma } },
                { upsert: true }
            );
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'LOUSA_STATUS_CHANGED',
                turmaId: idCanonico,
                turmaNome: nomeTurma,
                ativa: lousaAtiva,
                recursos: recursosAtivos,
                ativadaEm,
                escolaId: escolaFinal
            });
        }

        res.json({ success: true, turmaId: idCanonico, turmaNome: nomeTurma, ativa: lousaAtiva, recursos: recursosAtivos, ativadaEm });
    } catch (e) { res.status(500).json({ success: false, error: 'Erro ao sincronizar lousa.' }); }
});

router.get('/sala/workspace-lousa/status/:turmaId', verificarToken, async (req, res) => {
    try {
        const database = await connectDB();
        const escolaId = obterEscolaWS(req);
        const turmaIdReq = String(req.params.turmaId || 'nenhuma').trim();

        if (turmaIdReq.toLowerCase() === 'nenhuma' && req.query.estrito === 'true') {
            return res.json({ success: true, ativa: false, recursos: false, ativadaEm: null, turmaId: 'nenhuma', idCanonico: 'nenhuma', nomeTurma: 'Ninguém', salaAtivaId: 'nenhuma' });
        }

        const { idCanonico, nomeTurma, chavesBusca } = await resolverIdentidadeTurmaLousa(database, turmaIdReq, escolaId);

        if (req.query.estrito === 'true') {
            const statusEstrito = await database.collection('workspace_lousa_status').findOne({
                escolaId,
                $or: [{ id: { $in: chavesBusca } }, { nome: { $in: chavesBusca } }, { idOriginal: { $in: chavesBusca } }]
            });
            const ativaE = !!(statusEstrito?.ativa || statusEstrito?.lousaAtiva);
            const recursosE = ativaE ? !!(statusEstrito?.recursos || statusEstrito?.lousaRecursos) : false;
            return res.json({
                success: true, ativa: ativaE, recursos: recursosE,
                ativadaEm: ativaE ? (statusEstrito?.ativadaEm || Date.now()) : null,
                turmaId: turmaIdReq, idCanonico, nomeTurma, salaAtivaId: idCanonico
            });
        }

        const candidatos = new Set(['global', 'Público Geral']);
        if (idCanonico !== 'nenhuma') chavesBusca.forEach(k => candidatos.add(k));

        const userId = String(ehEquipeWS(req) ? (req.query.userId || req.userId) : req.userId).trim();
        const alunoRefId = req.query.alunoRefId ? String(req.query.alunoRefId).trim() : '';

        const extrairTurmas = (v) => {
            if (!v) return;
            if (Array.isArray(v)) v.forEach(extrairTurmas);
            else if (typeof v === 'object') {
                if (v.id) candidatos.add(String(v.id).trim());
                if (v._id) candidatos.add(String(v._id).trim());
                if (v.nome) candidatos.add(String(v.nome).trim());
            } else {
                candidatos.add(String(v).trim());
            }
        };

        if (userId || alunoRefId) {
            const idsBusca = [userId, alunoRefId].filter(x => x && x !== 'undefined');
            if (idsBusca.length > 0) {
                const contaUser = await database.collection('usuarios').findOne({
                    escolaId,
                    $or: [{ id: { $in: idsBusca } }, { alunoRefId: { $in: idsBusca } }]
                });
                if (contaUser) {
                    extrairTurmas(contaUser.turma);
                    extrairTurmas(contaUser.turmaId);
                    extrairTurmas(contaUser.turmas);
                    if (contaUser.alunoRefId) idsBusca.push(String(contaUser.alunoRefId).trim());
                }

                const criteriosAluno = [{ id: { $in: idsBusca } }];
                if (contaUser?.login) criteriosAluno.push({ login: new RegExp(`^\\s*${escapeRegexWS(contaUser.login)}\\s*$`, 'i') });
                if (contaUser?.nome) criteriosAluno.push({ nome: new RegExp(`^\\s*${escapeRegexWS(contaUser.nome)}\\s*$`, 'i') });

                const fichaAluno = await database.collection('alunos').findOne({ escolaId, $or: criteriosAluno });
                if (fichaAluno) {
                    extrairTurmas(fichaAluno.turma);
                    extrairTurmas(fichaAluno.turmaId);
                    extrairTurmas(fichaAluno.turmas);
                }
            }
        }

        const listaCandidatos = Array.from(candidatos).filter(Boolean);
        for (const cand of listaCandidatos) {
            if (cand !== 'global' && cand !== 'Público Geral' && cand !== 'nenhuma') {
                const infoT = await resolverIdentidadeTurmaLousa(database, cand, escolaId);
                infoT.chavesBusca.forEach(k => candidatos.add(k));
            }
        }

        const regexCandidatos = Array.from(candidatos).filter(Boolean).map(c => new RegExp(`^\\s*${escapeRegexWS(c)}\\s*$`, 'i'));

        const statusAtivo = await database.collection('workspace_lousa_status')
            .find({
                escolaId,
                $and: [
                    { $or: [{ ativa: true }, { lousaAtiva: true }] },
                    { $or: [{ id: { $in: regexCandidatos } }, { nome: { $in: regexCandidatos } }, { idOriginal: { $in: regexCandidatos } }] }
                ]
            })
            .sort({ atualizadoEm: -1 })
            .limit(1)
            .next();

        const ativa = !!(statusAtivo?.ativa || statusAtivo?.lousaAtiva);
        const recursos = ativa ? !!(statusAtivo?.recursos || statusAtivo?.lousaRecursos) : false;
        const salaAtivaId = statusAtivo ? (statusAtivo.idOriginal || statusAtivo.id) : idCanonico;

        res.json({
            success: true, ativa, recursos,
            ativadaEm: ativa ? (statusAtivo?.ativadaEm || Date.now()) : null,
            turmaId: turmaIdReq, idCanonico: salaAtivaId,
            nomeTurma: statusAtivo?.nome || nomeTurma, salaAtivaId
        });
    } catch (e) { res.status(500).json({ success: false, ativa: false, recursos: false }); }
});

router.delete('/sala/workspace-lousa/status/tudo', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const r1 = await db.collection('workspace_lousa_status').deleteMany({ escolaId });
        const r2 = await db.collection('workspace_lousa_dados').deleteMany({ escolaId });
        res.json({ success: true, deletedStatus: r1.deletedCount, deletedDados: r2.deletedCount });
    } catch (e) { res.status(500).json({ success: false }); }
});

router.put('/sala/workspace-lousa/dados/:turmaId', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const turmaIdReq = String(req.params.turmaId || 'nenhuma').trim();
        if (!turmaIdReq || turmaIdReq.toLowerCase() === 'nenhuma') return res.json({ success: true, count: 0 });

        const { records, senderId } = req.body || {};
        const { idCanonico, nomeTurma, chavesBusca } = await resolverIdentidadeTurmaLousa(db, turmaIdReq, escolaId);

        // 🛡️ Alunos só podem desenhar se a lousa estiver ativa COM recursos colaborativos liberados pelo professor
        if (!ehEquipeWS(req)) {
            const st = await db.collection('workspace_lousa_status').findOne({
                escolaId,
                $or: [{ id: { $in: chavesBusca } }, { nome: { $in: chavesBusca } }],
                $and: [{ $or: [{ ativa: true }, { lousaAtiva: true }] }, { $or: [{ recursos: true }, { lousaRecursos: true }] }]
            });
            if (!st) return res.status(403).json({ success: false, error: 'Edição colaborativa na lousa não está liberada.' });
        }

        const agoraIso = new Date().toISOString();
        const tiposValidos = new Set(['shape', 'asset', 'binding']);
        const listaRecords = Array.isArray(records) ? records.filter(r => r && tiposValidos.has(r.typeName)) : [];

        await db.collection('workspace_lousa_dados').updateOne(
            { escolaId, id: idCanonico },
            { $set: { escolaId, id: idCanonico, nome: nomeTurma, records: listaRecords, atualizadoEm: agoraIso } },
            { upsert: true }
        );

        if (nomeTurma && nomeTurma !== idCanonico) {
            await db.collection('workspace_lousa_dados').updateOne(
                { escolaId, id: nomeTurma },
                { $set: { escolaId, id: nomeTurma, idOriginal: idCanonico, records: listaRecords, atualizadoEm: agoraIso } },
                { upsert: true }
            );
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'LOUSA_DADOS_CHANGED',
                turmaId: idCanonico,
                turmaNome: nomeTurma,
                senderId: senderId || null,
                records: listaRecords,
                escolaId
            });
        }

        res.json({ success: true, turmaId: idCanonico, count: listaRecords.length });
    } catch (e) { res.status(500).json({ success: false }); }
});

router.get('/sala/workspace-lousa/dados/:turmaId', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const turmaIdReq = String(req.params.turmaId || 'nenhuma').trim();
        if (!turmaIdReq || turmaIdReq.toLowerCase() === 'nenhuma') {
            return res.json({ success: true, turmaId: 'nenhuma', nomeTurma: 'Ninguém', records: [] });
        }

        const { idCanonico, nomeTurma, chavesBusca } = await resolverIdentidadeTurmaLousa(db, turmaIdReq, escolaId);
        const doc = await db.collection('workspace_lousa_dados').findOne({
            escolaId,
            $or: [{ id: { $in: chavesBusca } }, { idOriginal: { $in: chavesBusca } }, { nome: { $in: chavesBusca } }]
        });

        const tiposValidos = new Set(['shape', 'asset', 'binding']);
        const recordsLimpos = Array.isArray(doc?.records) ? doc.records.filter(r => r && tiposValidos.has(r.typeName)) : [];
        res.json({ success: true, turmaId: idCanonico, nomeTurma, records: recordsLimpos });
    } catch (e) { res.status(500).json({ success: false, records: [] }); }
});

// ============================================================================
// 🧠 HUB DE ESTUDO: IMERSÃO ESPECÍFICA (Curadoria Aguçada, Quiz e Recursos)
// ============================================================================
router.post('/posts/imersao', verificarToken, async (req, res) => {
    try {
        const { termoBusca, alunoRefId } = req.body || {};
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();

        let filtro = { escolaId };
        if (alunoRefId && alunoRefId !== 'undefined') {
            const aluno = await database.collection('alunos').findOne({ id: String(alunoRefId), escolaId });
            if (aluno) {
                let minhasTurmas = Array.isArray(aluno.turmas) ? aluno.turmas : [aluno.turmas || aluno.turma];
                filtro = { 
                    $and: [
                        { escolaId: escolaId || 'DEFAULT' },
                        { $or: [{ destino: 'global' }, { destino: { $in: minhasTurmas } }, { destinoNome: { $in: minhasTurmas } }] }
                    ]
                };
            }
        }

       // 🚀 OTIMIZAÇÃO DE TOKENS: Reduzido de 40/30 para 12/8 para não estourar a memória da Groq
        const postsBrutos = await database.collection('workspace_posts').find(filtro).sort({ dataCriacao: -1 }).limit(12).toArray();
        const materiaisBrutos = await database.collection('workspace_materiais').find(filtro).sort({ dataCriacao: -1 }).limit(8).toArray();
        
        const conteudoPosts = postsBrutos.map(p => {
            let infoAnexos = (p.anexos || []).map(a => a.nome + ' (' + a.tipo + ')').join(', ');
            
            // 🚀 CORTADOR DE TEXTO: Se o post for gigantesco, enviamos apenas os primeiros 400 caracteres
            let textoSeguro = p.texto ? p.texto.substring(0, 400) + (p.texto.length > 400 ? '...' : '') : '';
            
            return `[POST_ID: ${p.id} | Autor: ${p.autorNome}]: ${textoSeguro} ${infoAnexos ? '(Anexos: ' + infoAnexos + ')' : ''}`;
        }).join('\n\n');

        const conteudoMateriais = materiaisBrutos.map(m => {
            const tagsInfo = m.tags ? ` | Palavras-Chave: ${m.tags}` : '';
            
            // 🚀 CORTADOR DE TEXTO: Limita a descrição do material também
            let descSegura = m.descricao ? m.descricao.substring(0, 200) + (m.descricao.length > 200 ? '...' : '') : '';
            
            return `[MATERIAL_ID: ${m.id} | Título: ${m.titulo || ''}${tagsInfo}]: Descrição: ${descSegura}`;
        }).join('\n\n');

        const conteudoParaIA = `--- PUBLICAÇÕES DO FEED ---\n${conteudoPosts}\n\n--- MATERIAIS DA ESCOLA ---\n${conteudoMateriais}`;

        if (!conteudoPosts.trim() && !conteudoMateriais.trim()) {
            return res.status(400).json({ error: 'Não há conteúdo suficiente na plataforma para criar uma imersão.' });
        }

        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ error: 'Chave API da Groq em falta.' });
        const groq = new Groq({ apiKey: chaveApi.trim() });

        // 🚀 MÁGICA 1: O Prompt Dinâmico Bilingue
        const instrucaoFoco = termoBusca 
            ? `O aluno quer focar-se em: "${termoBusca}". Filtra a análise estritamente neste tema. IMPORTANTE: Aja como um professor bilingue. Se o termo de busca estiver em Inglês (ex: "Phrasal verbs"), todo o resumo, explicações e o quiz DEVEM SER EM INGLÊS. Se o termo estiver em Português, use PORTUGUÊS.` 
            : `Cria uma imersão com base nos temas mais importantes. Responda em Português.`;

       const systemPrompt = `Você é a Inteligência Artificial de elite da área 'Imersão Específica' de uma escola de INGLÊS.
        Abaixo estão as publicações recentes do Feed e os Materiais Oficiais do Professor.
        ${instrucaoFoco}
        
        REGRAS ABSOLUTAS E INQUEBRÁVEIS:
        1. IDIOMA: Respeite rigorosamente a instrução de idioma acima (Inglês ou Português).
        2. PROFUNDIDADE (GATILHO DE EXAUSTÃO): O seu "resumo" deve ser massivo, aprofundado e digno de uma aula universitária. Dê exemplos e explique detalhes.
        3. FORMATAÇÃO RICA: Use HTML puro (<strong>, <em>, <ul>, <li>, <table>).
        
        A sua missão:
        1. Crie um "titulo" cativante.
        2. Escreva o "resumo" ENORME e ricamente detalhado.
        3. Guarde IDs sugeridos em "postsRelacionados" ou "materiaisRelacionados".
        4. Crie um "quiz" com 3 perguntas difíceis. A "respostaCorreta" deve ser o NÚMERO 1, 2, 3 ou 4. É OBRIGATÓRIO incluir o campo "explicacao" detalhando o motivo da resposta certa.
        5. Crie o "tituloNota" e "conteudoParaNota".
        
        Retorne APENAS JSON válido. NÃO use formatação Markdown como \`\`\`json no início ou no fim. Apenas o objeto puro.`;

        const completion = await groq.chat.completions.create({
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user', content: conteudoParaIA }
            ],
            model: 'openai/gpt-oss-120b', 
            temperature: 0.4, 
            max_tokens: 6000, 
            response_format: { type: 'json_object' } 
        });

        // 🚀 MÁGICA 2: A "Lavandaria" do JSON (Filtro Anti-Erro 500)
        let conteudoLimpo = completion.choices[0].message.content.trim();
        
        // Arranca o código Markdown se a IA teimar em enviá-lo
        if (conteudoLimpo.startsWith('```')) {
            conteudoLimpo = conteudoLimpo.replace(/^```(?:json)?/i, '').replace(/```$/i, '').trim();
        }
        
        const imersaoGerada = JSON.parse(conteudoLimpo);
        
        let materiaisDetalhados = [];
        if (imersaoGerada.materiaisRelacionados && imersaoGerada.materiaisRelacionados.length > 0) {
            materiaisDetalhados = materiaisBrutos.filter(m => imersaoGerada.materiaisRelacionados.includes(m.id));
        }

        res.status(200).json({ success: true, imersao: imersaoGerada, materiaisExtras: materiaisDetalhados });

    } catch (error) {
        console.error("🚨 Erro na Imersão Específica:", error);
        res.status(500).json({ error: 'O motor de imersão falhou. A IA enviou dados incompreensíveis. Tente de novo.' });
    }
});

// ============================================================================
// 🧠 HUB DE ESTUDO: GERAR MAIS QUIZ (Imersão Específica)
// ============================================================================
router.post('/posts/imersao/mais-quiz', verificarToken, async (req, res) => {
    try {
        const { titulo, resumo } = req.body;
        
        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ error: 'Chave API da Groq em falta.' });
        const groq = new Groq({ apiKey: chaveApi.trim() });

        const instrucaoFoco = `Baseie-se na aula "${titulo || 'Inglês'}" e no seguinte resumo: ${String(resumo || '').substring(0, 1500)}. Crie 3 novas perguntas inéditas no mesmo idioma do resumo.`;

        const systemPrompt = `Você é a Inteligência Artificial de elite da área 'Imersão Específica' de uma escola de INGLÊS.
        ${instrucaoFoco}
        
        A sua missão é retornar APENAS um JSON válido contendo 3 novas perguntas difíceis no formato abaixo, sem formatação Markdown:
        {
            "quiz": [
                {
                    "pergunta": "Sua pergunta difícil aqui?",
                    "opcoes": ["A", "B", "C", "D"],
                    "respostaCorreta": 1,
                    "explicacao": "A explicação pedagógica e detalhada do porquê desta resposta estar correta."
                }
            ]
        }`;

        const completion = await groq.chat.completions.create({
            messages: [{ role: 'system', content: systemPrompt }],
            model: 'openai/gpt-oss-120b', 
            temperature: 0.5, 
            response_format: { type: 'json_object' } 
        });

        let conteudoLimpo = completion.choices[0].message.content.trim();
        if (conteudoLimpo.startsWith('```')) {
            conteudoLimpo = conteudoLimpo.replace(/^```(?:json)?/i, '').replace(/```$/i, '').trim();
        }
        const novasPerguntas = JSON.parse(conteudoLimpo);
        res.status(200).json({ success: true, novasPerguntas: novasPerguntas.quiz });

    } catch (error) {
        console.error("🚨 Erro ao gerar mais quiz:", error);
        res.status(500).json({ error: 'A IA falhou ao gerar as perguntas. Tente de novo.' });
    }
});

// ============================================================================
// 🎶 HUB DE ESTUDO LMS: IMERSÃO MUSICAL (Montra, Histórico e Treino Ativo)
// ============================================================================

// 1. Verificar o Estado Musical do Aluno
router.get('/ingles/musica/status', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const userId = String(req.userId || '');
        const escolaId = obterEscolaWS(req);

        if (!userId) return res.status(400).json({ error: 'ID de utilizador ausente.' });
        
        const data = await db.collection('workspace_ingles_data').findOne({ userId: userId }) || {};
        
        // 🚀 O SEGREDO DO CATÁLOGO: Puxamos TODAS as músicas da escola, ignorando o limite de 50 do Feed!
        const catalogo = await db.collection('workspace_posts')
            .find({ escolaId: escolaId, categoria: 'musica' })
            .sort({ dataCriacao: -1 })
            .toArray();

        res.json({ 
            success: true, 
            musicaAtiva: data.musicaAtiva || null, 
            historicoMusicas: data.historicoMusicas || [],
            catalogo: catalogo // Envia a biblioteca inteira para o Frontend
        });
    } catch (error) { res.status(500).json({ error: 'Erro ao buscar o seu estúdio musical.' }); }
});

// 2. Concluir um Treino Musical (ou Apenas Trocar de Música)
router.post('/ingles/musica/concluir', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const { postId, apenasTrocar } = req.body || {};
        const userId = String(req.userId || '');
        if (!userId) return res.status(400).json({ error: 'Utilizador não identificado.' });

        const operacaoUpdate = { $unset: { musicaAtiva: "" } };

        // Se o aluno concluiu o treino (e não está apenas a voltar ao catálogo), guarda no Histórico sem duplicar
        if (!apenasTrocar && postId) {
            operacaoUpdate.$addToSet = { historicoMusicas: postId };
        }

        await db.collection('workspace_ingles_data').updateOne(
            { userId: userId },
            operacaoUpdate,
            { upsert: true }
        );
        res.json({ success: true });
    } catch (error) { 
        res.status(500).json({ error: 'Erro ao atualizar o estado do treino musical.' }); 
    }
});

// 3. Iniciar um Treino Específico (Selecionado da Montra)
router.post('/posts/imersao-musical', verificarToken, async (req, res) => {
    try {
        const { postId } = req.body || {};
        const userId = String(req.userId || '');
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();

        const postOriginal = await database.collection('workspace_posts').findOne({ id: postId, escolaId });
        if (!postOriginal) return res.status(404).json({ error: 'A música desapareceu dos arquivos da escola.' });

      // 🚀 OTIMIZAÇÃO DE TOKENS: Lemos diretamente a música clicada (postOriginal)
        // e cortamos a letra se ultrapassar os 1200 caracteres de forma segura.
        let letraSegura = postOriginal.texto ? postOriginal.texto.substring(0, 1200) + (postOriginal.texto.length > 1200 ? '\n[...Música Cortada por Segurança...]' : '') : '';
        const conteudoParaIA = `[POST_ID: ${postOriginal.id} | Autor: ${postOriginal.autorNome}]: ${letraSegura}`;

        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ error: 'Chave API da Groq em falta.' });
        const groq = new Groq({ apiKey: chaveApi.trim() });

        const systemPrompt = `Você é um professor de INGLÊS especialista em fluência através da música.
        Abaixo está uma publicação do Feed da plataforma contendo a letra de uma música.
        
        REGRAS ABSOLUTAS:
        1. IDIOMA: Ensine EXCLUSIVAMENTE Inglês (explicando em Português).
        2. ESTRUTURA MÁXIMA: Extraia EXATAMENTE 14 frases vitais dessa música. É OBRIGATÓRIO GERAR O PLANO DO DIA 1 ATÉ AO DIA 14. NÃO PARE A MEIO.
        3. MINIJOGO: Para CADA frase, escolha UMA palavra vital e esconda-a na "fraseOculta" substituindo-a por "____". Coloque a palavra correta em "palavraEscondida".
        4. CONCISÃO: Seja muito direto e breve nas explicações e desafios para poupar memória.
        
        Retorne APENAS JSON válido com a estrutura exata:
        {
            "tituloMusica": "Nome da Música e Artista",
            "planoEstudos": [
                {
                    "dia": 1,
                    "fraseOriginal": "Frase exata e completa da música",
                    "fraseOculta": "Frase com a palavra substituída por ____",
                    "palavraEscondida": "A palavra exata",
                    "traducao": "Tradução curta",
                    "explicacao": "Explicação muito breve (use HTML <strong> se precisar)",
                    "desafio": "Desafio muito curto"
                }
            ]
        }`;

        const completion = await groq.chat.completions.create({
            messages: [{ role: 'system', content: systemPrompt }, { role: 'user', content: conteudoParaIA }],
            model: 'openai/gpt-oss-120b', 
            temperature: 0.3,
            max_tokens: 3000, // 🚀 Reduzido para libertar espaço para o pedido
            response_format: { type: 'json_object' } 
        });

        const imersaoGerada = JSON.parse(completion.choices[0].message.content);

        // 🚀 O SEGREDO DO LMS: Guarda o plano gerado na Base de Dados atrelado ao aluno!
        await database.collection('workspace_ingles_data').updateOne(
            { userId: userId },
            { $set: { musicaAtiva: { plano: imersaoGerada, postOriginal: postOriginal } } },
            { upsert: true }
        );

        res.status(200).json({ success: true, plano: imersaoGerada, postOriginal: postOriginal });

    } catch (error) {
        console.error("🚨 Erro na Imersão Musical:", error);
        res.status(500).json({ error: 'O motor musical falhou. A IA precisa de uma afinação.' });
    }
});

// 4. Gerar Mais Dias (e atualizar a BD)
router.post('/posts/imersao-musical/mais-dias', verificarToken, async (req, res) => {
    try {
        const { postId, ultimoDia } = req.body || {};
        const userId = String(req.userId || '');
        const escolaId = obterEscolaWS(req);
        const database = await connectDB();

        const post = await database.collection('workspace_posts').findOne({ id: postId, escolaId });
        if (!post) return res.status(404).json({ error: 'A publicação com a música original já não existe.' });

        const maxDiasGeracao = Math.min(7, 30 - ultimoDia); 
        if (maxDiasGeracao <= 0) return res.status(400).json({ error: 'Já atingiu o limite de 30 dias!' });

        const conteudoParaIA = `[LETRA DA MÚSICA]: ${post.texto || ''}`;

        const Groq = require('groq-sdk');
        const groq = new Groq({ apiKey: process.env.GROQ_API_KEY.trim() });

        const systemPrompt = `Você é um professor de INGLÊS especialista em música.
        O aluno já completou os primeiros ${ultimoDia} dias desta música.
        Extraia ${maxDiasGeracao} NOVAS frases da letra. O plano deve iniciar no dia ${ultimoDia + 1} e ir até o dia ${ultimoDia + maxDiasGeracao}.
        
        Retorne APENAS JSON: {"planoEstudos": [{"dia": ${ultimoDia + 1}, "fraseOriginal": "...", "fraseOculta": "...", "palavraEscondida": "...", "traducao": "...", "explicacao": "...", "desafio": "..."}]}`;

        const completion = await groq.chat.completions.create({
            messages: [{ role: 'system', content: systemPrompt }, { role: 'user', content: conteudoParaIA }],
            model: 'openai/gpt-oss-120b', 
            temperature: 0.5, 
            max_tokens: 4500,
            response_format: { type: 'json_object' } 
        });

        const planoGerado = JSON.parse(completion.choices[0].message.content);

        // 🚀 Atualiza a Base de Dados do Aluno juntando as novas lições!
        await database.collection('workspace_ingles_data').updateOne(
            { userId: userId },
            { $push: { "musicaAtiva.plano.planoEstudos": { $each: planoGerado.planoEstudos } } }
        );

        res.status(200).json({ success: true, plano: planoGerado.planoEstudos });

    } catch (error) {
        console.error("🚨 Erro ao gerar mais dias:", error);
        res.status(500).json({ error: 'A IA falhou ao gerar as novas frases.' });
    }
});

// ============================================================================
// 🎙️ REVISOR DE TRANSCRIÇÃO INTELIGENTE (PONTUAÇÃO PERFEITA)
// ============================================================================
router.post('/ingles/transcricao/corrigir', verificarToken, async (req, res) => {
    const textoCru = String(req.body?.textoCru || '').trim();
    if (!textoCru) return res.status(400).json({ error: 'Texto vazio.' });
    try {

        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ error: 'Chave API da Groq em falta.' });
        
        const groq = new Groq({ apiKey: chaveApi.trim() });
        
        const systemPrompt = `Você é um Revisor de Transcrição de Áudio super inteligente.
        A sua ÚNICA função é receber um texto cru captado por um microfone e aplicar a pontuação correta (interrogações, exclamações, vírgulas e letras maiúsculas iniciais).
        
        REGRAS ABSOLUTAS:
        1. NÃO adicione palavras novas. NÃO altere o sentido. Apenas corrija a pontuação e maiúsculas.
        2. Analise a gramática criticamente: Se começar com Wh- (What, Where, Why, How, Who) ou auxiliares (Do, Does, Are, Is, Can, Could, Would, Should), termine OBRIGATORIAMENTE com "?".
        3. Se for uma expressão curta de emoção, surpresa ou entusiasmo (ex: "Wow", "Oh my god", "Stop"), termine com "!".
        4. Retorne APENAS o texto corrigido, sem aspas, sem explicações, sem introduções e sem formatação extra.`;

        const completion = await groq.chat.completions.create({
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user', content: textoCru }
            ],
            model: 'openai/gpt-oss-120b', 
            temperature: 0.1, // Temperatura muito baixa para ser um revisor estrito que não inventa texto
            max_tokens: 150
        });

        const textoCorrigido = completion.choices[0].message.content.trim();
        res.status(200).json({ success: true, textoCorrigido });
    } catch (error) {
        console.error("🚨 Erro no Revisor de Transcrição:", error);
        // Fallback rápido: Se a IA falhar por limite de taxa, devolvemos o texto original com a primeira letra maiúscula para a UX não quebrar
        const textoFallback = textoCru.charAt(0).toUpperCase() + textoCru.slice(1) + '.';
        res.status(200).json({ success: true, textoCorrigido: textoFallback });
    }
});

// ============================================================================
// 🌎 ENGLISH SPACES & CIDADE 3D MULTIPLAYER - ECONOMIA UNIFICADA DOVRYX (DRX)
// ============================================================================

const SPACES_UNLOCKED_DEFAULT = [
    'home', 'school', 'coffee', 'shopping', 'restaurant', 'beach', 'taxi', 'cinema',
    'bank', 'clothing', 'shoes', 'tools', 'petshop', 'supermarket', 'pharmacy', 'bookstore',
    'real_estate', 'dealership', 'building_supply', 'guild_bau'
];
const _mundo3DJogadores = new Map();

function limparJogadoresInativos3D() {
    const agora = Date.now();
    for (const [uid, dados] of _mundo3DJogadores.entries()) {
        const ultimo = dados.updatedAt ? dados.updatedAt : 0;
        if (agora - ultimo > 45000) {
            _mundo3DJogadores.delete(uid);
        }
    }
}

// 💰 Sincroniza e unifica o saldo DOVRYX (DRX) entre o Baú do Inglês e a Cidade 3D (usando sempre o registo mais recente)
async function obterOuCriarProgressoSpaces(db, userIdInput) {
    const uid = userIdInput ? String(userIdInput).trim() : 'demo_user';
    let doc = await db.collection('workspace_spaces_progresso').findOne({ userId: uid });
    const statsBau = uid !== 'demo_user'
        ? await db.collection('workspace_ingles_stats').findOne({ userId: uid })
        : null;

    const drxNoBau = (statsBau && statsBau.coins && typeof statsBau.coins.bronze === 'number')
        ? statsBau.coins.bronze
        : null;

    if (!doc) {
        // ⚙️ PARÂMETRO AJUSTÁVEL: Saldo inicial para alunos que nunca jogaram nem no Baú nem no Spaces
        const SALDO_INICIAL_NOVO_ALUNO = 500;
        const saldoInicial = drxNoBau !== null ? Math.max(0, drxNoBau) : SALDO_INICIAL_NOVO_ALUNO;
        const novoDoc = {
            userId: uid,
            totalXP: saldoInicial,
            dovryx: saldoInicial,
            spacesVisited: [],
            missionsCompleted: [],
            spacesProgress: [],
            vocabularyDiscovered: [],
            speakingAttempts: 0,
            immersionMode: true,
            unlockedSpaces: [...SPACES_UNLOCKED_DEFAULT],
            avatarConfig: {
                isFemale: null,
                shirtColor: null,
                shoeColor: 0x111111,
                petType: null,
                equippedVehicle: null,
                ownedVehicles: ['bicycle'],
                houseStage: 1,
                materialsCount: 0,
                lotIndex: 0,
                inventory: []
            },
            lastActivity: new Date().toISOString(),
            createdAt: new Date().toISOString()
        };
        await db.collection('workspace_spaces_progresso').updateOne(
            { userId: uid },
            { $setOnInsert: novoDoc },
            { upsert: true }
        );
        doc = await db.collection('workspace_spaces_progresso').findOne({ userId: uid });
        if (!doc) doc = novoDoc;
    } else if (drxNoBau !== null && drxNoBau !== doc.totalXP) {
        // Compara qual coleção foi atualizada por último para nunca desfazer uma compra na Cidade 3D
        const tsSpaces = doc.lastActivity ? new Date(doc.lastActivity).getTime() : 0;
        const tsBau = statsBau?.ultimaAtividade ? new Date(statsBau.ultimaAtividade).getTime() : 0;

        if (tsBau > tsSpaces) {
            doc.totalXP = drxNoBau;
            doc.dovryx = drxNoBau;
            await db.collection('workspace_spaces_progresso').updateOne(
                { userId: uid },
                { $set: { totalXP: drxNoBau, dovryx: drxNoBau } }
            ).catch(() => {});
        } else {
            const saldoSpaces = typeof doc.totalXP === 'number' ? doc.totalXP : 0;
            doc.dovryx = saldoSpaces;
            await db.collection('workspace_ingles_stats').updateOne(
                { userId: uid },
                { $set: { "coins.bronze": saldoSpaces } }
            ).catch(() => {});
        }
    }
    return doc;
}

// 1. GET /api/workspace/english-spaces/progress (Retorna DRX unificado, Avatar, Veículos, Terreno e Lotes da Escola)
router.get('/english-spaces/progress', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const userId = String(req.userId || 'demo_user');
        const progress = await obterOuCriarProgressoSpaces(db, userId);

        const [todosPerfis, usuarios] = await Promise.all([
            db.collection('workspace_spaces_progresso').find({ escolaId }).sort({ lastActivity: -1 }).limit(8).toArray(),
            db.collection('usuarios').find({ escolaId }, { projection: { id: 1, nome: 1, login: 1 } }).toArray()
        ]);
        const mapaNomes = {};
        usuarios.forEach(u => {
            if (u.id) mapaNomes[String(u.id)] = u.nome || u.login || 'Student';
        });

        const communityLots = todosPerfis.map((p, idx) => ({
            userId: p.userId,
            ownerName: mapaNomes[String(p.userId)] || p.ownerName || `Student ${idx + 1}`,
            stage: (p.avatarConfig && typeof p.avatarConfig.houseStage === 'number') ? p.avatarConfig.houseStage : 1
        }));

        const drxSaldo = typeof progress.totalXP === 'number' ? progress.totalXP : 1250;

        res.json({
            success: true,
            data: progress,
            communityLots,
            compatibility: {
                xp: drxSaldo,
                dovryx: drxSaldo,
                visited: Array.isArray(progress.spacesVisited) ? progress.spacesVisited : [],
                missionsCompleted: Array.isArray(progress.missionsCompleted) ? progress.missionsCompleted.length : 0,
                vocab: Array.isArray(progress.vocabularyDiscovered) ? progress.vocabularyDiscovered.map(v => (typeof v === 'object' ? v.word : v)).filter(Boolean) : [],
                unlocked: Array.isArray(progress.unlockedSpaces) ? progress.unlockedSpaces : SPACES_UNLOCKED_DEFAULT,
                avatarConfig: progress.avatarConfig ? progress.avatarConfig : {}
            }
        });
    } catch (e) {
        res.status(200).json({
            success: true,
            communityLots: [],
            compatibility: { xp: 1250, dovryx: 1250, visited: [], missionsCompleted: 0, vocab: [], unlocked: SPACES_UNLOCKED_DEFAULT, avatarConfig: {} }
        });
    }
});

// 2. PUT /api/workspace/english-spaces/progress/customization (Salva DRX, Roupas, Veículos, Materiais e Construção da Casa)
router.put('/english-spaces/progress/customization', async (req, res) => {
    try {
        const db = await connectDB();
        const b = req.body ? req.body : {};
        const uid = String(req.userId || 'demo_user').trim();
        const escolaId = obterEscolaWS(req);
        const progress = await obterOuCriarProgressoSpaces(db, uid);

        const configAtual = progress.avatarConfig ? { ...progress.avatarConfig } : {
            isFemale: null,
            shirtColor: null,
            shoeColor: 0x111111,
            petType: null,
            equippedVehicle: null,
            ownedVehicles: ['bicycle'],
            houseStage: 1,
            materialsCount: 0,
            inventory: []
        };

        if (typeof b.isFemale === 'boolean') configAtual.isFemale = b.isFemale;
        if (typeof b.shirtColor === 'number') configAtual.shirtColor = b.shirtColor;
        if (typeof b.shoeColor === 'number') configAtual.shoeColor = b.shoeColor;
        if (b.petType !== undefined) configAtual.petType = b.petType;
        if (b.equippedVehicle !== undefined) configAtual.equippedVehicle = b.equippedVehicle;
        if (typeof b.houseStage === 'number') configAtual.houseStage = b.houseStage;
        if (typeof b.materialsCount === 'number') configAtual.materialsCount = b.materialsCount;
        if (Array.isArray(b.ownedVehicles)) configAtual.ownedVehicles = b.ownedVehicles;

        let novoDRX = typeof progress.totalXP === 'number' ? progress.totalXP : 1250;
        const custoDRX = Number(b.costXP) ? Number(b.costXP) : 0;
        const bonusDRX = Number(b.bonusXP) ? Number(b.bonusXP) : 0;

        if (custoDRX > 0 || bonusDRX > 0) {
            novoDRX = Math.max(0, novoDRX - custoDRX + bonusDRX);
        }

        if (b.purchasedItem) {
            const inv = Array.isArray(configAtual.inventory) ? [...configAtual.inventory] : [];
            const nomeItem = b.purchasedItem.nome ? String(b.purchasedItem.nome) : 'Item';
            const tipoItem = b.purchasedItem.tipo ? String(b.purchasedItem.tipo) : 'item';
            const corItem = Number(b.purchasedItem.cor) ? Number(b.purchasedItem.cor) : 0;

            inv.push({
                nome: nomeItem,
                tipo: tipoItem,
                cor: corItem,
                preco: custoDRX,
                purchasedAt: new Date().toISOString()
            });
            configAtual.inventory = inv;

            if (tipoItem === 'vehicle' && b.purchasedItem.vehicleType) {
                const veics = Array.isArray(configAtual.ownedVehicles) ? [...configAtual.ownedVehicles] : ['bicycle'];
                if (!veics.includes(b.purchasedItem.vehicleType)) veics.push(b.purchasedItem.vehicleType);
                configAtual.ownedVehicles = veics;
                configAtual.equippedVehicle = b.purchasedItem.vehicleType;
            }
            if (tipoItem === 'material') {
                const qtdMat = Number(b.purchasedItem.units) ? Number(b.purchasedItem.units) : 1;
                configAtual.materialsCount = (Number(configAtual.materialsCount) ? Number(configAtual.materialsCount) : 0) + qtdMat;
            }
            if (tipoItem === 'house_upgrade') {
                const stageAlvo = Number(b.purchasedItem.targetStage) ? Number(b.purchasedItem.targetStage) : ((configAtual.houseStage ? configAtual.houseStage : 1) + 1);
                configAtual.houseStage = Math.min(5, Math.max(configAtual.houseStage ? configAtual.houseStage : 1, stageAlvo));
            }
        }

        // Sincroniza o novo saldo DOVRYX (DRX) em AMBAS as coleções (Cidade 3D + Baú do Inglês)
        if (uid !== 'demo_user') {
            const updateStats = {
                "coins.bronze": novoDRX,
                ultimaAtividade: new Date().toISOString()
            };
            await db.collection('workspace_ingles_stats').updateOne(
                { userId: uid },
                { $set: updateStats },
                { upsert: true }
            ).catch(() => {});
        }

       const camposUpdateSpaces = {
            avatarConfig: configAtual,
            totalXP: novoDRX,
            dovryx: novoDRX,
            escolaId,
            lastActivity: new Date().toISOString()
        };
        if (b.ownerName && String(b.ownerName).trim()) {
            camposUpdateSpaces.ownerName = String(b.ownerName).trim();
        }

        await db.collection('workspace_spaces_progresso').updateOne(
            { userId: uid },
            { $set: camposUpdateSpaces },
            { upsert: true }
        );

        if (_mundo3DJogadores.has(uid)) {
            const jog = _mundo3DJogadores.get(uid);
            jog.isFemale = configAtual.isFemale;
            jog.shirtColor = configAtual.shirtColor;
            jog.shoeColor = configAtual.shoeColor;
            jog.petType = configAtual.petType;
            jog.equippedVehicle = configAtual.equippedVehicle;
            jog.houseStage = configAtual.houseStage;
            jog.updatedAt = Date.now();
            _mundo3DJogadores.set(uid, jog);

            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_WORLD_MOVE',
                    player: jog,
                    escolaId: 'DEFAULT'
                });
            }
        }

        res.json({ success: true, avatarConfig: configAtual, totalXP: novoDRX, dovryx: novoDRX });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

// 3. POST /api/workspace/english-spaces/progress/mission
router.post('/english-spaces/progress/mission', async (req, res) => {
    try {
        const db = await connectDB();
        const body = req.body ? req.body : {};
        const uid = String(body.userId ? body.userId : 'demo_user').trim();
        const spaceId = String(body.spaceId ? body.spaceId : 'coffee').trim();
        const level = String(body.level ? body.level : 'B1').trim();
        const missionId = String(body.missionId ? body.missionId : 'visit').trim();
        const xpGanho = Number(body.xp) ? Number(body.xp) : 50;

        const progress = await obterOuCriarProgressoSpaces(db, uid);

        const missoesAtuais = Array.isArray(progress.missionsCompleted) ? [...progress.missionsCompleted] : [];
        const visitadosAtuais = Array.isArray(progress.spacesVisited) ? [...progress.spacesVisited] : [];
        const desbloqueadosAtuais = Array.isArray(progress.unlockedSpaces) ? [...progress.unlockedSpaces] : [...SPACES_UNLOCKED_DEFAULT];
        let novoTotalXP = Number(progress.totalXP) ? Number(progress.totalXP) : 0;

        const jaCompletou = missoesAtuais.some(
            m => m && m.spaceId === spaceId && m.level === level && m.missionId === missionId
        );

        if (!jaCompletou) {
            if (missionId !== 'visit') {
                missoesAtuais.push({
                    spaceId,
                    level,
                    missionId,
                    xpEarned: xpGanho,
                    completedAt: new Date().toISOString()
                });
            }
            novoTotalXP += xpGanho;

            if (uid !== 'demo_user') {
                const escolaAlvo = body.escolaId ? body.escolaId : 'DEFAULT';
                const nomeAlvo = body.nomeAluno ? body.nomeAluno : 'Aluno';
                await db.collection('workspace_ingles_stats').updateOne(
                    { userId: uid },
                    {
                        $set: {
                            "coins.bronze": novoTotalXP,
                            ultimaAtividade: new Date().toISOString(),
                            escolaId: escolaAlvo,
                            nome: nomeAlvo
                        }
                    },
                    { upsert: true }
                ).catch(() => {});
            }
        }

        if (!visitadosAtuais.includes(spaceId)) {
            visitadosAtuais.push(spaceId);
        }

        const camposParaAtualizar = {
            totalXP: novoTotalXP,
            dovryx: novoTotalXP,
            missionsCompleted: missoesAtuais,
            spacesVisited: visitadosAtuais,
            unlockedSpaces: desbloqueadosAtuais,
            lastActivity: new Date().toISOString()
        };

        await db.collection('workspace_spaces_progresso').updateOne(
            { userId: uid },
            { $set: camposParaAtualizar },
            { upsert: true }
        );

        res.json({
            success: true,
            data: { ...progress, ...camposParaAtualizar },
            xpEarned: jaCompletou ? 0 : xpGanho
        });
    } catch (e) {
        res.status(200).json({ success: true, xpEarned: 0 });
    }
});

// 4. POST /api/workspace/english-spaces/progress/vocab
router.post('/english-spaces/progress/vocab', async (req, res) => {
    try {
        const db = await connectDB();
        const body = req.body ? req.body : {};
        const uid = String(body.userId ? body.userId : 'demo_user').trim();
        const word = String(body.word ? body.word : '').trim();
        const spaceId = String(body.spaceId ? body.spaceId : 'coffee').trim();

        const progress = await obterOuCriarProgressoSpaces(db, uid);
        const vocabAtual = Array.isArray(progress.vocabularyDiscovered) ? [...progress.vocabularyDiscovered] : [];
        let novoTotalXP = Number(progress.totalXP) ? Number(progress.totalXP) : 0;

        if (word && !vocabAtual.some(v => v && v.word === word)) {
            vocabAtual.push({ word, spaceId, discoveredAt: new Date().toISOString() });
            novoTotalXP += 15;
            await db.collection('workspace_spaces_progresso').updateOne(
                { userId: uid },
                { $set: { vocabularyDiscovered: vocabAtual, totalXP: novoTotalXP, dovryx: novoTotalXP, lastActivity: new Date().toISOString() } },
                { upsert: true }
            );
        }
        res.json({ success: true });
    } catch (e) {
        res.status(200).json({ success: true });
    }
});

// 5. GET, POST, PUT e DELETE /api/workspace/english-spaces/world/stickies
async function listarStickiesEscola(db, escolaId) {
    const docs = await db.collection('workspace_spaces_stickies')
        .find({ escolaId: { $in: [escolaId, 'DEFAULT'] } })
        .sort({ createdAt: -1 })
        .limit(8)
        .toArray();

    if (docs.length === 0) {
        return [
            { id: 'seed_1', author: 'Paulo', text: 'Hello from Bahia!', userId: 'seed' },
            { id: 'seed_2', author: 'Teacher', text: 'Earn DRX and build your house!', userId: 'seed' }
        ];
    }
    return docs.map(d => ({
        id: d.id ? d.id : String(d._id),
        author: d.author ? d.author : 'Student',
        text: d.text ? d.text : '',
        userId: d.userId ? d.userId : ''
    }));
}

router.get('/english-spaces/world/stickies', async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = req.query.escolaId ? String(req.query.escolaId).trim() : 'DEFAULT';
        const notes = await listarStickiesEscola(db, escolaId);
        res.json({ success: true, notes });
    } catch (e) {
        res.status(200).json({
            success: true,
            notes: [
                { id: 'seed_1', author: 'Paulo', text: 'Hello from Bahia!', userId: 'seed' },
                { id: 'seed_2', author: 'Teacher', text: 'Earn DRX and build your house!', userId: 'seed' }
            ]
        });
    }
});

router.post('/english-spaces/world/stickies', async (req, res) => {
    try {
        const db = await connectDB();
        const b = req.body ? req.body : {};
        const texto = String(b.text ? b.text : '').trim().slice(0, 80);
        const autor = String(b.author ? b.author : 'Student').trim();
        const userId = String(b.userId ? b.userId : '').trim();
        const escolaId = String(b.escolaId ? b.escolaId : 'DEFAULT').trim();

        if (!texto) return res.status(400).json({ success: false });

        await db.collection('workspace_spaces_stickies').insertOne({
            id: crypto.randomUUID(),
            escolaId,
            author: autor,
            userId,
            text: texto,
            createdAt: new Date().toISOString()
        });

        const notes = await listarStickiesEscola(db, escolaId);
        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'ES_STICKY_UPDATE',
                notes,
                escolaId: 'DEFAULT'
            });
        }
        res.json({ success: true, notes });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

router.put('/english-spaces/world/stickies/:id', async (req, res) => {
    try {
        const db = await connectDB();
        const noteId = String(req.params.id ? req.params.id : '').trim();
        const b = req.body ? req.body : {};
        const userId = String(b.userId ? b.userId : '').trim();
        const novoTexto = String(b.text ? b.text : '').trim().slice(0, 80);
        const escolaId = String(b.escolaId ? b.escolaId : 'DEFAULT').trim();

        if (!noteId || !novoTexto) return res.status(400).json({ success: false });

        const doc = await db.collection('workspace_spaces_stickies').findOne({ id: noteId });
        if (!doc || String(doc.userId) !== userId) {
            return res.status(403).json({ success: false, error: 'Apenas o autor pode editar este Post-it.' });
        }

        await db.collection('workspace_spaces_stickies').updateOne(
            { id: noteId },
            { $set: { text: novoTexto, updatedAt: new Date().toISOString() } }
        );

        const notes = await listarStickiesEscola(db, escolaId);
        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'ES_STICKY_UPDATE',
                notes,
                escolaId: 'DEFAULT'
            });
        }
        res.json({ success: true, notes });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

router.delete('/english-spaces/world/stickies/:id', async (req, res) => {
    try {
        const db = await connectDB();
        const noteId = String(req.params.id ? req.params.id : '').trim();
        const userId = String(req.query.userId ? req.query.userId : '').trim();
        const escolaId = String(req.query.escolaId ? req.query.escolaId : 'DEFAULT').trim();

        const doc = await db.collection('workspace_spaces_stickies').findOne({ id: noteId });
        if (!doc || String(doc.userId) !== userId) {
            return res.status(403).json({ success: false, error: 'Apenas o autor pode excluir este Post-it.' });
        }

        await db.collection('workspace_spaces_stickies').deleteOne({ id: noteId });

        const notes = await listarStickiesEscola(db, escolaId);
        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'ES_STICKY_UPDATE',
                notes,
                escolaId: 'DEFAULT'
            });
        }
        res.json({ success: true, notes });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

// 6. POST /api/workspace/english-spaces/live/token
router.post('/english-spaces/live/token', async (req, res) => {
    try {
        const db = await connectDB();
        const body = req.body ? req.body : {};
        const spaceId = String(body.spaceId ? body.spaceId : 'coffee').trim();
        const level = String(body.level ? body.level : 'B1').trim();
        const role = String(body.role ? body.role : 'PARTICIPANT').trim();
        const participantId = String(body.userId ? body.userId : ('user_' + Date.now())).trim();
        const participantName = String(body.displayName ? body.displayName : 'Student').trim();
        const roomName = `space-${spaceId}-${level}`.toLowerCase().replace(/[^a-z0-9-]/g, '');

        const session = await db.collection('workspace_spaces_sessoes').findOne({ roomName });
        let participantesAtuais = (session && Array.isArray(session.participants)) ? [...session.participants] : [];
        participantesAtuais = participantesAtuais.filter(p => p && String(p.userId) !== participantId);
        participantesAtuais.push({
            userId: participantId,
            displayName: participantName,
            role: role,
            joinedAt: new Date().toISOString()
        });

        if (participantesAtuais.length > 12) {
            participantesAtuais = participantesAtuais.slice(-12);
        }

        const novoStatus = participantesAtuais.length >= 2 ? 'active' : 'waiting';
        const agoraIso = new Date().toISOString();

        await db.collection('workspace_spaces_sessoes').updateOne(
            { roomName },
            {
                $set: { spaceId, level, roomName, participants: participantesAtuais, status: novoStatus, updatedAt: agoraIso },
                $setOnInsert: {
                    createdBy: participantId,
                    maxParticipants: 12,
                    createdAt: agoraIso
                }
            },
            { upsert: true }
        );

        res.json({
            success: true,
            token: 'ws_3d_token_' + Date.now(),
            roomName,
            simulated: true,
            session: { spaceId, level, roomName, participants: participantesAtuais, status: novoStatus }
        });
    } catch (e) {
        res.status(200).json({
            success: true,
            token: 'ws_fallback_' + Date.now(),
            roomName: 'space-live',
            simulated: true,
            session: { roomName: 'space-live', participants: [] }
        });
    }
});

// 7. POST /api/workspace/english-spaces/live/leave
router.post('/english-spaces/live/leave', async (req, res) => {
    try {
        const db = await connectDB();
        const body = req.body ? req.body : {};
        const roomName = body.roomName ? String(body.roomName).trim() : '';
        const uid = body.userId ? String(body.userId).trim() : '';
        if (roomName && uid) {
            await db.collection('workspace_spaces_sessoes').updateOne(
                { roomName },
                { $pull: { participants: { userId: uid } } }
            );
        }
        res.status(200).json({ success: true });
    } catch (e) {
        res.status(200).json({ success: true });
    }
});

// 8. POST /api/workspace/english-spaces/ai/chat
router.post('/english-spaces/ai/chat', async (req, res) => {
    try {
        const body = req.body ? req.body : {};
        const message = body.message ? String(body.message).trim() : '';
        const spaceName = body.spaceName ? body.spaceName : 'Coffee Shop';
        const npcName = body.npcName ? body.npcName : 'Alex';
        const npcRole = body.npcRole ? body.npcRole : 'Staff';
        const studentRole = body.studentRole ? body.studentRole : 'Customer';
        const level = body.level ? body.level : 'B1';
        const missions = Array.isArray(body.missions) ? body.missions : [];

        if (!message) return res.status(400).json({ success: false, error: 'Mensagem vazia.' });

        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) {
            return res.json({
                success: true,
                reply: `That sounds great! As a ${npcRole}, how else can I help you at the ${spaceName}?`,
                translation: 'Isso parece ótimo! Como posso ajudá-lo mais por aqui?',
                grammarTip: null,
                completedMissionId: null
            });
        }

        const groq = new Groq({ apiKey: chaveApi.trim() });
        const listaMissoes = missions.map(m => `${m.id}: "${m.title}"`).join(', ');

        const systemPrompt = `You are "${npcName}", acting as "${npcRole}" inside the 3D English learning scenario "${spaceName}".
        The student is playing the role of "${studentRole}" at CEFR level ${level}.
        Available missions for the student in this scenario: [${listaMissoes}].

        RULES:
        1. Reply naturally in character (1 to 2 short sentences in English appropriate for level ${level}) and ask a follow-up question.
        2. If the student made a grammar or vocabulary mistake in "${message}", provide a brief, friendly tip in "grammarTip", otherwise null.
        3. If the student's message fulfills one of the missions in [${listaMissoes}], return its exact ID (e.g. "m1", "m2", or "m3") in "completedMissionId", otherwise null.

        Return ONLY a valid JSON object:
        {
            "reply": "Your in-character response in English...",
            "translation": "Tradução em português da sua resposta",
            "grammarTip": "Short tip if needed or null",
            "completedMissionId": "m1 or null"
        }`;

        const completion = await groq.chat.completions.create({
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user', content: message }
            ],
            model: 'openai/gpt-oss-120b',
            temperature: 0.4,
            response_format: { type: 'json_object' }
        });

        let conteudo = completion.choices[0].message.content.trim();
        if (conteudo.startsWith('```')) {
            conteudo = conteudo.replace(/^```(?:json)?/i, '').replace(/```$/i, '').trim();
        }
        const parsed = JSON.parse(conteudo);

        res.json({
            success: true,
            reply: parsed.reply ? parsed.reply : "Got it! What else would you like to do?",
            translation: parsed.translation ? parsed.translation : "",
            grammarTip: parsed.grammarTip ? parsed.grammarTip : null,
            completedMissionId: parsed.completedMissionId ? parsed.completedMissionId : null
        });
    } catch (e) {
        res.status(200).json({
            success: true,
            reply: "I see! Could you tell me a little more about that?",
            translation: "Entendi! Poderia me contar um pouco mais sobre isso?",
            grammarTip: null,
            completedMissionId: null
        });
    }
});

// 9. ROTAS MULTIPLAYER DA CIDADE 3D (SINCRONIZA AVATAR, PETS, VEÍCULOS, TORRES E TOUR GUIADO)
const _toursGuiadosPorEscola = new Map();

function obterTourAtivoEscola(escolaId) {
    const chave = String(escolaId || 'DEFAULT').trim();
    const tour = _toursGuiadosPorEscola.get(chave);
    if (!tour || !tour.active) return null;
    // Expira automaticamente após 2 horas sem atualização
    if (Date.now() - (tour.updatedAt || 0) > 2 * 60 * 60 * 1000) {
        _toursGuiadosPorEscola.delete(chave);
        return null;
    }
    return tour;
}

router.get('/english-spaces/world/state', verificarToken, async (req, res) => {
    try {
        limparJogadoresInativos3D();
        const escolaId = obterEscolaWS(req);
        const playersDaEscola = Array.from(_mundo3DJogadores.values()).filter(p => p.escolaId === escolaId);
        res.status(200).json({
            success: true,
            players: playersDaEscola,
            activeTour: obterTourAtivoEscola(escolaId)
        });
    } catch (e) {
        res.status(200).json({ success: true, players: [], activeTour: null });
    }
});

router.post('/english-spaces/world/move', verificarToken, async (req, res) => {
    try {
        limparJogadoresInativos3D();
        const b = req.body || {};
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        if (!userId) return res.status(200).json({ success: true, players: [], activeTour: obterTourAtivoEscola(escolaId) });

        const estadoJogador = {
            userId,
            escolaId,
            nome: String(b.nome || req.usuarioNome || 'Student').trim(),
            avatar: b.avatar || null,
            role: ehEquipeWS(req) ? String(b.role || 'TEACHER').trim() : 'EXPLORER',
            isFemale: typeof b.isFemale === 'boolean' ? b.isFemale : false,
            shirtColor: typeof b.shirtColor === 'number' ? b.shirtColor : null,
            shoeColor: typeof b.shoeColor === 'number' ? b.shoeColor : null,
            petType: b.petType ? String(b.petType) : null,
            equippedVehicle: b.equippedVehicle ? String(b.equippedVehicle) : null,
            houseStage: typeof b.houseStage === 'number' ? b.houseStage : 1,
            x: Number(b.x) || 0,
            y: Number(b.y) || 0,
            z: Number(b.z) || 0,
            rotY: Number(b.rotY) || 0,
            spaceId: String(b.spaceId || 'street').trim(),
            torreAtual: b.torreAtual ? String(b.torreAtual).trim() : null,
            andarTorreAtual: Number(b.andarTorreAtual) || 1,
            updatedAt: Date.now()
        };

        _mundo3DJogadores.set(userId, estadoJogador);

        const tourAtual = obterTourAtivoEscola(escolaId);
        if (tourAtual && tourAtual.teacherId === userId) {
            tourAtual.x = estadoJogador.x;
            tourAtual.y = estadoJogador.y;
            tourAtual.z = estadoJogador.z;
            tourAtual.rotY = estadoJogador.rotY;
            tourAtual.spaceId = estadoJogador.spaceId;
            tourAtual.torreAtual = estadoJogador.torreAtual;
            tourAtual.andarTorreAtual = estadoJogador.andarTorreAtual;
            tourAtual.updatedAt = Date.now();
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'ES_WORLD_MOVE', player: estadoJogador, escolaId });
        }

        const playersDaEscola = Array.from(_mundo3DJogadores.values()).filter(p => p.escolaId === escolaId);
        res.status(200).json({
            success: true,
            players: playersDaEscola,
            activeTour: obterTourAtivoEscola(escolaId)
        });
    } catch (e) {
        res.status(200).json({ success: true, players: [], activeTour: null });
    }
});

// 🎓 MODO TOUR GUIADO DO PROFESSOR (RESTRITO À EQUIPE!)
router.post('/english-spaces/world/tour', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const b = req.body || {};
        const escolaId = obterEscolaWS(req);
        const action = String(b.action || '').trim().toUpperCase();
        const teacherId = String(req.userId || b.teacherId || '').trim();
        const teacherName = String(b.teacherName || req.usuarioNome || 'Professor').trim();

        if (!teacherId || !action) return res.status(400).json({ success: false, error: 'Dados incompletos do tour.' });

        if (action === 'STOP') {
            _toursGuiadosPorEscola.delete(escolaId);
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_WORLD_TOUR', action: 'STOP', tour: { active: false, teacherId }, timestamp: Date.now(), escolaId
                });
            }
            return res.status(200).json({ success: true, tour: null });
        }

        const anterior = obterTourAtivoEscola(escolaId);
        const tourAtualizado = {
            active: true,
            escolaId,
            teacherId,
            teacherName,
            followEnabled: typeof b.followEnabled === 'boolean' ? b.followEnabled : (anterior ? Boolean(anterior.followEnabled) : true),
            message: b.message !== undefined ? String(b.message).trim().slice(0, 140) : (anterior?.message || 'Follow me around English City!'),
            x: Number(b.x) || 0,
            y: Number(b.y) || 0,
            z: Number(b.z) || 0,
            rotY: Number(b.rotY) || 0,
            spaceId: String(b.spaceId || 'street').trim(),
            torreAtual: b.torreAtual ? String(b.torreAtual).trim() : null,
            andarTorreAtual: Number(b.andarTorreAtual) || 1,
            updatedAt: Date.now()
        };

        _toursGuiadosPorEscola.set(escolaId, tourAtualizado);

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'ES_WORLD_TOUR',
                action,
                tour: tourAtualizado,
                bonusAmount: Number(b.bonusAmount) || 0,
                bonusId: b.bonusId ? String(b.bonusId) : null,
                timestamp: Date.now(),
                escolaId
            });
        }

        res.status(200).json({ success: true, tour: tourAtualizado });
    } catch (e) { res.status(200).json({ success: false }); }
});

router.post('/english-spaces/world/speak', verificarToken, async (req, res) => {
    try {
        const b = req.body || {};
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        const texto = String(b.text || '').trim().slice(0, 200);
        if (!userId || !texto) return res.status(200).json({ success: true });

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'ES_WORLD_SPEAK',
                speakerId: userId,
                speakerName: String(b.nome || req.usuarioNome || 'Student').trim(),
                speakerRole: ehEquipeWS(req) ? 'TEACHER' : 'STUDENT',
                text: texto,
                x: Number(b.x) || 0,
                z: Number(b.z) || 0,
                spaceId: String(b.spaceId || 'street').trim(),
                timestamp: Date.now(),
                escolaId
            });
        }

        res.status(200).json({ success: true });
    } catch (e) { res.status(200).json({ success: true }); }
});

router.post('/english-spaces/world/leave', verificarToken, async (req, res) => {
    try {
        const userId = String(req.userId || '').trim();
        const escolaId = obterEscolaWS(req);
        if (userId) {
            _mundo3DJogadores.delete(userId);
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', { type: 'ES_WORLD_LEAVE', userId, escolaId });
            }
        }
        res.status(200).json({ success: true });
    } catch (e) { res.status(200).json({ success: true }); }
});

// ============================================================================
// 🎤🏘️⚔️ ETAPA 8: GAME SHOW MULTIPLAYER, CASAS NA NUVEM E DUELO 1v1 (SSE)
// ============================================================================
const _gameShowPorEscola = new Map();

const GAMESHOW_SERVER_QUESTIONS = [
    { q: 'Which sentence is in the Simple Past?', a: 'I went to London yesterday.', b: 'I go to London yesterday.', c: 'I going to London.', correct: 'A' },
    { q: 'What does "Break a leg!" mean?', a: 'Be careful!', b: 'Good luck!', c: 'Run faster!', correct: 'B' },
    { q: 'Complete: "She ____ lived here since 2022."', a: 'have', b: 'is', c: 'has', correct: 'C' },
    { q: 'What is the opposite of "Expensive"?', a: 'Cheap', b: 'Heavy', c: 'Crowded', correct: 'A' },
    { q: 'Complete: "If it rains, I ____ stay home."', a: 'would', b: 'will', c: 'did', correct: 'B' },
    { q: 'Which word means "Bagagem de mão"?', a: 'Boarding pass', b: 'Aisle seat', c: 'Carry-on', correct: 'C' },
    { q: 'Complete: "How ____ have you studied English?"', a: 'long', b: 'many', c: 'much', correct: 'A' },
    { q: 'What does the phrasal verb "Give up" mean?', a: 'Wake up early', b: 'Quit / Stop trying', c: 'Celebrate', correct: 'B' },
    { q: 'Choose the correct comparative:', a: 'More better', b: 'Gooder', c: 'Better', correct: 'C' },
    { q: 'Complete: "They ____ watching a movie right now."', a: 'is', b: 'are', c: 'was', correct: 'B' },
    { q: 'Complete: "I look forward to ____ from you."', a: 'hearing', b: 'hear', c: 'heard', correct: 'A' },
    { q: 'What does "Deadline" mean?', a: 'A phone line', b: 'Final time limit', c: 'A quiet room', correct: 'B' }
];

const DUEL_QUESTIONS_POOL = [
    { q: 'Choose the past tense of "BUY":', opts: ['Buyed', 'Bought', 'Brought'], correct: 1 },
    { q: 'Complete: "She ____ to school every day."', opts: ['goes', 'go', 'going'], correct: 0 },
    { q: 'What is the opposite of "Crowded"?', opts: ['Noisy', 'Heavy', 'Empty'], correct: 2 },
    { q: 'Complete: "Have you ____ been to London?"', opts: ['ever', 'yesterday', 'yet'], correct: 0 },
    { q: 'What does "Carry-on" mean at the airport?', opts: ['Boarding gate', 'Hand luggage', 'Window seat'], correct: 1 },
    { q: 'Choose the correct plural of "Child":', opts: ['Childs', 'Childrens', 'Children'], correct: 2 },
    { q: 'Complete: "I am interested ____ learning English."', opts: ['in', 'on', 'at'], correct: 0 },
    { q: 'What does "Figure out" mean?', opts: ['Give up', 'Understand / Solve', 'Wake up'], correct: 1 },
    { q: 'Complete: "This book is ____ than that one."', opts: ['more good', 'gooder', 'better'], correct: 2 },
    { q: 'How do you ask politely for the check?', opts: ['Could we have the bill, please?', 'Give me check!', 'Where money?'], correct: 0 }
];

// 1. Salvar móveis e depósito do proprietário no MongoDB
router.put('/english-spaces/progress/furniture', async (req, res) => {
    try {
        const db = await connectDB();
        const b = req.body || {};
        const uid = String(b.userId || '').trim();
        const escolaId = String(b.escolaId || 'DEFAULT').trim();
        if (!uid) return res.status(400).json({ success: false });

        const customFurniture = Array.isArray(b.customFurniture) ? b.customFurniture.slice(0, 60) : [];
        const furnitureStorage = Array.isArray(b.furnitureStorage) ? b.furnitureStorage.slice(0, 80) : [];

        const updateDoc = {
            customFurniture,
            furnitureStorage,
            escolaId,
            lastActivity: new Date().toISOString()
        };
        if (b.ownerName && String(b.ownerName).trim()) {
            updateDoc.ownerName = String(b.ownerName).trim();
        }

        await db.collection('workspace_spaces_progresso').updateOne(
            { userId: uid },
            { $set: updateDoc },
            { upsert: true }
        );

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'ES_HOUSE_UPDATE',
                userId: uid,
                escolaId
            });
        }

        res.status(200).json({ success: true });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

// 2. Listar casas mobiliadas da comunidade + móveis do próprio aluno
router.get('/english-spaces/world/houses', verificarToken, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const uid = String(req.userId || '').trim();

        const [perfis, usuarios, meuDoc] = await Promise.all([
            db.collection('workspace_spaces_progresso').find({ escolaId }).sort({ lastActivity: -1 }).limit(16).toArray(),
            db.collection('usuarios').find({ escolaId }, { projection: { id: 1, nome: 1, login: 1 } }).toArray(),
            uid ? db.collection('workspace_spaces_progresso').findOne({ userId: uid }) : Promise.resolve(null)
        ]);

        const mapaNomes = {};
        usuarios.forEach(u => {
            if (u.id) mapaNomes[String(u.id)] = u.nome || u.login || 'Student';
        });

        const houses = perfis.map((p, idx) => ({
            userId: p.userId,
            ownerName: mapaNomes[String(p.userId)] || p.ownerName || `Student ${idx + 1}`,
            stage: (p.avatarConfig && typeof p.avatarConfig.houseStage === 'number') ? p.avatarConfig.houseStage : 1,
            furniture: Array.isArray(p.customFurniture) ? p.customFurniture : [],
            likes: Array.isArray(p.houseLikes) ? p.houseLikes : []
        }));

        const myHouse = meuDoc ? {
            furniture: Array.isArray(meuDoc.customFurniture) ? meuDoc.customFurniture : [],
            storage: Array.isArray(meuDoc.furnitureStorage) ? meuDoc.furnitureStorage : [],
            likes: Array.isArray(meuDoc.houseLikes) ? meuDoc.houseLikes : []
        } : null;

        res.status(200).json({ success: true, houses, myHouse });
    } catch (e) {
        res.status(200).json({ success: true, houses: [], myHouse: null });
    }
});

// 3. Curtir / Descurtir a decoração da casa de um colega
router.post('/english-spaces/world/houses/like', async (req, res) => {
    try {
        const db = await connectDB();
        const b = req.body || {};
        const ownerUserId = String(b.ownerUserId || '').trim();
        const likerId = String(b.likerId || '').trim();
        const likerName = String(b.likerName || 'Student').trim();
        const escolaId = String(b.escolaId || 'DEFAULT').trim();
        if (!ownerUserId || !likerId) return res.status(400).json({ success: false });

        const doc = await db.collection('workspace_spaces_progresso').findOne({ userId: ownerUserId });
        let likes = Array.isArray(doc?.houseLikes) ? [...doc.houseLikes] : [];
        let liked = false;

        if (likes.includes(likerId)) {
            likes = likes.filter(id => id !== likerId);
        } else {
            likes.push(likerId);
            liked = true;
        }

        await db.collection('workspace_spaces_progresso').updateOne(
            { userId: ownerUserId },
            { $set: { houseLikes: likes } },
            { upsert: true }
        );

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', {
                type: 'ES_HOUSE_LIKE',
                ownerUserId,
                likerId,
                likerName,
                liked,
                likes,
                escolaId
            });
        }

        res.status(200).json({ success: true, liked, likes });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

// 4. Game Show Multiplayer Sincronizado + Pódio ao Vivo
router.post('/english-spaces/world/gameshow', async (req, res) => {
    try {
        const b = req.body || {};
        const escolaId = String(b.escolaId || 'DEFAULT').trim();
        const action = String(b.action || '').toUpperCase();

        if (!_gameShowPorEscola.has(escolaId)) {
            _gameShowPorEscola.set(escolaId, { scores: {}, lastRound: null });
        }
        const sala = _gameShowPorEscola.get(escolaId);

        if (action === 'START') {
            const qCustom = b.customQuestion;
            const question = (qCustom && qCustom.q && qCustom.a && qCustom.b && qCustom.c && qCustom.correct)
                ? { q: String(qCustom.q).slice(0, 120), a: String(qCustom.a).slice(0, 80), b: String(qCustom.b).slice(0, 80), c: String(qCustom.c).slice(0, 80), correct: String(qCustom.correct).toUpperCase() }
                : GAMESHOW_SERVER_QUESTIONS[Math.floor(Math.random() * GAMESHOW_SERVER_QUESTIONS.length)];

            const round = {
                roundId: 'gs_' + Date.now(),
                question,
                duration: 12,
                hostName: String(b.hostName || 'Host').trim(),
                startedAt: Date.now()
            };
            sala.lastRound = round;

            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_GAMESHOW_EVENT',
                    action: 'START',
                    round,
                    escolaId
                });
            }
            return res.status(200).json({ success: true, round });
        }

        if (action === 'SUBMIT') {
            const uid = String(b.userId || '').trim();
            const nome = String(b.nome || 'Student').trim();
            if (uid) {
                if (!sala.scores[uid]) sala.scores[uid] = { nome, pts: 0 };
                sala.scores[uid].nome = nome;
                if (b.acertou) sala.scores[uid].pts += 100;
            }
            const podium = Object.values(sala.scores)
                .sort((x, y) => y.pts - x.pts)
                .slice(0, 3);

            const correct = sala.lastRound?.question?.correct || '';
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_GAMESHOW_EVENT',
                    action: 'PODIUM',
                    correct,
                    podium,
                    escolaId
                });
            }
            return res.status(200).json({ success: true, podium });
        }

        res.status(200).json({ success: true });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

// 5. Duelo Rápido 1v1 na Rua (CHALLENGE, ACCEPT, DECLINE, ANSWER)
router.post('/english-spaces/world/duel', async (req, res) => {
    try {
        const b = req.body || {};
        const escolaId = String(b.escolaId || 'DEFAULT').trim();
        const action = String(b.action || '').toUpperCase();

        if (action === 'CHALLENGE') {
            const duelId = 'duel_' + Date.now();
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_WORLD_DUEL',
                    action: 'CHALLENGE',
                    duelId,
                    challengerId: String(b.challengerId || ''),
                    challengerName: String(b.challengerName || 'Student'),
                    targetId: String(b.targetId || ''),
                    targetName: String(b.targetName || 'Student'),
                    escolaId
                });
            }
            return res.status(200).json({ success: true, duelId });
        }

        if (action === 'DECLINE') {
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_WORLD_DUEL',
                    action: 'DECLINE',
                    duelId: b.duelId,
                    challengerId: String(b.challengerId || ''),
                    targetName: String(b.targetName || 'Student'),
                    escolaId
                });
            }
            return res.status(200).json({ success: true });
        }

        if (action === 'ACCEPT') {
            const questions = [...DUEL_QUESTIONS_POOL].sort(() => Math.random() - 0.5).slice(0, 3);
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_WORLD_DUEL',
                    action: 'START',
                    duelId: b.duelId || ('duel_' + Date.now()),
                    challengerId: String(b.challengerId || ''),
                    challengerName: String(b.challengerName || 'Student'),
                    targetId: String(b.targetId || ''),
                    targetName: String(b.targetName || 'Student'),
                    questions,
                    escolaId
                });
            }
            return res.status(200).json({ success: true });
        }

        if (action === 'ANSWER') {
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'ES_WORLD_DUEL',
                    action: 'ANSWER',
                    duelId: b.duelId,
                    userId: String(b.userId || ''),
                    score: Number(b.score) || 0,
                    finished: Boolean(b.finished),
                    escolaId
                });
            }
            return res.status(200).json({ success: true });
        }

        res.status(200).json({ success: true });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

// ============================================================================
// 📊 ETAPA 9: TELEMETRIA DE FLUÊNCIA E RELATÓRIO PEDAGÓGICO DO PROFESSOR
// ============================================================================

// 1. Grava frases faladas, correções do Coach IA e métricas de fluência do aluno no MongoDB
router.post('/english-spaces/progress/fluency-log', async (req, res) => {
    try {
        const db = await connectDB();
        const b = req.body || {};
        const uid = String(b.userId || '').trim();
        if (!uid) return res.status(200).json({ success: false });

        const escolaId = String(b.escolaId || 'DEFAULT').trim();
        const doc = await db.collection('workspace_spaces_progresso').findOne({ userId: uid });
        const stats = (doc && doc.fluencyStats && typeof doc.fluencyStats === 'object')
            ? { ...doc.fluencyStats }
            : {
                spokenTurns: 0,
                deliveriesDone: 0,
                houseToursDone: 0,
                flashEventsWon: 0,
                stamps: [],
                recentUtterances: [],
                grammarTips: []
            };

        if (b.spokenPhrase && String(b.spokenPhrase).trim()) {
            stats.spokenTurns = (Number(stats.spokenTurns) || 0) + 1;
            const utts = Array.isArray(stats.recentUtterances) ? [...stats.recentUtterances] : [];
            utts.unshift({
                text: String(b.spokenPhrase).trim().slice(0, 180),
                spaceId: String(b.spaceId || 'street').trim(),
                source: String(b.source || '3D').trim(),
                at: Date.now()
            });
            stats.recentUtterances = utts.slice(0, 25);
        }

        if (b.grammarTip && String(b.grammarTip).trim()) {
            const tips = Array.isArray(stats.grammarTips) ? [...stats.grammarTips] : [];
            tips.unshift({
                tip: String(b.grammarTip).trim().slice(0, 220),
                zone: String(b.spaceId || 'street').trim(),
                at: Date.now()
            });
            stats.grammarTips = tips.slice(0, 30);
        }

        if (b.incDelivery) stats.deliveriesDone = (Number(stats.deliveriesDone) || 0) + 1;
        if (b.incHouseTour) stats.houseToursDone = (Number(stats.houseToursDone) || 0) + 1;
        if (b.incFlashWin) stats.flashEventsWon = (Number(stats.flashEventsWon) || 0) + 1;

        if (Array.isArray(b.stampsList)) {
            stats.stamps = Array.from(new Set(b.stampsList.map(x => String(x).trim()).filter(Boolean))).slice(0, 30);
        }

        const updateFields = {
            fluencyStats: stats,
            escolaId,
            lastActivity: new Date().toISOString()
        };
        if (b.ownerName && String(b.ownerName).trim()) {
            updateFields.ownerName = String(b.ownerName).trim();
        }

        await db.collection('workspace_spaces_progresso').updateOne(
            { userId: uid },
            { $set: updateFields },
            { upsert: true }
        );

        res.status(200).json({ success: true });
    } catch (e) {
        res.status(200).json({ success: false });
    }
});

// 2. Relatório Pedagógico Agregado para o Professor / Gestor
router.get('/english-spaces/teacher/report', verificarToken, exigirEquipeWS, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaWS(req);
        const filtroEscola = { escolaId };
        const [progressos, usuarios, alunosTodos] = await Promise.all([
            db.collection('workspace_spaces_progresso').find(filtroEscola).toArray(),
            db.collection('usuarios').find(filtroEscola).toArray(),
            db.collection('alunos').find(filtroEscola).toArray()
        ]);

        const idsInativos = new Set(
            alunosTodos.filter(a => !ehAlunoAtivo(a)).map(a => String(a.id))
        );
        const mapaAlunos = {};
        alunosTodos.forEach(a => {
            if (a.id) mapaAlunos[String(a.id)] = a;
        });

        const mapaUsuarios = {};
        usuarios.forEach(u => {
            if (u.id) mapaUsuarios[String(u.id)] = u;
        });

        const calcularPatente = (selos) => {
            if (selos >= 24) return '👑 City Legend (C1)';
            if (selos >= 18) return '⭐ Ambassador (B2)';
            if (selos >= 10) return '🏙️ Citizen (B1)';
            if (selos >= 4)  return '🧭 Explorer (A2)';
            return '🎒 Tourist (A1)';
        };

        const turmasSet = new Set();
        const dicasMap = new Map();
        const students = [];

        let totalSpokenTurns = 0;
        let totalStamps = 0;
        let totalMissions = 0;
        let totalDeliveries = 0;
        let totalHouseTours = 0;
        let totalFlashWins = 0;

        progressos.forEach(p => {
            const uid = String(p.userId || '').trim();
            if (!uid || uid === 'demo_user') return;

            const user = mapaUsuarios[uid];
            // Ignora professores/gestores e alunos inativos no relatório da turma
            if (user && (user.tipo === 'Professor' || user.tipo === 'Gestor')) return;
            if (user?.alunoRefId && idsInativos.has(String(user.alunoRefId))) return;

            const fichaAluno = user?.alunoRefId ? mapaAlunos[String(user.alunoRefId)] : null;
            const nome = (user && (user.nome || user.login)) || (fichaAluno && fichaAluno.nome) || p.ownerName || 'Aluno';

            let turmaRaw = (fichaAluno && (fichaAluno.turma || (Array.isArray(fichaAluno.turmas) ? fichaAluno.turmas[0] : '')))
                || (user && (user.turma || (Array.isArray(user.turmas) ? user.turmas[0] : '')))
                || 'Sem turma';
            if (typeof turmaRaw === 'object' && turmaRaw !== null) turmaRaw = turmaRaw.nome || turmaRaw.id || 'Sem turma';
            const turma = String(turmaRaw || 'Sem turma').trim() || 'Sem turma';
            turmasSet.add(turma);

            const fs = p.fluencyStats || {};
            const spokenTurns = Number(fs.spokenTurns) || 0;
            const deliveriesDone = Number(fs.deliveriesDone) || 0;
            const houseToursDone = Number(fs.houseToursDone) || 0;
            const flashEventsWon = Number(fs.flashEventsWon) || 0;
            const stampsCount = Array.isArray(fs.stamps) ? fs.stamps.length : 0;
            const missions2D = Array.isArray(p.missionsCompleted) ? p.missionsCompleted.length : 0;
            const recentUtterances = Array.isArray(fs.recentUtterances) ? fs.recentUtterances : [];
            const grammarTips = Array.isArray(fs.grammarTips) ? fs.grammarTips : [];
            const dovryx = typeof p.dovryx === 'number' ? p.dovryx : (typeof p.totalXP === 'number' ? p.totalXP : 0);

            totalSpokenTurns += spokenTurns;
            totalStamps += stampsCount;
            totalMissions += missions2D;
            totalDeliveries += deliveriesDone;
            totalHouseTours += houseToursDone;
            totalFlashWins += flashEventsWon;

            grammarTips.forEach(g => {
                const txt = String(g?.tip || '').trim();
                if (!txt) return;
                const key = txt.toLowerCase();
                if (!dicasMap.has(key)) {
                    dicasMap.set(key, { tip: txt, zone: g.zone || 'city', count: 0, lastAt: g.at || 0 });
                }
                const entry = dicasMap.get(key);
                entry.count++;
                if ((g.at || 0) > entry.lastAt) entry.lastAt = g.at || 0;
            });

            students.push({
                userId: uid,
                nome,
                turma,
                rank: calcularPatente(stampsCount),
                spokenTurns,
                stampsCount,
                missions2D,
                deliveriesDone,
                houseToursDone,
                flashEventsWon,
                dovryx,
                recentUtterances,
                grammarTips,
                lastActivity: p.lastActivity || p.createdAt || null
            });
        });

        students.sort((a, b) => (b.spokenTurns + b.stampsCount * 3) - (a.spokenTurns + a.stampsCount * 3));

        const topGrammarTips = Array.from(dicasMap.values())
            .sort((a, b) => (b.count - a.count) || (b.lastAt - a.lastAt))
            .slice(0, 20);

        res.status(200).json({
            success: true,
            summary: {
                totalStudents: students.length,
                totalSpokenTurns,
                totalStamps,
                totalMissions,
                totalDeliveries,
                totalHouseTours,
                totalFlashWins
            },
            turmas: Array.from(turmasSet).sort(),
            topGrammarTips,
            students
        });
    } catch (e) {
        console.error('Erro em /english-spaces/teacher/report:', e);
        res.status(200).json({ success: false, error: 'Erro ao montar relatório.' });
    }
});

module.exports = router;