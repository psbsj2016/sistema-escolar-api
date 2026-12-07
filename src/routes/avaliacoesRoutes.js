// src/routes/avaliacoesRoutes.js
const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const connectDB = require('../config/db');

const obterEscolaSegura = (req) => String(req.escolaId || '').trim();

const exigirEquipe = (req, res, next) => {
    const tipo = String(req.userTipo || req.tipo || req.usuario?.tipo || '').trim();
    if (!req.escolaId) {
        return res.status(401).json({ success: false, error: 'Sessão inválida.' });
    }
    if (tipo === 'Aluno') {
        return res.status(403).json({ success: false, error: 'Acesso negado. Ação restrita a Professores e Gestores.' });
    }
    next();
};

const limparJsonGroq = (txt) => {
    let s = String(txt || '').trim();
    if (s.startsWith('```')) s = s.replace(/^```(?:json)?/i, '').replace(/```$/i, '').trim();
    return s;
};

// 🛡️ Filtro Oficial: Alunos Ativos + Assinantes WorkSpace
const ehAlunoAtivo = (aluno) => {
    if (!aluno) return false;
    const st = String(aluno.status || 'Ativo').trim().toLowerCase();
    if (st.includes('cancel') || st.includes('tranc') || st.includes('exclu') || st.includes('inativ') || st.includes('desist')) {
        return false;
    }
    return st === 'ativo' || st === '' || st === 'assinante workspace';
};

// 1. CRIAR NOVA AVALIAÇÃO (E AVISAR ALUNOS DA PRÓPRIA ESCOLA)
router.post('/', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { titulo, tipo, tempo, dataAgendada, linkSala, questoes, instrucoes, autorNome, destino, destinoNome, tentativas } = req.body || {};

        const novaAvaliacao = {
            id: 'av_' + crypto.randomUUID(),
            titulo,
            tipo,
            tempo: tempo || null,
            dataAgendada: dataAgendada || null,
            linkSala: linkSala || null,
            questoes: questoes || [],
            instrucoes: instrucoes || '',
            escolaId,
            autorNome: autorNome || req.usuarioNome || 'Professor',
            destino: destino || 'global',
            destinoNome: destinoNome || 'Todas as Turmas',
            tentativas: tentativas || 1,
            dataCriacao: new Date().toISOString(),
            ultimaAtualizacao: new Date().toISOString(),
            status: 'ativa'
        };
        await db.collection('workspace_avaliacoes').insertOne(novaAvaliacao);

        try {
            let origemNoti = 'tarefa';
            if (tipo === 'escrita') origemNoti = 'avaliacao_escrita';
            if (tipo === 'oral') origemNoti = 'avaliacao_oral';
            if (tipo === 'online' || tipo === 'sessao_ao_vivo' || tipo === 'sessao') origemNoti = 'online';

            const alunosBrutos = await db.collection('alunos').find({ escolaId }).toArray();
            const alunos = alunosBrutos.filter(ehAlunoAtivo);

            let alunosAlvo = [];
            if (novaAvaliacao.destino === 'global') {
                alunosAlvo = alunos;
            } else {
                alunosAlvo = alunos.filter(a => {
                    const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                    return minhasTurmas.some(t =>
                        String(t).toLowerCase() === String(novaAvaliacao.destino).toLowerCase() ||
                        String(t).toLowerCase() === String(novaAvaliacao.destinoNome).toLowerCase()
                    );
                });
            }

            if (alunosAlvo.length > 0) {
                const nomesDestinatarios = [];
                const notificacoesArray = alunosAlvo.map(aluno => {
                    const nomeAluno = aluno.nome || aluno.login;
                    if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                    const textoAviso = (tipo === 'escrita' || tipo === 'oral')
                        ? `publicou uma nova avaliação ${tipo === 'escrita' ? 'escrita' : 'oral'}: "${titulo}"`
                        : `agendou o link da aula online: "${titulo}"`;

                    return {
                        id: 'notif_' + crypto.randomUUID(),
                        escolaId,
                        destinatarioNome: nomeAluno,
                        remetenteNome: novaAvaliacao.autorNome,
                        mensagem: textoAviso,
                        origem: origemNoti,
                        origemId: novaAvaliacao.id,
                        destinoNome: novaAvaliacao.destinoNome || 'Geral',
                        dataEvento: novaAvaliacao.dataAgendada || novaAvaliacao.tempo,
                        lida: false,
                        data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    if (global.workspaceStream) {
                        global.workspaceStream.emit('evento_realtime', {
                            type: 'NOVA_NOTIFICACAO', destinatarios: nomesDestinatarios, escolaId
                        });
                    }
                }
            }
        } catch (erroNotificacao) {
            console.error('Aviso: Avaliação salva, mas falha ao gerar notificações.', erroNotificacao);
        }

        delete novaAvaliacao._id;
        res.json({ success: true, avaliacao: novaAvaliacao });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 2. LISTAR AVALIAÇÕES DISPONÍVEIS (SEMPRE ISOLADO PELA ESCOLA DO JWT)
router.get('/', async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        if (!escolaId) return res.status(401).json({ success: false, avaliacoes: [] });

        const avaliacoes = await db.collection('workspace_avaliacoes')
            .find({ escolaId }, { projection: { _id: 0 } })
            .toArray();
        res.json({ success: true, avaliacoes });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 3. EDITAR AVALIAÇÃO EXISTENTE (COM AVISOS E ATUALIZAÇÃO ISOLADA NO BAÚ)
router.put('/:id', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { id } = req.params;

        const provaOriginal = await db.collection('workspace_avaliacoes').findOne({ id, escolaId });
        if (!provaOriginal) return res.status(404).json({ success: false, error: 'Prova não encontrada.' });

        const temEntregas = await db.collection('workspace_entregas_provas').findOne({ avaliacaoId: id });
        if (temEntregas) return res.json({ success: false, error: 'Esta sessão já possui entregas e não pode mais ser editada.' });

        const updateData = { ...req.body, ultimaAtualizacao: new Date().toISOString() };
        delete updateData._id;
        delete updateData.id;
        delete updateData.escolaId;

        const result = await db.collection('workspace_avaliacoes').findOneAndUpdate(
            { id, escolaId },
            { $set: updateData },
            { returnDocument: 'after' }
        );

        const provaAtualizada = result?.value || result;

        try {
            const tipo = provaAtualizada.tipo;
            const tituloAntigo = provaOriginal.titulo;
            const tituloNovo = provaAtualizada.titulo;

            let origemNoti = 'tarefa';
            let textoAviso = '';

            if (tipo === 'escrita' || tipo === 'oral') {
                origemNoti = tipo === 'escrita' ? 'avaliacao_escrita' : 'avaliacao_oral';
                textoAviso = `alterou os dados da avaliação ${tipo}: "${tituloNovo}". Fique atento aos prazos!`;
            } else {
                origemNoti = 'online_edit';
                textoAviso = `fez algumas alterações no acesso da sessão "${tituloNovo}". Confira o que mudou em <strong>Sala de Acessos</strong>.`;
            }

            const alunosBrutos = await db.collection('alunos').find({ escolaId }).toArray();
            const alunos = alunosBrutos.filter(ehAlunoAtivo);

            let alunosAlvo = [];
            if (provaAtualizada.destino === 'global') {
                alunosAlvo = alunos;
            } else {
                alunosAlvo = alunos.filter(a => {
                    const minhasTurmas = Array.isArray(a.turmas) ? a.turmas : [a.turmas, a.turma, a.turmaId];
                    return minhasTurmas.some(t =>
                        String(t).toLowerCase() === String(provaAtualizada.destino).toLowerCase() ||
                        String(t).toLowerCase() === String(provaAtualizada.destinoNome).toLowerCase()
                    );
                });
            }

            if (alunosAlvo.length > 0) {
                const nomesDestinatarios = [];
                const notificacoesArray = alunosAlvo.map(aluno => {
                    const nomeAluno = aluno.nome || aluno.login;
                    if (nomeAluno) nomesDestinatarios.push(nomeAluno);
                    return {
                        id: 'notif_edit_' + crypto.randomUUID(),
                        escolaId,
                        destinatarioNome: nomeAluno,
                        remetenteNome: provaAtualizada.autorNome || 'Professor',
                        mensagem: textoAviso,
                        origem: origemNoti,
                        origemId: provaAtualizada.id,
                        destinoNome: provaAtualizada.destinoNome || 'Geral',
                        dataEvento: provaAtualizada.dataAgendada || provaAtualizada.tempo,
                        lida: false,
                        data: new Date().toISOString()
                    };
                }).filter(n => n.destinatarioNome);

                if (notificacoesArray.length > 0) {
                    await db.collection('workspace_notificacoes').insertMany(notificacoesArray);
                    if (global.workspaceStream) {
                        global.workspaceStream.emit('evento_realtime', {
                            type: 'NOVA_NOTIFICACAO', destinatarios: nomesDestinatarios, escolaId
                        });
                    }
                }
            }

            // Atualiza alarmes do Baú apenas dos utilizadores desta escola
            if (tipo === 'online' && tituloAntigo) {
                let dataMs;
                const stringData = provaAtualizada.dataAgendada || provaAtualizada.tempo;
                if (stringData && stringData.includes('T')) {
                    const dataFixada = stringData.length === 16 ? stringData + ':00-03:00' : stringData;
                    dataMs = new Date(dataFixada).getTime();
                } else {
                    dataMs = new Date(stringData).getTime();
                }

                const usuariosEscola = await db.collection('usuarios').find({ escolaId }, { projection: { id: 1 } }).toArray();
                const idsUsuariosEscola = usuariosEscola.map(u => String(u.id)).filter(Boolean);
                const mensagemAntigaRegex = new RegExp(`Aula Online: ${String(tituloAntigo).replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`);

                if (idsUsuariosEscola.length > 0) {
                    await db.collection('workspace_bau_alarmes').updateMany(
                        { usuarioId: { $in: idsUsuariosEscola }, mensagem: { $regex: mensagemAntigaRegex } },
                        {
                            $set: {
                                mensagem: `Aula Online: ${tituloNovo} (com ${provaAtualizada.autorNome || 'Professor'})`,
                                tempoDisparo: dataMs
                            }
                        }
                    );
                }

                if (global.workspaceStream) {
                    global.workspaceStream.emit('evento_realtime', { type: 'BAU_UPDATE', escolaId });
                }
            }
        } catch (errNoti) {
            console.error('Aviso: Falha ao notificar/atualizar edição', errNoti);
        }

        res.json({ success: true, avaliacao: provaAtualizada });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 4. MUDAR STATUS
router.patch('/:id/status', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        await db.collection('workspace_avaliacoes').updateOne(
            { id: req.params.id, escolaId },
            { $set: { status: req.body.status, ultimaAtualizacao: new Date().toISOString() } }
        );
        res.json({ success: true });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 5. EXCLUIR AVALIAÇÃO DEFINITIVAMENTE
router.delete('/:id', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        await db.collection('workspace_avaliacoes').deleteOne({ id: req.params.id, escolaId });
        res.json({ success: true });
    } catch (error) { res.status(500).json({ success: false }); }
});

// BANCO DE QUESTÕES (RESTRITO À EQUIPE E ISOLADO POR ESCOLA)
router.post('/banco-questoes', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { questao } = req.body || {};
        if (!questao || !questao.pergunta) return res.status(400).json({ success: false, error: 'Questão inválida.' });

        const novaQuestaoBanco = {
            id: 'qbank_' + Date.now() + Math.floor(Math.random() * 1000),
            escolaId,
            tipo: questao.tipo,
            pergunta: questao.pergunta,
            opcoes: questao.opcoes || null,
            respostaCorreta: questao.respostaCorreta || null,
            dataGuardado: new Date().toISOString()
        };
        await db.collection('workspace_banco_questoes').insertOne(novaQuestaoBanco);
        delete novaQuestaoBanco._id;
        res.json({ success: true, questao: novaQuestaoBanco });
    } catch (error) { res.status(500).json({ success: false }); }
});

router.get('/banco-questoes', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const questoes = await db.collection('workspace_banco_questoes')
            .find({ escolaId }, { projection: { _id: 0 } })
            .toArray();
        res.json({ success: true, questoes });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 6. ALUNO INICIA AVALIAÇÃO
router.post('/:id/iniciar', async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { id } = req.params;
        const { alunoId, alunoRefId, alunoNome } = req.body || {};
        const alunoIdFinal = String(req.userTipo === 'Aluno' ? (req.userId || alunoId) : (alunoId || req.userId));

        const prova = await db.collection('workspace_avaliacoes').findOne({ id, escolaId });
        if (!prova) return res.status(404).json({ success: false, error: 'Prova não encontrada.' });

        const tentativaEmCurso = await db.collection('workspace_entregas_provas').findOne({
            avaliacaoId: id,
            $or: [{ alunoId: alunoIdFinal }, ...(alunoRefId ? [{ alunoRefId: String(alunoRefId) }] : [])],
            status: 'em_curso'
        });

        if (tentativaEmCurso) {
            return res.json({ success: true, entregaId: tentativaEmCurso.id });
        }

        const tentativasFeitas = await db.collection('workspace_entregas_provas').countDocuments({
            avaliacaoId: id,
            $or: [{ alunoId: alunoIdFinal }, ...(alunoRefId ? [{ alunoRefId: String(alunoRefId) }] : [])],
            status: 'concluida'
        });

        if (prova.tipo !== 'online' && tentativasFeitas >= (prova.tentativas || 1)) {
            return res.json({ success: false, error: 'Limite de tentativas esgotado.' });
        }

        const novaEntrega = {
            id: 'ent_' + Date.now() + '_' + Math.floor(Math.random() * 1000),
            escolaId,
            avaliacaoId: id,
            alunoId: alunoIdFinal,
            alunoRefId: alunoRefId ? String(alunoRefId) : null,
            alunoNome: alunoNome || req.usuarioNome || 'Aluno',
            status: 'em_curso',
            dataInicio: new Date().toISOString()
        };
        await db.collection('workspace_entregas_provas').insertOne(novaEntrega);

        res.json({ success: true, entregaId: novaEntrega.id });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 7. ALUNO ENTREGA AVALIAÇÃO OU REGISTA ACESSO ONLINE
router.post('/:id/entregar', async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { id } = req.params;
        const { respostas, audioUrl, alunoId, alunoRefId, alunoNome, relatorioFraude, entregaId } = req.body || {};
        const alunoIdFinal = String(req.userTipo === 'Aluno' ? (req.userId || alunoId) : (alunoId || req.userId));

        const provaOriginal = await db.collection('workspace_avaliacoes').findOne({ id, escolaId });
        if (!provaOriginal) return res.status(404).json({ success: false, error: 'Avaliação não encontrada.' });

        let contaUser = await db.collection('usuarios').findOne({
            escolaId,
            $or: [{ id: alunoIdFinal }, { alunoRefId: alunoIdFinal }]
        });
        if (!contaUser && alunoRefId) {
            contaUser = await db.collection('usuarios').findOne({
                escolaId,
                $or: [{ alunoRefId: String(alunoRefId) }, { id: String(alunoRefId) }]
            });
        }

        const refIdFinal = alunoRefId ? String(alunoRefId) : (contaUser?.alunoRefId ? String(contaUser.alunoRefId) : null);
        const fichaAluno = refIdFinal
            ? await db.collection('alunos').findOne({ id: refIdFinal, escolaId })
            : null;

        const nomeEscolhidoNoPerfil = (contaUser && contaUser.nome)
            ? String(contaUser.nome).trim()
            : String(alunoNome || (fichaAluno && fichaAluno.nome) || 'Aluno').trim();

        const fotoDoAluno = (contaUser && contaUser.avatar)
            ? contaUser.avatar
            : (fichaAluno && fichaAluno.avatar ? fichaAluno.avatar : null);

        const filtroBusca = entregaId
            ? { id: entregaId, avaliacaoId: id }
            : { avaliacaoId: id, $or: [{ alunoId: alunoIdFinal }, ...(refIdFinal ? [{ alunoId: refIdFinal }, { alunoRefId: refIdFinal }] : [])] };

        let entrega = await db.collection('workspace_entregas_provas').findOne(filtroBusca);

        if (!entrega) {
            entrega = {
                id: 'ent_' + Date.now() + '_' + Math.floor(Math.random() * 1000),
                escolaId,
                avaliacaoId: id,
                alunoId: alunoIdFinal,
                alunoRefId: refIdFinal,
                alunoNome: nomeEscolhidoNoPerfil
            };
            await db.collection('workspace_entregas_provas').insertOne(entrega);
        }

        const agoraIso = new Date().toISOString();
        await db.collection('workspace_entregas_provas').updateOne(
            { id: entrega.id },
            {
                $set: {
                    escolaId,
                    alunoId: alunoIdFinal,
                    alunoRefId: refIdFinal,
                    alunoNome: nomeEscolhidoNoPerfil,
                    respostas: respostas || null,
                    audioUrl: audioUrl || null,
                    relatorioFraude: relatorioFraude || { fugas: 0, tempoFora: 0 },
                    status: 'concluida',
                    dataEntrega: agoraIso
                }
            }
        );

        try {
            if (provaOriginal.autorNome) {
                const autorDaProva = provaOriginal.autorNome;
                const ehOnline = provaOriginal.tipo === 'online';
                const msgNoti = ehOnline
                    ? `acessou o link da sessão: <strong>"${provaOriginal.titulo}"</strong>.`
                    : `concluiu e entregou a avaliação: <strong>"${provaOriginal.titulo}"</strong>.`;

                const novaNotificacao = {
                    id: 'notif_conv_' + crypto.randomUUID(),
                    escolaId,
                    destinatarioNome: autorDaProva,
                    remetenteNome: nomeEscolhidoNoPerfil,
                    remetenteId: contaUser ? String(contaUser.id) : alunoIdFinal,
                    remetenteAvatar: fotoDoAluno,
                    mensagem: msgNoti,
                    origem: ehOnline ? 'acesso_online' : (provaOriginal.tipo === 'oral' ? 'avaliacao_oral' : 'avaliacao_escrita'),
                    origemId: provaOriginal.id,
                    destinoNome: 'Avaliação',
                    lida: false,
                    data: agoraIso
                };

                await db.collection('workspace_notificacoes').insertOne(novaNotificacao);

                if (global.workspaceStream) {
                    global.workspaceStream.emit('evento_realtime', {
                        type: 'NOVA_NOTIFICACAO', destinatarios: [autorDaProva], escolaId
                    });
                    global.workspaceStream.emit('evento_realtime', {
                        type: 'SALA_UPDATE', turmaId: provaOriginal.id, escolaId
                    });
                }
            }
        } catch (erroNoti) {
            console.error('Falha ao notificar professor sobre a entrada na sessão ao vivo.', erroNoti);
        }

        res.json({ success: true, entrega });
    } catch (error) { res.status(500).json({ success: false, error: 'Erro no acesso.' }); }
});

// 8. PROFESSOR BUSCA TODAS AS ENTREGAS DA PRÓPRIA ESCOLA
router.get('/entregas', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);

        const [avaliacoesEscola, usuarios, alunos] = await Promise.all([
            db.collection('workspace_avaliacoes').find({ escolaId }, { projection: { id: 1 } }).toArray(),
            db.collection('usuarios').find({ escolaId }, { projection: { id: 1, alunoRefId: 1, nome: 1, login: 1, avatar: 1 } }).toArray(),
            db.collection('alunos').find({ escolaId }, { projection: { id: 1, nome: 1, avatar: 1 } }).toArray()
        ]);

        const idsAvaliacoes = avaliacoesEscola.map(a => a.id).filter(Boolean);
        const entregas = await db.collection('workspace_entregas_provas').find({
            status: 'concluida',
            $or: [
                { escolaId },
                ...(idsAvaliacoes.length > 0 ? [{ avaliacaoId: { $in: idsAvaliacoes } }] : [])
            ]
        }, { projection: { _id: 0 } }).toArray();

        const mapaPorId = {};
        const mapaPorNome = {};

        usuarios.forEach(u => {
            const ficha = alunos.find(a => u.alunoRefId && String(a.id) === String(u.alunoRefId));
            const nomeEscolhido = String(u.nome || (ficha && ficha.nome) || u.login || '').trim();
            const foto = u.avatar || (ficha && ficha.avatar) || null;
            const info = { nome: nomeEscolhido, avatar: foto };

            if (u.id) mapaPorId[String(u.id)] = info;
            if (u.alunoRefId) mapaPorId[String(u.alunoRefId)] = info;
            if (u.nome) mapaPorNome[String(u.nome).toLowerCase().trim()] = info;
            if (u.login) mapaPorNome[String(u.login).toLowerCase().trim()] = info;
            if (ficha && ficha.nome) mapaPorNome[String(ficha.nome).toLowerCase().trim()] = info;
        });

        const entregasEnriquecidas = entregas.map(e => {
            const bruto = String(e.alunoNome || '').trim();
            const matchAp = bruto.match(/^(.*?)\s*\(@([^)]+)\)\s*$/);
            const pApelido = matchAp ? matchAp[2].trim().toLowerCase() : bruto.toLowerCase();
            const pCompleto = matchAp ? matchAp[1].trim().toLowerCase() : bruto.toLowerCase();

            const info = (e.alunoId && mapaPorId[String(e.alunoId)])
                || (e.alunoRefId && mapaPorId[String(e.alunoRefId)])
                || mapaPorNome[pApelido]
                || mapaPorNome[pCompleto]
                || null;

            return {
                ...e,
                alunoNome: info && info.nome ? info.nome : (matchAp ? matchAp[2].trim() : e.alunoNome),
                alunoAvatar: (info && info.avatar) || e.alunoAvatar || null
            };
        });

        res.json({ success: true, entregas: entregasEnriquecidas });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 9. ALUNO BUSCA AS SUAS PRÓPRIAS ENTREGAS
router.get('/minhas-entregas/:alunoId', async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const ehAluno = String(req.userTipo || req.tipo || '') === 'Aluno';

        const idsPermitidos = new Set([String(ehAluno ? req.userId : req.params.alunoId)]);
        if (ehAluno && req.userId) {
            const u = await db.collection('usuarios').findOne({ id: req.userId, escolaId }, { projection: { alunoRefId: 1 } });
            if (u?.alunoRefId) idsPermitidos.add(String(u.alunoRefId));
        }

        const listaIds = Array.from(idsPermitidos);
        const avaliacoesEscola = await db.collection('workspace_avaliacoes').find({ escolaId }, { projection: { id: 1 } }).toArray();
        const idsAv = avaliacoesEscola.map(a => a.id).filter(Boolean);

        const entregas = await db.collection('workspace_entregas_provas').find({
            $or: [{ alunoId: { $in: listaIds } }, { alunoRefId: { $in: listaIds } }],
            ...(idsAv.length > 0 ? { avaliacaoId: { $in: idsAv } } : { escolaId })
        }, { projection: { _id: 0 } }).toArray();

        res.json({ success: true, entregas });
    } catch (error) { res.status(500).json({ success: false }); }
});

// 10. REATIVAR ACESSO INDIVIDUAL (RESTRITO À EQUIPE E À ESCOLA)
router.delete('/entregas/:entregaId', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const entrega = await db.collection('workspace_entregas_provas').findOne({ id: req.params.entregaId });
        if (!entrega) return res.status(404).json({ error: 'Não encontrado.' });

        const prova = await db.collection('workspace_avaliacoes').findOne({ id: entrega.avaliacaoId, escolaId });
        if (!prova && entrega.escolaId !== escolaId) {
            return res.status(403).json({ error: 'Acesso negado.' });
        }

        await db.collection('workspace_entregas_provas').deleteOne({ id: req.params.entregaId });
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Erro interno.' }); }
});

// 11. REATIVAR SALA PARA TODOS (RESTRITO À EQUIPE E À ESCOLA)
router.delete('/:id/entregas', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const prova = await db.collection('workspace_avaliacoes').findOne({ id: req.params.id, escolaId });
        if (!prova) return res.status(404).json({ error: 'Sessão não encontrada.' });

        await db.collection('workspace_entregas_provas').deleteMany({ avaliacaoId: req.params.id });
        res.json({ success: true });
    } catch (e) { res.status(500).json({ error: 'Erro interno.' }); }
});

// CONVIDADO VIP A UMA SESSÃO
router.post('/:id/convidados', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { alunoId, alunoNome } = req.body || {};

        const prova = await db.collection('workspace_avaliacoes').findOne({ id: req.params.id, escolaId });
        if (!prova) return res.status(404).json({ error: 'Sessão não encontrada.' });

        const contaUser = await db.collection('usuarios').findOne({
            escolaId,
            $or: [{ alunoRefId: String(alunoId) }, { id: String(alunoId) }]
        });
        const nomeDestinoWorkspace = (contaUser && (contaUser.nome || contaUser.login)) ? (contaUser.nome || contaUser.login) : alunoNome;

        await db.collection('workspace_avaliacoes').updateOne(
            { id: req.params.id, escolaId },
            {
                $addToSet: {
                    convidados: {
                        id: String(alunoId),
                        userId: contaUser ? String(contaUser.id) : String(alunoId),
                        nome: alunoNome
                    }
                }
            }
        );

        const novaNoti = {
            id: 'notif_conv_' + crypto.randomUUID(),
            escolaId,
            destinatarioNome: nomeDestinoWorkspace,
            loginDestino: contaUser ? contaUser.login : alunoNome,
            remetenteNome: prova.autorNome || 'Professor',
            mensagem: `convidou você para a sessão ao vivo: "${prova.titulo}".`,
            origem: 'online',
            origemId: prova.id,
            destinoNome: 'Sessão Privada',
            dataEvento: prova.dataAgendada,
            lida: false,
            data: new Date().toISOString()
        };
        await db.collection('workspace_notificacoes').insertOne(novaNoti);

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'NOVA_NOTIFICACAO', destinatarios: [nomeDestinoWorkspace, alunoNome], escolaId });
            global.workspaceStream.emit('evento_realtime', { type: 'SALA_UPDATE', turmaId: req.params.id, escolaId });
        }

        res.json({ success: true });
    } catch (e) {
        res.status(500).json({ error: 'Erro ao adicionar convidado.' });
    }
});

// CHAMAR ALUNOS ATRASADOS
router.post('/:id/chamar-atrasados', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { alunosPendentes, professorNome } = req.body || {};
        if (!Array.isArray(alunosPendentes) || alunosPendentes.length === 0) {
            return res.status(400).json({ error: 'Nenhum aluno pendente para chamar.' });
        }

        const prova = await db.collection('workspace_avaliacoes').findOne({ id: req.params.id, escolaId });
        if (!prova) return res.status(404).json({ error: 'Sessão não encontrada.' });

        const usuariosEscola = await db.collection('usuarios').find({ escolaId }).toArray();
        const notificacoesParaInserir = [];
        const destinatariosSSE = [];
        const agoraIso = new Date().toISOString();

        alunosPendentes.forEach((al, idx) => {
            const conta = usuariosEscola.find(u =>
                (u.alunoRefId && String(u.alunoRefId) === String(al.id)) ||
                (u.id && String(u.id) === String(al.id)) ||
                (u.nome && al.nome && String(u.nome).toLowerCase().trim() === String(al.nome).toLowerCase().trim())
            );

            const nomeAlvo = (conta && (conta.nome || conta.login)) ? (conta.nome || conta.login) : al.nome;
            if (!nomeAlvo) return;

            destinatariosSSE.push(nomeAlvo);
            if (al.nome && al.nome !== nomeAlvo) destinatariosSSE.push(al.nome);

            notificacoesParaInserir.push({
                id: `notif_atraso_${Date.now()}_${idx}`,
                escolaId,
                destinatarioNome: nomeAlvo,
                loginDestino: conta ? conta.login : '',
                remetenteNome: professorNome || prova.autorNome || 'Professor',
                mensagem: `está aguardando você agora na aula ao vivo: "${prova.titulo}"! Clique para entrar.`,
                origem: 'online',
                origemId: prova.id,
                destinoNome: prova.destinoNome || 'Sala de Acessos',
                dataEvento: prova.dataAgendada,
                lida: false,
                data: agoraIso
            });
        });

        if (notificacoesParaInserir.length > 0) {
            await db.collection('workspace_notificacoes').insertMany(notificacoesParaInserir);
            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'NOVA_NOTIFICACAO',
                    destinatarios: destinatariosSSE,
                    escolaId
                });
            }
        }

        res.json({ success: true, enviados: notificacoesParaInserir.length });
    } catch (error) {
        console.error('Erro ao chamar atrasados:', error);
        res.status(500).json({ error: 'Erro interno ao enviar alerta aos alunos.' });
    }
});

// VISIBILIDADE DE ACESSO (MICRO E MACRO GESTÃO)
router.put('/:id/ocultar-acesso', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { alunoId, acao } = req.body || {};

        if (acao === 'ocultar') {
            await db.collection('workspace_avaliacoes').updateOne(
                { id: req.params.id, escolaId },
                { $addToSet: { ocultos: String(alunoId) } }
            );
        } else {
            await db.collection('workspace_avaliacoes').updateOne(
                { id: req.params.id, escolaId },
                { $pull: { ocultos: String(alunoId) } }
            );
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'SALA_UPDATE', turmaId: req.params.id, escolaId });
        }
        res.json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao alterar visibilidade.' }); }
});

router.put('/:id/ocultar-massa', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { alunoIds, acao } = req.body || {};
        if (!Array.isArray(alunoIds)) return res.status(400).json({ error: 'Lista de alunos inválida.' });

        const idsSeguros = alunoIds.map(id => String(id));
        if (acao === 'ocultar') {
            await db.collection('workspace_avaliacoes').updateOne(
                { id: req.params.id, escolaId },
                { $addToSet: { ocultos: { $each: idsSeguros } } }
            );
        } else {
            await db.collection('workspace_avaliacoes').updateOne(
                { id: req.params.id, escolaId },
                { $pull: { ocultos: { $in: idsSeguros } } }
            );
        }

        if (global.workspaceStream) {
            global.workspaceStream.emit('evento_realtime', { type: 'SALA_UPDATE', turmaId: req.params.id, escolaId });
        }
        res.json({ success: true });
    } catch (error) { res.status(500).json({ error: 'Erro ao alterar visibilidade em massa.' }); }
});

// GERADOR DE PROVAS COM IA (RESTRITO À EQUIPE)
router.post('/gerar-ia', exigirEquipe, async (req, res) => {
    try {
        const { tema, nivel = 'B1', quantidade = 5, formato = 'misto' } = req.body || {};
        if (!tema || !String(tema).trim()) {
            return res.status(400).json({ success: false, error: 'Informe o tema ou assunto da avaliação.' });
        }

        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ success: false, error: 'Chave GROQ_API_KEY não configurada no servidor.' });

        const groq = new Groq({ apiKey: chaveApi.trim() });
        const qtdSegura = Math.min(Math.max(parseInt(quantidade, 10) || 5, 1), 15);

        let regraFormato = 'Crie uma mistura equilibrada de questões do tipo "escolha" (múltipla escolha com 4 opções) e do tipo "texto" (dissertativa).';
        if (formato === 'escolha') regraFormato = 'Crie TODAS as questões estritamente do tipo "escolha" (múltipla escolha com 4 opções distintas).';
        else if (formato === 'texto') regraFormato = 'Crie TODAS as questões estritamente do tipo "texto" (perguntas abertas/dissertativas).';

        const systemPrompt = `Você é um professor especialista em criar exames e avaliações de Inglês (CEFR nível ${nivel}).
        Tema solicitado pelo professor: "${String(tema).trim()}".
        Quantidade exata de questões a gerar: ${qtdSegura}.
        Regra de formato: ${regraFormato}

        REGRAS OBRIGATÓRIAS:
        1. Para questões de múltipla escolha ("tipo": "escolha"):
           - Forneça um array "opcoes" com EXATAMENTE 4 alternativas claras e sem prefixos como "A)" ou "1.".
           - O campo "respostaCorreta" DEVE ser idêntico (texto exato) a uma das 4 strings dentro de "opcoes".
        2. Para questões abertas ("tipo": "texto"):
           - Defina "tipo": "texto" e apenas o enunciado em "pergunta".
        3. Não numere o início do campo "pergunta" (o sistema numera automaticamente).
        
        Retorne APENAS um JSON válido neste formato exato:
        {
            "tituloSugerido": "Título curto e profissional para a prova",
            "questoes": [
                {
                    "tipo": "escolha",
                    "pergunta": "Enunciado da questão...",
                    "opcoes": ["Opção 1", "Opção 2", "Opção 3", "Opção 4"],
                    "respostaCorreta": "Opção 2"
                }
            ]
        }`;

        const completion = await groq.chat.completions.create({
            messages: [
                { role: 'system', content: systemPrompt },
                { role: 'user', content: `Gere ${qtdSegura} questões sobre: ${tema} (Nível ${nivel})` }
            ],
            model: 'openai/gpt-oss-120b',
            temperature: 0.4,
            response_format: { type: 'json_object' }
        });

        const dadosGerados = JSON.parse(limparJsonGroq(completion.choices[0].message.content));
        res.json({
            success: true,
            tituloSugerido: dadosGerados.tituloSugerido || `Avaliação: ${tema} (${nivel})`,
            questoes: Array.isArray(dadosGerados.questoes) ? dadosGerados.questoes : []
        });
    } catch (error) {
        console.error('Erro ao gerar prova com IA:', error);
        res.status(500).json({ success: false, error: 'A IA não conseguiu gerar as questões agora. Tente novamente.' });
    }
});

// AVALIADOR IA (RESTRITO À EQUIPE E À ESCOLA)
router.post('/entregas/:entregaId/avaliar-ia', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);

        const entrega = await db.collection('workspace_entregas_provas').findOne({ id: req.params.entregaId });
        if (!entrega) return res.status(404).json({ success: false, error: 'Entrega não encontrada.' });

        const prova = await db.collection('workspace_avaliacoes').findOne({ id: entrega.avaliacaoId, escolaId });
        if (!prova) return res.status(404).json({ success: false, error: 'Avaliação original não encontrada nesta instituição.' });

        const Groq = require('groq-sdk');
        const chaveApi = process.env.GROQ_API_KEY;
        if (!chaveApi) return res.status(500).json({ success: false, error: 'Chave GROQ_API_KEY ausente.' });
        const groq = new Groq({ apiKey: chaveApi.trim() });

        const respostasAluno = entrega.respostas || {};
        const resumoQuestoes = (prova.questoes || []).map((q, idx) => {
            const resp = respostasAluno[q.id] || '(Deixou em branco)';
            if (q.tipo === 'escolha') {
                const acertou = resp === q.respostaCorreta;
                return `Questão ${idx + 1} [Múltipla Escolha]: "${q.pergunta}"\n- Resposta do Aluno: "${resp}"\n- Gabarito Oficial: "${q.respostaCorreta}" (${acertou ? 'ACERTOU' : 'ERROU'})`;
            }
            return `Questão ${idx + 1} [Dissertativa/Texto]: "${q.pergunta}"\n- Resposta Escrita pelo Aluno: "${resp}"`;
        }).join('\n\n');

        const systemPrompt = `Você é um professor de inglês avaliando a prova submetida pelo aluno "${entrega.alunoNome || 'Aluno'}".
        Título da Avaliação: "${prova.titulo}".
        
        Abaixo estão as questões da prova e as respostas do aluno:
        ${resumoQuestoes}
        
        Sua missão:
        1. Calcule uma "notaSugerida" justa de 0 a 100 (inteiro).
        2. Escreva um "feedbackSugerido" em Português, acolhedor, didático e claro.
        
        Retorne APENAS um JSON válido neste formato exato:
        {
            "notaSugerida": 85,
            "feedbackSugerido": "Excelente trabalho! Você dominou..."
        }`;

        const completion = await groq.chat.completions.create({
            messages: [{ role: 'system', content: systemPrompt }],
            model: 'openai/gpt-oss-120b',
            temperature: 0.3,
            response_format: { type: 'json_object' }
        });

        const avaliacaoIA = JSON.parse(limparJsonGroq(completion.choices[0].message.content));
        res.json({
            success: true,
            notaSugerida: avaliacaoIA.notaSugerida !== undefined ? avaliacaoIA.notaSugerida : 0,
            feedbackSugerido: avaliacaoIA.feedbackSugerido || ''
        });
    } catch (error) {
        console.error('Erro no Avaliador IA de provas:', error);
        res.status(500).json({ success: false, error: 'Erro ao analisar as respostas com a IA.' });
    }
});

// SALVAR NOTA OFICIAL E FEEDBACK (RESTRITO À EQUIPE E À ESCOLA)
router.put('/entregas/:entregaId/correcao', exigirEquipe, async (req, res) => {
    try {
        const db = await connectDB();
        const escolaId = obterEscolaSegura(req);
        const { notaFinal, feedbackProf, professorNome } = req.body || {};
        const entregaId = req.params.entregaId;

        const entrega = await db.collection('workspace_entregas_provas').findOne({ id: entregaId });
        if (!entrega) return res.status(404).json({ success: false, error: 'Entrega não encontrada.' });

        const prova = await db.collection('workspace_avaliacoes').findOne({ id: entrega.avaliacaoId, escolaId });
        if (!prova) return res.status(403).json({ success: false, error: 'Acesso negado à correção desta avaliação.' });

        const notaLimpa = notaFinal !== undefined && notaFinal !== '' ? Number(notaFinal) : null;
        const feedbackLimpo = String(feedbackProf || '').trim();
        const dataCorrecao = new Date().toISOString();

        await db.collection('workspace_entregas_provas').updateOne(
            { id: entregaId },
            {
                $set: {
                    notaFinal: notaLimpa,
                    feedbackProf: feedbackLimpo,
                    professorCorretor: professorNome || req.usuarioNome || 'Professor',
                    corrigidoEm: dataCorrecao
                }
            }
        );

        try {
            const contaAluno = await db.collection('usuarios').findOne({
                escolaId,
                $or: [
                    { id: String(entrega.alunoId) },
                    { alunoRefId: String(entrega.alunoId) },
                    ...(entrega.alunoRefId ? [{ id: String(entrega.alunoRefId) }, { alunoRefId: String(entrega.alunoRefId) }] : [])
                ]
            });

            const contaProf = professorNome
                ? await db.collection('usuarios').findOne({ escolaId, $or: [{ nome: professorNome }, { login: professorNome }] })
                : null;

            const nomeDestinoAluno = (contaAluno && (contaAluno.nome || contaAluno.login))
                ? (contaAluno.nome || contaAluno.login).trim()
                : String(entrega.alunoNome || 'Aluno').trim();

            const tituloProva = prova.titulo || 'Avaliação';
            const origemNoti = prova.tipo === 'oral' ? 'avaliacao_oral' : 'avaliacao_escrita';
            const txtNota = notaLimpa !== null ? ` Nota: <strong>${notaLimpa}%</strong>.` : '';

            const novaNoti = {
                id: 'notif_corr_' + crypto.randomUUID(),
                escolaId,
                destinatarioNome: nomeDestinoAluno,
                loginDestino: contaAluno ? contaAluno.login : '',
                remetenteNome: professorNome || req.usuarioNome || 'Professor',
                remetenteAvatar: (contaProf && contaProf.avatar) ? contaProf.avatar : null,
                mensagem: `corrigiu a sua avaliação <strong>"${tituloProva}"</strong>!${txtNota} Clique para ver o seu feedback.`,
                origem: origemNoti,
                origemId: prova.id,
                destinoNome: 'Central de Avaliações',
                lida: false,
                data: dataCorrecao
            };

            await db.collection('workspace_notificacoes').insertOne(novaNoti);

            if (global.workspaceStream) {
                global.workspaceStream.emit('evento_realtime', {
                    type: 'NOVA_NOTIFICACAO',
                    destinatarios: [nomeDestinoAluno, entrega.alunoNome].filter(Boolean),
                    escolaId
                });
            }
        } catch (errNoti) {
            console.error('Aviso ao gerar notificação de correção:', errNoti);
        }

        res.json({ success: true, notaFinal: notaLimpa, feedbackProf: feedbackLimpo, corrigidoEm: dataCorrecao });
    } catch (error) {
        res.status(500).json({ success: false, error: 'Erro ao salvar correção.' });
    }
});

module.exports = router;