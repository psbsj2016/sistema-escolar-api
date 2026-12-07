const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const connectDB = require('../config/db');
const { Resend } = require('resend');
const { filtroTenant } = require('../middlewares/auth');
const emailMonitor = require('../services/emailMonitorService');
const publicRoutes = require('./publicRoutes');

const resend = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;
const escHtml = (s) => String(s || '').replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));

function exigirGestaoOuSecretaria(req, res, next) {
    const tipo = String(req.userTipo || 'Gestor');
    if (tipo === 'Aluno' || tipo === 'Professor') {
        return res.status(403).json({ error: 'Acesso restrito à Gestão e Secretaria.' });
    }
    next();
}

router.use(exigirGestaoOuSecretaria);

// 📋 1. Listar todos os e-mails disparados da instituição
router.get('/', async (req, res) => {
    try {
        const database = await connectDB();
        const filtro = filtroTenant(req);
        const lista = await database.collection('logs_emails')
            .find(filtro)
            .sort({ criadoEm: -1 })
            .limit(200)
            .toArray();

        res.json({ success: true, emails: lista });
    } catch (e) {
        console.error('Erro ao listar monitor de e-mails:', e);
        res.status(500).json({ success: false, error: 'Erro ao carregar o monitor de e-mails.' });
    }
});

// 🔄 2. Sincronizar em lote os últimos 15 e-mails diretamente com a API do Resend
router.post('/sincronizar-recentes', async (req, res) => {
    try {
        const database = await connectDB();
        const filtro = {
            ...filtroTenant(req),
            resendId: { $ne: null },
            status: { $in: ['enviado', 'atrasado', 'entregue'] }
        };

        const recentes = await database.collection('logs_emails')
            .find(filtro)
            .sort({ criadoEm: -1 })
            .limit(15)
            .toArray();

        let atualizados = 0;
        for (const item of recentes) {
            const resSync = await emailMonitor.sincronizarStatusComResend(item);
            if (resSync && resSync.status !== item.status) atualizados++;
        }

        const listaFinal = await database.collection('logs_emails')
            .find(filtroTenant(req))
            .sort({ criadoEm: -1 })
            .limit(200)
            .toArray();

        res.json({ success: true, verificados: recentes.length, atualizados, emails: listaFinal });
    } catch (e) {
        console.error('Erro ao sincronizar e-mails com Resend:', e);
        res.status(500).json({ success: false, error: 'Erro ao consultar o Resend.' });
    }
});

// 🔄 3. Atualizar status de 1 e-mail específico direto na API do Resend
router.post('/:id/atualizar-status', async (req, res) => {
    try {
        const database = await connectDB();
        const item = await database.collection('logs_emails').findOne({
            ...filtroTenant(req),
            id: req.params.id
        });
        if (!item) return res.status(404).json({ success: false, error: 'Registro não encontrado.' });

        const atualizado = await emailMonitor.sincronizarStatusComResend(item);
        res.json({ success: true, email: atualizado });
    } catch (e) {
        res.status(500).json({ success: false, error: 'Falha ao consultar status no Resend.' });
    }
});

// 🔁 4. Corrigir endereço e/ou reenviar o e-mail (regenera Contrato + Carnê em PDF automaticamente)
router.post('/:id/reenviar', async (req, res) => {
    try {
        const database = await connectDB();
        const item = await database.collection('logs_emails').findOne({
            ...filtroTenant(req),
            id: req.params.id
        });
        if (!item) return res.status(404).json({ success: false, error: 'Registro de e-mail não encontrado.' });

        const novoEmail = String(req.body?.novoEmail || item.destinatarioEmail || '').trim().toLowerCase();
        const atualizarCadastroAluno = Boolean(req.body?.atualizarCadastro);

        if (!novoEmail || !novoEmail.includes('@')) {
            return res.status(400).json({ success: false, error: 'Informe um endereço de e-mail válido.' });
        }

        if (!resend) {
            return res.status(503).json({ success: false, error: 'Serviço de e-mail (RESEND_API_KEY) não configurado no servidor.' });
        }

        if (atualizarCadastroAluno && item.alunoId && novoEmail !== item.destinatarioEmail) {
            await database.collection('alunos').updateOne(
                { id: String(item.alunoId), escolaId: item.escolaId },
                { $set: { email: novoEmail } }
            );
        }

        const escola = await database.collection('escola').findOne({ escolaId: item.escolaId }) || {};
        const anexosParaEnvio = [];
        const anexosLog = [];

        if ((item.tipo === 'boas_vindas_matricula' || item.tipo === 'reenvio_matricula') && item.contratoId) {
            const contrato = await database.collection('contratos').findOne({ id: item.contratoId, escolaId: item.escolaId });

            if (contrato && publicRoutes.helpers) {
                const { gerarPdfBuffer, montarHtmlContratoOficial, montarHtmlCarnesOficial } = publicRoutes.helpers;

                let parcelas = [];
                if (item.idCarne) {
                    parcelas = await database.collection('financeiro').find({ idCarne: item.idCarne, escolaId: item.escolaId }).sort({ vencimento: 1 }).toArray();
                }
                if (parcelas.length === 0 && item.alunoId) {
                    const ultimaParc = await database.collection('financeiro')
                        .find({ idAluno: item.alunoId, escolaId: item.escolaId })
                        .sort({ dataCriacao: -1, vencimento: 1 })
                        .limit(1)
                        .toArray();
                    if (ultimaParc[0]?.idCarne) {
                        parcelas = await database.collection('financeiro')
                            .find({ idCarne: ultimaParc[0].idCarne, escolaId: item.escolaId })
                            .sort({ vencimento: 1 })
                            .toArray();
                    } else {
                        parcelas = await database.collection('financeiro')
                            .find({ idAluno: item.alunoId, escolaId: item.escolaId })
                            .sort({ vencimento: 1 })
                            .limit(60)
                            .toArray();
                    }
                }

                const metaJuridica = {
                    idContrato: contrato.id,
                    hashSha256: contrato.hashSha256 || '',
                    assinaturaAluno: contrato.assinaturaAluno || '',
                    assinaturaAlunoModo: contrato.assinaturaAlunoModo || 'desenho',
                    assinaturaInstituicao: contrato.assinaturaInstituicao || escola.assinaturaInstituicao || '',
                    representanteNome: contrato.representanteNome || escola.representanteNome || '',
                    representanteCargo: contrato.representanteCargo || escola.representanteCargo || '',
                    auditoria: contrato.auditoria || {},
                    dataUTC: contrato.auditoria?.dataUTC || contrato.dataCriacao
                };

                const htmlContrato = montarHtmlContratoOficial(contrato.conteudoHTML, escola, contrato, metaJuridica);
                const promContrato = gerarPdfBuffer(htmlContrato);
                const promCarne = parcelas.length > 0
                    ? gerarPdfBuffer(montarHtmlCarnesOficial(parcelas, contrato.nomeAluno || contrato.nome || item.destinatarioNome, escola))
                    : Promise.resolve(null);

                // ⚡ Gera ambos os PDFs em paralelo
                const [r1, r2] = await Promise.allSettled([promContrato, promCarne]);

                if (r1.status === 'fulfilled' && r1.value) {
                    anexosParaEnvio.push({ filename: 'Contrato_Assinado.pdf', content: Buffer.from(r1.value).toString('base64') });
                    anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'anexado', tamanhoBytes: r1.value.length });
                } else {
                    anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'erro', erro: r1.reason?.message || 'Erro ao gerar PDF' });
                }

                if (parcelas.length > 0) {
                    if (r2.status === 'fulfilled' && r2.value) {
                        anexosParaEnvio.push({ filename: 'Carnes_Mensalidades.pdf', content: Buffer.from(r2.value).toString('base64') });
                        anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'anexado', tamanhoBytes: r2.value.length });
                    } else {
                        anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'erro', erro: r2.reason?.message || 'Erro ao gerar PDF' });
                    }
                }
            }
        }

        const remetente = item.remetente || 'Matriculas <contato@sistemaptt.com.br>';
        const payloadResend = {
            from: remetente,
            to: novoEmail,
            subject: item.assunto || 'Cópia do seu documento',
            html: item.htmlEnviado || '<p>Segue o reenvio do seu e-mail.</p>'
        };
        if (anexosParaEnvio.length > 0) payloadResend.attachments = anexosParaEnvio;

        const resp = await resend.emails.send(payloadResend);
        const falhou = Boolean(resp && resp.error);
        const resendIdNovo = resp?.data?.id || resp?.id || null;

        const novoRegistro = await emailMonitor.registrarEnvioEmail({
            escolaId: item.escolaId,
            resendId: resendIdNovo,
            tipo: item.contratoId ? 'reenvio_matricula' : item.tipo,
            tipoLabel: `Reenvio • ${item.tipoLabel || 'E-mail'}`,
            destinatarioNome: item.destinatarioNome,
            destinatarioEmail: novoEmail,
            remetente,
            assunto: payloadResend.subject,
            htmlEnviado: payloadResend.html,
            anexos: anexosLog,
            status: falhou ? 'falhou' : 'enviado',
            erroDetalhe: falhou ? (resp.error?.message || JSON.stringify(resp.error)) : null,
            contratoId: item.contratoId,
            alunoId: item.alunoId,
            idCarne: item.idCarne
        });

        if (falhou) {
            return res.status(500).json({ success: false, error: resp.error?.message || 'Falha ao reenviar pelo Resend.' });
        }

        res.json({ success: true, email: novoRegistro });
    } catch (e) {
        console.error('Erro ao reenviar e-mail:', e);
        res.status(500).json({ success: false, error: 'Erro interno ao reenviar o e-mail.' });
    }
});

// 🔄 4.5 Recuperar matrículas salvas em 'alunos' que ficaram sem contrato no Cofre, sem aviso no Sininho ou sem registro no Monitor
router.post('/sincronizar-matriculas-pendentes', async (req, res) => {
    try {
        const database = await connectDB();
        const filtro = filtroTenant(req);

        const [alunosComContrato, contratosExistentes, logsExistentes] = await Promise.all([
            database.collection('alunos').find({
                ...filtro,
                conteudoHTML: { $exists: true, $nin: ['', null] }
            }).toArray(),
            database.collection('contratos').find(filtro).project({ alunoId: 1, nomeAluno: 1, cpf: 1 }).toArray(),
            database.collection('logs_emails').find({
                ...filtro,
                tipo: { $in: ['boas_vindas_matricula', 'reenvio_matricula'] }
            }).project({ alunoId: 1, contratoId: 1 }).toArray()
        ]);

        const alunoIdsComContrato = new Set(contratosExistentes.map(c => String(c.alunoId || '')).filter(Boolean));
        const alunoIdsComEmail = new Set(logsExistentes.map(l => String(l.alunoId || '')).filter(Boolean));

        let recuperados = 0;

        for (const aluno of alunosComContrato) {
            const alunoIdStr = String(aluno.id || '').trim();
            if (!alunoIdStr || alunoIdsComContrato.has(alunoIdStr)) continue;

            const escId = String(aluno.escolaId || req.escolaId || '').trim();
            const escola = (escId ? await database.collection('escola').findOne({ escolaId: escId }) : null) || {};
            const dataRefUTC = aluno.dataMatricula || aluno.dataCriacao || new Date().toISOString();
            const dataBr = new Date(dataRefUTC).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' });
            const idContratoGerado = 'CONT_' + crypto.randomUUID();
            const nomeCurso = aluno.planoCurso || aluno.curso || 'Não informado';
            const emailLimpo = String(aluno.email || '').trim().toLowerCase();
            const assinaturaAluno = typeof aluno.assinaturaAluno === 'string' ? aluno.assinaturaAluno : '';

            const hashSha256 = publicRoutes.helpers?.gerarHashContrato
                ? publicRoutes.helpers.gerarHashContrato({
                    idContrato: idContratoGerado,
                    escolaId: escId,
                    nome: aluno.nome,
                    cpf: aluno.cpf,
                    email: emailLimpo,
                    planoCurso: nomeCurso,
                    conteudoHTML: aluno.conteudoHTML,
                    assinaturaAluno,
                    dataUTC: dataRefUTC
                })
                : crypto.createHash('sha256').update(`${idContratoGerado}|${alunoIdStr}|${dataRefUTC}`).digest('hex');

            const auditoriaContrato = {
                ip: 'Recuperado do registro de matrícula',
                userAgent: 'Sincronização interna',
                fusoCliente: String(aluno.fusoHorario || 'America/Sao_Paulo'),
                dataUTC: dataRefUTC,
                dataBrasilia: dataBr,
                otpVerificado: true,
                emailVerificado: emailLimpo
            };

            const dadosLimpos = { ...aluno };
            delete dadosLimpos._id;
            delete dadosLimpos.codigoOtp;

            // 1. Grava no Cofre de Contratos
            await database.collection('contratos').insertOne({
                ...dadosLimpos,
                id: idContratoGerado,
                escolaId: escId,
                alunoId: alunoIdStr,
                nomeAluno: aluno.nome || 'Aluno',
                curso: nomeCurso,
                planoCurso: nomeCurso,
                enderecoCompleto: `${aluno.rua || ''}, ${aluno.numero || ''} - ${aluno.bairro || ''}, ${aluno.cidade || ''}`,
                conteudoHTML: aluno.conteudoHTML,
                assinaturaAluno,
                assinaturaAlunoModo: aluno.assinaturaAlunoModo || 'desenho',
                assinaturaInstituicao: escola.assinaturaInstituicao || '',
                representanteNome: escola.representanteNome || '',
                representanteCargo: escola.representanteCargo || '',
                hashSha256,
                auditoria: auditoriaContrato,
                status: 'Assinado',
                dataCriacao: dataRefUTC
            });

            // 2. Cria a notificação faltante no Sininho
            await database.collection('notificacoes').insertOne({
                id: 'NOTI_' + crypto.randomUUID(),
                escolaId: escId,
                alunoId: alunoIdStr,
                contratoId: idContratoGerado,
                tipo: 'matricula',
                titulo: '🎉 Nova Matrícula!',
                mensagem: `${aluno.nome || 'Um aluno'} acabou de se matricular no curso ${nomeCurso}.`,
                lida: false,
                dataCriacao: dataRefUTC
            });

            // 3. Disponibiliza no Monitor de E-mails pronto para 1 clique em "🔁 Reenviar" (com Contrato + Carnê em PDF)
            if (emailLimpo && !alunoIdsComEmail.has(alunoIdStr)) {
                const parcelaRef = await database.collection('financeiro').findOne({ idAluno: alunoIdStr });
                const corpoDoEmail = `
                    <div style="font-family: Arial, sans-serif; color: #333; max-width: 600px; margin: 0 auto; line-height: 1.6;">
                        <h2 style="color: #2c3e50;">Olá, ${escHtml(aluno.nome || 'Aluno')}! 🎉</h2>
                        <p>É com grande alegria que lhe damos as boas-vindas à <b>${escHtml(escola.nome || 'nossa instituição')}</b>!</p>
                        <p>A sua matrícula no curso <b>${escHtml(nomeCurso)}</b> foi realizada com sucesso e já preparamos tudo para você.</p>
                        <p>Em anexo a este e-mail, encontrará:</p>
                        <ul>
                            <li><b>O seu Contrato de Matrícula</b> (cópia digital);</li>
                            <li><b>O seu Carnê de Pagamento</b> (com a(s) mensalidade(s)).</li>
                        </ul>
                        <div style="background-color: #f4f6f7; border-left: 4px solid #27ae60; padding: 15px; margin: 20px 0;">
                            <b>📱 Atenção ao seu WhatsApp!</b><br>
                            Fique de olho no seu celular. Muito em breve, a nossa equipe entrará em contato para lhe passar novas informações e tirar qualquer dúvida que você possa ter!
                        </div>
                        <p>Com os melhores cumprimentos,<br><b>Equipe ${escHtml(escola.nome || 'PTT CURSOS')}</b></p>
                    </div>
                `;

                await database.collection('logs_emails').insertOne({
                    id: 'MAIL_' + crypto.randomUUID(),
                    escolaId: escId,
                    resendId: null,
                    tipo: 'boas_vindas_matricula',
                    tipoLabel: 'Matrícula (Contrato + Carnê)',
                    destinatarioNome: aluno.nome || 'Aluno',
                    destinatarioEmail: emailLimpo,
                    remetente: 'Matriculas <contato@sistemaptt.com.br>',
                    assunto: '🎉 Bem-vindo(a)! O seu Contrato e Carnês estão aqui',
                    htmlEnviado: corpoDoEmail,
                    anexos: [],
                    status: 'falhou',
                    erroDetalhe: 'Matrícula recuperada no Cofre — clique em "Reenviar" para disparar Contrato + Carnês em PDF.',
                    contratoId: idContratoGerado,
                    alunoId: alunoIdStr,
                    idCarne: parcelaRef?.idCarne || null,
                    notificacaoFalhaEnviada: true,
                    historicoEventos: [{
                        status: 'falhou',
                        descricao: 'Envio interrompido antes da correção. Pronto para reenvio com PDFs.',
                        dataUTC: new Date().toISOString(),
                        dataBrasilia: new Date().toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' })
                    }],
                    criadoEm: dataRefUTC,
                    atualizadoEm: new Date().toISOString(),
                    dataBrasilia: dataBr
                });
            }

            recuperados++;
        }

        res.json({ success: true, recuperados });
    } catch (e) {
        console.error('Erro ao recuperar matrículas pendentes:', e);
        res.status(500).json({ success: false, error: 'Erro ao sincronizar matrículas pendentes.' });
    }
});

// 📧 4.6 Reenviar Contrato + Carnê diretamente de qualquer registro do Cofre de Contratos (inclusive antigos!)
router.post('/contrato/:contratoId/reenviar', async (req, res) => {
    try {
        const database = await connectDB();
        const contrato = await database.collection('contratos').findOne({
            ...filtroTenant(req),
            id: req.params.contratoId
        });
        if (!contrato) {
            return res.status(404).json({ success: false, error: 'Contrato não encontrado no Cofre.' });
        }

        const novoEmail = String(req.body?.novoEmail || contrato.email || '').trim().toLowerCase();
        const atualizarCadastro = Boolean(req.body?.atualizarCadastro);
        if (!novoEmail || !novoEmail.includes('@')) {
            return res.status(400).json({ success: false, error: 'Informe um endereço de e-mail válido.' });
        }

        const alunoIdStr = String(contrato.alunoId || '').trim();
        if (!resend) {
            return res.status(503).json({ success: false, error: 'Serviço de e-mail (RESEND_API_KEY) não configurado no servidor.' });
        }

        const escolaIdRef = String(contrato.escolaId || req.escolaId || '').trim();
        if (atualizarCadastro && alunoIdStr && novoEmail !== String(contrato.email || '').toLowerCase()) {
            await database.collection('alunos').updateOne(
                { id: alunoIdStr, escolaId: escolaIdRef },
                { $set: { email: novoEmail } }
            );
        }

        const escolaIdFinal = String(contrato.escolaId || req.escolaId || '').trim();
        const escola = (escolaIdFinal ? await database.collection('escola').findOne({ escolaId: escolaIdFinal }) : null) || {};
        const nomeAluno = contrato.nomeAluno || contrato.nome || 'Aluno';
        const nomeCurso = contrato.planoCurso || contrato.curso || 'selecionado';

        let parcelas = [];
        if (alunoIdStr) {
            const ultimaParc = await database.collection('financeiro')
                .find({ idAluno: alunoIdStr })
                .sort({ dataCriacao: -1, vencimento: 1 })
                .limit(1)
                .toArray();
            if (ultimaParc[0]?.idCarne) {
                parcelas = await database.collection('financeiro')
                    .find({ idCarne: ultimaParc[0].idCarne })
                    .sort({ vencimento: 1 })
                    .toArray();
            } else {
                parcelas = await database.collection('financeiro')
                    .find({ idAluno: alunoIdStr })
                    .sort({ vencimento: 1 })
                    .limit(60)
                    .toArray();
            }
        }
        const idCarneRef = parcelas[0]?.idCarne || null;

        const anexosParaEnvio = [];
        const anexosLog = [];
        const falhasPdf = [];

        if (publicRoutes.helpers) {
            const { gerarPdfBuffer, montarHtmlContratoOficial, montarHtmlCarnesOficial } = publicRoutes.helpers;
            const metaJuridica = {
                idContrato: contrato.id,
                hashSha256: contrato.hashSha256 || '',
                assinaturaAluno: contrato.assinaturaAluno || '',
                assinaturaAlunoModo: contrato.assinaturaAlunoModo || 'desenho',
                assinaturaInstituicao: contrato.assinaturaInstituicao || escola.assinaturaInstituicao || '',
                representanteNome: contrato.representanteNome || escola.representanteNome || '',
                representanteCargo: contrato.representanteCargo || escola.representanteCargo || '',
                auditoria: contrato.auditoria || {},
                dataUTC: contrato.auditoria?.dataUTC || contrato.dataCriacao
            };

            const htmlContrato = montarHtmlContratoOficial(contrato.conteudoHTML || '', escola, contrato, metaJuridica);
            const promContrato = gerarPdfBuffer(htmlContrato);
            const promCarne = parcelas.length > 0
                ? gerarPdfBuffer(montarHtmlCarnesOficial(parcelas, nomeAluno, escola))
                : Promise.resolve(null);

            const [r1, r2] = await Promise.allSettled([promContrato, promCarne]);

            if (r1.status === 'fulfilled' && r1.value) {
                anexosParaEnvio.push({ filename: 'Contrato_Assinado.pdf', content: Buffer.from(r1.value).toString('base64') });
                anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'anexado', tamanhoBytes: r1.value.length });
            } else {
                const msg = r1.reason?.message || 'Erro ao gerar PDF do contrato';
                falhasPdf.push(`Contrato: ${msg}`);
                anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'erro', erro: msg });
            }

            if (parcelas.length > 0) {
                if (r2.status === 'fulfilled' && r2.value) {
                    anexosParaEnvio.push({ filename: 'Carnes_Mensalidades.pdf', content: Buffer.from(r2.value).toString('base64') });
                    anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'anexado', tamanhoBytes: r2.value.length });
                } else {
                    const msg = r2.reason?.message || 'Erro ao gerar PDF dos carnês';
                    falhasPdf.push(`Carnê: ${msg}`);
                    anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'erro', erro: msg });
                }
            }
        }

        const corpoDoEmail = `
            <div style="font-family: Arial, sans-serif; color: #333; max-width: 600px; margin: 0 auto; line-height: 1.6;">
                <h2 style="color: #2c3e50;">Olá, ${escHtml(nomeAluno)}! 🎉</h2>
                <p>Conforme solicitado, estamos reenviando a sua documentação oficial da <b>${escHtml(escola.nome || 'nossa instituição')}</b> referente ao curso <b>${escHtml(nomeCurso)}</b>.</p>
                <p>Em anexo a este e-mail, encontrará:</p>
                <ul>
                    <li><b>O seu Contrato de Matrícula</b> (cópia digital);</li>
                    ${parcelas.length > 0 ? '<li><b>O seu Carnê de Pagamento</b> (mensalidades).</li>' : ''}
                </ul>
                <p>Com os melhores cumprimentos,<br><b>Equipe ${escHtml(escola.nome || 'PTT CURSOS')}</b></p>
            </div>
        `;

        const assunto = '📄 Reenvio: Cópia do seu Contrato e Carnês';
        const remetente = 'Matriculas <contato@sistemaptt.com.br>';
        const payloadResend = { from: remetente, to: novoEmail, subject: assunto, html: corpoDoEmail };
        if (anexosParaEnvio.length > 0) payloadResend.attachments = anexosParaEnvio;

        const resp = await resend.emails.send(payloadResend);
        const falhou = Boolean(resp && resp.error);

        const novoRegistro = await emailMonitor.registrarEnvioEmail({
            escolaId: escolaIdFinal || 'SISTEMA',
            resendId: resp?.data?.id || resp?.id || null,
            tipo: 'reenvio_matricula',
            tipoLabel: 'Reenvio do Cofre (Contrato + Carnê)',
            destinatarioNome: nomeAluno,
            destinatarioEmail: novoEmail,
            remetente,
            assunto,
            htmlEnviado: corpoDoEmail,
            anexos: anexosLog,
            status: falhou ? 'falhou' : 'enviado',
            erroDetalhe: falhou ? (resp.error?.message || JSON.stringify(resp.error)) : (falhasPdf.length > 0 ? falhasPdf.join(' | ') : null),
            contratoId: contrato.id,
            alunoId: alunoIdStr || null,
            idCarne: idCarneRef
        });

        if (falhou) {
            return res.status(500).json({ success: false, error: resp.error?.message || 'Falha ao reenviar pelo Resend.' });
        }

        res.json({ success: true, email: novoRegistro, anexos: anexosLog });
    } catch (e) {
        console.error('Erro ao reenviar contrato do Cofre:', e);
        res.status(500).json({ success: false, error: 'Erro interno ao reenviar os documentos.' });
    }
});

// 🗑️ 5. Apagar um log do monitor
router.delete('/:id', async (req, res) => {
    try {
        const database = await connectDB();
        await database.collection('logs_emails').deleteOne({
            ...filtroTenant(req),
            id: req.params.id
        });
        res.json({ success: true });
    } catch (e) {
        res.status(500).json({ success: false, error: 'Erro ao excluir registro.' });
    }
});

module.exports = router;