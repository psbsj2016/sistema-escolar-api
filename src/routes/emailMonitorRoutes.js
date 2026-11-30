const express = require('express');
const router = express.Router();
const connectDB = require('../config/db');
const { Resend } = require('resend');
const { filtroTenant } = require('../middlewares/auth');
const emailMonitor = require('../services/emailMonitorService');
const publicRoutes = require('./publicRoutes');

const resend = new Resend(process.env.RESEND_API_KEY);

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

        // Atualiza o e-mail apenas na ficha do aluno (mantém contratos.email intacto para preservar o hash SHA-256!)
        if (atualizarCadastroAluno && item.alunoId && novoEmail !== item.destinatarioEmail) {
            await database.collection('alunos').updateOne(
                { id: String(item.alunoId) },
                { $set: { email: novoEmail } }
            );
        }

        const escola = await database.collection('escola').findOne({ escolaId: item.escolaId }) || {};
        const anexosParaEnvio = [];
        const anexosLog = [];

        // Se for e-mail de matrícula, regera os PDFs oficiais (Contrato Assinado + Carnês)
        if ((item.tipo === 'boas_vindas_matricula' || item.tipo === 'reenvio_matricula') && item.contratoId) {
            const contrato = await database.collection('contratos').findOne({ id: item.contratoId });

            if (contrato && publicRoutes.helpers) {
                const { gerarPdfBuffer, montarHtmlContratoOficial, montarHtmlCarnesOficial } = publicRoutes.helpers;

                try {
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
                    const pdfContrato = await gerarPdfBuffer(htmlContrato);
                    anexosParaEnvio.push({
                        filename: 'Contrato_Assinado.pdf',
                        content: Buffer.from(pdfContrato).toString('base64')
                    });
                    anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'anexado', tamanhoBytes: pdfContrato.length });
                } catch (errPdf1) {
                    anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'erro', erro: errPdf1.message });
                }

                try {
                    let parcelas = [];
                    if (item.idCarne) {
                        parcelas = await database.collection('financeiro').find({ idCarne: item.idCarne }).sort({ vencimento: 1 }).toArray();
                    }
                    if (parcelas.length === 0 && item.alunoId) {
                        parcelas = await database.collection('financeiro').find({ idAluno: item.alunoId }).sort({ vencimento: 1 }).limit(12).toArray();
                    }
                    if (parcelas.length > 0) {
                        const htmlCarne = montarHtmlCarnesOficial(parcelas, contrato.nomeAluno || contrato.nome || item.destinatarioNome, escola);
                        const pdfCarne = await gerarPdfBuffer(htmlCarne);
                        anexosParaEnvio.push({
                            filename: 'Carnes_Mensalidades.pdf',
                            content: Buffer.from(pdfCarne).toString('base64')
                        });
                        anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'anexado', tamanhoBytes: pdfCarne.length });
                    }
                } catch (errPdf2) {
                    anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'erro', erro: errPdf2.message });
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