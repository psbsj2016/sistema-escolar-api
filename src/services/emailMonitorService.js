const crypto = require('crypto');
const connectDB = require('../config/db');

const MAPA_STATUS_RESEND = {
    'email.sent': 'enviado',
    'sent': 'enviado',
    'email.delivered': 'entregue',
    'delivered': 'entregue',
    'email.delivery_delayed': 'atrasado',
    'delivery_delayed': 'atrasado',
    'email.opened': 'aberto',
    'opened': 'aberto',
    'email.clicked': 'clicado',
    'clicked': 'clicado',
    'email.bounced': 'devolvido',
    'bounced': 'devolvido',
    'email.complained': 'spam',
    'complained': 'spam',
    'email.failed': 'falhou',
    'failed': 'falhou'
};

const DESCRICAO_STATUS = {
    enviado: 'Disparado pelo servidor via Resend',
    atrasado: 'Entrega temporariamente atrasada pelo provedor de destino',
    entregue: 'Entregue com sucesso na caixa do provedor de destino',
    aberto: 'E-mail aberto pelo destinatário',
    clicado: 'Link clicado no e-mail',
    devolvido: 'Devolvido (Bounce) — endereço inexistente, caixa cheia ou bloqueado',
    spam: 'Marcado como spam pelo destinatário',
    falhou: 'Falha ao enviar o e-mail'
};

const ORDEM_PROGRESSAO = {
    enviado: 1,
    atrasado: 2,
    entregue: 3,
    aberto: 4,
    clicado: 5
};

const STATUS_CRITICOS = new Set(['devolvido', 'spam', 'falhou']);

function normalizarStatusResend(evento) {
    const chave = String(evento || '').trim().toLowerCase();
    return MAPA_STATUS_RESEND[chave] || null;
}

function formatarDataBrasilia(dateObj = new Date()) {
    return dateObj.toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' });
}

async function notificarGestorFalhaEmail(database, registro, motivo) {
    if (!registro || !registro.escolaId || registro.escolaId === 'SISTEMA') return;
    if (registro.notificacaoFalhaEnviada) return;

    try {
        await database.collection('notificacoes').insertOne({
            id: 'NOTI_' + crypto.randomUUID(),
            escolaId: registro.escolaId,
            tipo: 'email_falha',
            titulo: '⚠️ Falha na Entrega de E-mail',
            mensagem: `O e-mail "${registro.assunto || 'Comunicação'}" para ${registro.destinatarioEmail} apresentou falha (${motivo || registro.status}). Abra o Monitor de E-mails para corrigir e reenviar.`,
            lida: false,
            dataCriacao: new Date().toISOString()
        });

        await database.collection('logs_emails').updateOne(
            { id: registro.id },
            { $set: { notificacaoFalhaEnviada: true } }
        );
    } catch (e) {
        console.warn('Aviso ao criar notificação de falha de e-mail:', e.message);
    }
}

// 📝 Registra qualquer disparo de e-mail no MongoDB (sucesso ou erro)
async function registrarEnvioEmail({
    escolaId = 'SISTEMA',
    resendId = null,
    tipo = 'geral',
    tipoLabel = 'E-mail do Sistema',
    destinatarioNome = '',
    destinatarioEmail = '',
    remetente = 'contato@sistemaptt.com.br',
    assunto = '',
    htmlEnviado = '',
    anexos = [],
    status = 'enviado',
    erroDetalhe = null,
    contratoId = null,
    alunoId = null,
    idCarne = null
}) {
    try {
        const database = await connectDB();
        const agora = new Date();
        const dataUTC = agora.toISOString();
        const dataBrasilia = formatarDataBrasilia(agora);

        const doc = {
            id: 'MAIL_' + crypto.randomUUID(),
            escolaId: String(escolaId || 'SISTEMA').trim(),
            resendId: resendId ? String(resendId).trim() : null,
            tipo: String(tipo || 'geral'),
            tipoLabel: String(tipoLabel || 'E-mail do Sistema'),
            destinatarioNome: String(destinatarioNome || '').trim(),
            destinatarioEmail: String(destinatarioEmail || '').trim().toLowerCase(),
            remetente: String(remetente || ''),
            assunto: String(assunto || ''),
            htmlEnviado: String(htmlEnviado || '').slice(0, 150000),
            anexos: Array.isArray(anexos) ? anexos : [],
            status: status || 'enviado',
            erroDetalhe: erroDetalhe ? String(erroDetalhe).slice(0, 500) : null,
            contratoId: contratoId ? String(contratoId) : null,
            alunoId: alunoId ? String(alunoId) : null,
            idCarne: idCarne ? String(idCarne) : null,
            notificacaoFalhaEnviada: false,
            historicoEventos: [
                {
                    status: status || 'enviado',
                    descricao: erroDetalhe
                        ? `Falha no disparo: ${String(erroDetalhe).slice(0, 260)}`
                        : (DESCRICAO_STATUS[status] || 'E-mail disparado'),
                    dataUTC,
                    dataBrasilia
                }
            ],
            criadoEm: dataUTC,
            atualizadoEm: dataUTC,
            dataBrasilia
        };

        await database.collection('logs_emails').insertOne(doc);

        if (STATUS_CRITICOS.has(doc.status)) {
            await notificarGestorFalhaEmail(database, doc, doc.erroDetalhe || doc.status);
        }

        return doc;
    } catch (e) {
        console.warn('Aviso ao registrar log de e-mail:', e.message);
        return null;
    }
}

// 🔄 Aplica atualização de status (vinda do Webhook ou da consulta direta na API do Resend)
async function aplicarAtualizacaoStatus({ resendId, novoStatus, detalhe = null, dataEvento = null }) {
    if (!resendId || !novoStatus) return null;
    const database = await connectDB();
    const registro = await database.collection('logs_emails').findOne({ resendId: String(resendId).trim() });
    if (!registro) return null;

    const dataRef = dataEvento ? new Date(dataEvento) : new Date();
    const dataUTC = isNaN(dataRef.getTime()) ? new Date().toISOString() : dataRef.toISOString();
    const dataBrasilia = formatarDataBrasilia(new Date(dataUTC));

    const statusAtual = registro.status || 'enviado';
    let statusFinal = statusAtual;

    if (STATUS_CRITICOS.has(novoStatus)) {
        statusFinal = novoStatus;
    } else if (!STATUS_CRITICOS.has(statusAtual)) {
        const pAtual = ORDEM_PROGRESSAO[statusAtual] || 0;
        const pNovo = ORDEM_PROGRESSAO[novoStatus] || 0;
        if (pNovo >= pAtual) statusFinal = novoStatus;
    }

    const historico = Array.isArray(registro.historicoEventos) ? [...registro.historicoEventos] : [];
    const ultimo = historico[historico.length - 1];
    const jaRegistrado = historico.some(h => h.status === novoStatus && (!detalhe || h.descricao.includes(detalhe)));

    if (!jaRegistrado || (ultimo && ultimo.status !== novoStatus)) {
        historico.push({
            status: novoStatus,
            descricao: detalhe
                ? `${DESCRICAO_STATUS[novoStatus] || novoStatus} (${String(detalhe).slice(0, 220)})`
                : (DESCRICAO_STATUS[novoStatus] || novoStatus),
            dataUTC,
            dataBrasilia
        });
    }

    const updateSet = {
        status: statusFinal,
        historicoEventos: historico.slice(-20),
        atualizadoEm: new Date().toISOString()
    };
    if (detalhe && STATUS_CRITICOS.has(novoStatus)) {
        updateSet.erroDetalhe = String(detalhe).slice(0, 500);
    }

    await database.collection('logs_emails').updateOne(
        { id: registro.id },
        { $set: updateSet }
    );

    const atualizado = { ...registro, ...updateSet };
    if (STATUS_CRITICOS.has(statusFinal)) {
        await notificarGestorFalhaEmail(database, atualizado, detalhe || DESCRICAO_STATUS[statusFinal]);
    }

    return atualizado;
}

// 📡 Processa payload enviado pelo Webhook do Resend
async function processarWebhookResend(payload = {}) {
    const tipoEvento = payload.type || '';
    const data = payload.data || {};
    const resendId = data.email_id || data.id || null;
    const novoStatus = normalizarStatusResend(tipoEvento);

    if (!resendId || !novoStatus) return { ignored: true };

    const detalhe =
        data.bounce?.message ||
        data.bounce?.type ||
        data.failed?.reason ||
        data.reason ||
        null;

    const atualizado = await aplicarAtualizacaoStatus({
        resendId,
        novoStatus,
        detalhe,
        dataEvento: payload.created_at || data.created_at || null
    });

    return { updated: Boolean(atualizado), status: atualizado?.status || null };
}

// 🔎 Consulta direta à API do Resend (Plano B caso o servidor estivesse hibernando)
async function sincronizarStatusComResend(registro) {
    if (!registro || !registro.resendId || !process.env.RESEND_API_KEY) {
        return registro;
    }

    try {
        const resp = await fetch(`https://api.resend.com/emails/${encodeURIComponent(registro.resendId)}`, {
            method: 'GET',
            headers: {
                'Authorization': `Bearer ${process.env.RESEND_API_KEY.trim()}`
            },
            signal: AbortSignal.timeout(8000)
        });

        if (!resp.ok) return registro;
        const info = await resp.json();
        const novoStatus = normalizarStatusResend(info.last_event);
        if (!novoStatus) return registro;

        const atualizado = await aplicarAtualizacaoStatus({
            resendId: registro.resendId,
            novoStatus,
            detalhe: info.bounce_message || null,
            dataEvento: info.created_at || null
        });
        return atualizado || registro;
    } catch (e) {
        return registro;
    }
}

module.exports = {
    registrarEnvioEmail,
    aplicarAtualizacaoStatus,
    processarWebhookResend,
    sincronizarStatusComResend,
    DESCRICAO_STATUS
};