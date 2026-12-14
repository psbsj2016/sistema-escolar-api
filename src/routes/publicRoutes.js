const express = require('express');
const router = express.Router();
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const connectDB = require('../config/db');
const webpush = require('web-push');

const { Resend } = require('resend');

// Inicialize o Resend com a chave segura do .env
const resend = new Resend(process.env.RESEND_API_KEY);
const emailMonitor = require('../services/emailMonitorService'); 

// 🔑 Configuração do Web Push para Alertas Instantâneos
webpush.setVapidDetails(
    'mailto:contato@sistemaptt.com.br',
    process.env.VAPID_PUBLIC_KEY,
    process.env.VAPID_PRIVATE_KEY
);

// ============================================================================
// 🖍️ ROTA OFICIAL DA LOUSA DIGITAL
// ============================================================================
const path = require('path');
const fs = require('fs');

router.get(['/workspace-lousa', '/workspace-lousa.html'], (req, res) => {
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    const pathDist = path.join(__dirname, '../dist/workspace-lousa.html');
    const pathFront = path.join(__dirname, '../frontend/workspace-lousa.html');
    if (fs.existsSync(pathFront)) return res.sendFile(pathFront);
    return res.sendFile(pathDist);
});

router.get(['/workspace-aulas-video', '/workspace-aulas-video.html'], (req, res) => {
    res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
    res.setHeader('Pragma', 'no-cache');
    res.setHeader('Expires', '0');
    const pathFront = path.join(__dirname, '../frontend/workspace-aulas-video.html');
    const pathDist = path.join(__dirname, '../dist/workspace-aulas-video.html');
    if (fs.existsSync(pathFront)) return res.sendFile(pathFront);
    return res.sendFile(pathDist);
});

// ============================================================================
// 📄 FUNÇÕES GERADORAS DE PDF (VIA API EXTERNA - API2PDF)
// ============================================================================

function escHtml(str) {
    if (str === null || str === undefined) return '';
    return String(str).replace(/[&<>"']/g, m => ({
        '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    }[m]));
}

async function gerarPdfBuffer(htmlContent) {
    console.log("⏳ Solicitando PDF ultra-rápido à API2PDF...");

    const response = await fetch('https://v2.api2pdf.com/chrome/pdf/html', {
        method: 'POST',
        headers: {
            'Authorization': process.env.API2PDF_KEY,
            'Content-Type': 'application/json'
        },
        signal: AbortSignal.timeout(25000),
        body: JSON.stringify({
            html: htmlContent,
            inline: true,
            options: {
                printBackground: true,
                marginTop: 0.4,
                marginBottom: 0.4,
                marginLeft: 0.4,
                marginRight: 0.4
            }
        })
    });

    const data = await response.json();

    if (!data.FileUrl) {
        console.error("🚨 Erro da API2PDF:", data);
        throw new Error("Falha ao processar o PDF na nuvem.");
    }

    console.log("✅ PDF gerado na nuvem! Fazendo download do documento...");

    const pdfResponse = await fetch(data.FileUrl, { signal: AbortSignal.timeout(25000) });
    const arrayBuffer = await pdfResponse.arrayBuffer();
    return Buffer.from(arrayBuffer);
}

// 🎨 CONSTRUTOR DO HTML DO CARNÊ (Idêntico ao financeiro.js + CNPJ)
function montarHtmlCarnesOficial(parcelas, nomeAluno, escola) {
    const nomeEscola = escHtml(escola.nome || 'INSTITUIÇÃO');
    const bancoNome = escHtml(escola.banco || 'Não Configurado');
    const chavePix = escHtml(escola.chavePix || 'Não Configurada');
    const nomeAlunoEsc = escHtml(nomeAluno || 'Aluno');

    const imgLogo = escola.foto ? `<img src="${escHtml(escola.foto)}" style="max-height:30px; object-fit:contain;">` : `<div style="font-size:11px; font-weight:bold;">${nomeEscola}</div>`;
    const cnpjCanhoto = escola.cnpj ? `<div style="font-size: 8px; color: #555; margin-top: 3px; font-weight: bold;">CNPJ: ${escHtml(escola.cnpj)}</div>` : '';
    
    const qrCodeUrl = (escola.qrCodeImagem && escola.qrCodeImagem.length > 50 && !escola.qrCodeImagem.includes('placehold')) 
        ? escola.qrCodeImagem 
        : `https://api.qrserver.com/v1/create-qr-code/?size=100x100&data=${encodeURIComponent(chavePix)}`;

    const estilo = `
        <style>
            body { background: white; margin: 0; padding: 0; font-family: Arial, sans-serif; }
            .carnes-container { width: 100%; max-width: 210mm; margin: 0 auto; }
            .carne-wrapper { 
                display: flex; border: 1px solid #000; margin: 0 auto 5mm auto; 
                background: #fff; color: #000; border-radius: 8px; overflow: hidden; 
                width: 100%; height: 65mm; box-sizing: border-box;
                page-break-inside: avoid;
            }
            .carne-canhoto { width: 28%; border-right: 2px dashed #999; padding: 8px; display: flex; flex-direction: column; background: #fafafa; }
            .carne-recibo { width: 72%; padding: 6px 15px; display: flex; flex-direction: column; position: relative; }
            * { -webkit-print-color-adjust: exact !important; print-color-adjust: exact !important; }
        </style>
    `;

    const carnesHTML = parcelas.map((p) => {
        const dataVenc = p.vencimento.split('-').reverse().join('/');
        const valorF = parseFloat(p.valor).toLocaleString('pt-BR', {minimumFractionDigits: 2});
        const nossoNumero = p.id.slice(-8).toUpperCase();
        const primeiroNomeAluno = escHtml(String(nomeAluno || 'Aluno').split(' ')[0]);

        return `
        <div class="carne-wrapper">
            <div class="carne-canhoto">
                <div style="border-bottom: 1px solid #ccc; padding-bottom: 4px; margin-bottom: 5px; text-align: center; display: flex; flex-direction: column; align-items: center;">
                    ${imgLogo}
                    ${cnpjCanhoto}
                </div>
                <div style="font-size: 10px; margin-bottom: 3px;"><b>Parcela:</b> ${p.descricao}</div>
                <div style="font-size: 10px; margin-bottom: 3px;"><b>Vencimento:</b> <span style="color: red; font-weight: bold;">${dataVenc}</span></div>
                <div style="font-size: 10px; margin-bottom: 3px;"><b>Valor:</b> R$ ${valorF}</div>
                <div style="margin-top: auto; font-size: 9px; border-top: 1px solid #ccc; padding-top: 5px;"><b>Sacado:</b> ${primeiroNomeAluno}</div>
            </div>
            <div class="carne-recibo">
                <div style="display: flex; justify-content: space-between; border-bottom: 2px solid #333; padding-bottom: 4px; margin-bottom: 6px;">
                    <div><div style="font-weight: bold; font-size: 12px;">${nomeEscola}</div><div style="font-size: 9px;">Banco: ${bancoNome}</div></div>
                    <div style="text-align: right; font-size: 10px; font-weight: bold;">RECIBO DO PAGADOR</div>
                </div>
                <div style="display: flex; justify-content: space-between; margin-bottom: 5px; background: #fdfdfd; border: 1px solid #ddd; padding: 4px 10px;">
                    <div><div style="font-size: 9px; color: #777;">Nosso Número</div><div style="font-weight: bold; font-size: 12px;">${nossoNumero}</div></div>
                    <div><div style="font-size: 9px; color: #777;">Vencimento</div><div style="font-weight: bold; font-size: 12px; color: #c0392b;">${dataVenc}</div></div>
                    <div><div style="font-size: 9px; color: #777;">Valor</div><div style="font-weight: bold; font-size: 12px;">R$ ${valorF}</div></div>
                </div>
                <div style="font-size: 10px; margin-bottom: 5px;"><b>Ref:</b> ${p.descricao} | <b>Pagador:</b> ${nomeAlunoEsc}</div>
                <div style="display: flex; justify-content: space-between; align-items: flex-end;">
                    <div>
                        <div style="font-size: 10px; font-weight: bold; color:#27ae60;">PAGAMENTO VIA PIX</div>
                        <div style="background: #eee; padding: 4px 6px; border-radius: 4px; font-size: 10px; word-break: break-all;">🔑 ${chavePix}</div>
                    </div>
                    <div style="display: flex; flex-direction: column; align-items: center;">
                        <img src="${qrCodeUrl}" style="width: 60px; height: 60px; object-fit: contain; border: 1px solid #ccc; border-radius: 4px; padding: 2px;">
                    </div>
                </div>
            </div>
        </div>`;
    }).join('');

    return `<html><head><meta charset="UTF-8">${estilo}</head><body><div class="carnes-container">${carnesHTML}</div></body></html>`;
}

// 🔐 FUNÇÃO DETERMINÍSTICA DE HASH SHA-256 (PROVA DE IMUTABILIDADE)
function gerarHashContrato({ idContrato, escolaId, nome, cpf, email, planoCurso, conteudoHTML, assinaturaAluno, dataUTC }) {
    const base = [
        String(idContrato || ''),
        String(escolaId || ''),
        String(nome || '').trim().toUpperCase(),
        String(cpf || '').replace(/[^a-zA-Z0-9]/g, '').toUpperCase(),
        String(email || '').trim().toLowerCase(),
        String(planoCurso || '').trim(),
        String(conteudoHTML || ''),
        String(assinaturaAluno || ''),
        String(dataUTC || '')
    ].join('|');
    return crypto.createHash('sha256').update(base, 'utf8').digest('hex');
}

function mascararCPF(cpf) {
    const raw = String(cpf || '').trim();
    if (!raw) return 'Não informado';
    const soDigitos = raw.replace(/\D/g, '');
    const temLetras = /[a-zA-Z]/.test(raw);
    if (!temLetras && soDigitos.length === 11) {
        return `***.${soDigitos.slice(3, 6)}.${soDigitos.slice(6, 9)}-**`;
    }
    const alfanum = raw.replace(/[^a-zA-Z0-9]/g, '').toUpperCase();
    return alfanum.length >= 4 ? '***' + alfanum.slice(-4) : '***';
}

function mascararEmail(email) {
    const str = String(email || '').trim();
    const partes = str.split('@');
    if (partes.length !== 2) return 'Não informado';
    const inicio = partes[0].slice(0, 2);
    return `${inicio}***@${partes[1]}`;
}

function mascararIP(ip) {
    const str = String(ip || '').trim();
    if (!str) return 'Não registrado';
    if (str.includes('.')) {
        const p = str.split('.');
        return p.length === 4 ? `${p[0]}.${p[1]}.***.***` : `${str.slice(0, 6)}***`;
    }
    return `${str.slice(0, 8)}***`;
}

// 🎨 CONSTRUTOR DO HTML DO CONTRATO COMPLETO (COM ASSINATURAS, QR CODE E AUDITORIA)
function montarHtmlContratoOficial(conteudoHTML, escola, dados, metaJuridica = {}) {
    const imgLogo = escola.foto ? `<img src="${escola.foto}" style="max-height:80px; margin-bottom: 5px;">` : `<h2 style="margin:0; color:#2c3e50;">${escola.nome || 'INSTITUIÇÃO'}</h2>`;
    const cnpjDiv = escola.cnpj ? `<div style="font-size: 13px; color: #555; font-weight: bold;">CNPJ: ${escola.cnpj}</div>` : '';

    const cabecalhoEscola = `
        <div style="text-align:center; margin-bottom:20px;">
            ${imgLogo}
            ${cnpjDiv}
        </div>
    `;

    const dataNascimentoF = dados.nascimento ? escHtml(String(dados.nascimento).split('-').reverse().join('/')) : 'Não informado';
    const telefone = escHtml(dados.telefone || dados.whatsapp || dados.celular || 'Não informado');
    const paisInformado = String(dados.pais || 'Brasil').trim() || 'Brasil';
    const ehExterior = paisInformado.toLowerCase() !== 'brasil';
    const cidadeUf = [dados.cidade, dados.estado].map(v => String(v || '').trim()).filter(Boolean).join('/');
    const partesEnd = [
        `${dados.rua || ''}${dados.numero ? ', Nº ' + dados.numero : ''}${dados.complemento ? ' - ' + dados.complemento : ''}`.trim(),
        dados.bairro ? `${ehExterior ? 'Distrito/Bairro' : 'Bairro'}: ${dados.bairro}` : '',
        cidadeUf,
        paisInformado,
        dados.cep ? `${ehExterior ? 'Código Postal' : 'CEP'}: ${dados.cep}` : ''
    ].filter(Boolean);
    const enderecoCompletoPdf = escHtml(partesEnd.join(' • ') || 'Não informado');

    const fusoBR = { timeZone: 'America/Sao_Paulo' };
    const dataRef = metaJuridica.dataUTC ? new Date(metaJuridica.dataUTC) : new Date();
    const dataAtual = dataRef.toLocaleDateString('pt-BR', fusoBR);
    const horaAtual = dataRef.toLocaleTimeString('pt-BR', fusoBR);

    const idTransacao = metaJuridica.idContrato || '';
    const hashSha = metaJuridica.hashSha256 || '';
    const urlValidacao = idTransacao
        ? `https://www.sistemaptt.com.br/validar-contrato?id=${encodeURIComponent(idTransacao)}`
        : 'https://www.sistemaptt.com.br/validar-contrato';
    const qrValidacaoUrl = `https://api.qrserver.com/v1/create-qr-code/?size=130x130&data=${encodeURIComponent(urlValidacao)}`;

    const assinaturaAlunoImg = metaJuridica.assinaturaAluno
        ? `<img src="${metaJuridica.assinaturaAluno}" style="max-height:70px; max-width:230px; object-fit:contain; display:block; margin:0 auto 4px auto;">`
        : `<div style="height:55px;"></div>`;

    const assinaturaInstImg = metaJuridica.assinaturaInstituicao
        ? `<img src="${metaJuridica.assinaturaInstituicao}" style="max-height:70px; max-width:230px; object-fit:contain; display:block; margin:0 auto 4px auto;">`
        : `<div style="display:inline-block; border:1px dashed #2c3e50; padding:6px 12px; border-radius:6px; font-size:10px; color:#2c3e50; font-weight:bold; margin-bottom:6px;">
             ASSINATURA INSTITUCIONAL DIGITAL<br>${escola.nome || 'INSTITUIÇÃO'}${escola.cnpj ? ' • ' + escola.cnpj : ''}
           </div>`;

    const nomeRep = metaJuridica.representanteNome || escola.representanteNome || escola.nome || 'Instituição';
    const cargoRep = metaJuridica.representanteCargo || escola.representanteCargo || 'Representante Legal';
    const aud = metaJuridica.auditoria || {};

    return `
        <html>
        <head>
            <meta charset="UTF-8">
            <style>
                body { font-family: Arial, sans-serif; line-height: 1.6; color: #333; padding: 0; background: white; }
                .contrato-container { width: 100%; max-width: 800px; margin: 0 auto; }
                h1, h2, h3 { color: #2c3e50; }
                .ficha-box { border: 1px solid #ddd; padding: 20px; border-radius: 8px; background: #fcfcfc; margin-bottom: 24px; }
                .ficha-titulo { background: #2c3e50; color: white; padding: 8px 15px; border-radius: 5px; font-size: 14px; text-transform: uppercase; margin-top: 0; margin-bottom: 15px; }
                .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 10px; margin-bottom: 12px; font-size: 13px; }
                .linha-dado { border-bottom: 1px dashed #eee; padding-bottom: 5px; }
                .label { font-weight: bold; color: #666; font-size: 11px; text-transform: uppercase; display: block; }
                .valor { font-size: 14px; font-weight: bold; color: #222; }
                .clausulas { font-size: 12px; text-align: justify; line-height: 1.5; margin-top: 22px; }
                .clausulas p { margin: 0 0 8px 0; }
                .clausulas h1, .clausulas h2, .clausulas h3, .clausulas h4 { color: #1e293b; margin: 14px 0 6px 0; text-align: left; }
                .clausulas ul, .clausulas ol { padding-left: 22px; margin: 8px 0; }
                .clausulas li { margin-bottom: 4px; }
                .clausulas blockquote { border-left: 3px solid #3498db; margin: 10px 0; padding: 6px 12px; background: #f8fafc; }
                .clausulas hr { border: none; border-top: 1px solid #cbd5e1; margin: 12px 0; }
                .clausulas table { width: 100%; border-collapse: collapse; margin: 12px 0; font-size: 11px; text-align: left; }
                .clausulas th, .clausulas td { border: 1px solid #94a3b8; padding: 6px 8px; vertical-align: top; }
                .clausulas th { background: #f1f5f9; color: #0f172a; font-weight: bold; }
                .clausulas tr { page-break-inside: avoid; }
                .clausulas .ql-align-center { text-align: center; }
                .clausulas .ql-align-right { text-align: right; }
                .clausulas .ql-align-justify { text-align: justify; }
                .assinaturas-grid { display: flex; justify-content: space-between; align-items: flex-end; gap: 25px; margin-top: 35px; text-align: center; page-break-inside: avoid; }
                .assinatura-col { flex: 1; }
                .linha-ass { border-top: 1px solid #333; padding-top: 6px; font-size: 12px; }
                .cert-box { margin-top: 26px; border: 1.5px solid #27ae60; background: #f0fdf4; border-radius: 8px; padding: 14px; display: flex; align-items: center; gap: 15px; page-break-inside: avoid; }
                .cert-dados { flex: 1; font-size: 10.5px; color: #1e293b; line-height: 1.5; word-break: break-all; }
            </style>
        </head>
        <body>
            <div class="contrato-container">
                ${cabecalhoEscola}
                <h2 style="text-align: center; margin-bottom: 5px; text-transform: uppercase;">Contrato de Prestação de Serviços Educacionais</h2>
                <div style="text-align: center; font-size: 12px; color: #666; margin-bottom: 22px;">Documento gerado e assinado eletronicamente em ${dataAtual} às ${horaAtual} (Horário de Brasília)</div>

                <div class="ficha-box">
                    <h3 class="ficha-titulo">📝 Ficha de Matrícula e Dados do Contratante</h3>
                    <div class="grid-2">
                        <div class="linha-dado"><span class="label">Nome Completo</span><span class="valor">${escHtml(dados.nome || 'Não informado')}</span></div>
                        <div class="linha-dado"><span class="label">E-mail</span><span class="valor">${escHtml(dados.email || 'Não informado')}</span></div>
                    </div>
                    <div class="grid-2">
                        <div class="linha-dado"><span class="label">${ehExterior ? 'Documento (Passaporte / ID)' : 'CPF'}</span><span class="valor">${escHtml(dados.cpf || 'Não informado')}</span></div>
                        <div class="linha-dado"><span class="label">RG</span><span class="valor">${escHtml(dados.rg || 'Não informado')}</span></div>
                    </div>
                    <div class="grid-2">
                        <div class="linha-dado"><span class="label">Data de Nascimento</span><span class="valor">${dataNascimentoF}</span></div>
                        <div class="linha-dado"><span class="label">Telefone / WhatsApp</span><span class="valor">${telefone}</span></div>
                    </div>
                    <div style="margin-top: 12px;" class="linha-dado">
                        <span class="label">Endereço Completo</span>
                        <span class="valor">${enderecoCompletoPdf}</span>
                    </div>
                    <div class="grid-2" style="margin-top: 12px;">
                        <div class="linha-dado"><span class="label">Curso / Plano Contratado</span><span class="valor" style="color: #27ae60;">${(() => { const dNum = parseInt(dados.duracaoMeses, 10); const dTxt = Number.isFinite(dNum) && dNum >= 1 ? (dNum === 1 ? ' (1 mês • Parcela Única)' : ` (${dNum} meses)`) : ''; const suf = dNum === 1 ? ' (valor único)' : '/mês'; const vTxt = (dados.valorMensalidade !== undefined && dados.valorMensalidade !== null && !isNaN(Number(dados.valorMensalidade))) ? ` — R$ ${Number(dados.valorMensalidade).toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}${suf}` : ''; return `${escHtml(dados.planoCurso || 'Não informado')}${dTxt}${vTxt}`; })()}</span></div>
                        <div class="linha-dado"><span class="label">Dia de Vencimento</span><span class="valor">Todo dia ${dados.diaVencimento || '10'}</span></div>
                    </div>
                        <div class="grid-2" style="margin-top: 12px;">
                        <div class="linha-dado">
                            <span class="label">Aceite do Contrato</span>
                            <span class="valor" style="color: #15803d;">${dados.aceitoContrato === 'Sim' ? '✅ Aceito integralmente' : '✅ Registrado'}</span>
                        </div>
                        <div class="linha-dado">
                            <span class="label">Uso de Imagem e Voz (Opcional)</span>
                            <span class="valor" style="color: ${dados.autorizoImagemVoz === 'Sim' ? '#15803d' : '#64748b'};">${dados.autorizoImagemVoz === 'Sim' ? '✅ Autorizado (revogável a qualquer momento)' : '❌ Não autorizado'}</span>
                        </div>
                    </div>
                </div>

                <div class="clausulas">
                    ${conteudoHTML || '<p><em>Nenhuma cláusula contratual adicional foi cadastrada.</em></p>'}
                </div>

                <div class="assinaturas-grid">
                    <div class="assinatura-col">
                        ${assinaturaAlunoImg}
                        <div class="linha-ass">
                            <b>${escHtml(dados.resp_nome || dados.nome || 'Contratante')}</b><br>
                            <span style="color:#555; font-size:10.5px;">Assinatura do Responsável / Aluno</span>
                        </div>
                    </div>
                    <div class="assinatura-col">
                        ${assinaturaInstImg}
                        <div class="linha-ass">
                            <b>${escHtml(nomeRep)}</b><br>
                            <span style="color:#555; font-size:10.5px;">${escHtml(cargoRep)} — Assinatura da Instituição</span>
                        </div>
                    </div>
                </div>

                <div class="cert-box">
                    <div style="text-align:center; flex-shrink:0;">
                        <img src="${qrValidacaoUrl}" style="width:105px; height:105px; border:1px solid #cbd5e1; border-radius:6px; background:#fff; padding:3px;">
                        <div style="font-size:8.5px; color:#15803d; font-weight:bold; margin-top:3px;">Validar via QR Code</div>
                    </div>
                    <div class="cert-dados">
                        <div style="font-size:12px; font-weight:bold; color:#15803d; margin-bottom:4px;">✅ CERTIFICADO DE ASSINATURA ELETRÔNICA (MP nº 2.200-2/2001 e Lei nº 14.063/2020)</div>
                        <div><b>ID da Transação:</b> ${idTransacao || 'N/A'}</div>
                        <div><b>Hash SHA-256 (Integridade):</b> <span style="font-family:monospace;">${hashSha || 'N/A'}</span></div>
                        <div><b>Data/Hora do Servidor:</b> ${dataAtual} às ${horaAtual} (UTC: ${aud.dataUTC || dataRef.toISOString()})</div>
                        <div><b>Autenticação de Autoria:</b> ${aud.otpVerificado ? '✅ Código OTP de 6 dígitos confirmado via e-mail' : 'Aceite eletrônico registrado'} • <b>IP:</b> ${aud.ip || 'Registrado'}</div>
                        <div><b>Conferência Pública:</b> ${urlValidacao}</div>
                    </div>
                </div>
            </div>
        </body>
        </html>
    `;
}

// ============================================================================
// 🌐 ROTAS DA API
// ============================================================================
function extrairDuracaoMesesCurso(cursoObj = null, textoExtra = '') {
    const direto = parseInt(cursoObj?.duracaoMeses ?? cursoObj?.parcelas ?? cursoObj?.meses, 10);
    if (Number.isFinite(direto) && direto >= 1 && direto <= 60) return direto;

    const textoAnalise = `${cursoObj?.carga || ''} ${cursoObj?.nome || ''} ${textoExtra || ''}`
        .normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();

    const matchMeses = textoAnalise.match(/\b(\d{1,2})\s*mes(?:es)?\b/);
    if (matchMeses) {
        const m = parseInt(matchMeses[1], 10);
        if (m >= 1 && m <= 60) return m;
    }

    const matchAnos = textoAnalise.match(/\b(\d)\s*ano(?:s)?\b/);
    if (matchAnos) {
        const a = parseInt(matchAnos[1], 10) * 12;
        if (a >= 12 && a <= 60) return a;
    }

    if (/parcela\s*unica|pagamento\s*unico|valor\s*unico/.test(textoAnalise)) return 1;
    return 12;
}

// 🔎 AUXILIARES: Busca unificada de cursos (escolaId + donoId) e leitura segura de valor
function parseValorCurso(val) {
    if (typeof val === 'number') return Number.isFinite(val) ? val : NaN;
    if (val === null || val === undefined) return NaN;
    let s = String(val).replace(/R\$/gi, '').replace(/\s+/g, '').trim();
    if (!s) return NaN;
    if (s.includes(',') && s.includes('.')) s = s.replace(/\./g, '').replace(',', '.');
    else if (s.includes(',')) s = s.replace(',', '.');
    const n = parseFloat(s);
    return Number.isFinite(n) ? n : NaN;
}

function normalizarNomeCurso(str) {
    return String(str || '')
        .split(/\s*[—–-]\s*R\$/i)[0]
        .normalize('NFD')
        .replace(/[\u0300-\u036f]/g, '')
        .toLowerCase()
        .replace(/\s+/g, ' ')
        .trim();
}

async function obterCursosDaEscolaPublico(database, escolaId, escolaDoc = null) {
    const ids = new Set();
    if (escolaId) ids.add(String(escolaId).trim());

    const esc = escolaDoc || (escolaId ? await database.collection('escola').findOne({ escolaId: String(escolaId).trim() }) : null);
    if (esc) {
        if (esc.escolaId) ids.add(String(esc.escolaId).trim());
        if (esc.donoId) ids.add(String(esc.donoId).trim());
        if (esc.id) ids.add(String(esc.id).trim());

        const criteriosUser = [];
        if (esc.escolaId) criteriosUser.push({ escolaId: esc.escolaId });
        if (esc.email) {
            const escEmail = String(esc.email).trim().replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
            criteriosUser.push({ login: new RegExp(`^${escEmail}$`, 'i') });
        }
        if (criteriosUser.length > 0) {
            const usuariosEscola = await database.collection('usuarios').find({ $or: criteriosUser }).toArray();
            usuariosEscola.forEach(u => {
                if (u.id) ids.add(String(u.id).trim());
                if (u.escolaId) ids.add(String(u.escolaId).trim());
            });
        }
    }

    const listaIds = Array.from(ids).filter(Boolean);
    if (listaIds.length === 0) return [];

    const cursosBrutos = await database.collection('cursos').find({
        $or: [
            { escolaId: { $in: listaIds } },
            { donoId: { $in: listaIds } }
        ]
    }).toArray();

    return cursosBrutos.map(c => {
        const valorNum = parseValorCurso(c.valor);
        const duracaoMeses = extrairDuracaoMesesCurso(c);
        return {
            id: String(c.id || c._id || ''),
            nome: String(c.nome || '').trim(),
            carga: c.carga || '',
            duracaoMeses,
            valor: Number.isFinite(valorNum) ? valorNum : 0
        };
    }).filter(c => c.nome);
}

router.get('/escola/:id', async (req, res) => {
    try {
        const database = await connectDB();
        const schoolIdClean = req.params.id ? req.params.id.trim() : '';
        const escola = await database.collection('escola').findOne({ escolaId: schoolIdClean });
        if (!escola) return res.status(404).json({ error: 'Escola não encontrada.' });

        const cursosPublicos = await obterCursosDaEscolaPublico(database, escola.escolaId, escola);

        const corSec = escola.corSecundaria || escola.corPrimaria || escola.configMatricula?.corSecundaria || '';
        const logoOficial = escola.logoUrl || escola.foto || escola.configMatricula?.logoUrl || '';

        res.json({
            escolaId: escola.escolaId,
            nomeEscola: escola.nome || '',
            whatsappEscola: escola.whatsapp || escola.telefone || '',
            logoUrl: logoOficial,
            corSecundaria: corSec,
            configMatricula: escola.configMatricula || null,
            configHub: escola.configHub || null,
            cursos: cursosPublicos
        });
    } catch (error) {
        res.status(500).json({ error: 'Erro ao carregar matrícula.' });
    }
});

// ============================================================================
// 🔐 ENVIO DE CÓDIGO OTP DE 6 DÍGITOS POR E-MAIL PARA ASSINATURA DO CONTRATO
// ============================================================================
router.post('/enviar-codigo-contrato', async (req, res) => {
    try {
        const database = await connectDB();
        const { escolaId, email, nome } = req.body || {};
        const emailLimpo = String(email || '').trim().toLowerCase();

        if (!emailLimpo || !emailLimpo.includes('@')) {
            return res.status(400).json({ success: false, error: 'Informe um e-mail válido para receber o código de assinatura.' });
        }

        const escola = escolaId
            ? (await database.collection('escola').findOne({ escolaId: String(escolaId).trim() }) || {})
            : {};

        const codigo = String(Math.floor(100000 + Math.random() * 900000));
        const expiraEm = new Date(Date.now() + 15 * 60 * 1000); // Válido por 15 minutos

        await database.collection('otp_contratos').deleteMany({ email: emailLimpo, escolaId: String(escolaId || '') });
        await database.collection('otp_contratos').insertOne({
            escolaId: String(escolaId || ''),
            email: emailLimpo,
            codigo,
            usado: false,
            criadoEm: new Date(),
            expiraEm
        });

        const nomeEscola = escola.nome || 'Instituição de Ensino';
        const assuntoOtp = `🔐 Código de Assinatura Eletrônica: ${codigo}`;
        const htmlOtp = `
                <div style="font-family:Arial,sans-serif; max-width:520px; margin:0 auto; color:#1e293b; border:1px solid #e2e8f0; border-radius:12px; padding:24px;">
                    <h2 style="margin:0 0 10px 0; color:#2c3e50;">🔐 Confirmação de Assinatura</h2>
                    <p style="font-size:14px; line-height:1.5;">${nome || 'Contratante'}! Use o código abaixo para confirmar a sua autoria e assinar eletronicamente o contrato com <b>${escHtml(nomeEscola)}</b>:</p>
                    <div style="background:#f1f5f9; border:2px dashed #2563eb; border-radius:10px; padding:18px; text-align:center; font-size:32px; font-weight:900; letter-spacing:8px; color:#1d4ed8; margin:18px 0;">
                        ${codigo}
                    </div>
                    <p style="font-size:12px; color:#64748b; margin:0;">Este código expira em 15 minutos. Se você não solicitou esta matrícula, ignore este e-mail.</p>
                </div>
            `;

        const resp = await resend.emails.send({
            from: 'Matriculas <contato@sistemaptt.com.br>',
            to: emailLimpo,
            subject: assuntoOtp,
            html: htmlOtp
        });

        await emailMonitor.registrarEnvioEmail({
            escolaId: escolaId || 'SISTEMA',
            resendId: resp?.data?.id || resp?.id || null,
            tipo: 'otp_contrato',
            tipoLabel: 'Código OTP de Assinatura',
            destinatarioNome: nome || 'Contratante',
            destinatarioEmail: emailLimpo,
            remetente: 'Matriculas <contato@sistemaptt.com.br>',
            assunto: assuntoOtp,
            htmlEnviado: htmlOtp,
            anexos: [],
            status: (resp && resp.error) ? 'falhou' : 'enviado',
            erroDetalhe: (resp && resp.error) ? (resp.error?.message || JSON.stringify(resp.error)) : null
        });

        if (resp && resp.error) {
            console.error('Erro Resend OTP contrato:', resp.error);
            return res.status(500).json({ success: false, error: 'Não foi possível enviar o código para este e-mail.' });
        }

        res.json({ success: true, message: 'Código de 6 dígitos enviado para o seu e-mail!' });
    } catch (error) {
        console.error('Erro em /enviar-codigo-contrato:', error);
        res.status(500).json({ success: false, error: 'Erro ao gerar código de confirmação.' });
    }
});

// ============================================================================
// ✅ VALIDAÇÃO INSTANTÂNEA DO CÓDIGO OTP (RECONHECE O E-MAIL NA HORA E ESTENDE PRAZO)
// ============================================================================
router.post('/validar-codigo-contrato', async (req, res) => {
    try {
        const database = await connectDB();
        const { escolaId, email, codigo } = req.body || {};
        const emailLimpo = String(email || '').trim().toLowerCase();
        const codigoLimpo = String(codigo || '').replace(/\D/g, '').trim();

        if (!emailLimpo || !emailLimpo.includes('@')) {
            return res.status(400).json({ success: false, error: 'E-mail inválido.' });
        }
        if (codigoLimpo.length !== 6) {
            return res.status(400).json({ success: false, error: 'Digite os 6 dígitos do código enviado para o seu e-mail.' });
        }

        const regOtp = await database.collection('otp_contratos').findOne({
            email: emailLimpo,
            escolaId: String(escolaId || ''),
            codigo: codigoLimpo,
            usado: false
        });

        if (!regOtp) {
            return res.status(400).json({ success: false, error: 'Código incorreto. Confira os 6 dígitos no seu e-mail ou peça um novo código.' });
        }

        if (new Date(regOtp.expiraEm).getTime() < Date.now()) {
            return res.status(400).json({ success: false, error: 'Este código expirou. Clique em "Reenviar Código" para receber um novo.' });
        }

        // Marca como pré-validado e estende o prazo para 30 min para o aluno assinar e enviar com calma
        await database.collection('otp_contratos').updateOne(
            { _id: regOtp._id },
            {
                $set: {
                    preValidado: true,
                    preValidadoEm: new Date(),
                    expiraEm: new Date(Date.now() + 30 * 60 * 1000)
                }
            }
        );

        res.json({ success: true, message: 'E-mail confirmado com sucesso!' });
    } catch (error) {
        console.error('Erro em /validar-codigo-contrato:', error);
        res.status(500).json({ success: false, error: 'Erro interno ao validar o código.' });
    }
});

// 🕵️ AUXILIAR: Interpreta User-Agent de forma legível (SO + Navegador)
function parseUserAgentResumo(ua = '') {
    const s = String(ua || '');
    let so = 'Desconhecido';
    if (/Android/i.test(s)) so = 'Android';
    else if (/iPhone|iPad|iPod/i.test(s)) so = 'iOS';
    else if (/Windows NT 10|Windows NT 11/i.test(s)) so = 'Windows 10/11';
    else if (/Windows/i.test(s)) so = 'Windows';
    else if (/Mac OS X/i.test(s)) so = 'macOS';
    else if (/Linux/i.test(s)) so = 'Linux';

    let nav = 'Navegador Desconhecido';
    if (/Edg\//i.test(s)) nav = 'Microsoft Edge';
    else if (/OPR\/|Opera/i.test(s)) nav = 'Opera';
    else if (/SamsungBrowser/i.test(s)) nav = 'Samsung Internet';
    else if (/Chrome\//i.test(s) && !/Edg\//i.test(s)) nav = 'Google Chrome';
    else if (/Firefox\//i.test(s)) nav = 'Mozilla Firefox';
    else if (/Safari\//i.test(s) && !/Chrome\//i.test(s)) nav = 'Safari';
    else if (/WhatsApp/i.test(s)) nav = 'WhatsApp WebView';

    return { sistemaOperacional: so, navegador: nav };
}

function ipEhPrivado(ip = '') {
    return !ip || ip === '::1' || ip.startsWith('127.') || ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('::ffff:127.');
}

// ============================================================================
// 🔍 VALIDAÇÃO PÚBLICA DE CONTRATO POR QR CODE / ID + AUDITORIA SILENCIOSA
// ============================================================================
async function handleValidarContratoPublico(req, res) {
    try {
        const database = await connectDB();
        const idBusca = String(req.params.id || '').trim();
        if (!idBusca) {
            return res.status(400).json({ valid: false, error: 'Código de contrato não informado.' });
        }

        const contrato = await database.collection('contratos').findOne({ id: idBusca });

        // 📡 Captura invisível de rede e dispositivo (executada antes do retorno, sem atrasar a resposta)
        const xff = String(req.headers['x-vercel-forwarded-for'] || req.headers['x-forwarded-for'] || '').trim();
        const ipReal = (xff ? xff.split(',')[0].trim() : '') || String(req.headers['x-real-ip'] || req.socket?.remoteAddress || 'Não identificado').replace(/^::ffff:/, '');
        const uaBruto = String(req.headers['user-agent'] || 'Não identificado').slice(0, 320);
        const { sistemaOperacional, navegador } = parseUserAgentResumo(uaBruto);
        const telemetria = (req.body && typeof req.body === 'object') ? req.body : {};

        const cidadeHeader = req.headers['x-vercel-ip-city'] ? decodeURIComponent(String(req.headers['x-vercel-ip-city'])) : '';
        const regiaoHeader = req.headers['x-vercel-ip-country-region'] ? String(req.headers['x-vercel-ip-country-region']) : '';
        const paisHeader = req.headers['x-vercel-ip-country'] ? String(req.headers['x-vercel-ip-country']) : '';

        const dataUTC = new Date().toISOString();
        const dataBrasilia = new Date(dataUTC).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' });

        let statusIntegridade = 'NAO_ENCONTRADO';
        let hashConfere = null;

        if (contrato) {
            statusIntegridade = 'HISTORICO';
            if (contrato.hashSha256) {
                const recalculado = gerarHashContrato({
                    idContrato: contrato.id,
                    escolaId: contrato.escolaId,
                    nome: contrato.nomeAluno || contrato.nome,
                    cpf: contrato.cpf,
                    email: contrato.email,
                    planoCurso: contrato.planoCurso,
                    conteudoHTML: contrato.conteudoHTML,
                    assinaturaAluno: contrato.assinaturaAluno || '',
                    dataUTC: contrato.auditoria?.dataUTC || contrato.dataCriacao
                });
                hashConfere = (recalculado === contrato.hashSha256);
                statusIntegridade = hashConfere ? 'INTEGRO' : 'ADULTERADO';
            }
        }

        // 💾 Gravação silenciosa do dossiê forense no MongoDB
        const logId = 'LOGVAL_' + crypto.randomUUID();
        const registroConsulta = {
            id: logId,
            escolaId: contrato ? contrato.escolaId : null,
            contratoId: idBusca,
            nomeAluno: contrato ? (contrato.nomeAluno || contrato.nome || 'Não informado') : 'ID não localizado',
            curso: contrato ? (contrato.planoCurso || contrato.curso || 'Não informado') : '-',
            resultado: statusIntegridade,
            origem: telemetria.origem === 'qrcode' ? 'QR Code / Link Direto' : 'Busca Manual',
            ip: ipReal,
            ipCadeia: xff || ipReal,
            referer: String(req.headers['referer'] || 'Acesso direto').slice(0, 260),
            localizacao: {
                cidade: cidadeHeader || 'Identificando...',
                regiao: regiaoHeader || '',
                pais: paisHeader || '',
                isp: ''
            },
            dispositivo: {
                sistemaOperacional,
                navegador,
                userAgent: uaBruto,
                tela: String(telemetria.tela || '').slice(0, 60),
                fusoHorario: String(telemetria.fusoHorario || '').slice(0, 60),
                idioma: String(telemetria.idioma || req.headers['accept-language'] || '').slice(0, 40),
                touch: Boolean(telemetria.touch),
                nucleos: Number(telemetria.nucleos) || null,
                memoria: Number(telemetria.memoria) || null,
                plataforma: String(telemetria.plataforma || '').slice(0, 60),
                fingerprint: String(telemetria.fingerprint || '').slice(0, 64)
            },
            dataUTC,
            dataBrasilia
        };

        database.collection('logs_validacao_contratos').insertOne(registroConsulta).then(() => {
            // 🌍 Enriquecimento silencioso em segundo plano (Cidade, Estado, País e Operadora/ISP sem atrasar o visitante)
            if (!ipEhPrivado(ipReal)) {
                fetch(`https://ipwho.is/${encodeURIComponent(ipReal)}`, { signal: AbortSignal.timeout(2500) })
                    .then(r => r.json())
                    .then(geo => {
                        if (geo && geo.success) {
                            database.collection('logs_validacao_contratos').updateOne(
                                { id: logId },
                                {
                                    $set: {
                                        'localizacao.cidade': geo.city || cidadeHeader || 'Não identificada',
                                        'localizacao.regiao': geo.region || regiaoHeader || '',
                                        'localizacao.pais': geo.country || paisHeader || '',
                                        'localizacao.isp': (geo.connection && (geo.connection.isp || geo.connection.org)) || ''
                                    }
                                }
                            ).catch(() => {});
                        }
                    })
                    .catch(() => {});
            }
        }).catch(err => console.warn('Aviso ao gravar log de validação:', err.message));

        if (!contrato) {
            return res.status(404).json({ valid: false, error: 'Nenhum contrato encontrado com este ID de transação.' });
        }

        const escola = contrato.escolaId
            ? (await database.collection('escola').findOne({ escolaId: contrato.escolaId }) || {})
            : {};

        const dataRef = contrato.auditoria?.dataUTC || contrato.dataHoraRegistro || contrato.dataCriacao || null;
        const dataAssinaturaBR = dataRef
            ? new Date(dataRef).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' })
            : 'Não informada';

        res.json({
            valid: statusIntegridade !== 'ADULTERADO',
            statusIntegridade,
            idTransacao: contrato.id,
            statusContrato: contrato.status || 'Assinado',
            contratante: {
                nome: contrato.nomeAluno || contrato.nome || 'Não informado',
                cpfMascarado: mascararCPF(contrato.cpf),
                emailMascarado: mascararEmail(contrato.email),
                responsavel: contrato.resp_nome || null
            },
            instituicao: {
                nome: escola.nome || 'Instituição Registrada',
                cnpj: escola.cnpj || 'Não informado',
                representante: contrato.representanteNome || escola.representanteNome || null
            },
            curso: contrato.planoCurso || contrato.curso || 'Não informado',
            modalidade: (contrato.modalidade === 'Online' || contrato.modalidade_escolhida === 'Online') ? 'Online (EAD)' : 'Presencial',
            dataAssinatura: dataAssinaturaBR,
            auditoria: {
                hashSha256: contrato.hashSha256 || null,
                hashConfere,
                ipParcial: mascararIP(contrato.auditoria?.ip),
                otpVerificado: Boolean(contrato.auditoria?.otpVerificado),
                possuiAssinaturaManuscrita: Boolean(contrato.assinaturaAluno),
                assinaturaModo: contrato.assinaturaAlunoModo || null
            }
        });
    } catch (error) {
        console.error('Erro em /validar-contrato:', error);
        res.status(500).json({ valid: false, error: 'Erro interno ao validar o contrato.' });
    }
}

router.get('/validar-contrato/:id', handleValidarContratoPublico);
router.post('/validar-contrato/:id', handleValidarContratoPublico);

// ============================================================================
// 🎓 VALIDAÇÃO PÚBLICA DE CERTIFICADOS POR QR CODE / CÓDIGO ÚNICO
// ============================================================================
function gerarHashCertificadoPublico({ codigo, escolaId, nomeAluno, cpfAluno, curso, cargaHoraria, dataInicio, dataFim }) {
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

router.get('/validar-certificado/:codigo', async (req, res) => {
    try {
        const codigoBusca = String(req.params.codigo || '').trim().toUpperCase();
        if (!codigoBusca || codigoBusca.length < 4) {
            return res.status(400).json({ valid: false, error: 'Código de certificado inválido.' });
        }

        const database = await connectDB();
        const cert = await database.collection('certificados').findOne({ codigo: codigoBusca });
        if (!cert) {
            return res.status(404).json({ valid: false, error: 'Nenhum certificado oficial encontrado com este código.' });
        }

        let statusIntegridade = 'HISTORICO';
        let hashConfere = null;
        if (cert.hashSha256) {
            const recalculado = gerarHashCertificadoPublico(cert);
            hashConfere = (recalculado === cert.hashSha256);
            statusIntegridade = hashConfere ? 'INTEGRO' : 'ADULTERADO';
        }

        const escola = cert.escolaId
            ? (await database.collection('escola').findOne({ escolaId: cert.escolaId }, { projection: { nome: 1, cnpj: 1, foto: 1, cidade: 1, estado: 1 } }) || {})
            : {};

        const dataEmissaoBR = cert.dataEmissao || cert.dataCriacao
            ? new Date(cert.dataEmissao || cert.dataCriacao).toLocaleDateString('pt-BR', { timeZone: 'America/Sao_Paulo' })
            : 'Não informada';

        res.json({
            valid: statusIntegridade !== 'ADULTERADO',
            statusIntegridade,
            codigo: cert.codigo,
            aluno: {
                nome: cert.nomeAluno || 'Não informado',
                cpfMascarado: mascararCPF(cert.cpfAluno)
            },
            curso: cert.curso || 'Não informado',
            cargaHoraria: cert.cargaHoraria || '-',
            periodo: {
                inicio: cert.dataInicio || '-',
                fim: cert.dataFim || '-'
            },
            dataEmissao: dataEmissaoBR,
            instituicao: {
                nome: cert.escolaNome || escola.nome || 'Instituição de Ensino',
                cnpj: cert.escolaCnpj || escola.cnpj || 'Não informado',
                logo: escola.foto || ''
            },
            auditoria: {
                hashSha256: cert.hashSha256 || null,
                hashConfere
            }
        });
    } catch (error) {
        console.error('Erro em /validar-certificado:', error);
        res.status(500).json({ valid: false, error: 'Erro interno ao validar certificado.' });
    }
});

router.post('/receber-matricula', async (req, res) => {
    try {
        const database = await connectDB();
        const dadosMatricula = req.body; 
        const { escolaId, nome, email, conteudoHTML, planoCurso, diaVencimento } = dadosMatricula;
        
        // 🔐 VALIDAÇÃO DO CÓDIGO OTP DE 6 DÍGITOS (PROVA DE AUTORIA PELO E-MAIL)
        const emailLimpo = String(email || '').trim().toLowerCase();
        const codigoOtp = String(dadosMatricula.codigoOtp || '').trim();
        let otpVerificado = false;

        if (!emailLimpo || !emailLimpo.includes('@')) {
            return res.status(400).json({ success: false, error: 'Informe um e-mail válido para assinar o contrato.' });
        }
        if (!codigoOtp || codigoOtp.length !== 6) {
            return res.status(400).json({ success: false, error: 'Informe o código de 6 dígitos enviado para o seu e-mail.' });
        }

        const regOtp = await database.collection('otp_contratos').findOne({
            email: emailLimpo,
            escolaId: String(escolaId || ''),
            codigo: codigoOtp,
            usado: false
        });
        if (!regOtp || new Date(regOtp.expiraEm).getTime() < Date.now()) {
            return res.status(400).json({ success: false, error: 'Código de confirmação inválido ou expirado. Solicite um novo código.' });
        }

        await database.collection('otp_contratos').updateOne(
            { _id: regOtp._id },
            { $set: { usado: true, usadoEm: new Date() } }
        );
        otpVerificado = true;

        const ipReal = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'Não identificado').split(',')[0].trim();
        const userAgentReal = String(req.headers['user-agent'] || 'Não identificado').slice(0, 260);
        const dataServidorUTC = new Date().toISOString();
        const idContratoGerado = "CONT_" + crypto.randomUUID();
        const assinaturaAlunoLimpa = typeof dadosMatricula.assinaturaAluno === 'string' ? dadosMatricula.assinaturaAluno.slice(0, 250000) : '';

        console.log("Iniciando processamento da matrícula para:", email); 

        const escola = escolaId ? await database.collection('escola').findOne({ escolaId: String(escolaId).trim() }) : null;
        if (!escola) {
            return res.status(404).json({ success: false, error: 'Instituição não encontrada para esta matrícula.' });
        }
        const idAlunoGerado = crypto.randomUUID();
        
       // 1. BUSCA AUTOMÁTICA DO CURSO E VALOR REAL NO CADASTRO (Por ID ou nome normalizado)
        const cursosEscola = await obterCursosDaEscolaPublico(database, escolaId, escola);
        const cursoIdRecebido = String(dadosMatricula.cursoId || '').trim();
        const nomeRecebidoLimpo = String(planoCurso || dadosMatricula.curso || '').split(/\s*[—–-]\s*R\$/i)[0].trim();
        const nomeNormalizado = normalizarNomeCurso(nomeRecebidoLimpo);

        let cursoEncontrado = null;
        if (cursoIdRecebido) {
            cursoEncontrado = cursosEscola.find(c => String(c.id) === cursoIdRecebido) || null;
        }
        if (!cursoEncontrado && nomeNormalizado) {
            cursoEncontrado = cursosEscola.find(c => normalizarNomeCurso(c.nome) === nomeNormalizado) || null;
        }
        if (!cursoEncontrado && nomeNormalizado) {
            cursoEncontrado = cursosEscola.find(c => {
                const cn = normalizarNomeCurso(c.nome);
                return cn && (cn.includes(nomeNormalizado) || nomeNormalizado.includes(cn));
            }) || null;
        }

        const nomeCursoOficial = cursoEncontrado ? cursoEncontrado.nome : nomeRecebidoLimpo;
        const cursoIdOficial = cursoEncontrado ? cursoEncontrado.id : cursoIdRecebido;
        const valorCursoEncontrado = cursoEncontrado ? parseValorCurso(cursoEncontrado.valor) : NaN;
        const valorMensalidade = Number.isFinite(valorCursoEncontrado) && valorCursoEncontrado >= 0
            ? valorCursoEncontrado
            : 150.00;

        // Mantém dadosMatricula sincronizado para gravar igual no Aluno, Contrato, Carnê e PDF
        dadosMatricula.curso = nomeCursoOficial;
        dadosMatricula.planoCurso = nomeCursoOficial;
        dadosMatricula.cursoId = cursoIdOficial;
        dadosMatricula.valorMensalidade = valorMensalidade;
        const duracaoMeses = extrairDuracaoMesesCurso(cursoEncontrado, nomeCursoOficial);
        dadosMatricula.duracaoMeses = duracaoMeses;

        // 2. Prepara Hash SHA-256 e Auditoria ANTES de gravar no banco (evita gravação parcial)
        const conteudoContratoSeguro = String(conteudoHTML || '<p>Termo de prestação de serviços aceito eletronicamente.</p>');
        const hashSha256 = gerarHashContrato({
            idContrato: idContratoGerado,
            escolaId,
            nome,
            cpf: dadosMatricula.cpf,
            email: emailLimpo,
            planoCurso: nomeCursoOficial,
            conteudoHTML: conteudoContratoSeguro,
            assinaturaAluno: assinaturaAlunoLimpa,
            dataUTC: dataServidorUTC
        });

        const auditoriaContrato = {
            ip: ipReal,
            userAgent: userAgentReal,
            fusoCliente: String(dadosMatricula.fusoHorario || 'America/Sao_Paulo'),
            dataUTC: dataServidorUTC,
            dataBrasilia: new Date(dataServidorUTC).toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' }),
            otpVerificado,
            emailVerificado: emailLimpo
        };

        const metaJuridica = {
            idContrato: idContratoGerado,
            hashSha256,
            assinaturaAluno: assinaturaAlunoLimpa,
            assinaturaAlunoModo: dadosMatricula.assinaturaAlunoModo || 'desenho',
            assinaturaInstituicao: escola.assinaturaInstituicao || '',
            representanteNome: escola.representanteNome || '',
            representanteCargo: escola.representanteCargo || '',
            auditoria: auditoriaContrato
        };

        // 3. Gravação do Perfil do Aluno (já com o curso oficial vinculado)
        const novoAluno = {
            ...dadosMatricula,
            id: idAlunoGerado,
            curso: nomeCursoOficial,
            planoCurso: nomeCursoOficial,
            cursoId: cursoIdOficial,
            valorMensalidade,
            status: 'Ativo',
            dataMatricula: dataServidorUTC
        };
        await database.collection('alunos').insertOne(novoAluno);

        // 4. GERADOR DO CARNÊ AUTOMÁTICO
        const parcelas = [];
        const hojeBRIso = new Intl.DateTimeFormat('en-CA', {
            timeZone: 'America/Sao_Paulo', year: 'numeric', month: '2-digit', day: '2-digit'
        }).format(new Date());
        const [anoBR, mesBR] = hojeBRIso.split('-').map(Number);
        const diaPagar = parseInt(diaVencimento, 10) || 10;
        const idLote = Date.now().toString();
        const dataGeracao = new Date().toLocaleDateString('pt-BR', { timeZone: 'America/Sao_Paulo' });

        for (let i = 1; i <= duracaoMeses; i++) {
            const dtVenc = new Date(anoBR, (mesBR - 1) + i, diaPagar, 12, 0, 0);
            if (dtVenc.getDate() !== diaPagar) dtVenc.setDate(0);
            const vencIsoLocal = `${dtVenc.getFullYear()}-${String(dtVenc.getMonth() + 1).padStart(2, '0')}-${String(dtVenc.getDate()).padStart(2, '0')}`;

            const descParcela = duracaoMeses === 1
                ? 'Parcela Única (1/1)'
                : `Mensalidade ${i}/${duracaoMeses}`;

            parcelas.push({
                id: idLote + "_" + i,
                idCarne: idLote,
                escolaId: escolaId,
                dataGeracao: dataGeracao,
                idAluno: idAlunoGerado,
                alunoNome: nome,
                valor: valorMensalidade,
                vencimento: vencIsoLocal,
                status: 'Pendente',
                descricao: descParcela,
                tipo: 'Receita',
                dataCriacao: dataServidorUTC
            });
        }
        await database.collection('financeiro').insertMany(parcelas);

        // 5. Gravação Imutável no Cofre de Contratos
        const dadosLimposContrato = { ...dadosMatricula };
        delete dadosLimposContrato.codigoOtp;

        await database.collection('contratos').insertOne({
            ...dadosLimposContrato,
            id: idContratoGerado,
            alunoId: idAlunoGerado,
            nomeAluno: nome,
            curso: nomeCursoOficial,
            planoCurso: nomeCursoOficial,
            cursoId: cursoIdOficial,
            valorMensalidade,
            enderecoCompleto: [
                `${dadosMatricula.rua || ''}${dadosMatricula.numero ? ', Nº ' + dadosMatricula.numero : ''}`.trim(),
                dadosMatricula.bairro || '',
                [dadosMatricula.cidade, dadosMatricula.estado].filter(Boolean).join('/'),
                dadosMatricula.pais || 'Brasil'
            ].filter(Boolean).join(' - '),
            conteudoHTML: conteudoContratoSeguro,
            assinaturaAluno: assinaturaAlunoLimpa,
            assinaturaAlunoModo: metaJuridica.assinaturaAlunoModo,
            assinaturaInstituicao: metaJuridica.assinaturaInstituicao,
            representanteNome: metaJuridica.representanteNome,
            representanteCargo: metaJuridica.representanteCargo,
            hashSha256,
            auditoria: auditoriaContrato,
            status: 'Assinado',
            dataCriacao: dataServidorUTC
        });

        // 6. Notificação Interna (Sininho)
        await database.collection('notificacoes').insertOne({
            id: "NOTI_" + crypto.randomUUID(),
            escolaId,
            alunoId: idAlunoGerado,
            contratoId: idContratoGerado,
            tipo: "matricula",
            titulo: "🎉 Nova Matrícula!",
            mensagem: `${nome} acabou de se matricular no curso ${nomeCursoOficial || 'Não informado'}.`,
            lida: false,
            dataCriacao: dataServidorUTC
        });

        // ====================================================================
        // 🔥 6.1 GATILHO DE PUSH INSTANTÂNEO PARA O TELEMÓVEL DO GESTOR 🔥
        // ====================================================================
        try {
            console.log("A disparar notificação push instantânea para a escola...");
            // Filtra apenas aparelhos da equipa (exclui contas do tipo 'Aluno')
            const aparelhos = await database.collection('push_subscriptions').find({ 
                escolaId: escolaId, 
                tipo: { $ne: 'Aluno' } 
            }).toArray();
            
            if (aparelhos.length > 0) {
                const payloadPush = JSON.stringify({
                    title: '🎉 Nova Matrícula Recebida!',
                    body: `${nome} acabou de se matricular no curso ${nomeCursoOficial || planoCurso || 'selecionado'}.`,
                    url: '/' // Atira o gestor para o painel inicial onde a notificação vermelha estará à espera
                });

                for (let aparelho of aparelhos) {
                    try {
                        await webpush.sendNotification(aparelho.subscription, payloadPush);
                        console.log("📲 Push instantâneo enviado com sucesso!");
                    } catch (err) {
                        // Se o diretor bloqueou notificações no telemóvel, limpamos o registo
                        if (err.statusCode === 410 || err.statusCode === 404) {
                            await database.collection('push_subscriptions').deleteOne({ _id: aparelho._id });
                        }
                    }
                }
            }
        } catch (pushErr) {
            console.error("Aviso: Falha ao enviar push instantâneo (não impede a matrícula):", pushErr);
        }
        // ====================================================================

        // 7. GERAÇÃO DOS PDFS E ENVIO DE E-MAIL
        if (email) {
            try {
                console.log("Iniciando conversão de HTML para PDF via API externa...");
                
               const htmlDoContrato = montarHtmlContratoOficial(conteudoContratoSeguro, escola, dadosMatricula, metaJuridica);
                const htmlDoCarne = montarHtmlCarnesOficial(parcelas, nome, escola);

                // ⚡ Gera os 2 PDFs em paralelo (corta o tempo de espera pela metade!)
                const [resPdfContrato, resPdfCarne] = await Promise.allSettled([
                    gerarPdfBuffer(htmlDoContrato),
                    gerarPdfBuffer(htmlDoCarne)
                ]);

                const anexos = [];
                const anexosLog = [];
                const falhasPdf = [];

                if (resPdfContrato.status === 'fulfilled' && resPdfContrato.value) {
                    anexos.push({
                        filename: 'Contrato_Assinado.pdf',
                        content: Buffer.from(resPdfContrato.value).toString('base64')
                    });
                    anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'anexado', tamanhoBytes: resPdfContrato.value.length });
                } else {
                    const msgErr1 = resPdfContrato.reason?.message || 'Falha ao gerar PDF do contrato';
                    falhasPdf.push(`Contrato: ${msgErr1}`);
                    anexosLog.push({ nome: 'Contrato_Assinado.pdf', status: 'erro', erro: msgErr1 });
                }

                if (resPdfCarne.status === 'fulfilled' && resPdfCarne.value) {
                    anexos.push({
                        filename: 'Carnes_Mensalidades.pdf',
                        content: Buffer.from(resPdfCarne.value).toString('base64')
                    });
                    anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'anexado', tamanhoBytes: resPdfCarne.value.length });
                } else {
                    const msgErr2 = resPdfCarne.reason?.message || 'Falha ao gerar PDF dos carnês';
                    falhasPdf.push(`Carnê: ${msgErr2}`);
                    anexosLog.push({ nome: 'Carnes_Mensalidades.pdf', status: 'erro', erro: msgErr2 });
                }

                if (anexos.length === 0) {
                    throw new Error(falhasPdf.join(' | ') || 'Falha ao gerar os PDFs.');
                }

                console.log(`✅ ${anexos.length} PDF(s) prontos para envio!`);

                const corpoDoEmail = `
                    <div style="font-family: Arial, sans-serif; color: #333; max-width: 600px; margin: 0 auto; line-height: 1.6;">
                        <h2 style="color: #2c3e50;">Olá, ${escHtml(nome)}! 🎉</h2>
                        <p>É com grande alegria que lhe damos as boas-vindas à <b>${escHtml(escola.nome || 'nossa instituição')}</b>!</p>
                        <p>A sua matrícula no curso <b>${escHtml(nomeCursoOficial || planoCurso || 'selecionado')}</b> foi realizada com sucesso e já preparamos tudo para você.</p>
                        
                        <p>Em anexo a este e-mail, encontrará:</p>
                        <ul>
                            <li><b>O seu Contrato de Matrícula</b> (cópia digital);</li>
                            <li><b>O seu Carnê de Pagamento</b> (${duracaoMeses === 1 ? 'parcela única — 1/1' : `${duracaoMeses} mensalidades`}).</li>
                        </ul>

                        <div style="background-color: #f4f6f7; border-left: 4px solid #27ae60; padding: 15px; margin: 20px 0;">
                            <b>📱 Atenção ao seu WhatsApp!</b><br>
                            Fique de olho no seu celular. Muito em breve, a nossa equipe entrará em contato para lhe passar novas informações e tirar qualquer dúvida que você possa ter!
                        </div>

                        <p>Com os melhores cumprimentos,<br>
                        <b>Equipe ${escHtml(escola.nome || 'PTT CURSOS')}</b></p>
                    </div>
                `;

                console.log("Enviando e-mail final pelo Resend...");
                const assuntoBoasVindas = '🎉 Bem-vindo(a)! O seu Contrato e Carnês estão aqui';

                const respostaResend = await resend.emails.send({
                    from: 'Matriculas <contato@sistemaptt.com.br>',
                    to: email,
                    subject: assuntoBoasVindas,
                    html: corpoDoEmail,
                    attachments: anexos
                });

                await emailMonitor.registrarEnvioEmail({
                    escolaId,
                    resendId: respostaResend?.data?.id || respostaResend?.id || null,
                    tipo: 'boas_vindas_matricula',
                    tipoLabel: 'Matrícula (Contrato + Carnê)',
                    destinatarioNome: nome,
                    destinatarioEmail: email,
                    remetente: 'Matriculas <contato@sistemaptt.com.br>',
                    assunto: assuntoBoasVindas,
                    htmlEnviado: corpoDoEmail,
                    anexos: anexosLog,
                    status: respostaResend?.error ? 'falhou' : 'enviado',
                    erroDetalhe: respostaResend?.error ? (respostaResend.error?.message || JSON.stringify(respostaResend.error)) : (falhasPdf.length > 0 ? falhasPdf.join(' | ') : null),
                    contratoId: idContratoGerado,
                    alunoId: idAlunoGerado,
                    idCarne: idLote
                });

                if (respostaResend.error) {
                    console.error("Erro do Resend:", respostaResend.error);
                } else {
                    console.log(`✅ E-mail com PDFs enviado COM SUCESSO!`);
                }
            } catch (emailError) {
                console.error("Erro ao tentar enviar o e-mail ou gerar PDF:", emailError);
                await emailMonitor.registrarEnvioEmail({
                    escolaId,
                    resendId: null,
                    tipo: 'boas_vindas_matricula',
                    tipoLabel: 'Matrícula (Contrato + Carnê)',
                    destinatarioNome: nome,
                    destinatarioEmail: email,
                    remetente: 'Matriculas <contato@sistemaptt.com.br>',
                    assunto: '🎉 Bem-vindo(a)! O seu Contrato e Carnês estão aqui',
                    htmlEnviado: '<p>Erro antes do envio (geração de PDF ou conexão com o Resend).</p>',
                    anexos: [],
                    status: 'falhou',
                    erroDetalhe: emailError?.message || 'Erro ao gerar PDF ou disparar e-mail.',
                    contratoId: idContratoGerado,
                    alunoId: idAlunoGerado,
                    idCarne: idLote
                });
            }
        }

        res.json({ success: true, idContrato: idContratoGerado, message: 'Matrícula processada com sucesso!' });
    } catch (error) {
        console.error("Erro crítico ao processar matrícula:", error);
        res.status(500).json({ error: 'Erro ao processar matrícula.' });
    }
});

// ============================================================================
// 📡 ROTA DE TEMPO REAL (SERVER-SENT EVENTS - SSE)[cite: 6]
// ============================================================================
// Inicializamos o Mega-fone global caso o aluno acesse primeiro[cite: 6]
if (!global.escolaEmitter) {
    const EventEmitter = require('events');
    global.escolaEmitter = new EventEmitter();
    global.escolaEmitter.setMaxListeners(150);
}

router.get('/stream-matricula/:escolaId', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const escolaId = req.params.escolaId;
    const enviarAtualizacao = (idDaEscolaAtualizada) => {
        if (idDaEscolaAtualizada === escolaId) {
            res.write(`data: ${JSON.stringify({ type: 'RELOAD' })}\n\n`);
        }
    };

    const heartbeat = setInterval(() => { res.write(': ping\n\n'); }, 25000);
    global.escolaEmitter.on('atualizacao-escola', enviarAtualizacao);

    req.on('close', () => {
        clearInterval(heartbeat);
        global.escolaEmitter.removeListener('atualizacao-escola', enviarAtualizacao);
    });
});

// ============================================================================
// 📡 WEBHOOK EM TEMPO REAL DO RESEND (Entregue / Aberto / Bounce / Spam)
// ============================================================================
function verificarAssinaturaWebhookResend(req) {
    const segredo = String(process.env.RESEND_WEBHOOK_SECRET || '').trim();
    if (!segredo) return true; // Continua funcionando enquanto o segredo ainda não foi colado no Render

    const svixId = String(req.headers['svix-id'] || '').trim();
    const svixTimestamp = String(req.headers['svix-timestamp'] || '').trim();
    const svixSignature = String(req.headers['svix-signature'] || '').trim();
    const rawBody = typeof req.rawBody === 'string' ? req.rawBody : JSON.stringify(req.body || {});

    if (!svixId || !svixTimestamp || !svixSignature) return false;

    const tsNum = Number(svixTimestamp);
    const agoraSeg = Math.floor(Date.now() / 1000);
    if (!Number.isFinite(tsNum) || Math.abs(agoraSeg - tsNum) > 300) return false;

    const chaveBase64 = segredo.startsWith('whsec_') ? segredo.slice(6) : segredo;
    const chaveBytes = Buffer.from(chaveBase64, 'base64');
    const esperado = crypto
        .createHmac('sha256', chaveBytes)
        .update(`${svixId}.${svixTimestamp}.${rawBody}`, 'utf8')
        .digest('base64');

    const assinaturas = svixSignature.split(' ').map(item => item.split(',')[1]).filter(Boolean);
    return assinaturas.some(sig => {
        const a = Buffer.from(sig, 'utf8');
        const b = Buffer.from(esperado, 'utf8');
        return a.length === b.length && crypto.timingSafeEqual(a, b);
    });
}

router.post('/webhook/resend', async (req, res) => {
    try {
        if (!verificarAssinaturaWebhookResend(req)) {
            console.warn('⚠️ Webhook Resend bloqueado: assinatura inválida.');
            return res.status(401).json({ error: 'Assinatura do webhook inválida.' });
        }
        await emailMonitor.processarWebhookResend(req.body || {});
        res.status(200).json({ received: true });
    } catch (e) {
        console.error('Erro no webhook do Resend:', e);
        res.status(200).json({ received: true });
    }
});

// ============================================================================
// 🌐 ACESSO EXTERNO A LIVES (CAPTURA DE LEADS + VALIDADE DE 30 DIAS + SSE ISOLADO)
// ============================================================================
const isProductionPublic = process.env.NODE_ENV === 'production';

async function validarLiveExternaPublica(database, tokenBruto) {
    const tokenLimpo = String(tokenBruto || '').trim();
    if (!tokenLimpo) return { status: 400, error: 'Link da aula inválido.' };

    const live = await database.collection('workspace_video_lives').findOne({
        tokenCriptografado: tokenLimpo
    });
    if (!live) {
        return { status: 404, error: 'Link de aula ao vivo não encontrado.' };
    }

    const agoraMs = Date.now();
    const expMs = live.linkExternoExpiraEm ? new Date(live.linkExternoExpiraEm).getTime() : 0;

    if (live.linkExternoExpirado || (expMs > 0 && agoraMs > expMs)) {
        if (live.aceitaExternos || !live.linkExternoExpirado) {
            await database.collection('workspace_video_lives').updateOne(
                { id: live.id, escolaId: live.escolaId },
                {
                    $set: {
                        aceitaExternos: false,
                        linkExternoExpirado: true,
                        linkExternoInvalidadoEm: new Date(agoraMs).toISOString()
                    }
                }
            ).catch(() => {});
        }
        return {
            status: 410,
            expirado: true,
            error: 'Este link externo atingiu o prazo de 30 dias e não está mais ativo.'
        };
    }

    if (!live.aceitaExternos) {
        return {
            status: 403,
            restritoInterno: true,
            error: 'Esta aula é exclusiva para alunos matriculados. Acesse com seu login no WorkSpace.'
        };
    }

    return { ok: true, live };
}

function sanitizarLiveExternaParaGuest(live, guestId) {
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

// 1. Consulta pública mínima da Live (título, escola, status e validade)
router.get('/live/info/:token', async (req, res) => {
    try {
        const database = await connectDB();
        const check = await validarLiveExternaPublica(database, req.params.token);
        if (!check.ok) {
            return res.status(check.status).json({
                success: false,
                expirado: Boolean(check.expirado),
                restritoInterno: Boolean(check.restritoInterno),
                error: check.error
            });
        }

        const live = check.live;
        const escola = live.escolaId
            ? (await database.collection('escola').findOne(
                { escolaId: live.escolaId },
                { projection: { nome: 1, foto: 1, logoUrl: 1 } }
            ) || {})
            : {};

        res.json({
            success: true,
            live: {
                id: live.id,
                titulo: live.titulo || 'Aula Ao Vivo',
                professorNome: live.professorNome || 'Professor',
                dataAgendada: live.dataAgendada || null,
                ativa: Boolean(live.ativa),
                encerrada: Boolean(!live.ativa && live.encerradaEm),
                linkExternoExpiraEm: live.linkExternoExpiraEm || null
            },
            escola: {
                nome: escola.nome || 'Instituição de Ensino',
                logo: escola.logoUrl || escola.foto || ''
            }
        });
    } catch (e) {
        console.error('Erro em /public/live/info:', e);
        res.status(500).json({ success: false, error: 'Erro ao consultar dados da transmissão.' });
    }
});

// 2. Captura de Lead (Nome + E-mail + WhatsApp) e emissão de JWT restrito à Live
router.post('/live/entrar-externo', async (req, res) => {
    try {
        const segredo = process.env.JWT_SECRET;
        if (!segredo) return res.status(500).json({ success: false, error: 'Configuração de segurança ausente.' });

        const { token, nome, email, whatsapp } = req.body || {};
        const nomeLimpo = String(nome || '').trim().slice(0, 90);
        const emailLimpo = String(email || '').trim().toLowerCase().slice(0, 140);
        const whatsappLimpo = String(whatsapp || '').trim().slice(0, 30);
        const whatsappDigitos = whatsappLimpo.replace(/\D/g, '');

        if (nomeLimpo.length < 2) {
            return res.status(400).json({ success: false, error: 'Informe seu nome completo.' });
        }
        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(emailLimpo)) {
            return res.status(400).json({ success: false, error: 'Informe um endereço de e-mail válido.' });
        }
        if (whatsappDigitos.length < 10 || whatsappDigitos.length > 15) {
            return res.status(400).json({ success: false, error: 'Informe um número de WhatsApp válido com DDD.' });
        }

        const database = await connectDB();
        const check = await validarLiveExternaPublica(database, token);
        if (!check.ok) {
            return res.status(check.status).json({
                success: false,
                expirado: Boolean(check.expirado),
                restritoInterno: Boolean(check.restritoInterno),
                error: check.error
            });
        }

        const live = check.live;
        const agoraIso = new Date().toISOString();
        const ipReal = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();

        // ID determinístico por Live + E-mail: se a pessoa cair ou atualizar, reconecta com o mesmo passe!
        const guestId = 'lead_' + crypto.createHash('sha256').update(`${live.id}|${emailLimpo}`).digest('hex').slice(0, 16);

        await database.collection('leads_lives').updateOne(
            { escolaId: live.escolaId, liveId: live.id, email: emailLimpo },
            {
                $set: {
                    nome: nomeLimpo,
                    whatsapp: whatsappLimpo,
                    whatsappDigitos,
                    liveTitulo: live.titulo || 'Aula Ao Vivo',
                    professorNome: live.professorNome || 'Professor',
                    ultimaEntradaEm: agoraIso,
                    ipUltimoAcesso: ipReal
                },
                $setOnInsert: {
                    id: guestId,
                    escolaId: live.escolaId,
                    liveId: live.id,
                    codigoSala: live.codigoSala,
                    tokenLive: live.tokenCriptografado,
                    email: emailLimpo,
                    origem: 'link_externo_live',
                    aprovadoNaPortaria: false,
                    participou: false,
                    criadoEm: agoraIso
                },
                $inc: { totalAcessos: 1 }
            },
            { upsert: true }
        );

        const msRestantes = live.linkExternoExpiraEm
            ? Math.max(60 * 1000, new Date(live.linkExternoExpiraEm).getTime() - Date.now())
            : (30 * 24 * 60 * 60 * 1000);
        const expSeg = Math.min(30 * 24 * 60 * 60, Math.floor(msRestantes / 1000));

        const guestJwt = jwt.sign(
            {
                id: guestId,
                nome: nomeLimpo,
                login: emailLimpo,
                email: emailLimpo,
                whatsapp: whatsappLimpo,
                tipo: 'ConvidadoLive',
                escolaId: live.escolaId,
                liveId: live.id,
                codigoSala: live.codigoSala,
                tokenCriptografado: live.tokenCriptografado,
                linkExpiraEm: live.linkExternoExpiraEm || null
            },
            segredo,
            { expiresIn: expSeg }
        );

        res.cookie('token_convidado_live', guestJwt, {
            httpOnly: true,
            secure: isProductionPublic,
            sameSite: 'lax',
            maxAge: msRestantes,
            path: '/'
        });

        res.json({
            success: true,
            guestToken: guestJwt,
            guest: {
                id: guestId,
                nome: nomeLimpo,
                email: emailLimpo,
                whatsapp: whatsappLimpo,
                escolaId: live.escolaId
            },
            live: sanitizarLiveExternaParaGuest(live, guestId),
            encerrada: Boolean(!live.ativa && live.encerradaEm)
        });
    } catch (e) {
        console.error('Erro em /public/live/entrar-externo:', e);
        res.status(500).json({ success: false, error: 'Erro ao registrar acesso externo.' });
    }
});

// 3. Stream em Tempo Real (SSE) 100% isolado para o Convidado Externo (filtra somente eventos daquela sala)
router.get('/live/stream/:token', (req, res) => {
    const segredo = process.env.JWT_SECRET;
    const tokenLimpo = String(req.params.token || '').trim();
    const guestJwt = String(req.query.gt || req.cookies?.token_convidado_live || '').trim();

    if (!segredo || !guestJwt) {
        return res.status(401).end();
    }

    let decoded = null;
    try {
        decoded = jwt.verify(guestJwt, segredo);
    } catch (e) {
        return res.status(401).end();
    }

    if (!decoded || decoded.tipo !== 'ConvidadoLive') return res.status(403).end();
    if (decoded.tokenCriptografado !== tokenLimpo && decoded.codigoSala !== tokenLimpo) return res.status(403).end();
    if (decoded.linkExpiraEm && Date.now() > new Date(decoded.linkExpiraEm).getTime()) return res.status(403).end();

    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    if (!global.workspaceStream) {
        const EventEmitter = require('events');
        global.workspaceStream = new EventEmitter();
        global.workspaceStream.setMaxListeners(200);
    }

    const meuGuestId = String(decoded.id || '');
    const minhaEscola = String(decoded.escolaId || '');
    const minhaLiveId = String(decoded.liveId || '');
    const minhaSala = String(decoded.codigoSala || '');

    const onEvento = (ev) => {
        if (!ev || String(ev.escolaId || '') !== minhaEscola) return;

        if (ev.type === 'VIDEO_LIVE_STATUS') {
            if (ev.ativa && ev.live) {
                if (String(ev.live.id) !== minhaLiveId && String(ev.live.codigoSala) !== minhaSala) return;
                res.write(`data: ${JSON.stringify({
                    type: 'VIDEO_LIVE_STATUS',
                    ativa: true,
                    live: sanitizarLiveExternaParaGuest(ev.live, meuGuestId),
                    escolaId: minhaEscola
                })}\n\n`);
            } else {
                const mesma = (!ev.liveId && !ev.codigoSala)
                    || String(ev.liveId || '') === minhaLiveId
                    || String(ev.codigoSala || '') === minhaSala;
                if (!mesma) return;
                res.write(`data: ${JSON.stringify({
                    type: 'VIDEO_LIVE_STATUS',
                    ativa: false,
                    live: null,
                    liveId: minhaLiveId,
                    codigoSala: minhaSala,
                    escolaId: minhaEscola
                })}\n\n`);
            }
            return;
        }

        if (ev.type === 'VIDEO_LIVE_EVENTO') {
            const mesmaSala = (ev.salaCodigo && String(ev.salaCodigo) === minhaSala)
                || (ev.liveId && String(ev.liveId) === minhaLiveId);
            if (!mesmaSala) return;

            // Nunca envia dados pessoais de outros pedidos de entrada para o convidado
            if (ev.subtipo === 'PEDIDO_ENTRADA') return;

            if (ev.subtipo === 'RESPOSTA_ENTRADA') {
                const auts = Array.isArray(ev.alunosAutorizados) ? ev.alunosAutorizados.map(String) : [];
                const peds = Array.isArray(ev.pedidosEntrada) ? ev.pedidosEntrada : [];
                res.write(`data: ${JSON.stringify({
                    type: 'VIDEO_LIVE_EVENTO',
                    subtipo: 'RESPOSTA_ENTRADA',
                    salaCodigo: minhaSala,
                    liveId: minhaLiveId,
                    acao: ev.acao,
                    alunoId: String(ev.alunoId || '') === meuGuestId ? meuGuestId : null,
                    alunosAutorizados: auts.includes(meuGuestId) ? [meuGuestId] : [],
                    pedidosEntrada: peds.filter(p => String(p.userId) === meuGuestId),
                    escolaId: minhaEscola
                })}\n\n`);
                return;
            }

            res.write(`data: ${JSON.stringify(ev)}\n\n`);
        }
    };

    const heartbeat = setInterval(() => { res.write(': ping\n\n'); }, 25000);
    global.workspaceStream.on('evento_realtime', onEvento);

    req.on('close', () => {
        clearInterval(heartbeat);
        global.workspaceStream.removeListener('evento_realtime', onEvento);
    });
});

router.helpers = {
    gerarPdfBuffer,
    montarHtmlCarnesOficial,
    montarHtmlContratoOficial,
    gerarHashContrato
};

module.exports = router;