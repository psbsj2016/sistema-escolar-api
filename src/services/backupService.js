// src/services/backupService.js - Backup Leve em Cloudflare R2 (Gzip + AES-256) + Envio Automático (E-mail, Google Drive e OneDrive)
const crypto = require('crypto');
const zlib = require('zlib');
const { S3Client, PutObjectCommand, GetObjectCommand, DeleteObjectCommand } = require('@aws-sdk/client-s3');
const { Resend } = require('resend');
const connectDB = require('../config/db');

const COLECOES_BACKUP = [
    'escola',
    'alunos',
    'turmas',
    'cursos',
    'financeiro',
    'eventos',
    'chamadas',
    'avaliacoes',
    'planejamentos',
    'estoques',
    'contratos',
    'certificados',
    'notificacoes'
];

const MAX_BACKUPS_POR_ESCOLA = 4;
const resend = process.env.RESEND_API_KEY ? new Resend(process.env.RESEND_API_KEY) : null;

function r2Disponivel() {
    return Boolean(
        process.env.R2_ENDPOINT &&
        process.env.R2_ACCESS_KEY_ID &&
        process.env.R2_SECRET_ACCESS_KEY &&
        process.env.R2_BUCKET_NAME
    );
}

let _r2Client = null;
function obterR2Client() {
    if (!_r2Client && r2Disponivel()) {
        _r2Client = new S3Client({
            region: 'auto',
            endpoint: process.env.R2_ENDPOINT,
            credentials: {
                accessKeyId: process.env.R2_ACCESS_KEY_ID,
                secretAccessKey: process.env.R2_SECRET_ACCESS_KEY
            }
        });
    }
    return _r2Client;
}

// 🔐 Chave AES-256 derivada do segredo do servidor (nunca exposta)
function obterChaveCripto() {
    const segredo = process.env.BACKUP_CRYPTO_KEY || process.env.JWT_SECRET;
    if (!segredo) throw new Error('JWT_SECRET ou BACKUP_CRYPTO_KEY não configurada no servidor.');
    return crypto.createHash('sha256').update(String(segredo)).digest();
}

function criptografarBuffer(buffer) {
    const chave = obterChaveCripto();
    const iv = crypto.randomBytes(12);
    const cipher = crypto.createCipheriv('aes-256-gcm', chave, iv);
    const enc = Buffer.concat([cipher.update(buffer), cipher.final()]);
    const tag = cipher.getAuthTag();
    return Buffer.concat([iv, tag, enc]);
}

function descriptografarBuffer(buffer) {
    const chave = obterChaveCripto();
    const iv = buffer.subarray(0, 12);
    const tag = buffer.subarray(12, 28);
    const enc = buffer.subarray(28);
    const decipher = crypto.createDecipheriv('aes-256-gcm', chave, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]);
}

function criptografarTexto(texto) {
    if (!texto) return '';
    return criptografarBuffer(Buffer.from(String(texto), 'utf8')).toString('base64');
}

function descriptografarTexto(b64) {
    if (!b64) return '';
    return descriptografarBuffer(Buffer.from(String(b64), 'base64')).toString('utf8');
}

// 🔏 State OAuth assinado com HMAC-SHA256 (expira em 15 minutos)
function assinarStateOAuth(payload) {
    const dados = Buffer.from(JSON.stringify({ ...payload, exp: Date.now() + 15 * 60 * 1000 })).toString('base64url');
    const sig = crypto.createHmac('sha256', obterChaveCripto()).update(dados).digest('base64url');
    return `${dados}.${sig}`;
}

function validarStateOAuth(stateStr) {
    const partes = String(stateStr || '').split('.');
    if (partes.length !== 2) throw new Error('State OAuth inválido.');
    const [dados, sig] = partes;
    const esperado = crypto.createHmac('sha256', obterChaveCripto()).update(dados).digest('base64url');
    if (sig !== esperado) throw new Error('Assinatura OAuth inválida.');
    const payload = JSON.parse(Buffer.from(dados, 'base64url').toString('utf8'));
    if (!payload.exp || Date.now() > payload.exp) throw new Error('Sessão de conexão expirada. Tente novamente.');
    return payload;
}

function provedoresDisponiveis() {
    return {
        r2: r2Disponivel(),
        email: Boolean(resend),
        googleDrive: Boolean(process.env.GOOGLE_DRIVE_CLIENT_ID && process.env.GOOGLE_DRIVE_CLIENT_SECRET),
        oneDrive: Boolean(process.env.ONEDRIVE_CLIENT_ID && process.env.ONEDRIVE_CLIENT_SECRET)
    };
}

function obterRedirectUri(provider) {
    const base = String(process.env.APP_BASE_URL || 'https://sistemaptt.com.br').replace(/\/$/, '');
    return `${base}/api/sistema/backups/oauth/${provider}/callback`;
}

// ============================================================================
// ⚙️ CONFIGURAÇÃO DE DESTINOS POR ESCOLA
// ============================================================================
async function obterConfigBackupEscola(escolaId) {
    const db = await connectDB();
    const escola = await db.collection('escola').findOne({ escolaId }, { projection: { configBackup: 1, email: 1, nome: 1 } });
    const cfg = escola?.configBackup || {};

    return {
        modoAtualizacao: cfg.modoAtualizacao === 'espelho' ? 'espelho' : 'rotativo',
        emailAtivo: Boolean(cfg.emailAtivo),
        emailDestino: cfg.emailDestino || escola?.email || '',
        ultimoEnvioEmail: cfg.ultimoEnvioEmail || null,
        ultimoErroEmail: cfg.ultimoErroEmail || null,
        googleDrive: {
            conectado: Boolean(cfg.googleDrive?.refreshTokenEnc),
            ativo: Boolean(cfg.googleDrive?.ativo && cfg.googleDrive?.refreshTokenEnc),
            email: cfg.googleDrive?.email || '',
            ultimoEnvio: cfg.googleDrive?.ultimoEnvio || null,
            ultimoErro: cfg.googleDrive?.ultimoErro || null
        },
        oneDrive: {
            conectado: Boolean(cfg.oneDrive?.refreshTokenEnc),
            ativo: Boolean(cfg.oneDrive?.ativo && cfg.oneDrive?.refreshTokenEnc),
            email: cfg.oneDrive?.email || '',
            ultimoEnvio: cfg.oneDrive?.ultimoEnvio || null,
            ultimoErro: cfg.oneDrive?.ultimoErro || null
        },
        provedoresDisponiveis: provedoresDisponiveis()
    };
}

async function salvarConfigBackupEscola(escolaId, dados = {}) {
    const db = await connectDB();
    const escola = await db.collection('escola').findOne({ escolaId }, { projection: { configBackup: 1 } });
    const atual = escola?.configBackup || {};

    const novoCfg = {
        ...atual,
        modoAtualizacao: dados.modoAtualizacao === 'espelho' ? 'espelho' : 'rotativo',
        emailAtivo: Boolean(dados.emailAtivo),
        emailDestino: String(dados.emailDestino || '').trim().toLowerCase(),
        googleDrive: {
            ...(atual.googleDrive || {}),
            ativo: dados.googleDriveAtivo !== undefined ? Boolean(dados.googleDriveAtivo) : Boolean(atual.googleDrive?.ativo)
        },
        oneDrive: {
            ...(atual.oneDrive || {}),
            ativo: dados.oneDriveAtivo !== undefined ? Boolean(dados.oneDriveAtivo) : Boolean(atual.oneDrive?.ativo)
        },
        atualizadoEm: new Date().toISOString()
    };

    await db.collection('escola').updateOne(
        { escolaId },
        { $set: { configBackup: novoCfg } }
    );

    return obterConfigBackupEscola(escolaId);
}

// ============================================================================
// 🔗 OAUTH 2.0 — GOOGLE DRIVE E MICROSOFT ONEDRIVE
// ============================================================================
function gerarUrlConexaoOAuth(provider, escolaId, userId) {
    const prov = String(provider || '').toLowerCase();
    const state = assinarStateOAuth({ provider: prov, escolaId, userId });
    const redirectUri = obterRedirectUri(prov);

    if (prov === 'google') {
        if (!process.env.GOOGLE_DRIVE_CLIENT_ID || !process.env.GOOGLE_DRIVE_CLIENT_SECRET) {
            throw new Error('Integração Google Drive ainda não configurada no servidor (GOOGLE_DRIVE_CLIENT_ID / SECRET).');
        }
        const params = new URLSearchParams({
            client_id: process.env.GOOGLE_DRIVE_CLIENT_ID.trim(),
            redirect_uri: redirectUri,
            response_type: 'code',
            scope: 'https://www.googleapis.com/auth/drive.file https://www.googleapis.com/auth/userinfo.email',
            access_type: 'offline',
            prompt: 'consent',
            state
        });
        return `https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`;
    }

    if (prov === 'onedrive') {
        if (!process.env.ONEDRIVE_CLIENT_ID || !process.env.ONEDRIVE_CLIENT_SECRET) {
            throw new Error('Integração OneDrive ainda não configurada no servidor (ONEDRIVE_CLIENT_ID / SECRET).');
        }
        const params = new URLSearchParams({
            client_id: process.env.ONEDRIVE_CLIENT_ID.trim(),
            redirect_uri: redirectUri,
            response_type: 'code',
            scope: 'offline_access User.Read Files.ReadWrite.AppFolder',
            prompt: 'select_account',
            state
        });
        return `https://login.microsoftonline.com/common/oauth2/v2.0/authorize?${params.toString()}`;
    }

    throw new Error('Provedor de nuvem inválido.');
}

async function processarCallbackOAuth(provider, code, stateStr, escolaIdEsperada) {
    const prov = String(provider || '').toLowerCase();
    const state = validarStateOAuth(stateStr);

    if (state.provider !== prov) throw new Error('Provedor divergente no retorno OAuth.');
    if (escolaIdEsperada && String(state.escolaId) !== String(escolaIdEsperada)) {
        throw new Error('Instituição divergente no retorno OAuth.');
    }

    const redirectUri = obterRedirectUri(prov);
    const db = await connectDB();

    if (prov === 'google') {
        const resp = await fetch('https://oauth2.googleapis.com/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                code,
                client_id: process.env.GOOGLE_DRIVE_CLIENT_ID.trim(),
                client_secret: process.env.GOOGLE_DRIVE_CLIENT_SECRET.trim(),
                redirect_uri: redirectUri,
                grant_type: 'authorization_code'
            }),
            signal: AbortSignal.timeout(12000)
        });
        const tokens = await resp.json();
        if (!resp.ok || !tokens.refresh_token) {
            throw new Error(tokens.error_description || 'Google não retornou o refresh_token. Revogue o acesso e conecte novamente.');
        }

        let emailConta = '';
        try {
            const uResp = await fetch('https://www.googleapis.com/oauth2/v2/userinfo', {
                headers: { Authorization: `Bearer ${tokens.access_token}` },
                signal: AbortSignal.timeout(8000)
            });
            if (uResp.ok) {
                const uInfo = await uResp.json();
                emailConta = uInfo.email || '';
            }
        } catch (e) {}

        await db.collection('escola').updateOne(
            { escolaId: state.escolaId },
            {
                $set: {
                    'configBackup.googleDrive': {
                        ativo: true,
                        email: emailConta,
                        refreshTokenEnc: criptografarTexto(tokens.refresh_token),
                        conectadoEm: new Date().toISOString(),
                        ultimoErro: null
                    }
                }
            }
        );
        return { provider: 'google', email: emailConta };
    }

    if (prov === 'onedrive') {
        const resp = await fetch('https://login.microsoftonline.com/common/oauth2/v2.0/token', {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                client_id: process.env.ONEDRIVE_CLIENT_ID.trim(),
                client_secret: process.env.ONEDRIVE_CLIENT_SECRET.trim(),
                code,
                redirect_uri: redirectUri,
                grant_type: 'authorization_code',
                scope: 'offline_access User.Read Files.ReadWrite.AppFolder'
            }),
            signal: AbortSignal.timeout(12000)
        });
        const tokens = await resp.json();
        if (!resp.ok || !tokens.refresh_token) {
            throw new Error(tokens.error_description || 'Microsoft não retornou o refresh_token.');
        }

        let emailConta = '';
        try {
            const uResp = await fetch('https://graph.microsoft.com/v1.0/me?$select=mail,userPrincipalName', {
                headers: { Authorization: `Bearer ${tokens.access_token}` },
                signal: AbortSignal.timeout(8000)
            });
            if (uResp.ok) {
                const uInfo = await uResp.json();
                emailConta = uInfo.mail || uInfo.userPrincipalName || '';
            }
        } catch (e) {}

        await db.collection('escola').updateOne(
            { escolaId: state.escolaId },
            {
                $set: {
                    'configBackup.oneDrive': {
                        ativo: true,
                        email: emailConta,
                        refreshTokenEnc: criptografarTexto(tokens.refresh_token),
                        conectadoEm: new Date().toISOString(),
                        ultimoErro: null
                    }
                }
            }
        );
        return { provider: 'onedrive', email: emailConta };
    }

    throw new Error('Provedor inválido.');
}

async function desconectarProvedorOAuth(escolaId, provider) {
    const db = await connectDB();
    const campo = provider === 'google' ? 'configBackup.googleDrive' : (provider === 'onedrive' ? 'configBackup.oneDrive' : null);
    if (!campo) throw new Error('Provedor inválido.');

    await db.collection('escola').updateOne(
        { escolaId },
        { $unset: { [campo]: '' } }
    );
    return obterConfigBackupEscola(escolaId);
}

// ============================================================================
// 🚀 ENVIOS EXTERNOS AUTOMÁTICOS (GOOGLE DRIVE, ONEDRIVE E E-MAIL)
// ============================================================================
async function enviarBackupParaGoogleDrive(db, escolaId, cfg, jsonBuffer, dataCurta, horaCurta) {
    const refreshToken = descriptografarTexto(cfg.googleDrive.refreshTokenEnc);
    const tokenResp = await fetch('https://oauth2.googleapis.com/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            client_id: process.env.GOOGLE_DRIVE_CLIENT_ID.trim(),
            client_secret: process.env.GOOGLE_DRIVE_CLIENT_SECRET.trim(),
            refresh_token: refreshToken,
            grant_type: 'refresh_token'
        }),
        signal: AbortSignal.timeout(12000)
    });
    const tokenData = await tokenResp.json();
    if (!tokenResp.ok || !tokenData.access_token) {
        throw new Error(tokenData.error_description || 'Falha ao renovar acesso do Google Drive.');
    }
    const headersAuth = { Authorization: `Bearer ${tokenData.access_token}` };

    // 1. Garante pasta "Backups Sistema PTT"
    const qFolder = "name='Backups Sistema PTT' and mimeType='application/vnd.google-apps.folder' and trashed=false";
    const fResp = await fetch(`https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(qFolder)}&fields=files(id,name)`, {
        headers: headersAuth,
        signal: AbortSignal.timeout(10000)
    });
    const fData = await fResp.json();
    let folderId = fData?.files?.[0]?.id;

    if (!folderId) {
        const cResp = await fetch('https://www.googleapis.com/drive/v3/files', {
            method: 'POST',
            headers: { ...headersAuth, 'Content-Type': 'application/json' },
            body: JSON.stringify({ name: 'Backups Sistema PTT', mimeType: 'application/vnd.google-apps.folder' }),
            signal: AbortSignal.timeout(10000)
        });
        const created = await cResp.json();
        folderId = created.id;
    }

    const modoEspelho = cfg.modoAtualizacao === 'espelho';
    const nomeArquivo = modoEspelho
        ? 'backup_sistema_ptt_atual.json'
        : `backup_ptt_${dataCurta}_${horaCurta}.json`;

    const subirMultipart = async (name) => {
        const boundary = 'ptt_bkp_' + crypto.randomBytes(8).toString('hex');
        const meta = JSON.stringify({ name, parents: [folderId], mimeType: 'application/json' });
        const parteMeta = Buffer.from(`--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${meta}\r\n--${boundary}\r\nContent-Type: application/json\r\n\r\n`, 'utf8');
        const parteFim = Buffer.from(`\r\n--${boundary}--`, 'utf8');
        const corpo = Buffer.concat([parteMeta, jsonBuffer, parteFim]);

        const upResp = await fetch('https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart', {
            method: 'POST',
            headers: { ...headersAuth, 'Content-Type': `multipart/related; boundary=${boundary}` },
            body: corpo,
            signal: AbortSignal.timeout(30000)
        });
        if (!upResp.ok) throw new Error(`Erro upload Google Drive (${upResp.status})`);
    };

    if (modoEspelho) {
        const qExist = `name='${nomeArquivo}' and '${folderId}' in parents and trashed=false`;
        const eResp = await fetch(`https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(qExist)}&fields=files(id)`, {
            headers: headersAuth,
            signal: AbortSignal.timeout(10000)
        });
        const eData = await eResp.json();
        const fileId = eData?.files?.[0]?.id;

        if (fileId) {
            const pResp = await fetch(`https://www.googleapis.com/upload/drive/v3/files/${fileId}?uploadType=media`, {
                method: 'PATCH',
                headers: { ...headersAuth, 'Content-Type': 'application/json' },
                body: jsonBuffer,
                signal: AbortSignal.timeout(30000)
            });
            if (!pResp.ok) throw new Error(`Erro atualização Google Drive (${pResp.status})`);
        } else {
            await subirMultipart(nomeArquivo);
        }
    } else {
        await subirMultipart(nomeArquivo);

        // Retenção rotativa: mantém os últimos 4 arquivos na pasta
        const qList = `'${folderId}' in parents and trashed=false`;
        const lResp = await fetch(`https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(qList)}&orderBy=createdTime desc&fields=files(id,name)`, {
            headers: headersAuth,
            signal: AbortSignal.timeout(10000)
        });
        const lData = await lResp.json();
        const arquivos = Array.isArray(lData?.files) ? lData.files : [];
        if (arquivos.length > MAX_BACKUPS_POR_ESCOLA) {
            for (const antigo of arquivos.slice(MAX_BACKUPS_POR_ESCOLA)) {
                await fetch(`https://www.googleapis.com/drive/v3/files/${antigo.id}`, {
                    method: 'DELETE',
                    headers: headersAuth,
                    signal: AbortSignal.timeout(8000)
                }).catch(() => {});
            }
        }
    }

    await db.collection('escola').updateOne(
        { escolaId },
        { $set: { 'configBackup.googleDrive.ultimoEnvio': new Date().toISOString(), 'configBackup.googleDrive.ultimoErro': null } }
    );
}

async function enviarBackupParaOneDrive(db, escolaId, cfg, jsonBuffer, dataCurta, horaCurta) {
    const refreshToken = descriptografarTexto(cfg.oneDrive.refreshTokenEnc);
    const tokenResp = await fetch('https://login.microsoftonline.com/common/oauth2/v2.0/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            client_id: process.env.ONEDRIVE_CLIENT_ID.trim(),
            client_secret: process.env.ONEDRIVE_CLIENT_SECRET.trim(),
            refresh_token: refreshToken,
            grant_type: 'refresh_token',
            scope: 'offline_access User.Read Files.ReadWrite.AppFolder'
        }),
        signal: AbortSignal.timeout(12000)
    });
    const tokenData = await tokenResp.json();
    if (!tokenResp.ok || !tokenData.access_token) {
        throw new Error(tokenData.error_description || 'Falha ao renovar acesso do OneDrive.');
    }

    // Microsoft pode rotacionar o refresh_token — salva o novo imediatamente se vier
    if (tokenData.refresh_token && tokenData.refresh_token !== refreshToken) {
        await db.collection('escola').updateOne(
            { escolaId },
            { $set: { 'configBackup.oneDrive.refreshTokenEnc': criptografarTexto(tokenData.refresh_token) } }
        );
    }

    const headersAuth = { Authorization: `Bearer ${tokenData.access_token}` };
    const modoEspelho = cfg.modoAtualizacao === 'espelho';
    const nomeArquivo = modoEspelho
        ? 'backup_sistema_ptt_atual.json'
        : `backup_ptt_${dataCurta}_${horaCurta}.json`;

    if (jsonBuffer.length <= 3.5 * 1024 * 1024) {
        const upResp = await fetch(`https://graph.microsoft.com/v1.0/me/drive/special/approot:/${encodeURIComponent(nomeArquivo)}:/content`, {
            method: 'PUT',
            headers: { ...headersAuth, 'Content-Type': 'application/json' },
            body: jsonBuffer,
            signal: AbortSignal.timeout(30000)
        });
        if (!upResp.ok) throw new Error(`Erro upload OneDrive (${upResp.status})`);
    } else {
        // Upload Session para arquivos maiores que 3.5 MB
        const sessResp = await fetch(`https://graph.microsoft.com/v1.0/me/drive/special/approot:/${encodeURIComponent(nomeArquivo)}:/createUploadSession`, {
            method: 'POST',
            headers: { ...headersAuth, 'Content-Type': 'application/json' },
            body: JSON.stringify({ item: { '@microsoft.graph.conflictBehavior': 'replace' } }),
            signal: AbortSignal.timeout(12000)
        });
        const sessData = await sessResp.json();
        if (!sessResp.ok || !sessData.uploadUrl) throw new Error('Falha ao criar sessão de upload OneDrive.');

        const upResp = await fetch(sessData.uploadUrl, {
            method: 'PUT',
            headers: {
                'Content-Length': String(jsonBuffer.length),
                'Content-Range': `bytes 0-${jsonBuffer.length - 1}/${jsonBuffer.length}`
            },
            body: jsonBuffer,
            signal: AbortSignal.timeout(60000)
        });
        if (!upResp.ok) throw new Error(`Erro sessão upload OneDrive (${upResp.status})`);
    }

    if (!modoEspelho) {
        const lResp = await fetch('https://graph.microsoft.com/v1.0/me/drive/special/approot/children?$select=id,name,createdDateTime', {
            headers: headersAuth,
            signal: AbortSignal.timeout(10000)
        });
        const lData = await lResp.json();
        const arquivos = (Array.isArray(lData?.value) ? lData.value : [])
            .filter(f => String(f.name || '').startsWith('backup_ptt_'))
            .sort((a, b) => new Date(b.createdDateTime).getTime() - new Date(a.createdDateTime).getTime());

        if (arquivos.length > MAX_BACKUPS_POR_ESCOLA) {
            for (const antigo of arquivos.slice(MAX_BACKUPS_POR_ESCOLA)) {
                await fetch(`https://graph.microsoft.com/v1.0/me/drive/items/${antigo.id}`, {
                    method: 'DELETE',
                    headers: headersAuth,
                    signal: AbortSignal.timeout(8000)
                }).catch(() => {});
            }
        }
    }

    await db.collection('escola').updateOne(
        { escolaId },
        { $set: { 'configBackup.oneDrive.ultimoEnvio': new Date().toISOString(), 'configBackup.oneDrive.ultimoErro': null } }
    );
}

async function enviarBackupPorEmail(db, escolaId, escolaNome, emailDestino, jsonBuffer, gzBuffer, dataCurta, totalRegistros) {
    if (!resend || !emailDestino) return;

    const usarGzip = jsonBuffer.length > 8 * 1024 * 1024;
    const anexoBuf = usarGzip ? gzBuffer : jsonBuffer;
    const nomeAnexo = usarGzip ? `backup_${dataCurta}.json.gz` : `backup_${dataCurta}.json`;

    const resp = await resend.emails.send({
        from: 'Sistema PTT <contato@sistemaptt.com.br>',
        to: emailDestino,
        subject: `💾 Backup Seguro — ${escolaNome || 'Sua Escola'} (${dataCurta})`,
        html: `
            <div style="font-family:Arial,sans-serif; max-width:560px; margin:0 auto; padding:22px; border:1px solid #e2e8f0; border-radius:12px; color:#1e293b;">
                <h2 style="margin-top:0; color:#2563eb;">💾 Cópia de Segurança Concluída</h2>
                <p>Segue em anexo o backup completo da instituição <b>${String(escolaNome || 'Sistema PTT').replace(/</g, '&lt;')}</b>.</p>
                <ul style="background:#f8fafc; padding:14px 24px; border-radius:8px; font-size:13.5px;">
                    <li><b>Data:</b> ${new Date().toLocaleString('pt-BR', { timeZone: 'America/Sao_Paulo' })}</li>
                    <li><b>Registros salvos:</b> ${totalRegistros}</li>
                    <li><b>Arquivo:</b> ${nomeAnexo} (${Math.max(1, Math.round(anexoBuf.length / 1024))} KB)</li>
                </ul>
                <p style="font-size:12px; color:#64748b; margin-bottom:0;">Guarde este e-mail em local seguro. Para restaurar, basta carregar o arquivo na tela <b>Configurações → Backup e Segurança</b>.</p>
            </div>
        `,
        attachments: [{ filename: nomeAnexo, content: anexoBuf.toString('base64') }]
    });

    if (resp && resp.error) {
        throw new Error(resp.error.message || 'Falha no envio do backup pelo Resend.');
    }

    await db.collection('escola').updateOne(
        { escolaId },
        { $set: { 'configBackup.ultimoEnvioEmail': new Date().toISOString(), 'configBackup.ultimoErroEmail': null } }
    );
}

// ============================================================================
// 💾 GERAR, LISTAR, BAIXAR E EXCLUIR BACKUPS (ZERO SOBRECARGA NO MONGODB!)
// ============================================================================
async function gerarBackupEscola(escolaId, origem = 'automatico') {
    if (!escolaId) throw new Error('escolaId obrigatório para gerar backup.');

    const db = await connectDB();
    const dados = {};
    const contadores = {};
    let totalRegistros = 0;

    for (const col of COLECOES_BACKUP) {
        const docs = await db.collection(col).find({ escolaId }).toArray();
        const limpos = docs.map(({ _id, ...rest }) => {
            // Não inclui tokens OAuth criptografados dentro do JSON exportado
            if (col === 'escola' && rest.configBackup) {
                const { configBackup, ...semTokens } = rest;
                return semTokens;
            }
            return rest;
        });
        dados[col] = limpos;
        contadores[col] = limpos.length;
        totalRegistros += limpos.length;
    }

    const agora = new Date();
    const agoraIso = agora.toISOString();
    const dataCurta = agoraIso.slice(0, 10);
    const horaCurta = `${String(agora.getHours()).padStart(2, '0')}h${String(agora.getMinutes()).padStart(2, '0')}`;
    const backupId = 'BKP_' + crypto.randomUUID();

    const payloadCompleto = {
        id: backupId,
        escolaId,
        origem,
        versao: '2.0',
        dataCriacao: agoraIso,
        totalRegistros,
        contadores,
        dados
    };

    const jsonBuffer = Buffer.from(JSON.stringify(payloadCompleto), 'utf8');
    const gzBuffer = zlib.gzipSync(jsonBuffer, { level: 9 });

    // 1. Armazenamento principal fora do MongoDB (Cloudflare R2 criptografado com AES-256-GCM)
    let storage = 'mongodb';
    let r2Key = null;

    if (r2Disponivel()) {
        const r2 = obterR2Client();
        r2Key = `backups-privados/${escolaId}/${backupId}.json.enc`;
        const bufferCriptografado = criptografarBuffer(gzBuffer);

        await r2.send(new PutObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: r2Key,
            Body: bufferCriptografado,
            ContentType: 'application/octet-stream'
        }));
        storage = 'r2';
    }

    // 2. Despacha para os destinos externos configurados pela escola (E-mail, Google Drive, OneDrive)
    const escolaDoc = await db.collection('escola').findOne({ escolaId }, { projection: { nome: 1, configBackup: 1 } });
    const cfg = escolaDoc?.configBackup || {};
    const enviosExternos = {};

    if (cfg.emailAtivo && cfg.emailDestino && resend) {
        try {
            await enviarBackupPorEmail(db, escolaId, escolaDoc?.nome, cfg.emailDestino, jsonBuffer, gzBuffer, dataCurta, totalRegistros);
            enviosExternos.email = 'ok';
        } catch (err) {
            enviosExternos.email = 'erro';
            await db.collection('escola').updateOne({ escolaId }, { $set: { 'configBackup.ultimoErroEmail': err.message } }).catch(() => {});
        }
    }

    if (cfg.googleDrive?.ativo && cfg.googleDrive?.refreshTokenEnc && process.env.GOOGLE_DRIVE_CLIENT_ID) {
        try {
            await enviarBackupParaGoogleDrive(db, escolaId, cfg, jsonBuffer, dataCurta, horaCurta);
            enviosExternos.googleDrive = 'ok';
        } catch (err) {
            enviosExternos.googleDrive = 'erro';
            await db.collection('escola').updateOne({ escolaId }, { $set: { 'configBackup.googleDrive.ultimoErro': err.message } }).catch(() => {});
        }
    }

    if (cfg.oneDrive?.ativo && cfg.oneDrive?.refreshTokenEnc && process.env.ONEDRIVE_CLIENT_ID) {
        try {
            await enviarBackupParaOneDrive(db, escolaId, cfg, jsonBuffer, dataCurta, horaCurta);
            enviosExternos.oneDrive = 'ok';
        } catch (err) {
            enviosExternos.oneDrive = 'erro';
            await db.collection('escola').updateOne({ escolaId }, { $set: { 'configBackup.oneDrive.ultimoErro': err.message } }).catch(() => {});
        }
    }

    // 3. Salva apenas os METADADOS leves no MongoDB (quando em R2, não grava 'dados' no Mongo!)
    const docMeta = {
        id: backupId,
        escolaId,
        origem,
        versao: '2.0',
        storage,
        r2Key,
        tamanhoBytes: jsonBuffer.length,
        tamanhoCompactadoBytes: gzBuffer.length,
        dataCriacao: agoraIso,
        totalRegistros,
        contadores,
        enviosExternos,
        ...(storage === 'mongodb' ? { dados } : {})
    };

    await db.collection('backups_automaticos').insertOne(docMeta);

    // 4. Retenção automática: remove backups excedentes do R2 e do MongoDB
    const listaExistentes = await db.collection('backups_automaticos')
        .find({ escolaId }, { projection: { _id: 1, r2Key: 1, dataCriacao: 1 } })
        .sort({ dataCriacao: -1 })
        .toArray();

    if (listaExistentes.length > MAX_BACKUPS_POR_ESCOLA) {
        const excedentes = listaExistentes.slice(MAX_BACKUPS_POR_ESCOLA);
        const r2 = obterR2Client();
        for (const old of excedentes) {
            if (old.r2Key && r2) {
                await r2.send(new DeleteObjectCommand({
                    Bucket: process.env.R2_BUCKET_NAME,
                    Key: old.r2Key
                })).catch(() => {});
            }
        }
        await db.collection('backups_automaticos').deleteMany({ _id: { $in: excedentes.map(b => b._id) } });
    }

    const { _id, dados: _ignorarDados, ...resumo } = docMeta;
    return resumo;
}

async function executarBackupTodasEscolas() {
    console.log('💾 [BACKUP AUTOMÁTICO] Iniciando rotina semanal de backups...');
    const db = await connectDB();
    const escolas = await db.collection('escola').find({}, { projection: { escolaId: 1, nome: 1 } }).toArray();
    const idsUnicos = [...new Set(escolas.map(e => e.escolaId).filter(Boolean))];

    let sucessos = 0;
    let falhas = 0;

    for (const escolaId of idsUnicos) {
        try {
            const resumo = await gerarBackupEscola(escolaId, 'automatico');
            sucessos++;
            console.log(`✅ [BACKUP] Escola ${escolaId}: ${resumo.totalRegistros} registro(s) salvos [${resumo.storage}] (${resumo.id}).`);
        } catch (err) {
            falhas++;
            console.error(`❌ [BACKUP] Falha na escola ${escolaId}:`, err.message);
        }
    }

    console.log(`💾 [BACKUP AUTOMÁTICO] Finalizado: ${sucessos} escola(s) com sucesso, ${falhas} falha(s).`);
    return { sucessos, falhas };
}

async function listarBackupsEscola(escolaId) {
    const db = await connectDB();
    return db.collection('backups_automaticos')
        .find({ escolaId }, { projection: { _id: 0, dados: 0, r2Key: 0 } })
        .sort({ dataCriacao: -1 })
        .limit(10)
        .toArray();
}

async function obterBackupPorId(escolaId, backupId) {
    const db = await connectDB();
    const doc = await db.collection('backups_automaticos').findOne(
        { id: backupId, escolaId },
        { projection: { _id: 0 } }
    );
    if (!doc) return null;

    if (doc.storage === 'r2' && doc.r2Key) {
        const r2 = obterR2Client();
        if (!r2) throw new Error('Cloudflare R2 não configurado para leitura do backup.');
        const resp = await r2.send(new GetObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: doc.r2Key
        }));
        const chunks = [];
        for await (const chunk of resp.Body) chunks.push(chunk);
        const encBuf = Buffer.concat(chunks);
        const gzBuf = descriptografarBuffer(encBuf);
        const jsonBuf = zlib.gunzipSync(gzBuf);
        return JSON.parse(jsonBuf.toString('utf8'));
    }

    return doc;
}

async function excluirBackupPorId(escolaId, backupId) {
    const db = await connectDB();
    const doc = await db.collection('backups_automaticos').findOne({ id: backupId, escolaId });
    if (!doc) return false;

    if (doc.r2Key && r2Disponivel()) {
        await obterR2Client().send(new DeleteObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: doc.r2Key
        })).catch(() => {});
    }

    await db.collection('backups_automaticos').deleteOne({ _id: doc._id });
    return true;
}

module.exports = {
    gerarBackupEscola,
    executarBackupTodasEscolas,
    listarBackupsEscola,
    obterBackupPorId,
    excluirBackupPorId,
    obterConfigBackupEscola,
    salvarConfigBackupEscola,
    gerarUrlConexaoOAuth,
    processarCallbackOAuth,
    desconectarProvedorOAuth
};