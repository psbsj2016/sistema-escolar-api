// src/config/cloudflareR2.js
const { S3Client, PutObjectCommand } = require('@aws-sdk/client-s3');
const { getSignedUrl } = require('@aws-sdk/s3-request-presigner');
const crypto = require('crypto');
const path = require('path');

const r2Client = new S3Client({
    region: 'auto',
    endpoint: process.env.R2_ENDPOINT,
    credentials: {
        accessKeyId: process.env.R2_ACCESS_KEY_ID,
        secretAccessKey: process.env.R2_SECRET_ACCESS_KEY,
    },
});

// 🛡️ Extensões seguras permitidas no bucket público (bloqueia .html, .svg, .js, executáveis)
const EXTENSOES_PERMITIDAS = new Set([
    '.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.pps', '.ppsx', '.txt', '.csv',
    '.jpg', '.jpeg', '.png', '.webp', '.gif',
    '.mp3', '.wav', '.ogg', '.m4a', '.aac',
    '.mp4', '.webm', '.mov', '.m4v', '.mkv', '.avi',
    '.zip', '.rar'
]);

const MIMES_BLOQUEADOS = new Set([
    'text/html',
    'application/xhtml+xml',
    'image/svg+xml',
    'application/javascript',
    'text/javascript',
    'application/x-msdownload'
]);

function validarArquivoSeguro(nomeOriginal, mimetype) {
    const nomeLimpo = String(nomeOriginal || '').trim();
    const extensao = path.extname(nomeLimpo).toLowerCase();
    const mimeLimpo = String(mimetype || 'application/octet-stream').split(';')[0].trim().toLowerCase();

    if (!extensao || !EXTENSOES_PERMITIDAS.has(extensao)) {
        throw new Error(`Tipo de arquivo não permitido (${extensao || 'sem extensão'}).`);
    }
    if (MIMES_BLOQUEADOS.has(mimeLimpo)) {
        throw new Error(`Formato MIME bloqueado por segurança (${mimeLimpo}).`);
    }
    if (!process.env.R2_BUCKET_NAME || !process.env.R2_PUBLIC_URL) {
        throw new Error('Configuração do Cloudflare R2 incompleta no servidor.');
    }

    return { extensao, mimeLimpo, baseUrl: process.env.R2_PUBLIC_URL.replace(/\/$/, '') };
}

// Upload direto pelo servidor (arquivos pequenos)
const enviarParaR2 = async (fileBuffer, nomeOriginal, mimetype) => {
    try {
        const { extensao, mimeLimpo, baseUrl } = validarArquivoSeguro(nomeOriginal, mimetype);
        const hash = crypto.randomBytes(8).toString('hex');
        const nomeArquivo = `documentos/${Date.now()}-${hash}${extensao}`;

        const comando = new PutObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: nomeArquivo,
            Body: fileBuffer,
            ContentType: mimeLimpo,
        });

        await r2Client.send(comando);
        return `${baseUrl}/${nomeArquivo}`;
    } catch (error) {
        console.error('❌ Erro ao enviar arquivo para o R2:', error.message);
        throw new Error(error.message || 'Falha no upload para o R2.');
    }
};

// Bilhete VIP (Presigned URL para arquivos grandes)
const gerarLinkUploadDireto = async (nomeOriginal, mimetype) => {
    try {
        const { extensao, mimeLimpo, baseUrl } = validarArquivoSeguro(nomeOriginal, mimetype);
        const hash = crypto.randomBytes(8).toString('hex');
        const nomeArquivo = `documentos/${Date.now()}-${hash}${extensao}`;

        const comando = new PutObjectCommand({
            Bucket: process.env.R2_BUCKET_NAME,
            Key: nomeArquivo,
            ContentType: mimeLimpo,
        });

        const urlUpload = await getSignedUrl(r2Client, comando, { expiresIn: 900 });
        const urlPublica = `${baseUrl}/${nomeArquivo}`;

        return {
            urlUpload,
            urlPublica,
            nomeFinal: String(nomeOriginal || '').trim()
        };
    } catch (error) {
        console.error('❌ Erro ao gerar Presigned URL:', error.message);
        throw new Error(error.message || 'Falha na geração do Bilhete VIP para o R2.');
    }
};

module.exports = { enviarParaR2, gerarLinkUploadDireto };