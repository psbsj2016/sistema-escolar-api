const xss = require('xss');

// 🛡️ Campos que NÃO devem passar pelo filtro XSS (senhas, tokens, HTML de contrato, base64 e payloads criptográficos)
const CAMPOS_PRESERVADOS = new Set([
    'senha',
    'senhaAtual',
    'novaSenha',
    'pin',
    'token',
    'conteudoHTML',
    'htmlEnviado',
    'assinaturaAluno',
    'assinaturaInstituicao',
    'foto',
    'logoUrl',
    'qrCodeImagem',
    'respostaBio',
    'subscription'
]);

const sanitizeString = (str) => {
    if (typeof str !== 'string') return str;
    return xss(str).trim();
};

const sanitizeObject = (obj) => {
    if (typeof obj !== 'object' || obj === null) return sanitizeString(obj);
    if (Array.isArray(obj)) return obj.map(sanitizeObject);

    const sanitized = {};
    for (const [key, value] of Object.entries(obj)) {
        sanitized[key] = CAMPOS_PRESERVADOS.has(key) ? value : sanitizeObject(value);
    }
    return sanitized;
};

const securityMiddleware = (req, res, next) => {
    if (req.body && typeof req.body === 'object') req.body = sanitizeObject(req.body);
    if (req.query && typeof req.query === 'object') req.query = sanitizeObject(req.query);
    next();
};

module.exports = { securityMiddleware, sanitizeString, sanitizeObject };