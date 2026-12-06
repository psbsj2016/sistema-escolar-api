const jwt = require('jsonwebtoken');

const verifyJWT = (req, res, next) => {
    const segredo = process.env.JWT_SECRET;
    if (!segredo) {
        console.error('❌ [AUTH] Variável JWT_SECRET não configurada no servidor.');
        return res.status(500).json({ error: 'Erro de configuração de segurança no servidor.' });
    }

    const authHeader = req.headers?.authorization || '';
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    const token = req.cookies?.token_acesso || bearerToken;

    if (!token) {
        return res.status(403).json({ error: 'Sessão não encontrada.' });
    }

    jwt.verify(token, segredo, (err, decoded) => {
        if (err || !decoded) {
            return res.status(401).json({ error: 'Sessão expirada.' });
        }

        req.userId = decoded.id;
        req.escolaId = decoded.escolaId || decoded.id;
        req.userTipo = decoded.tipo;
        req.tipo = decoded.tipo;
        req.usuarioTipo = decoded.tipo;
        req.usuarioNome = decoded.nome || decoded.login || '';
        req.login = decoded.login || '';
        req.usuario = decoded;

        next();
    });
};

function filtroTenant(req) {
    const ids = [];
    if (req.escolaId) ids.push(req.escolaId);
    if (req.userId) ids.push(req.userId);
    return {
        $or: [
            { escolaId: { $in: ids } },
            { donoId: { $in: ids } }
        ]
    };
}

module.exports = { verifyJWT, filtroTenant };