const jwt = require('jsonwebtoken');

function decodificarSegmento(seg) {
    try {
        return decodeURIComponent(String(seg || '')).trim();
    } catch (e) {
        return String(seg || '').trim();
    }
}

// 🔒 Lista fechada de rotas que um Convidado Externo (Lead) pode acessar durante a Live
function rotaPermitidaParaConvidadoLive(req, decoded) {
    const metodo = String(req.method || 'GET').toUpperCase();
    const caminho = String(req.path || '').replace(/^\/api(?=\/)/, '');
    const salaAutorizada = String(decoded.codigoSala || '').trim();
    const tokenAutorizado = String(decoded.tokenCriptografado || '').trim();

    if (!salaAutorizada || !decoded.liveId || !decoded.escolaId) return false;

    if (metodo === 'GET' && caminho === '/workspace/video-aulas/live/ice-servers') return true;
    if (metodo === 'POST' && caminho === '/workspace/video-aulas/live/pedir-entrada') return true;
    if (metodo === 'POST' && caminho === '/workspace/video-aulas/live/presenca') return true;
    if (metodo === 'POST' && caminho === '/workspace/video-aulas/live/evento') return true;
    if (metodo === 'POST' && caminho === '/workspace/upload') return true;

    // Consulta de status da própria Live
    const matchAcesso = caminho.match(/^\/workspace\/video-aulas\/live\/acesso\/([^/]+)$/);
    if (metodo === 'GET' && matchAcesso) {
        const seg = decodificarSegmento(matchAcesso[1]);
        return seg === tokenAutorizado || seg === salaAutorizada;
    }

    // Visualização somente leitura da Lousa projetada EXCLUSIVAMENTE da sala desta Live
    const matchLousaStatus = caminho.match(/^\/workspace\/sala\/workspace-lousa\/status\/([^/]+)$/);
    if (metodo === 'GET' && matchLousaStatus) {
        return decodificarSegmento(matchLousaStatus[1]) === salaAutorizada;
    }
    const matchLousaDados = caminho.match(/^\/workspace\/sala\/workspace-lousa\/dados\/([^/]+)$/);
    if (metodo === 'GET' && matchLousaDados) {
        return decodificarSegmento(matchLousaDados[1]) === salaAutorizada;
    }

    return false;
}

const verifyJWT = (req, res, next) => {
    const segredo = process.env.JWT_SECRET;
    if (!segredo) {
        console.error('❌ [AUTH] Variável JWT_SECRET não configurada no servidor.');
        return res.status(500).json({ error: 'Erro de configuração de segurança no servidor.' });
    }

    const authHeader = req.headers?.authorization || '';
    const bearerToken = authHeader.startsWith('Bearer ') ? authHeader.slice(7).trim() : null;
    const guestHeader = String(req.headers?.['x-guest-live-token'] || '').trim() || null;
    const cookieAcesso = req.cookies?.token_acesso || null;
    const cookieConvidado = req.cookies?.token_convidado_live || null;

    // Cabeçalho explícito de convidado tem prioridade (permite testar o link externo mesmo logado no WorkSpace)
    const token = guestHeader || cookieAcesso || bearerToken || cookieConvidado;

    if (!token) {
        return res.status(403).json({ error: 'Sessão não encontrada.' });
    }

    jwt.verify(token, segredo, (err, decoded) => {
        if (err || !decoded) {
            return res.status(401).json({ error: 'Sessão expirada.' });
        }

        if (decoded.tipo === 'ConvidadoLive') {
            if (decoded.linkExpiraEm && Date.now() > new Date(decoded.linkExpiraEm).getTime()) {
                return res.status(403).json({ error: 'Este link externo expirou.', linkExpirado: true });
            }
            if (!rotaPermitidaParaConvidadoLive(req, decoded)) {
                return res.status(403).json({ error: 'Acesso restrito exclusivamente à aula ao vivo autorizada.' });
            }
            req.isConvidadoLive = true;
            req.guestLiveId = String(decoded.liveId || '');
            req.guestSalaCodigo = String(decoded.codigoSala || '');
            req.guestLiveToken = String(decoded.tokenCriptografado || '');
            req.guestEmail = String(decoded.email || '');
            req.guestWhatsapp = String(decoded.whatsapp || '');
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