const express = require('express');
const cors = require('cors');
const cookieParser = require('cookie-parser');
const helmet = require('helmet');
const mongoSanitize = require('express-mongo-sanitize');

const rateLimit = require('express-rate-limit');
require('dotenv').config();

const connectDB = require('./src/config/db');
const { securityMiddleware } = require('./src/middlewares/security');
const { verifyJWT } = require('./src/middlewares/auth');

// Rotas Modulares
const authRoutes = require('./src/routes/authRoutes');
const publicRoutes = require('./src/routes/publicRoutes');
const masterRoutes = require('./src/routes/masterRoutes');
const escolaRoutes = require('./src/routes/escolaRoutes');
const usuariosRoutes = require('./src/routes/usuariosRoutes');
const dataRoutes = require('./src/routes/dataRoutes');
const workspaceRoutes = require('./src/routes/workspaceRoutes');
const avaliacoesRoutes = require('./src/routes/avaliacoesRoutes');
// 🚀 1. REGISTO DA NOVA ROTA DA BIBLIOTECA, ARENA E VÍDEO-AULAS
const bibliotecaRoutes = require('./src/routes/bibliotecaRoutes');
const arenaRoutes = require('./src/routes/arenaRoutes');
const videoAulasRoutes = require('./src/routes/videoAulasRoutes');
const pushRoutes = require('./src/routes/pushRoutes');
const auditoriaRoutes = require('./src/routes/auditoriaRoutes');
const emailMonitorRoutes = require('./src/routes/emailMonitorRoutes');
const iniciarAutomacao = require('./src/services/automacao');

const app = express();
app.set('trust proxy', 1);

// Segurança e CORS
app.use(helmet({ crossOriginResourcePolicy: false }));

// ⚙️ PARÂMETRO AJUSTÁVEL: Adicione aqui qualquer novo subdomínio autorizado a conversar com a API
const dominiosPermitidos = [
    'https://www.sistemaptt.com.br',
    'https://sistemaptt.com.br',
    'https://workspace.sistemaptt.com.br',
    'https://www.workspace.sistemaptt.com.br',
    'http://localhost:3000',
    'http://localhost:5173',
    'http://127.0.0.1:5500',
    'https://sistema-escolar-api-k3o8.onrender.com'
];

app.use(cors({
    origin: function (origin, callback) {
        if (!origin || dominiosPermitidos.includes(origin)) callback(null, true);
        else callback(new Error('Acesso negado (CORS).'));
    },
    methods: ['GET', 'POST', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'X-Guest-Live-Token'],
    credentials: true
}));
app.options('*', cors());

// Middlewares (CRUCIAL: Têm de vir antes das rotas!)
app.use(express.json({
    limit: '10mb',
    verify: (req, res, buf) => {
        if (req.originalUrl && req.originalUrl.includes('/webhook/resend')) {
            req.rawBody = buf.toString('utf8');
        }
    }
}));
app.use(cookieParser());
app.use(mongoSanitize());
app.use(securityMiddleware);

// Limites de Tráfego (Anti-DDoS)
const globalLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 800, message: { error: 'Tráfego excessivo.' } });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 15, message: { error: 'Tentativas excessivas.' } });

app.use((req, res, next) => {
    if (req.path.startsWith('/auth/') || req.path.startsWith('/master/') || req.path.startsWith('/escola/') || req.path === '/') return next();
    return globalLimiter(req, res, next);
});

// Aplica limite rígido nas rotas de tentativa de senha
app.use('/auth/login', authLimiter);
app.use('/master/login', authLimiter);
app.use('/auth/recuperar-senha', authLimiter);
app.use('/auth/redefinir-senha', authLimiter);
app.use('/auth/enviar-codigo', authLimiter);
app.use('/public/enviar-codigo-contrato', authLimiter);
app.use('/api/public/enviar-codigo-contrato', authLimiter);

// Proteção contra spam no cadastro de convidados externos (leads) em Lives
const guestLiveLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 30,
    message: { error: 'Muitas tentativas de acesso. Aguarde alguns minutos.' }
});
app.use('/public/live/entrar-externo', guestLiveLimiter);
app.use('/api/public/live/entrar-externo', guestLiveLimiter);

// =========================================================
// 🔓 ROTAS PÚBLICAS (Não exigem login/token)
// =========================================================
app.get('/', (req, res) => res.status(200).json({ status: "online", message: "API Sistema Escolar PTT Modular 🚀" }));

app.use('/auth', authRoutes);       // Login, Cadastro, Recuperar Senha
app.use('/push', pushRoutes);
app.use('/public', publicRoutes);   // Matrículas Externas (Carnês/PDFs)
app.use('/api/public', publicRoutes); // Espelho público para proxies /api/public/*
app.use('/master', masterRoutes);   // Login do Admin Master


// =========================================================
// 🛡️ GUARDA DE SEGURANÇA (A partir daqui, só entra logado!)
// =========================================================
app.use(verifyJWT);


// =========================================================
// 🔒 ROTAS PROTEGIDAS (Exigem token válido)
// =========================================================
app.use('/escola', escolaRoutes);
app.use('/usuarios', usuariosRoutes);
app.use('/auditoria', auditoriaRoutes);
app.use('/emails-monitor', emailMonitorRoutes);

// 🚀 As rotas específicas TÊM de vir antes da rota geral do workspace!
app.use('/workspace/avaliacoes', avaliacoesRoutes);
app.use('/workspace/biblioteca', bibliotecaRoutes);
app.use('/workspace/arena', arenaRoutes);
app.use('/workspace/video-aulas', videoAulasRoutes);
app.use('/workspace', workspaceRoutes);

// 🔥 O ESPELHO MÁGICO PARA PRODUÇÃO (Resolve os erros 403 da App e Notificações)
const apiRouter = express.Router();

// 🚀 Injeta as rotas específicas no espelho antes do workspace geral
apiRouter.use('/workspace/avaliacoes', avaliacoesRoutes);
apiRouter.use('/workspace/biblioteca', bibliotecaRoutes);
apiRouter.use('/workspace/arena', arenaRoutes);
apiRouter.use('/workspace/video-aulas', videoAulasRoutes);
apiRouter.use('/workspace', workspaceRoutes);

apiRouter.use('/escola', escolaRoutes);
apiRouter.use('/usuarios', usuariosRoutes);
apiRouter.use('/auditoria', auditoriaRoutes);
apiRouter.use('/emails-monitor', emailMonitorRoutes);
apiRouter.use('/', dataRoutes);

// Aplica o espelho
app.use('/api', apiRouter);

// CRUD principal no final para não colidir
app.use('/', dataRoutes);

// =========================================================
// ⏰ LIGAR O MOTOR DE AUTOMAÇÃO DE SEGUNDO PLANO
// =========================================================
iniciarAutomacao();

// =========================================================
// 🚀 INICIALIZAÇÃO DO SERVIDOR
// =========================================================
const PORT = process.env.PORT || 10000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`🚀 API Sistema Escolar Modular ligada na porta ${PORT}`);
});