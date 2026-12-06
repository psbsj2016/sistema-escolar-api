// src/services/backupService.js
const crypto = require('crypto');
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

async function gerarBackupEscola(escolaId, origem = 'automatico') {
    if (!escolaId) throw new Error('escolaId obrigatório para gerar backup.');

    const db = await connectDB();
    const dados = {};
    const contadores = {};
    let totalRegistros = 0;

    for (const col of COLECOES_BACKUP) {
        const docs = await db.collection(col).find({ escolaId }).toArray();
        const limpos = docs.map(({ _id, ...rest }) => rest);
        dados[col] = limpos;
        contadores[col] = limpos.length;
        totalRegistros += limpos.length;
    }

    const agoraIso = new Date().toISOString();
    const backupDoc = {
        id: 'BKP_' + crypto.randomUUID(),
        escolaId,
        origem,
        versao: '1.0',
        dataCriacao: agoraIso,
        totalRegistros,
        contadores,
        dados
    };

    await db.collection('backups_automaticos').insertOne(backupDoc);

    // 🧹 Retenção automática: mantém apenas os últimos N backups da escola
    const listaExistentes = await db.collection('backups_automaticos')
        .find({ escolaId }, { projection: { _id: 1, dataCriacao: 1 } })
        .sort({ dataCriacao: -1 })
        .toArray();

    if (listaExistentes.length > MAX_BACKUPS_POR_ESCOLA) {
        const idsRemover = listaExistentes.slice(MAX_BACKUPS_POR_ESCOLA).map(b => b._id);
        await db.collection('backups_automaticos').deleteMany({ _id: { $in: idsRemover } });
    }

    return {
        id: backupDoc.id,
        escolaId,
        origem,
        dataCriacao: agoraIso,
        totalRegistros,
        contadores
    };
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
            console.log(`✅ [BACKUP] Escola ${escolaId}: ${resumo.totalRegistros} registro(s) salvos (${resumo.id}).`);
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
    const lista = await db.collection('backups_automaticos')
        .find({ escolaId }, { projection: { _id: 0, dados: 0 } })
        .sort({ dataCriacao: -1 })
        .limit(10)
        .toArray();
    return lista;
}

async function obterBackupPorId(escolaId, backupId) {
    const db = await connectDB();
    const doc = await db.collection('backups_automaticos').findOne(
        { id: backupId, escolaId },
        { projection: { _id: 0 } }
    );
    return doc;
}

module.exports = {
    gerarBackupEscola,
    executarBackupTodasEscolas,
    listarBackupsEscola,
    obterBackupPorId
};