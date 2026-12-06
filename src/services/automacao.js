// src/services/automacao.js
const cron = require('node-cron');
const connectDB = require('../config/db');
const webpush = require('web-push');
const backupService = require('./backupService');

// 🔑 Configura VAPID apenas se as chaves existirem no ambiente
let vapidConfigurado = false;
if (process.env.VAPID_PUBLIC_KEY && process.env.VAPID_PRIVATE_KEY) {
    webpush.setVapidDetails(
        process.env.VAPID_SUBJECT || 'mailto:contato@sistemaptt.com.br',
        process.env.VAPID_PUBLIC_KEY,
        process.env.VAPID_PRIVATE_KEY
    );
    vapidConfigurado = true;
} else {
    console.warn('⚠️ [AUTOMAÇÃO] Chaves VAPID ausentes — Push desativado neste ambiente.');
}

const formatarDataBrasilIso = (dateObj = new Date()) => {
    const d = dateObj instanceof Date ? dateObj : new Date(dateObj);
    if (isNaN(d.getTime())) return '';
    return new Intl.DateTimeFormat('en-CA', {
        timeZone: 'America/Sao_Paulo',
        year: 'numeric',
        month: '2-digit',
        day: '2-digit'
    }).format(d);
};

const obterDatasBrasil = () => {
    const hojeIso = formatarDataBrasilIso(new Date());
    const [ano, mes, dia] = hojeIso.split('-');
    const dt3d = new Date();
    dt3d.setDate(dt3d.getDate() + 3);
    const daqui3DiasIso = formatarDataBrasilIso(dt3d);

    return {
        hojeIso,
        hojeBr: `${dia}/${mes}/${ano}`,
        mesHoje: mes,
        diaHoje: dia,
        daqui3DiasIso
    };
};

const obterValorRecebidoCron = (f) => {
    if (!f) return 0;
    const temV1 = f.valorPago1 !== undefined && f.valorPago1 !== null && String(f.valorPago1).trim() !== '';
    const temV2 = f.valorPago2 !== undefined && f.valorPago2 !== null && String(f.valorPago2).trim() !== '';
    if (temV1 || temV2) return (parseFloat(f.valorPago1) || 0) + (parseFloat(f.valorPago2) || 0);
    return parseFloat(f.valor) || 0;
};

const ehDespesaCron = (f) => String(f?.tipo || '').toLowerCase() === 'despesa';

const iniciarAutomacao = () => {
    const HORARIO_CRON_MANHA = '0 8 * * *';   // Todos os dias às 08:00
    const HORARIO_CRON_NOITE = '0 19 * * *';  // Todos os dias às 19:00
    const HORARIO_CRON_BACKUP = '0 3 * * 0';  // Todos os domingos às 03:00

    // =========================================================================
    // 🌅 MOTOR 1: VARREDURA MATINAL (08:00)
    // =========================================================================
    cron.schedule(HORARIO_CRON_MANHA, async () => {
        if (!vapidConfigurado) return;
        console.log('⏰ [CRON MANHÃ] A iniciar a varredura matinal...');

        try {
            const db = await connectDB();
            const { hojeIso, mesHoje, diaHoje, daqui3DiasIso } = obterDatasBrasil();

            // 1. Alunos Ativos, Assinantes WorkSpace e Trancados com retorno próximo
            const todosAlunos = await db.collection('alunos').find({}).toArray();
            const pagadoresAtivos = todosAlunos.filter(a => !a.status || a.status === 'Ativo' || a.status === 'Assinante WorkSpace');
            const alunosAtivos = todosAlunos.filter(a => !a.status || a.status === 'Ativo');
            const idsPagadores = pagadoresAtivos.map(a => a.id);

            // 2. Aniversariantes do Dia
            const aniversariantesPorEscola = {};
            alunosAtivos.forEach(aluno => {
                const dataNasc = aluno.nascimento || aluno.dataNascimento;
                if (dataNasc) {
                    const partes = dataNasc.includes('/') ? dataNasc.split('/') : dataNasc.split('-');
                    const diaAluno = dataNasc.includes('/') ? partes[0] : partes[2];
                    const mesAluno = partes[1];
                    if (mesAluno === mesHoje && diaAluno === diaHoje) {
                        const escolaId = aluno.escolaId || 'padrao';
                        aniversariantesPorEscola[escolaId] = (aniversariantesPorEscola[escolaId] || 0) + 1;
                    }
                }
            });

            // 3. Alerta de Retorno de Pausa Programada (45 dias) nos próximos 3 dias
            const pausasRetornandoPorEscola = {};
            todosAlunos.forEach(a => {
                if (a.status === 'Trancado' && a.pausaFim && a.pausaFim >= hojeIso && a.pausaFim <= daqui3DiasIso) {
                    const escId = a.escolaId || 'padrao';
                    pausasRetornandoPorEscola[escId] = (pausasRetornandoPorEscola[escId] || 0) + 1;
                }
            });

            // 4. Cobranças Pendentes (Receitas de Ativos + WorkSpace) e Contas a Pagar Hoje (Despesas)
            const cobrançasPorEscola = {};
            const despesasHojePorEscola = {};

            const finPendente = await db.collection('financeiro').find({
                status: 'Pendente',
                vencimento: { $lte: hojeIso }
            }).toArray();

            const idsPagSet = new Set(idsPagadores.map(String));
            finPendente.forEach(fatura => {
                const escId = fatura.escolaId || 'padrao';
                if (ehDespesaCron(fatura)) {
                    despesasHojePorEscola[escId] = (despesasHojePorEscola[escId] || 0) + 1;
                } else if (idsPagSet.has(String(fatura.idAluno))) {
                    cobrançasPorEscola[escId] = (cobrançasPorEscola[escId] || 0) + 1;
                }
            });

            // 5. Eventos de Hoje
            const eventosHoje = await db.collection('eventos').find({ data: hojeIso }).toArray();
            const eventosPorEscola = {};
            eventosHoje.forEach(ev => {
                const escId = ev.escolaId || 'padrao';
                eventosPorEscola[escId] = (eventosPorEscola[escId] || 0) + 1;
            });

            // 6. Estoque Baixo
            const todosEstoques = await db.collection('estoques').find({}).toArray();
            const estoqueBaixoPorEscola = {};
            todosEstoques.forEach(item => {
                const qtd = parseInt(item.quantidade, 10) || 0;
                const min = parseInt(item.quantidadeMinima, 10) || 0;
                if (qtd <= min) {
                    const escId = item.escolaId || 'padrao';
                    estoqueBaixoPorEscola[escId] = (estoqueBaixoPorEscola[escId] || 0) + 1;
                }
            });

            const todasEscolas = new Set([
                ...Object.keys(cobrançasPorEscola),
                ...Object.keys(despesasHojePorEscola),
                ...Object.keys(aniversariantesPorEscola),
                ...Object.keys(pausasRetornandoPorEscola),
                ...Object.keys(eventosPorEscola),
                ...Object.keys(estoqueBaixoPorEscola)
            ]);

            for (const escolaId of todasEscolas) {
                const qtdCob = cobrançasPorEscola[escolaId] || 0;
                const qtdDesp = despesasHojePorEscola[escolaId] || 0;
                const qtdNiv = aniversariantesPorEscola[escolaId] || 0;
                const qtdPausa = pausasRetornandoPorEscola[escolaId] || 0;
                const qtdEvt = eventosPorEscola[escolaId] || 0;
                const qtdEst = estoqueBaixoPorEscola[escolaId] || 0;

                // 🛡️ SEGURANÇA: Exclui contas do tipo 'Aluno' para nunca vazar dados da escola
                const aparelhos = await db.collection('push_subscriptions').find({
                    escolaId,
                    tipo: { $ne: 'Aluno' }
                }).toArray();
                if (aparelhos.length === 0) continue;

                for (const aparelho of aparelhos) {
                    const isProfessor = aparelho.tipo === 'Professor';
                    let textoCorpo = '';

                    if (!isProfessor && qtdCob > 0) textoCorpo += `💸 ${qtdCob} cobrança(s) pendente(s).\n`;
                    if (!isProfessor && qtdDesp > 0) textoCorpo += `📉 ${qtdDesp} conta(s) a pagar vencendo.\n`;
                    if (!isProfessor && qtdPausa > 0) textoCorpo += `⏸️ ${qtdPausa} aluno(s) retornando de pausa em breve.\n`;
                    if (qtdEvt > 0) textoCorpo += `📅 ${qtdEvt} evento(s) na agenda de hoje.\n`;
                    if (qtdNiv > 0) textoCorpo += `🎂 ${qtdNiv} aniversariante(s) hoje!\n`;
                    if (!isProfessor && qtdEst > 0) textoCorpo += `📦 ${qtdEst} item(ns) com estoque baixo.\n`;

                    if (!textoCorpo) continue;
                    textoCorpo += 'Toque para abrir o painel.';

                    const payload = JSON.stringify({
                        title: 'Bom dia! Resumo do Dia 🌅',
                        body: textoCorpo,
                        url: '/'
                    });

                    try {
                        await webpush.sendNotification(aparelho.subscription, payload);
                    } catch (err) {
                        if (err.statusCode === 410 || err.statusCode === 404) {
                            await db.collection('push_subscriptions').deleteOne({ _id: aparelho._id });
                        }
                    }
                }
            }
        } catch (error) {
            console.error('❌ Erro crítico no Cron Matinal:', error);
        }
    }, { scheduled: true, timezone: "America/Sao_Paulo" });

    // =========================================================================
    // 🌙 MOTOR 2: RESUMO DE FECHO DO DIA (19:00) — BALANÇO REAL
    // =========================================================================
    cron.schedule(HORARIO_CRON_NOITE, async () => {
        if (!vapidConfigurado) return;
        console.log('🌙 [CRON NOITE] A gerar o Resumo de Fecho do Dia...');

        try {
            const db = await connectDB();
            const { hojeIso, hojeBr } = obterDatasBrasil();

            // 1. Novas Matrículas Hoje (convertendo UTC para fuso de Brasília)
            const todosAlunos = await db.collection('alunos').find({}).toArray();
            const matriculasHojePorEscola = {};
            todosAlunos.forEach(a => {
                if (!a.dataMatricula) return;
                const dataMatrBR = a.dataMatricula.includes('T')
                    ? formatarDataBrasilIso(a.dataMatricula)
                    : (a.dataMatricula.startsWith(hojeBr) ? hojeIso : a.dataMatricula.slice(0, 10));
                if (dataMatrBR === hojeIso) {
                    const escId = a.escolaId || 'padrao';
                    matriculasHojePorEscola[escId] = (matriculasHojePorEscola[escId] || 0) + 1;
                }
            });

            // 2. Movimento Financeiro REAL de Hoje (inclui dataPagamento de atrasados/adiantados e separa Despesas)
            const lancamentosHoje = await db.collection('financeiro').find({
                $or: [
                    { dataPagamento: hojeIso },
                    { vencimento: hojeIso }
                ]
            }).toArray();

            const recPagasQtd = {};
            const recPagasValor = {};
            const despPagasValor = {};
            const pendHojeQtd = {};

            lancamentosHoje.forEach(f => {
                const escId = f.escolaId || 'padrao';
                if (ehDespesaCron(f)) {
                    if (f.status === 'Pago' && (f.dataPagamento === hojeIso || f.vencimento === hojeIso)) {
                        despPagasValor[escId] = (despPagasValor[escId] || 0) + obterValorRecebidoCron(f);
                    }
                    return;
                }
                if (f.status === 'Pago' && (f.dataPagamento === hojeIso || (!f.dataPagamento && f.vencimento === hojeIso))) {
                    recPagasQtd[escId] = (recPagasQtd[escId] || 0) + 1;
                    recPagasValor[escId] = (recPagasValor[escId] || 0) + obterValorRecebidoCron(f);
                } else if (f.status === 'Pendente' && f.vencimento === hojeIso) {
                    pendHojeQtd[escId] = (pendHojeQtd[escId] || 0) + 1;
                }
            });

            // 3. Chamadas de Hoje
            const chamadasHoje = await db.collection('chamadas').find({ data: hojeIso }).toArray();
            const presencasHojePorEscola = {};
            const faltasHojePorEscola = {};
            chamadasHoje.forEach(c => {
                const escId = c.escolaId || 'padrao';
                if (c.status === 'Presença' || c.status === 'Reposição') {
                    presencasHojePorEscola[escId] = (presencasHojePorEscola[escId] || 0) + 1;
                } else if (c.status === 'Falta') {
                    faltasHojePorEscola[escId] = (faltasHojePorEscola[escId] || 0) + 1;
                }
            });

            const escolasAtivasHoje = new Set([
                ...Object.keys(matriculasHojePorEscola),
                ...Object.keys(recPagasQtd),
                ...Object.keys(despPagasValor),
                ...Object.keys(pendHojeQtd),
                ...Object.keys(presencasHojePorEscola),
                ...Object.keys(faltasHojePorEscola)
            ]);

            const fmt = (v) => v.toLocaleString('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });

            for (const escolaId of escolasAtivasHoje) {
                const qtdMatr = matriculasHojePorEscola[escolaId] || 0;
                const qtdPagos = recPagasQtd[escolaId] || 0;
                const valRec = recPagasValor[escolaId] || 0;
                const valDesp = despPagasValor[escolaId] || 0;
                const qtdPend = pendHojeQtd[escolaId] || 0;
                const qtdPres = presencasHojePorEscola[escolaId] || 0;
                const qtdFaltas = faltasHojePorEscola[escolaId] || 0;

                // 🛡️ SEGURANÇA: Exclui contas do tipo 'Aluno'
                const aparelhos = await db.collection('push_subscriptions').find({
                    escolaId,
                    tipo: { $ne: 'Aluno' }
                }).toArray();
                if (aparelhos.length === 0) continue;

                for (const aparelho of aparelhos) {
                    const isProfessor = aparelho.tipo === 'Professor';
                    let textoCorpo = '';

                    if (qtdMatr > 0) textoCorpo += `🎉 ${qtdMatr} nova(s) matrícula(s) hoje!\n`;
                    if (!isProfessor && qtdPagos > 0) textoCorpo += `✅ ${qtdPagos} entrada(s) recebida(s): R$ ${fmt(valRec)}.\n`;
                    if (!isProfessor && valDesp > 0) textoCorpo += `📉 Despesas pagas hoje: R$ ${fmt(valDesp)} (Saldo: R$ ${fmt(valRec - valDesp)}).\n`;
                    if (!isProfessor && qtdPend > 0) textoCorpo += `⏳ ${qtdPend} parcela(s) de hoje em aberto.\n`;
                    if (qtdPres > 0 || qtdFaltas > 0) textoCorpo += `📋 Chamada: ${qtdPres} presença(s) e ${qtdFaltas} falta(s).\n`;

                    if (!textoCorpo) continue;
                    textoCorpo += 'Bom descanso! 🌙';

                    const payload = JSON.stringify({
                        title: 'Fecho do Dia | Balanço PTT 📊',
                        body: textoCorpo,
                        url: '/'
                    });

                    try {
                        await webpush.sendNotification(aparelho.subscription, payload);
                    } catch (err) {
                        if (err.statusCode === 410 || err.statusCode === 404) {
                            await db.collection('push_subscriptions').deleteOne({ _id: aparelho._id });
                        }
                    }
                }
            }
        } catch (error) {
            console.error('❌ Erro crítico no Cron de Fecho do Dia:', error);
        }
    }, { scheduled: true, timezone: "America/Sao_Paulo" });

    // =========================================================================
    // 💾 MOTOR 3: BACKUP AUTOMÁTICO SEMANAL (TODOS OS DOMINGOS ÀS 03:00)
    // =========================================================================
    cron.schedule(HORARIO_CRON_BACKUP, async () => {
        try {
            await backupService.executarBackupTodasEscolas();
        } catch (error) {
            console.error('❌ Erro crítico no Cron de Backup Semanal:', error);
        }
    }, { scheduled: true, timezone: "America/Sao_Paulo" });
};

module.exports = iniciarAutomacao;