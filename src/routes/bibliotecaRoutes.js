// src/routes/bibliotecaRoutes.js
const express = require('express');
const router = express.Router();
const connectDB = require('../config/db');

const escapeRegex = (str) => String(str || '').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const CAPA_FALLBACK_SVG = "data:image/svg+xml;utf8," + encodeURIComponent(
    '<svg xmlns="http://www.w3.org/2000/svg" width="150" height="220" viewBox="0 0 150 220"><rect width="150" height="220" rx="8" fill="#1e293b"/><text x="75" y="105" text-anchor="middle" fill="#cbd5e1" font-family="Arial" font-size="14" font-weight="bold">LIVRO</text><text x="75" y="128" text-anchor="middle" fill="#94a3b8" font-family="Arial" font-size="11">Sem capa</text></svg>'
);

// 🚀 ROTA INTELIGENTE: Agregador de APIs (Local + Open Library + Gutenberg)
router.get('/pesquisar', async (req, res) => {
    try {
        const db = await connectDB();
        const termo = String(req.query.termo || '').trim().slice(0, 120);
        if (!termo) return res.json({ success: true, livros: [] });

        const escolaId = String(req.escolaId || '').trim();
        const regexSeguro = new RegExp(escapeRegex(termo), 'i');

        const filtroLocal = {
            $and: [
                {
                    $or: [
                        { titulo: regexSeguro },
                        { autor: regexSeguro }
                    ]
                },
                ...(escolaId ? [{
                    $or: [
                        { escolaId },
                        { escolaId: 'DEFAULT' },
                        { escolaId: { $exists: false } }
                    ]
                }] : [])
            ]
        };

        // 1. Busca Local (MongoDB isolado por escola)
        const promessaLocal = db.collection('workspace_biblioteca')
            .find(filtroLocal, { projection: { _id: 0 } })
            .limit(10)
            .toArray()
            .then(livros => livros.map(l => ({ ...l, origem: 'Acervo Local', linkExterno: false })));

        // 2. Busca na Open Library (com timeout de 6s)
        const promessaOpenLibrary = fetch(`https://openlibrary.org/search.json?q=${encodeURIComponent(termo)}`, {
            signal: AbortSignal.timeout(6000)
        })
            .then(r => (r.ok ? r.json() : { docs: [] }))
            .then(dados => (Array.isArray(dados.docs) ? dados.docs : [])
                .filter(livro => livro.ebook_access === 'public')
                .slice(0, 8)
                .map(livro => ({
                    id: 'ol_' + String(livro.key || '').replace('/works/', ''),
                    titulo: livro.title || 'Sem título',
                    autor: Array.isArray(livro.author_name) && livro.author_name[0] ? livro.author_name[0] : 'Desconhecido',
                    capa: livro.cover_i ? `https://covers.openlibrary.org/b/id/${livro.cover_i}-M.jpg` : CAPA_FALLBACK_SVG,
                    linkExterno: true,
                    urlLeitura: `https://openlibrary.org${livro.key}`,
                    origem: 'Open Library'
                }))
            );

        // 3. Busca no Project Gutenberg via Gutendex (com timeout de 6s)
        const promessaGutenberg = fetch(`https://gutendex.com/books/?search=${encodeURIComponent(termo)}`, {
            signal: AbortSignal.timeout(6000)
        })
            .then(r => (r.ok ? r.json() : { results: [] }))
            .then(dados => (Array.isArray(dados.results) ? dados.results : [])
                .slice(0, 8)
                .map(livro => {
                    const formats = livro.formats || {};
                    const linkLeitura = formats['text/html'] || formats['text/html.images'] || `https://www.gutenberg.org/ebooks/${livro.id}`;
                    return {
                        id: 'gut_' + livro.id,
                        titulo: livro.title || 'Sem título',
                        autor: Array.isArray(livro.authors) && livro.authors.length > 0 ? livro.authors[0].name : 'Desconhecido',
                        capa: formats['image/jpeg'] || CAPA_FALLBACK_SVG,
                        linkExterno: true,
                        urlLeitura: linkLeitura,
                        origem: 'Gutenberg'
                    };
                })
            );

        const resultados = await Promise.allSettled([promessaLocal, promessaOpenLibrary, promessaGutenberg]);

        let livrosMisturados = [];
        resultados.forEach(resultado => {
            if (resultado.status === 'fulfilled' && Array.isArray(resultado.value)) {
                livrosMisturados = livrosMisturados.concat(resultado.value);
            }
        });

        res.json({ success: true, livros: livrosMisturados });
    } catch (error) {
        console.error('Erro no Agregador da Biblioteca:', error);
        res.status(500).json({ success: false, error: 'Erro ao buscar livros.' });
    }
});

module.exports = router;