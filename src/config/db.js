const { MongoClient } = require('mongodb');

let dbInstance = null;
let connectionPromise = null;

async function connectDB() {
    if (dbInstance) return dbInstance;
    if (connectionPromise) return connectionPromise;

    const uri = process.env.MONGODB_URI;
    if (!uri) {
        throw new Error('Variável MONGODB_URI não configurada no servidor.');
    }

    connectionPromise = (async () => {
        try {
            const client = new MongoClient(uri, {
                maxPoolSize: 20,
                connectTimeoutMS: 10000,
                serverSelectionTimeoutMS: 10000,
                socketTimeoutMS: 45000
            });

            await client.connect();

            client.on('close', () => {
                dbInstance = null;
                connectionPromise = null;
            });

            dbInstance = client.db('sistema-escolar');
            console.log('📦 MongoDB Conectado com Sucesso! 🚀');
            return dbInstance;
        } catch (error) {
            dbInstance = null;
            connectionPromise = null;
            console.error('❌ Erro de Ligação ao MongoDB:', error.message);
            throw error;
        }
    })();

    return connectionPromise;
}

module.exports = connectDB;