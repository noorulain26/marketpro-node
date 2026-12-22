'use strict';

const crypto = require('node:crypto');
const http = require('node:http');
const path = require('node:path');
const express = require('express');
const cors = require('cors');
const helmet = require('helmet');
const { Server } = require('socket.io');
require('dotenv').config({ path: path.join(__dirname, '.env') });

const secret = process.env.MARKETPRO_SERVICE_SECRET;
if (!secret || secret.length < 32) {
    throw new Error('MARKETPRO_SERVICE_SECRET must contain at least 32 characters.');
}

const port = Number.parseInt(process.env.PORT || '3100', 10);
const host = process.env.HOST || '127.0.0.1';
const allowedOrigins = (process.env.MARKETPRO_ALLOWED_ORIGINS || 'http://localhost,http://127.0.0.1')
    .split(',')
    .map((origin) => origin.trim())
    .filter(Boolean);

function originAllowed(origin, callback) {
    if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
    return callback(new Error('Origin is not allowed.'));
}

const corsOptions = {
    origin: originAllowed,
    credentials: true,
    methods: ['GET', 'POST'],
    allowedHeaders: ['Content-Type', 'X-MarketPro-Timestamp', 'X-MarketPro-Signature']
};
const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: corsOptions });
app.disable('x-powered-by');
app.use(helmet({ crossOriginResourcePolicy: { policy: 'cross-origin' } }));
app.use(cors(corsOptions));
app.use(express.json({
    limit: '16kb',
    strict: true,
    verify: (request, response, buffer) => {
        request.rawBody = buffer;
    }
}));

const rateBuckets = new Map();
app.use('/internal', (request, response, next) => {
    const now = Date.now();
    const key = request.ip;
    const bucket = rateBuckets.get(key);
    if (!bucket || now - bucket.startedAt >= 60_000) {
        rateBuckets.set(key, { startedAt: now, count: 1 });
        return next();
    }
    if (bucket.count >= 120) {
        response.set('Retry-After', '60');
        return response.status(429).json({ error: { message: 'Too many service requests.' } });
    }
    bucket.count += 1;
    return next();
});

function safeEqualHex(left, right) {
    if (typeof left !== 'string' || typeof right !== 'string' || !/^[a-f0-9]{64}$/i.test(right)) {
        return false;
    }
    const leftBuffer = Buffer.from(left, 'hex');
    const rightBuffer = Buffer.from(right, 'hex');
    return leftBuffer.length === rightBuffer.length && crypto.timingSafeEqual(leftBuffer, rightBuffer);
}

function verifyServiceSignature(request) {
    const timestamp = request.get('X-MarketPro-Timestamp');
    const signature = request.get('X-MarketPro-Signature');
    if (!timestamp || !/^\d{10}$/.test(timestamp) || !request.rawBody) return false;
    if (Math.abs(Math.floor(Date.now() / 1000) - Number(timestamp)) > 60) return false;
    const expected = crypto.createHmac('sha256', secret)
        .update(timestamp + '.')
        .update(request.rawBody)
        .digest('hex');
    return safeEqualHex(expected, signature);
}

function verifySocketToken(token) {
    if (typeof token !== 'string') return null;
    const parts = token.split('.');
    if (parts.length !== 2 || !/^[a-f0-9]{64}$/i.test(parts[1])) return null;
    const expected = crypto.createHmac('sha256', secret).update(parts[0]).digest('hex');
    if (!safeEqualHex(expected, parts[1])) return null;

    try {
        const claims = JSON.parse(Buffer.from(parts[0], 'base64url').toString('utf8'));
        if (!Number.isSafeInteger(claims.sub) || claims.sub < 1
            || !['customer', 'seller', 'admin'].includes(claims.role)
            || !Number.isSafeInteger(claims.exp) || claims.exp <= Math.floor(Date.now() / 1000)) {
            return null;
        }
        return claims;
    } catch {
        return null;
    }
}

function validId(value) {
    return Number.isSafeInteger(value) && value > 0;
}

app.get('/health', (request, response) => {
    response.json({ status: 'ok', service: 'marketpro-realtime' });
});

app.post('/internal/events', (request, response) => {
    if (!verifyServiceSignature(request)) {
        return response.status(401).json({ error: { message: 'Invalid service signature.' } });
    }

    const event = request.body;
    if (!event || typeof event !== 'object' || Array.isArray(event)) {
        return response.status(400).json({ error: { message: 'Event must be a JSON object.' } });
    }

    if (event.type === 'notification:new' || event.type === 'order:update') {
        if (!validId(event.user_id)) {
            return response.status(422).json({ error: { message: 'A valid user_id is required.' } });
        }
        io.to('user:' + event.user_id).emit(event.type, event);
    } else if (event.type === 'stock:update') {
        if (!validId(event.product_id)) {
            return response.status(422).json({ error: { message: 'A valid product_id is required.' } });
        }
        io.emit(event.type, event);
    } else if (event.type === 'chat:message') {
        if (!validId(event.conversation_id) || !Array.isArray(event.user_ids)
            || !event.message || typeof event.message !== 'object'
            || typeof event.message.message !== 'string') {
            return response.status(422).json({ error: { message: 'Chat event fields are invalid.' } });
        }
        const recipients = [...new Set(event.user_ids)].filter(validId);
        for (const userId of recipients) {
            io.to('user:' + userId).emit(event.type, event);
        }
    } else {
        return response.status(422).json({ error: { message: 'Unsupported event type.' } });
    }

    return response.status(202).json({ accepted: true });
});

io.use((socket, next) => {
    const claims = verifySocketToken(socket.handshake.auth?.token);
    if (!claims) return next(new Error('Authentication required.'));
    socket.data.identity = claims;
    return next();
});

io.on('connection', (socket) => {
    const { sub, role } = socket.data.identity;
    socket.join('user:' + sub);
    if (role === 'admin') socket.join('role:admin');
});

app.use((request, response) => {
    response.status(404).json({ error: { message: 'Service endpoint not found.' } });
});

app.use((error, request, response, next) => {
    if (response.headersSent) return next(error);
    console.error('MarketPro service request failed:', error.message);
    const status = error.type === 'entity.too.large' ? 413
        : error instanceof SyntaxError ? 400
            : error.message === 'Origin is not allowed.' ? 403 : 500;
    response.status(status).json({
        error: { message: status === 500 ? 'The service could not complete the request.' : error.message }
    });
});

server.listen(port, host, () => {
    console.log(`MarketPro realtime service listening on http://${host}:${port}`);
});

server.on('error', (error) => {
    console.error('MarketPro realtime service failed to start:', error.message);
    process.exitCode = 1;
});
