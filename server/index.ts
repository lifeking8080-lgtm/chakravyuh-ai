import 'dotenv/config';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { firewallMiddleware } from './middleware/firewall.js';
import { apiRouter } from './routes/api.js';
import { recordSystemError } from './services/errorMonitor.js';

export const app = express();

app.set('trust proxy', 1);
app.use(
  helmet({
    contentSecurityPolicy: false,
    frameguard: false,
  })
);

const rawCorsOrigin = process.env.CORS_ORIGIN?.trim();
const allowedOrigins = rawCorsOrigin
  ? rawCorsOrigin
      .split(',')
      .map((origin) => origin.trim().replace(/\/+$/, ''))
      .filter(Boolean)
  : [];

app.use(
  cors({
    origin(origin, callback) {
      if (!origin) return callback(null, true);
      const normalizedOrigin = origin.trim().replace(/\/+$/, '');
      if (allowedOrigins.length === 0 || allowedOrigins.includes(normalizedOrigin)) {
        return callback(null, true);
      }
      return callback(new Error('Origin is not allowed by Chakravyuh AI CORS policy.'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type'],
    maxAge: 600,
  })
);
app.use('/api/album/upload', express.json({ limit: '16mb' }));
app.use(express.json({ limit: '5mb' }));

app.use('/api', firewallMiddleware, apiRouter);

const port = Number(process.env.PORT || 3000);

function registerErrorHandler() {
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof SyntaxError && 'body' in err) {
      res.status(400).json({ error: 'Malformed JSON request body.' });
      return;
    }
    const message = err instanceof Error ? err.message : 'Internal security gateway error.';
    if (message.includes('CORS policy')) {
      res.status(403).json({ error: message });
      return;
    }
    void recordSystemError({
      source: 'backend',
      severity: 'error',
      endpoint: req.originalUrl || req.url,
      errorCode: 'UNHANDLED_EXPRESS_ERROR',
      message,
    });
    res.status(500).json({
      error: process.env.NODE_ENV === 'production' ? 'Internal security gateway error.' : message,
    });
  });
}

async function startServer() {
  if (process.env.NODE_ENV === 'production') {
    const distDir = path.resolve(process.cwd(), 'dist');
    const indexHtmlPath = path.join(distDir, 'index.html');
    if (fs.existsSync(indexHtmlPath)) {
      app.use(express.static(distDir));
      app.use((_req, res) => {
        res.sendFile(indexHtmlPath);
      });
    } else {
      // Split-origin Render API deployment runs backend without built Vite dist/
      app.get('/', (_req, res) => {
        res.json({
          ok: true,
          service: 'Chakravyuh AI Security Gateway',
          mode: 'api-only',
          healthEndpoint: '/api/health',
        });
      });
      app.use((_req, res) => {
        res.status(404).json({ error: 'Route not found on Chakravyuh AI API service.' });
      });
    }
  } else {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: {
        middlewareMode: true,
        allowedHosts: true,
        hmr: false,
      },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  registerErrorHandler();

  app.listen(port, '0.0.0.0', () => {
    console.log(`[Chakravyuh AI Security Gateway] Listening on http://0.0.0.0:${port}`);
  });
}

if (process.env.VERCEL === '1') {
  registerErrorHandler();
} else {
  startServer().catch((err) => {
    console.error('Failed to start Chakravyuh AI server:', err);
    process.exit(1);
  });
}

export default app;
