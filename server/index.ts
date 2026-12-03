import 'dotenv/config';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import { firewallMiddleware } from './middleware/firewall.js';
import { apiRouter } from './routes/api.js';

export const app = express();

app.set('trust proxy', 1);
app.use(helmet());
const allowedOrigins = (process.env.CORS_ORIGIN || 'http://localhost:5173')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

app.use(
  cors({
    origin(origin, callback) {
      // Non-browser clients may omit Origin. Browser origins must be explicitly allowlisted.
      if (!origin || allowedOrigins.includes(origin)) return callback(null, true);
      return callback(new Error('Origin is not allowed by Chakravyuh AI CORS policy.'));
    },
    credentials: true,
    methods: ['GET', 'POST', 'PATCH', 'PUT', 'DELETE', 'OPTIONS'],
    allowedHeaders: ['Authorization', 'Content-Type'],
    maxAge: 600,
  })
);
app.use(express.json({ limit: '5mb' }));

app.use('/api', firewallMiddleware, apiRouter);

const port = Number(process.env.PORT || 8787);
if (process.env.VERCEL !== '1') {
  app.listen(port, () => {
    console.log(`[Chakravyuh AI Security Gateway] Listening on port ${port}`);
  });
}

export default app;
