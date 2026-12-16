# BizPulse deployment: Vercel frontend + persistent Flask API

This project is configured for a Vercel-hosted React/Vite frontend and a Flask API hosted on Render with a persistent disk. This keeps the existing SQLite database and avoids putting the database on Vercel's ephemeral serverless filesystem.

## 1. Deploy the API first (Render)

1. Push this repository to GitHub.
2. In Render, choose **New → Blueprint** and select the repository. Render reads `render.yaml`.
3. Create the `bizpulse-api` web service. The blueprint provisions a persistent disk at `/var/data` and stores SQLite at `/var/data/bizpulse.db`.
4. In the service environment settings, set `CORS_ORIGINS` to the exact Vercel origin once the frontend is deployed (for example `https://your-project.vercel.app`; no trailing slash). For an initial test you can set the final expected Vercel origin before deploying the frontend.
5. Wait for the service to become Live. Verify `https://YOUR-API.onrender.com/api/health` returns JSON with `status: ok`.

## 2. Deploy the frontend (Vercel)

1. In Vercel, import the same GitHub repository.
2. Set **Root Directory** to `frontend`.
3. Framework preset: **Vite**. Build command: `npm run build`. Output directory: `dist`.
4. Add environment variable `VITE_API_BASE_URL` with the API origin, e.g. `https://YOUR-API.onrender.com` (no trailing slash). Add it for Production and Preview as appropriate.
5. Deploy. Vercel rebuilds the frontend with this API URL.
6. Copy the deployed Vercel origin and set Render's `CORS_ORIGINS` to that exact origin. Redeploy/restart the API after changing it.

## 3. Smoke-test

- Open the Vercel URL and create an account (password must be at least 12 characters).
- Sign out and sign back in.
- Add a customer and refresh the page.
- Import a customer CSV and test Universal CSV analytics.
- Train churn only with real labelled historical data meeting the documented minimum sample requirements, then test predictions.
- Restart/redeploy the API and verify customers and trained model are still present; the Render disk should persist the SQLite file.

## Important

- Do not deploy the Flask API as a Vercel Function while relying on local SQLite: serverless local files are not durable across instances. The included Render service is the persistent backend companion for this Vercel frontend.
- The SQLite database and pickled scikit-learn model are stored on the Render persistent disk. Only deploy trusted application code because pickle data must be trusted.
- Set a unique strong `SECRET_KEY`; the Render Blueprint generates one automatically.
- The included CORS setting is intentionally explicit. Set it to the exact deployed frontend origin; do not use `*` for a production app.
- PDF reports and PostgreSQL are not part of this project.
