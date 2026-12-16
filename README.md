# BizPulse

Customer records, risk levels, revenue from imported transactions, and CSV export.

## Run with Docker
Copy `.env.example` to `.env`, set a strong `SECRET_KEY`, then `docker compose up --build` and open http://localhost:8080. Use HTTPS in front of it for real use.

## Run locally
- Backend: `cd backend && pip install -r requirements.txt && python app.py`
- Frontend: `cd frontend && npm install && npm run dev`
- Tests: `cd backend && python -m pytest`

## Transactions CSV
Columns `order_id,date,amount` with dates as YYYY-MM-DD. Re-importing an order_id replaces it.

## Known limits
No pagination, no frontend tests, login limits are per server process.

## ML churn prediction

BizPulse includes a workspace-scoped Logistic Regression churn model. To use it:

1. Install backend dependencies with `pip install -r backend/requirements.txt`.
2. Open **Analytics** and download the churn training CSV template.
3. Fill it with historical customer records whose churn outcome is known. Do not use invented labels or current manually assigned risk categories as churn outcomes.
4. Upload the labelled CSV and choose **Train & evaluate model**. The API uses a stratified 75/25 train/test split and reports accuracy, precision, recall, F1 and ROC-AUC on the held-out test set.
5. Choose **Predict saved customers** to score the customers in the current workspace.

Required training columns: `health_score`, `days_inactive`, `orders`, `spend`, `tenure_months`, `plan`, `churned`. `churned` accepts 1/0, true/false, yes/no, or churned/retained. At least 30 valid rows and at least 5 examples from each outcome class are required. Keep feature definitions and units consistent between the historical dataset and customer records. The model and its evaluation summary are stored per workspace in SQLite. The app does not automatically overwrite the manually maintained customer risk field.

The template contains headers only: train with real, representative, labelled historical outcomes before relying on predictions. Small or unrepresentative datasets can produce misleading metrics.


## Universal CSV analytics

Open **Data sources → Universal CSV analytics** to profile a CSV that is not necessarily a customer import. The analyzer reports row and column counts, missing cells, duplicate rows, basic data-quality score, numeric summaries and histograms, categorical value frequencies, Pearson correlations for numeric columns, automated observations, and a small data preview.

The analyzer accepts UTF-8 CSV files up to the API's 8 MB request limit, with up to 100 columns. It profiles at most 50,000 non-empty data rows. Duplicate column names are rejected. This feature analyses the upload in the request and does not save it as customer records or persist the uploaded dataset. The quality score is a basic structural indicator, not a certification of data correctness.

## Deploy frontend to Vercel

See [`VERCEL_DEPLOYMENT.md`](VERCEL_DEPLOYMENT.md) for the supported deployment layout: Vercel hosts the Vite frontend; Render hosts Flask with a persistent disk for the existing SQLite database. Set `VITE_API_BASE_URL` on Vercel and `CORS_ORIGINS` on Render.
