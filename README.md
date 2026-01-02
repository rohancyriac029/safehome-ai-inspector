# SafeHome AI Inspector - Cloud Edition

AI-powered building inspection assistant using Snowflake Cortex AI.

## Features
- 🔍 AI Vision Analysis using Claude 3.5 Sonnet
- 📚 RAG-powered repair protocols from knowledge base
- 🔒 Privacy-first Ghost Mode for secure image deletion
- 📊 Professional inspection reports

## Setup

### 1. Create a GitHub Repository
Push this folder to a new GitHub repository.

### 2. Deploy to Streamlit Community Cloud
1. Go to [share.streamlit.io](https://share.streamlit.io)
2. Sign in with GitHub
3. Click "New app"
4. Select your repository
5. Set main file path to `streamlit_app.py`
6. Click "Deploy"

### 3. Configure Secrets
After deployment, go to your app settings and add secrets:

```toml
[snowflake]
account = "your-account-identifier"
user = "your-username"
password = "your-password"
warehouse = "HACKATHON_WH"
database = "INSPECTION_DB"
schema = "APP_SCHEMA"
role = "ACCOUNTADMIN"
```

## Local Development

1. Create `.streamlit/secrets.toml` from the example file
2. Install dependencies: `pip install -r requirements.txt`
3. Run: `streamlit run streamlit_app.py`

## Requirements
- Snowflake account with Cortex AI access
- The database setup from `setup.sql` must be run first
