# Airspace — Secure Cloud Storage System Using Python and Cloud Technology

Airspace is a Flask web application for uploading, listing, downloading, and deleting private files. It uses SQLite for account and file metadata and a private Supabase Storage bucket for encrypted file contents.

## Features

- Registration and sign-in with Werkzeug password hashing
- Per-account random encryption keys; each file is encrypted with Fernet before upload
- Private Supabase bucket access routed through the authenticated Flask application
- Owner-scoped file listing, download, and deletion
- CSRF-protected state-changing forms, secure session-cookie defaults, support for any file type, and per-file upload limits
- Single-use, signed password-reset links that expire after 30 minutes and are delivered through configured SMTP
- Optional authenticator-app two-factor sign-in (TOTP), with encrypted TOTP secrets and a database-backed 15-minute lock after five incorrect codes
- Per-account security activity for sign-ins, failures, password resets, two-factor changes, folder deletions, and file uploads/deletions
- Successful-sign-in email alerts when SMTP is configured
- User-created folders, file search, folder filtering, and sort-by-name/size/date
- A 30-day recycle bin with restore, individual permanent deletion, and empty-bin controls
- Password-protected file links that expire after 24 hours, allow unlimited downloads until expiry, and can be revoked
- Homepage overview explaining password hashing, account authentication, file encryption, and internet/cloud deployment requirements

## Requirements

- Python 3.10 or newer
- A Supabase project and a private Storage bucket
- VS Code and a modern web browser
- SMTP credentials for password recovery

## Setup

1. Create a private bucket in Supabase Storage (the default name is `airspace-vault`). Do not make the bucket public.
2. Create a Python virtual environment and install the dependencies:

   ```powershell
   py -m venv .venv
   .\.venv\Scripts\Activate.ps1
   pip install -r requirements.txt
   ```

3. Copy `.env.example` to `.env`. Set the Supabase project URL, service-role key, and bucket name. Never expose the Supabase service-role key in browser code or commit `.env`.
4. Generate two independent secrets:

   ```powershell
   py -c "import secrets; print(secrets.token_urlsafe(48))"
   py -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
   ```

   Put the first value in `FLASK_SECRET_KEY` and the second in `DATA_ENCRYPTION_KEY`. Keep the encryption key backed up securely: if it is lost, existing files cannot be decrypted.
5. Set SMTP settings in `.env` to enable password reset emails. The reset link expires after 30 minutes.
6. Start the development server:

   ```powershell
   py app.py
   ```

7. Open <http://127.0.0.1:5000>.

The vault accepts any file extension, including files without extensions and empty files. Image examples include JPG, PNG, GIF, WebP, SVG, HEIC and TIFF; video examples include MP4, MOV, AVI, MKV, WebM and 3GP. These are examples, not an extension allowlist. Select up to 10 files per upload; each file can be up to 100 MB by default (adjust `MAX_UPLOAD_MB` to change the per-file limit).

For an offline demo without Supabase credentials, explicitly set `STORAGE_BACKEND=local` in `.env`. Files remain encrypted and are stored under `instance/storage` by default; the vault clearly labels this mode as local. For cloud uploads, set `STORAGE_BACKEND=supabase` and provide valid Supabase credentials.

Run the focused application tests with `py -m unittest discover -s tests`.

## Free Render deployment

GitHub Pages only serves static sites and cannot run this Flask application. The included `render.yaml` prepares it for Render's free web-service plan; the service may sleep when idle and its local filesystem is not persistent. Use Supabase Storage **and** a persistent PostgreSQL database so uploaded files and user accounts survive service restarts.

1. Create a GitHub repository and push this project. Keep `.env`, `airspace.db`, and `instance/` out of Git; `.gitignore` already excludes them. Never publish service-role keys, passwords, or encryption keys.
2. In Supabase, create a project and a private Storage bucket named `airspace-vault`. Copy the project URL, service-role key, and PostgreSQL connection string from the project dashboard. Use the connection string's direct or session-pooler URI; do not use a transaction-pooler URI for this application's session-based SQLAlchemy connection.
3. Generate an encryption key locally with `py -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Store it securely; losing it makes already encrypted files unrecoverable.
4. In Render, choose **New → Blueprint**, connect the GitHub repository, and deploy its `render.yaml`.
5. In the Render service environment, set `DATA_ENCRYPTION_KEY`, `DATABASE_URL`, `SUPABASE_URL`, and `SUPABASE_SERVICE_ROLE_KEY`. Paste secrets directly into Render's environment settings, never into GitHub or chat. For `DATABASE_URL`, use `postgresql://...` or `postgres://...`; the app selects the psycopg 3 driver.
6. Wait for Render's `/health` check to pass, then open the Render service URL and register an account.

Password-reset email is optional; configure SMTP variables in Render if that feature is needed. Free-tier quotas, sleep behavior, and provider policies can change; check the providers' current dashboards before relying on the service for important files.

## Account security features

After signing in, open **Security** to enable TOTP two-factor authentication with an authenticator app. Add the displayed setup key to the app and confirm a current six-digit code. The setup secret is encrypted at rest with `DATA_ENCRYPTION_KEY`; five incorrect codes trigger a 15-minute lock per account, enforced in the database. Keep the authenticator device available: password reset does not bypass two-factor verification. Configure SMTP (`SMTP_HOST`, `SMTP_USERNAME`, `SMTP_PASSWORD`, and `SMTP_FROM`) to receive successful-sign-in email alerts; recent account events remain available on the Security page even without SMTP.

## File organization, recovery, and sharing

Create folders in the vault and assign individual files to them. Delete a folder from its chip in the vault; files inside it are kept and become unfiled. Search by file name, filter by folder (including unfiled items), or sort by date, name, or size. Deleting a file moves its encrypted object to the recycle bin, where it can be restored or permanently removed. Items older than 30 days are eligible for permanent deletion and are purged when the vault or recycle bin is next opened; use **Empty recycle bin** to delete retained items immediately.

To share a file, enter a separate password of at least eight characters in that file's Share field. The share URL is shown once after creation, expires after 24 hours, and supports unlimited downloads until it expires. Give the recipient the URL and password through separate channels. Share passwords are stored as password hashes; five incorrect attempts lock the link for 15 minutes. Links can be revoked from **Shares**, and moving a file to the recycle bin revokes all its active links. Anyone with both the share URL and its password can download the file before the link expires.

Share links must use a public internet address to work for recipients. A local link such as `http://127.0.0.1:5000/...` or `http://localhost:5000/...` only works on the computer running the app and cannot be opened by someone receiving it in WhatsApp. Deploy the app first. On Render, the public service URL is used automatically; for another host or a custom domain, set `PUBLIC_BASE_URL` to the site's HTTPS origin (for example, `https://vault.example.com`, without a trailing path). Send the share password separately from the URL.

## Production notes

Run behind a production WSGI server and HTTPS reverse proxy; set `COOKIE_SECURE=true`. Use a managed database rather than SQLite for concurrent production deployments. Restrict and rotate the Supabase service-role key, configure backups and recovery tests, and monitor storage usage. Keep both secrets outside source control and protect independent backups.

Files are encrypted at the application server before reaching Supabase, and authenticated requests are authorized against the owner recorded in the database. This is **server-side encryption**, not end-to-end encryption: the application server handles plaintext while uploading/downloading. Protect the server and its encryption key accordingly. Permanently deleting a file removes its object from the bucket; it does not guarantee immediate removal from provider backups or disaster-recovery systems.
