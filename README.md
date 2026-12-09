# drop-n-forget

A tiny self-hosted file drop: upload a file, pick when it expires, and forget about it.

Everyone with the shared password sees **one list of all uploaded files** and can download straight from it. Files can optionally carry their own password, and they are deleted automatically when they expire. No user accounts, no database server: a single container with a folder of files and a SQLite index.

Built as a lightweight alternative to university "consigna" services and to tools like PsiTransfer or PicoShare, which either have no shared listing or require admin accounts to see it.

> The web interface is in Spanish.

## Features

- **Shared listing**: name, size, upload date, expiry date and download count for every file.
- **Optional per-file password** (stored with scrypt), required to download or delete that file.
- **Expiry**: 1 day, 3 days or 1 week (default). Expired files and interrupted uploads are purged hourly.
- **Single shared access password**: no accounts. Sessions last 30 days.
- **Upload size limit** (100 MB by default), enforced before the file is written to disk and checked in the browser before sending.
- **Brute-force friction**: 1.5 s delay after every wrong password.
- **Proxy-aware**: the session cookie is marked `Secure` when the request arrives over HTTPS (`X-Forwarded-Proto`), and still works over plain HTTP on a LAN.

## Quick start

```bash
git clone https://github.com/manuelespinosa/drop-n-forget.git
cd drop-n-forget
cp .env.example .env          # set DROPNFORGET_PASSWORD and DROPNFORGET_SECRET
mkdir -p data && sudo chown 1000:1000 data
docker compose up -d --build
```

Open `http://<host>:3020`.

For internet exposure, put it behind a reverse proxy with HTTPS (Nginx Proxy Manager, Caddy, Traefik…) and use a strong access password (12+ characters).

## Configuration

| Variable | Required | Default | Description |
|---|---|---|---|
| `DROPNFORGET_PASSWORD` | yes | | Shared password to view the list and upload |
| `DROPNFORGET_SECRET` | yes | | Key that signs session cookies. Changing it logs everyone out |
| `DROPNFORGET_MAX_MB` | no | `100` | Maximum file size in MB |
| `DROPNFORGET_DATA` | no | `/data` | Data directory inside the container |
| `TZ` | no | `Europe/Madrid` | Time zone used to display dates |

Change the password by editing `.env` and running `docker compose up -d` (a plain `docker restart` keeps the old values). If a value contains `$`, write it as `$$`.

## Data layout

```
data/
├── drop-n-forget.db   # SQLite index: name, size, dates, password hash, downloads
└── files/             # file contents, stored under random IDs
```

## Tests

End-to-end tests run inside the container against the live app. They create and delete their own files and leave everything else untouched:

```bash
docker exec -i drop-n-forget python - < tests/test_e2e.py
```

## Security notes

- Anyone with the access password can see file names and download unprotected files. Use per-file passwords for anything sensitive.
- Files are stored unencrypted on the server.
- There is no rate limiting beyond the per-request delay; keep the access password long.

## License

MIT
