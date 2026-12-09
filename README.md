# drop-n-forget

A tiny self-hosted file drop: upload a file, pick when it expires, and forget about it.

Everyone with the shared password sees **one list of all uploaded files** and can download straight from it. Files can optionally carry their own password, and they are deleted automatically when they expire. No user accounts, no database server: a single container with a folder of files and a SQLite index.

Built as a lightweight alternative to university "consigna" services and to tools like PsiTransfer or PicoShare, which either have no shared listing or require admin accounts to see it.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshot-dark.png">
  <img alt="drop-n-forget file list with upload zone, expiry selector and files with size, age and time left" src="docs/screenshot-light.png" width="800">
</picture>

> The web interface is in Spanish.

## Features

- **Shared listing**: name, size, upload time, time left and download count for every file. Relative times ("hace 2 h", "en 6 d") show the exact date on hover, and files expiring within a day are highlighted.
- **Drag-and-drop upload** with file name and size preview, a real progress bar, and a size check before sending.
- **Optional per-file password** (stored with scrypt), required to download or delete that file.
- **Expiry**: 1 day, 3 days or 1 week (default). Expired files and interrupted uploads are purged hourly.
- **Single shared access password**: no accounts. Sessions last 30 days.
- **Upload size limit** (100 MB by default), also enforced on the server before the file is written to disk.
- **Brute-force friction**: 1.5 s delay after every wrong password.
- **Proxy-aware**: the session cookie is marked `Secure` when the request arrives over HTTPS (`X-Forwarded-Proto`), and still works over plain HTTP on a LAN.
- **Light and dark themes** following the system setting, with a stacked layout on phones.
- **No build step, no external assets**: the whole UI is server-rendered HTML with inline CSS and a few lines of vanilla JS. Pages are marked `noindex`.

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
