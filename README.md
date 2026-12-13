# Elenko

Node.js web app with **CouchDB**, run via **Docker**. The start page lists CouchDB documents that act as **Profiles** for "Elenko databases" (to be implemented later as sets of CouchDB documents).

A description of the project with screenshots and an architecture overview can be found at [www.elenko.eu](https://www.elenko.eu/index.html)

## Quick start

### First install with Docker

Clone the repository, build the app image, and start **both** services (`couchdb` and `app`):

```shell
git clone https://github.com/elenko-db/elenko-node.git
cd ./elenko-node
docker compose build --no-cache app
docker compose up
```

Open **http://localhost:3000** in your browser (you may be redirected to `/setup` or `/login`).

**Two different `admin` accounts**

| | CouchDB | Elenko (application login) |
| --- | --- | --- |
| Default on a **new** data volume | user `admin`, password `admin` | user `admin`, password `admin` |
| Purpose | Database server | User account stored in CouchDB |

They are not the same password after setup: you set each one in its own step below.

**1. CouchDB administrator password** (if prompted at `/setup`)

- On a new CouchDB volume, the current CouchDB password is **`admin`**.
- Change it from **`admin`** to a strong password you choose.
- This is the CouchDB server user, not your Elenko login.

**2. Elenko administrator (first application login)**

- Sign in with **`admin`** / **`admin`** (no key file on this first login).
- Complete **Initial administrator setup**: set a **new Elenko password** for `admin` and **download** **`elenko-admin.key`**.
- Store the `.key` file safely. Later sign-ins usually require **username + Elenko password + this key file** (key-based login is on by default).

**Endpoints**

- **App:** `http://localhost:3000`
- **CouchDB / Fauxton:** `http://localhost:5984` (CouchDB credentials from step 1)

**Reset to an empty slate** (deletes all CouchDB data and Elenko content for this compose project):

```shell
docker compose down -v
```

Then run `docker compose up --build` again and repeat the setup steps above.

**Notes**

- Run **`docker compose up`** (not only `docker build`) so CouchDB starts too. The app container uses host name **`couchdb`**, not `127.0.0.1`.
- CouchDB data lives in a Docker volume (`<project>_couchdb_data`). Reinstalling in another folder with the **same** project name reuses that volume (existing passwords and keys). Use a new folder name or `docker compose down -v` for a truly fresh install.
- Only one stack can use container name **`elenko-couchdb`** and host port **5984** at a time.
- If you see `ECONNREFUSED 127.0.0.1:5984`, pull the latest code and run `docker compose build --no-cache app` again.

Shorthand after you already have a clone:

```shell
docker compose up --build
```

### Optional: HTTPS with Caddy (server.elenko.eu)

For a public server with the DNS name `server.elenko.eu` pointing to your host:

1. Ensure ports **80** and **443** are open on the host (firewall / security groups).
2. Create a `Caddyfile` next to `docker-compose.yml`:

   ```caddy
   server.elenko.eu {
       reverse_proxy app:3000
   }
   ```

3. Use the optional `docker-compose.caddy.yml` file to run Caddy as a reverse proxy with automatic Let's Encrypt certificates:

   ```bash
   # Without HTTPS (dev/local)
   docker compose up --build

   # With HTTPS via Caddy (server)
   docker compose -f docker-compose.yml -f docker-compose.caddy.yml up -d --build
   ```

When Caddy is enabled, you can access the app at `https://server.elenko.eu`. The app itself continues to listen on port 3000 inside Docker; Caddy terminates TLS and proxies requests to `app:3000`.

## Project layout

| Path               | Purpose                                                      |
| ------------------ | ------------------------------------------------------------ |
| `docker-compose.yml` | CouchDB + Node.js app services                             |
| `docker-compose.caddy.yml` | Optional Caddy reverse proxy (HTTPS)                |
| `Dockerfile`       | Node.js app image                                            |
| `server.js`        | Express web server; creates DB, indexes, auth, and serves UI |
| `package.json`     | Dependencies: `express`, `express-session`, `nano` (CouchDB client) |

## Profile documents

Profiles are CouchDB documents in the `elenko` database with:

- **`type`**: `"elenko_profile"`

Optional fields shown on the start page: `name`, `description`, `createdAt`.

You can add or edit profile documents in the CouchDB UI (Fauxton at `http://localhost:5984/_utils`) or via the CouchDB API. Elenko databases (as collections of CouchDB documents) are built on top of these profiles using **entries** (CouchDB documents with `type: "elenko_record"`).

## Authentication & roles

The application is protected by a simple login system with **users stored in CouchDB**:

- On first start, an **admin user** is seeded:
  - **Username**: `admin`
  - **Password**: `admin`
  - **Role**: `admin`
- Passwords are stored as PBKDF2 hashes with a per-user salt (not in plain text).
- The seeded admin must complete **Initial administrator setup** (new password and **`elenko-admin.key`** download) before using the app; see [First install with Docker](#first-install-with-docker).
- By default, **key-based login** is required for sign-in once a key file is registered (`elenko-username.key`).

### Roles

- **admin**
  - Full access to the application.
  - Can **view/edit/delete profiles**.
  - Can **view all documents**, manage **pending deletions**, and use the **“Marked for deletion”** flows.
  - Can **create new users** (admin or user) and **change own password**.

- **user**
  - Can **see the list of profiles** and open a profile’s **Elenko database** page.
  - Can **view, create, and edit entries** (CouchDB documents with `type: "elenko_record"`).
  - **Cannot** view/edit/delete profiles.
  - **Cannot** see “Marked for deletion”, “All documents”, or the **create user** page.

### Login URLs

- **Login**: `GET /login`  
  - Form fields: `username`, `password`, optional **key file** (required after initial setup when key enforcement applies)
- **Initial admin setup**: `GET /account/initial-setup` (after first successful login as seeded `admin`)
- **Logout**: `GET /logout`
- **Change password** (logged-in users): `GET /account/change-password`
- **Create user** (admins only): `GET /account/users/create`

If you access any app page without being logged in, an **“Login required”** error page is shown with a link to `/login`.

## Run without Docker

1. Install Node.js 18+ and run CouchDB locally (e.g. on port 5984, user/pass `admin`/`admin`).
2. In the project directory:

   ```shell
   npm install
   npm start
   ```

3. Open `http://localhost:3000/setup` on first run (CouchDB bootstrap), then `http://localhost:3000`.

### AlmaLinux / RHEL (systemd)

From a clone or copy of this repository:

```shell
sudo chmod +x install/install-almalinux.sh install/upgrade-almalinux.sh
sudo ./install/install-almalinux.sh --install-dir "$(pwd)"
```

See `install/README-almalinux.txt` for options, upgrade, and firewall notes.

Environment variables (optional):

- `PORT` – server port (default `3000`)
- `COUCHDB_URL` – e.g. `http://admin:admin@localhost:5984`
- `COUCHDB_DB` – database name (default `elenko`)
- `ELENKO_CONFIG_DB` – config database (default `elenko_config`)

