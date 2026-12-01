# totp-service

A tiny, dependency free HTTP service that turns stored TOTP seeds into
current one-time codes (RFC 4226 / RFC 6238). It exists so an assistant can
fetch the current code for an account at sign-in time without ever seeing
or storing the seed itself.

The service is a handful of Python standard library files. There are no
third party dependencies to audit.

## Security model

- Seeds are entered directly into the service by the owner (API call or by
  editing the data file). They are stored in one JSON file on a Docker
  volume, kept at file mode 0600, and are never returned by any endpoint
  and never written to logs.
- Every API call except `GET /health` requires
  `Authorization: Bearer <API_TOKEN>`. The service refuses to start if
  `API_TOKEN` is not set. The single exception is creating a placeholder
  entry with a name-only `POST /accounts` body, which stores no seed,
  returns no code, and never alters an existing entry (see the API
  section below).
- Callers only ever receive the current code for an account. Codes expire
  within 30 seconds.
- Run it on a private network only (LAN or VPN). Anyone who can call this
  service and also has an account password has full access to that account,
  so protect the token like a password and only store seeds for accounts
  where that trade off is acceptable. Never banking or primary email.

## Run it

```sh
cp .env.example .env   # or create .env with API_TOKEN=<long random value>
docker compose up -d
```

Or pull the published image:

```sh
docker run -d --name totp-service --restart unless-stopped \
  -e API_TOKEN='<long random value>' \
  -p 8765:8765 \
  -v totp-data:/data \
  <dockerhub-user>/totp-service:latest
```

## Behind Traefik (labels)

To serve the UI and API at `https://totp.charleslu.net`, internal access
only, the container joins the shared `common` network and carries these
labels (matching the other internal services: `websecure` entrypoint and
the `chain-noauth-local` middleware chain, which whitelists local IPs and
adds security headers):

```yaml
    networks:
      - common
    labels:
      - "traefik.enable=true"
      - "traefik.docker.network=common"
      - "traefik.http.routers.totp.rule=Host(`totp.charleslu.net`)"
      - "traefik.http.routers.totp.entrypoints=websecure"
      - "traefik.http.routers.totp.tls=true"
      - "traefik.http.routers.totp.middlewares=chain-noauth-local@file"
      - "traefik.http.services.totp.loadbalancer.server.port=8765"
```

with `common` declared as an external network in the stack. A local DNS
record for `totp.charleslu.net` must point at the Docker host.

## Browser UI

Open `http://host:8765/` in a browser. Paste the API token, and you can
add accounts (name plus base32 seed), watch the current codes count down,
and delete accounts. The page itself holds no data: it calls the API with
the token you paste, keeps the token only in the tab's session storage,
and never displays seeds.

## API

All examples use `TOKEN` for the API token.

Add an account (seed is the base32 secret from the TOTP setup, spaces and
lowercase are fine). A full `otpauth://` URI also works anywhere a seed is
accepted, in the API and in the browser UI: this is the format Bitwarden
stores TOTP secrets in, and its `digits`, `period` and `algorithm`
parameters are picked up automatically unless the request sets them
explicitly:

```sh
curl -X POST http://host:8765/accounts \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"name": "krisflyer", "seed": "JBSWY3DPEHPK3PXP"}'
```

Optional per account fields: `digits` (default 6), `period` (default 30),
`algorithm` (default `SHA1`; also `SHA256`, `SHA512`).

The `seed` itself is optional. Omit it to create a placeholder entry with
no seed stored; the entry then reports `"code": null` and
`"seed_set": false`. Set the seed later by posting the same name with a
seed, either from the browser UI or with another API call. This lets other
apps create entries under names they choose, ready to be filled in.

One call needs no token at all: a `POST /accounts` whose body holds only
a name, like `{"name": "krisflyer"}`. It creates the placeholder when the
name is new (201, `"created": true`) and changes nothing when the name
already exists (200, `"created": false`), so it can never wipe or replace
a stored seed. A body carrying a seed or any other field still gets a 401
without the token, and so does every other endpoint. This exists so an
app like a points tracker can register the account names it uses, while
the owner fills the seeds in later from the browser UI.

Get the current code:

```sh
curl http://host:8765/codes/krisflyer -H "Authorization: Bearer $TOKEN"
# {"account": "krisflyer", "code": "123456", "expires_in": 17}
```

List account names (never seeds):

```sh
curl http://host:8765/accounts -H "Authorization: Bearer $TOKEN"
```

Remove an account:

```sh
curl -X DELETE http://host:8765/accounts/krisflyer \
  -H "Authorization: Bearer $TOKEN"
```

## Development

```sh
python3 -m unittest discover -s tests -v   # RFC 6238 test vectors
API_TOKEN=dev PORT=8765 DATA_FILE=./data/seeds.json python3 -m app.main
```

## Publishing the image

Pushing to `main` runs the GitHub Actions workflow: it runs the test
vectors, then builds the image and pushes it to Docker Hub as
`<DOCKERHUB_USERNAME>/totp-service:latest`. The workflow needs two
repository secrets: `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` (a Docker
Hub access token, not the account password).
