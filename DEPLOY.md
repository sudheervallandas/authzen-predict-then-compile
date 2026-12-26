# Hosting a public demo

This puts the PDP on a public HTTPS URL, which is what the OpenID AuthZEN interop listing needs. The host terminates HTTPS for you. Pick one of the two options below. Either takes a couple of minutes of clicking or typing, plus the build.

Both configs run the PDP in **todo mode**, because that is the mode the interop tests check. Both also turn on the public demo limits: request bodies over 64 KiB get 413, and one client IP gets at most 300 requests a minute before it gets 429 with `Retry-After`. `GET /healthz` is never rate limited, so the host's health checks keep working.

The image runs as a non-root user, listens on `PORT`, and has no secrets baked in. Leave `AUTHZEN_API_KEY` unset for the interop tests, since the runner doesn't send a key by default.

## Option 1: Render (free plan)

1. Use the GitHub repository `sudheervallandas/authzen-predict-then-compile` after `Dockerfile` and `render.yaml` are on the branch you deploy.
2. In the [Render Dashboard](https://dashboard.render.com), click **New > Blueprint** and pick this repository. Render reads `render.yaml`.
3. Apply it. When the deploy finishes, Render shows a URL like `https://authzen-predict-then-compile.onrender.com`.

Without a Blueprint: **New > Web Service**, pick the repository, choose **Docker** as the runtime and the **Free** plan, set the health check path to `/healthz`, and add the environment variables listed in `render.yaml`.

Free Render services sleep after 15 minutes without traffic, and the next request takes about a minute to wake them. Open `/healthz` once before running the interop tests.

Optional: set `AUTHZEN_PUBLIC_URL` to the assigned https URL so `/.well-known/authzen-configuration` names that URL.

## Option 2: Fly.io

Fly.io asks for a card, and its free plan covers a small monthly usage credit. The config uses the smallest machine and stops it when idle.

```bash
fly auth login
fly launch --copy-config --no-deploy   # uses fly.toml; choose a unique app name if the default is taken
fly deploy
```

The URL is `https://<app-name>.fly.dev`.

## Check the deployment

```bash
curl -s https://YOUR-URL/healthz
# {"status": "ok", "mode": "todo"}

curl -s https://YOUR-URL/.well-known/authzen-configuration
```

If `mode` is `agent`, set `AUTHZEN_MODE=todo` and redeploy.

## Run the official interop runner against the live URL

From a checkout of [openid/authzen](https://github.com/openid/authzen):

```bash
cd interop/authzen-todo-backend
yarn && yarn build
yarn test https://YOUR-URL authorization-api-1_0-02 console
yarn test https://YOUR-URL authorization-api-1_0-02 markdown
```

Draft 02 has 43 checks: 40 single evaluations and 3 batch evaluations. The markdown output is the table that goes on the results page. The runner sends 43 requests in a row, well under the 300 per minute limit.

## Demo settings

| Variable | Default | Public demo configs |
|---|---|---|
| `AUTHZEN_MODE` | `agent` | `todo` |
| `AUTHZEN_MAX_BODY_BYTES` | `1048576` | `65536` |
| `AUTHZEN_RATE_LIMIT` | `0` (off) | `300` requests per IP |
| `AUTHZEN_RATE_WINDOW` | `60` seconds | `60` |
| `AUTHZEN_TRUST_PROXY` | off | `1` |
| `AUTHZEN_CORS_ORIGINS` | none | `*` |

`AUTHZEN_TRUST_PROXY=1` makes the rate limit use the client address the host's proxy reports (the last `X-Forwarded-For` entry, or `Fly-Client-IP` on Fly.io). Leave it off when clients connect directly, because they could otherwise forge those headers.

CORS isn't needed for the interop listing. The official runner and the Todo backend call the PDP from a server, not from a browser. `AUTHZEN_CORS_ORIGINS` is there for browser tools: set it to `*` or to a comma-separated list of origins such as `https://authzen-interop.net`. With it unset, the PDP sends no CORS headers.

The rate limit is kept in memory on one instance. It resets when the instance restarts, and it isn't shared across instances.
