# REST2MCP

REST2MCP is a PHP MCP server that exposes one OAuth2 REST API to an AI agent. On every request it reads `api.json` and turns the declared grants and endpoints into tools. It does not generate code from that file.

The agent can exchange tokens and call only the methods, paths, and parameters you list. Access tokens stay on the server.

## Security model

The process is a locked bridge, not an open HTTP proxy.

- The MCP endpoint requires `Authorization: Bearer <MCP_GATEWAY_TOKEN>`. Leave this unset and every HTTP request is rejected. Set `MCP_ALLOW_UNAUTHENTICATED=1` only for a process bound to localhost.
- Browser requests must send an `Origin` of localhost, or an origin listed in `MCP_ALLOWED_ORIGINS`. This blocks DNS rebinding.
- Upstream calls are pinned to `base_url`. Paths, methods, and parameters that are not in `api.json` are rejected. Path values cannot contain slashes, dots-as-segments, or encoded separators. Redirects are not followed, so a bearer token cannot be sent to another host.
- String parameters must match the regular expression you declare, and the match is against the whole value.
- Client secrets belong in the environment (`source: "env"`). The model never receives them, and they are not written into tool definitions.
- The password grant is supported because many existing APIs still use it. The password is forwarded once to the token endpoint and is not stored or logged. It does appear in the tool call the agent makes, so prefer `client_credentials` or a `refresh_token` stored in the environment when the API allows it.
- Tokens are encrypted at rest in `var/` with a key created on first use. Tool results never include `access_token` or `refresh_token`. A session id only works with the same gateway credential that created it.
- TLS certificates are verified. `REST2MCP_INSECURE_TLS=1` disables verification only for localhost.

Point the web server at `public/`. `api.json`, `.env`, and `var/` live outside that directory. The built-in server must be started with `-t public`. Do not point a document root at the repository root.

## Configure

```powershell
copy .env.example .env
php -r "echo bin2hex(random_bytes(32)), PHP_EOL;"
```

Put that value in `MCP_GATEWAY_TOKEN`. Put the API's client id and secret in `API_CLIENT_ID` and `API_CLIENT_SECRET`.

Then edit `api.json`:

- `base_url` is the API origin. `https` is required except for `localhost`, `127.0.0.1`, and `::1`.
- `oauth.token_path` is the token endpoint on that same origin, for example `/oauth/token`.
- `oauth.grants.client` is the client-credentials grant. With `source: "env"` the server fetches this token by itself when a tool needs it.
- `oauth.grants.user` is the resource-owner password grant. `use_client_auth: true` sends the env client id and secret with the user's username and password, using HTTP Basic when `client_auth` is `basic`.
- Each endpoint lists `methods`, an `auth` grant (`client`, `user`, or `none`), and parameters. `in` is `path`, `query`, or `body`. A path placeholder such as `{_id}` needs a required path parameter of the same name. Body parameters are allowed only when every method on that endpoint is `POST`, `PUT`, or `PATCH`. Split a GET and a POST into two endpoint objects when the POST needs a JSON body.

A JSON body field looks like this:

```json
{
  "name": "email",
  "in": "body",
  "type": "string",
  "pattern": "^\\S+@\\S+$",
  "required": true,
  "description": "Address of the new user."
}
```

`pattern` is required for strings. It is matched against the entire value. `integer` parameters take `minimum` and `maximum`.

`grant_type` may be `client_credentials`, `password`, or `refresh_token`. A refresh-token grant whose `refresh_token` parameter has `source: "env"` is exchanged by the server. The model does not see the token.

## Run

HTTP, bound to localhost:

```powershell
php -S 127.0.0.1:8080 -t public public/router.php
```

The MCP endpoint is `http://127.0.0.1:8080/`. `POST` speaks [Streamable HTTP](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports). Protocol revisions `2025-03-26`, `2025-06-18`, and `2025-11-25` use `initialize` and `Mcp-Session-Id`. Revision `2026-07-28` is stateless: send `MCP-Protocol-Version`, `Mcp-Method`, and `Mcp-Name` with `_meta`.

stdio, for a client that launches the process:

```powershell
php bin/mcp.php
```

stdio does not use the gateway token. The operating-system user who can launch the process is the trust boundary. Keep `API_CLIENT_SECRET` in that process environment.

Example client entry:

```json
{
  "mcpServers": {
    "example-api": {
      "command": "php",
      "args": ["D:/Git/REST2MCP/bin/mcp.php"],
      "env": {
        "API_CLIENT_ID": "your-client-id",
        "API_CLIENT_SECRET": "your-client-secret"
      }
    }
  }
}
```

For the HTTP transport, send the gateway token on every request:

```json
{
  "mcpServers": {
    "example-api": {
      "url": "http://127.0.0.1:8080/",
      "headers": {
        "Authorization": "Bearer your-gateway-token"
      }
    }
  }
}
```

## Tools the agent sees

For the sample file the tools are:

| Tool | What it does |
| --- | --- |
| `oauth_authenticate` | Exchanges a grant and stores the token. For `user`, pass `username` and `password`. For `client`, the server already has the credentials. |
| `oauth_status` | Reports whether a grant is signed in, the scope, and the expiry. No token. |
| `oauth_logout` | Deletes stored tokens. |
| `get_user`, `post_user` | `GET` or `POST /user/{_id}` with the user grant. |
| `get_users`, `post_users` | `GET` or `POST /users` with optional `limit`. |

`GET` and `HEAD` tools are marked read-only. `DELETE` and `PUT` are marked destructive. The client decides how to confirm those calls.

Editing `api.json` changes the tool list on the next request. Reconnect the client if it cached `tools/list`.

## Tests

```powershell
php tests/run.php
```

The tests use a fake HTTP client. They check the allowlist, token redaction, encrypted storage, session binding, redirects, and both MCP protocol eras.
