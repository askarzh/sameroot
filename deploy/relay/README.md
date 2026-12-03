# Running your own relay

Nodes reach each other directly when they can, and through an iroh relay when they
can't, e.g. on networks that allow only TCP 443. n0's public relays are the default;
this directory runs your own, behind any TLS-terminating reverse proxy.

- **Relay:** `compose.yaml` runs `iroh-relay` 1.4.1 (built on the host) with
  `relay.toml`, listening on port 3340 inside its network (no ports published).
- **Network:** `compose.yaml` joins the external Docker network `web`, which the
  reverse proxy also joins. Docker Compose does not create an external network.
  Create it once, if it is not there:

  ```bash
  docker network inspect web >/dev/null 2>&1 || docker network create web
  ```

  If your proxy uses a network with another name, put that name in `compose.yaml`.
- **TLS:** point your proxy at `https://relay.example.org` →
  `sameroot-relay-relay-1:3340`.
- **Access:** the table `[access]` in `relay.toml` has an `allowlist` of endpoint ids.
  Only these nodes can use the relay. Remove the table to serve anyone.
- **Nodes:** `SAMEROOT_RELAY=https://relay.example.org samerootd`.

Check: `curl https://relay.example.org/ping` → `200`.

## Adding a node to the allowlist

1. On the new node, run `sameroot status`. The line `endpoint` gives its endpoint id.
2. Add the id as a string to `allowlist` in `relay.toml`:

   ```toml
   [access]
   allowlist = [
       "<endpoint id of node A>",
       "<endpoint id of the new node>",
   ]
   ```

3. Restart the relay, so that it reads the file again:

   ```bash
   docker compose restart relay
   ```

A restart drops the relay connections for a few seconds. The nodes connect to the
relay again on their own. Nodes that have a direct path to each other do not need
the relay for it.

Keep a backup of `relay.toml`. A node with a new `endpoint.key` has a new endpoint id,
so add the new id to the allowlist.
