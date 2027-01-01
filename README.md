# AnonymousProxy

A small local HTTP/HTTPS proxy that removes or replaces the request headers that identify you. It can also send your traffic through Tor and refuse trackers. It uses only the Python standard library.

## Usage

Requires Python 3.10 or later.

```bash
git clone https://github.com/luppole/AnonymousProxy.git
cd AnonymousProxy
python proxy.py
```

The proxy listens on `127.0.0.1:8888`. Try it from another terminal:

```bash
curl -x http://127.0.0.1:8888 http://example.com
curl -x http://127.0.0.1:8888 https://example.com
```

To use it in a browser, set `127.0.0.1` and port `8888` as the HTTP and HTTPS proxy in its network settings.

### See what it does

Open `http://127.0.0.1:8888` in your browser. The page shows how many requests were cleaned or blocked, which headers were hidden, and which trackers tried most often.

![The status page, with counters, hidden headers and blocked domains](docs/status.png)

The numbers are only in memory and start over with the proxy. The sites you visit are not recorded there, only the blocked ones.

### Settings

They live in `config.ini`. Each one has a comment there.

| Setting | What it does |
| --- | --- |
| `local_host`, `local_port` | Where the proxy listens. `--port` overrides the port. |
| `user_agent` | The browser to claim to be. Empty means a common version of Chrome. |
| `socks5` | A SOCKS5 proxy to send everything through. `--socks5` overrides it. |
| `block_file` | A file of domains to refuse, together with their subdomains. |
| `log_file`, `log_level` | Where and how much to log. |

### Hide your IP address with Tor

Start [Tor](https://www.torproject.org/), then:

```bash
python proxy.py --socks5 127.0.0.1:9050
```

Sites then see the address of a Tor exit instead of yours, and Tor looks up the host names, so your DNS server doesn't see them.

### Block trackers

Save a hosts file, such as one from [StevenBlack/hosts](https://github.com/StevenBlack/hosts), next to `config.ini` and put its name in `block_file`. Blocked requests get a `403`.

## What it does

- **HTTP:** replaces `User-Agent` and removes headers such as `X-Forwarded-For`, `Forwarded`, `Via` and `X-Real-IP`.
- **HTTPS:** opens a tunnel with `CONNECT` and passes the encrypted bytes through untouched.

## What it doesn't do

- **On its own, it doesn't hide your IP address.** It runs on your own computer, so sites see your address unless you use `socks5`.
- **It can't change headers inside HTTPS.** That traffic is encrypted between your client and the site, and the proxy doesn't decrypt it.
- **It has no password.** Keep it on `127.0.0.1`, so other computers can't use it.

## Tests

```bash
python -m unittest -v
```

The tests run real requests through the proxy to local HTTP and HTTPS servers. The HTTPS test needs `openssl`.
