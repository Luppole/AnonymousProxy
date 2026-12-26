# AnonymousProxy

A small local HTTP/HTTPS proxy that removes or replaces the request headers that identify you. It uses only the Python standard library.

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

Change the address, port and logging in `config.ini`.

## What it does

- **HTTP:** replaces `User-Agent` and removes headers such as `X-Forwarded-For`, `Forwarded`, `Via` and `X-Real-IP`.
- **HTTPS:** opens a tunnel with `CONNECT` and passes the encrypted bytes through untouched.

## What it doesn't do

- **It doesn't hide your IP address.** It runs on your own computer, so sites still see your address.
- **It can't change headers inside HTTPS.** That traffic is encrypted between your client and the site, and the proxy doesn't decrypt it.
- **It has no password.** Keep it on `127.0.0.1`, so other computers can't use it.

## Tests

```bash
python -m unittest -v
```

The tests run real requests through the proxy to local HTTP and HTTPS servers. The HTTPS test needs `openssl`.
