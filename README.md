# shopify-webhook-validator

Verify **Shopify webhook HMAC signatures** (SHA256, base64) — the exact scheme
Shopify uses in the `X-Shopify-Hmac-SHA256` header. Dependency-free and uses
constant-time comparison so signature checks can't be timing-attacked.

> Original project. Drop it into any webhook endpoint (Flask, FastAPI, Node
> bridge, serverless) to reject forged Shopify calls.

## Usage

```python
from shopify_validator import validate_request

@app.post("/shopify/orders")
async def orders(request: Request):
    raw = await request.body()
    if not validate_request(dict(request.headers), raw, SHOPIFY_SECRET):
        raise HTTPException(401)
    # ... process the order
```

## Testing

```bash
pip install -e ".[dev]"
pytest
```

## License

MIT — see [LICENSE](LICENSE).

---

## Links

- 🌐 Website: [huggehub.com](https://www.huggehub.com)
- 💻 GitHub: [@astrodevit-creator](https://github.com/astrodevit-creator)
- 🔗 LinkedIn: [El Badaoui Hatim](https://www.linkedin.com/in/el-badaoui-hatim-it)
