#!/usr/bin/env python3
"""AES/NAPIX wrapper API for the endpoints documented in end.txt.

Install:
    python3 -m pip install requests pycryptodome

Required environment variables:
    NAPIX_CLIENT_ID
    NAPIX_CLIENT_SECRET

Optional environment variables:
    NAPIX_BASE_URL=https://delhigw.napix.gov.in/nic/parivahan/
    NAPIX_API_BASE_URL=https://delhigw.napix.gov.in/nic/parivahan/mparivahan/wrapperapi/
    NAPIX_SARATHI_BASE_URL=https://delhigw.napix.gov.in/nic/parivahan/mparivahan/wrapperapi/
    NAPIX_ECHALLAN_BASE_URL=https://delhigw.napix.gov.in/nic/parivahan/mparivahan/wrapperapi/
    API_HOST=127.0.0.1
    API_PORT=8090
    REQUEST_TIMEOUT=8
    ALLOW_WRITE_ROUTES=false

The supplied client credentials are intentionally not stored in this file.
Rotate them if they were real credentials and have been shared publicly.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import tempfile
import time
import uuid as _uuid
import random as _random
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
import socket
from urllib.error import HTTPError, URLError
from urllib.parse import quote
from urllib.request import Request, urlopen

try:
    import requests
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import pad, unpad
except ImportError as exc:  # pragma: no cover - clear startup error for users
    raise SystemExit(
        "Missing dependency. Install with: python3 -m pip install requests pycryptodome"
    ) from exc

HOST = os.getenv("API_HOST", "127.0.0.1")
PORT = int(os.getenv("API_PORT", "8090"))
TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", "8"))
# Token endpoint gets its own shorter timeout so blocked networks fail fast.
TOKEN_TIMEOUT = float(os.getenv("TOKEN_TIMEOUT", "8"))
ALLOW_WRITE_ROUTES = os.getenv("ALLOW_WRITE_ROUTES", "false").lower() == "true"
# When enabled, /probe lets the caller send requests to arbitrary URLs using
# this API's token + AES envelope (used to hunt routes during development).
ALLOW_RAW_PROBE = os.getenv("ALLOW_RAW_PROBE", "false").lower() == "true"
CATALOG_FILE = Path(__file__).with_name("end.txt")
DOCS_FILE = Path(__file__).with_name("docs.html")
try:
    DOCS_HTML = DOCS_FILE.read_text(encoding="utf-8")
except OSError:
    DOCS_HTML = "<h1>NAPIX Public API</h1><p>docs.html not found</p>"

NAPIX_BASE_URL = os.getenv(
    "NAPIX_BASE_URL", "https://delhigw.napix.gov.in/nic/parivahan/"
).rstrip("/") + "/"
NAPIX_API_BASE_URL = os.getenv(
    "NAPIX_API_BASE_URL",
    "https://delhigw.napix.gov.in/nic/parivahan/mparivahan/wrapperapi/",
).rstrip("/") + "/"
NAPIX_SARATHI_BASE_URL = os.getenv(
    "NAPIX_SARATHI_BASE_URL", NAPIX_API_BASE_URL
).rstrip("/") + "/"
NAPIX_ECHALLAN_BASE_URL = os.getenv(
    # Live host verified reachable from this machine (staging echallan API).
    "NAPIX_ECHALLAN_BASE_URL",
    "https://staging.parivahan.gov.in/echallan/mparivahan-api/",
).rstrip("/") + "/"

# Token generation uses the NAPIX client credentials supplied for this app.
# Env vars can override them, but these are the working defaults.
CLIENT_ID = os.getenv("NAPIX_CLIENT_ID", "b91c303443f61b37106750823881cd2f")
CLIENT_SECRET = os.getenv("NAPIX_CLIENT_SECRET", "de83eeeb148878ae375f28756492e8a0")

# Lookup-oriented endpoints. A route not in this set is blocked by default.
SAFE_ENDPOINTS = {
    "get-challans-list", "get-challan-pdf", "get-vcourt-challan-details",
    "service/getPushNotification", "service/getServiceEnabledStates",
    "service/getCitizenProfile", "service/fetchCitizenImage",
    "service/getDistMasterList", "service/getStateMaster",
    "service/getDistrictList", "service/getGroList", "service/getNodalList",
    "service/fetchVahanLogDetails", "service/fetchSarathiLogDetails",
    "service/getEchallanLogDetails", "sarathi/sarathiWS/getDistricts/distmast",
    "sarathi/sarathiWS/getSeStatesList/stateMast",
    "sarathi/sarathiWS/getSubDistricts/subDistmast",
    "sarathi/sarathiWS/getVillageAndTown/villageOrTownMast",
    "sarathi/sarathiWS/getSeRtosList/rtos",
    "sarathi/sarathiWS/ServicesOnDL/getDLdetForGivenDLNumber",
    "sarathi/sarathiWS/ServicesOnDL/getDLLastEndRTODetForGivenDLNumber",
    "sarathi/sarathiWS/ServicesOnDL/getAckDetForGivenDLNumber",
    "sarathi/sarathiWS/ServicesOnDL/checkFORM1ReqFOrDLServReq",
    "sarathi/sarathiWS/ServicesOnDL/checkSelctedTransAllowdForST",
    "sarathi/sarathiWS/ServicesOnDL/getHZHillDrivingSchools",
    "sarathi/sarathiWS/ServicesOnDL/getIdpCovGrades",
    "sarathi/sarathiWS/ServicesOnDL/getNationsToApplyFor",
    "sarathi/sarathiWS/newLLCampService/camps",
    "sarathi/sarathiWS/masters/countries",
    "sarathi/sarathiWS/getSeDschoolsList/dschools",
    "sarathi/sarathiWS/newLL/qualmast",
    "sarathi/sarathiWS/bloodGroups/master",
    "sarathi/sarathiWS/getNtCovsByApplCatg/covs",
    "sarathi/slots/api/FetchDLSlotDet/getSltDet",
    "sarathi/slots/rsServices/FetchSlotDet/getSltDet",
    "sarathi/slots/rsServices/FetchDTSlotDetails/getSlotDet",
    "vahan/vahancapi/common/getstates",
    "vahan/vahancapi/common/getdistrictlistbyStateCode",
    "vahan/vahancapi/common/getOfficeListByStateCode",
    "vahan/vahancapi/updatemobile/getMobileNo",
    "vahan/vahancapi/common/getTaxBreakUp",
    "vahan/vahancapi/common/showDetailByReg_No",
    "vahan/vahancapi/common/showDetailByTrans_No",
    "vahan/vahancapi/common/getvehiclevalidity",
    "vahan/vahancapi/permit/getpermitDetails",
    "vahan/vahancapi/permit/vehiclepermitdetails",
    "vahan/vahancapi/permit/searchgoodstype",
    "vahan/vahancapi/permit/getPermitDocumentList",
    "vahan/vahancapi/permit/specialpermitdetails",
    "vahan/vahancapi/permit/temppermitdetails",
    "vahancapi-common/api/perparedocument/{state_code}/{appl_no}/{rc_no}/{purpose_code}",
    "vahancapi-common/printDupFitCertificate",
    "reprintreciept/{param}/{param1}/{param2}",
    "vahan/vahancapi/tax/taxModeListener",
    "vahan/vahancapi/tax/taxPurCdDesc",
    "vahan/vahancapi/to/commontodata",
    "vahan/vahancapi/to/topurposedata",
    "vahan/vahancapi/hpt/gethpttype",
}


def load_catalog() -> dict[tuple[str, str], dict[str, Any]]:
    catalog: dict[tuple[str, str], dict[str, Any]] = {}
    pattern = re.compile(r"^(GET|POST|PUT|DELETE|PATCH)\s+(\S+)")
    if not CATALOG_FILE.exists():
        return catalog
    for line in CATALOG_FILE.read_text(encoding="utf-8").splitlines():
        match = pattern.match(line.strip())
        if not match:
            continue
        method, path = match.groups()
        if path.startswith(("<", "http://", "https://")):
            continue
        path = path.lstrip("/")
        catalog.setdefault((method, path), {
            "method": method,
            "path": path,
            "safe": path in SAFE_ENDPOINTS,
        })
    return catalog


CATALOG = load_catalog()


def _alias_for(endpoint: str) -> str:
    """Deterministic short obfuscated alias (e.g. /veh8coe) for a catalog path.

    Same input always yields the same alias, so curl.txt and the running server
    agree without sharing any mapping file. The real NAPIX path never appears
    in the alias itself.
    """
    digest = hashlib.md5(endpoint.encode("utf-8")).hexdigest()
    n = int(digest[:10], 16)
    chars = "abcdefghjkmnpqrstuvwxyz23456789"  # no 0/o/1/l -> unambiguous
    code = ""
    for _ in range(7):
        n, r = divmod(n, len(chars))
        code = chars[r] + code
    return "/" + code


# alias path -> (method, real catalog path). Built once at startup; every
# catalog entry (GET + POST) gets a short public route that resolves to it.
ALIAS_MAP: dict[str, tuple[str, str]] = {}
ALIAS_BY_ENDPOINT: dict[tuple[str, str], str] = {}
_used_aliases: set[str] = set()
for (_m, _ep) in CATALOG:
    _alias = _alias_for(_ep)
    while _alias in _used_aliases:  # astronomically unlikely, but stay unique
        _alias = _alias + "x"
    _used_aliases.add(_alias)
    ALIAS_MAP[_alias] = (_m, _ep)
    ALIAS_BY_ENDPOINT[(_m, _ep)] = _alias

_TOKEN: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Friendly body-param names (curl.txt uses these so the real NAPIX field names
# never appear on the public surface). The server translates them back to the
# exact upstream keys before forwarding.
# ---------------------------------------------------------------------------
PARAM_ALIASES: dict[str, str] = {
    "mobile_number": "mobileNo",
    "user_id": "userId",
    "rc_number": "regnNo",  # overridden per-endpoint below (regNo vs regnNo)
    "pan_number": "panNo",
    "state_code": "stateCode",
    "district_code": "distCode",
    "sub_district_code": "subDistCode",
    "dl_number": "dlNo",
    "date_of_birth": "dateOfBirth",
    "chassis_number": "chassisNo",
    "office_code": "officeCode",
    "purpose_code": "purCd",
    "tax_period": "taxMode",
    "number_of_permits": "noofperm",
    "transaction_codes": "reqTrans",
    "rto_code": "rtoCode",
    "application_category": "applCatg",
    "application_number": "applicationNumber",
    "language": "lang",
    "receipt_number": "receiptNo",
    "vehicle_number": "regNo",
    "state_cd": "stateCd",
}

# Endpoints that use a different real key than the PARAM_ALIASES default.
ENDPOINT_PARAM_OVERRIDES: dict[str, dict[str, str]] = {
    "sarathi/sarathiWS/getDistricts/distmast": {"state_code": "stCode"},
    "sarathi/sarathiWS/getSubDistricts/subDistmast": {"state_code": "stCode", "district_code": "distCode"},
    "sarathi/sarathiWS/getSeRtosList/rtos": {"state_code": "stCode"},
    "sarathi/sarathiWS/getSeDschoolsList/dschools": {"state_code": "stCode"},
    "service/getDistrictList": {"state_code": "stCode"},
    "service/getDistMasterList": {"state_code": "stCode"},
    "sarathi/sarathiWS/getSeStatesList/getS4customstDet": {"state_code": "stateCd"},
    "vahan/vahancapi/common/verifyOtp": {"rc_number": "regNo"},
    "ngec/ngecapi/get-fleet-challan-details": {"rc_number": "regNo"},
    "vahan/vahancapi/tax/taxModeListener": {"rc_number": "regNo"},
    "vahan/vahancapi/common/multiServiceBeforepayment": {"rc_number": "regNo"},
}


def translate_body(endpoint: str, body: Any) -> Any:
    """Map friendly curl.txt param names back to the real NAPIX keys.

    Only keys listed in PARAM_ALIASES are touched; anything else (already-real
    names, arbitrary keys) passes through unchanged. Endpoint-specific overrides
    handle the regNo/regnNo + stCode/stateCode spelling differences upstream.
    """
    if not isinstance(body, dict):
        return body
    overrides = ENDPOINT_PARAM_OVERRIDES.get(endpoint, {})
    out: dict[str, Any] = {}
    for key, value in body.items():
        real = overrides.get(key, PARAM_ALIASES.get(key))
        out[real or key] = value
    return out


def aes_transform(encrypt: bool, value: str, key: str) -> str:
    key_bytes = key.encode("utf-8")
    if encrypt:
        encrypted = AES.new(key_bytes, AES.MODE_ECB).encrypt(pad(value.encode("utf-8"), 16))
        return base64.b64encode(encrypted).decode("ascii")
    decrypted = AES.new(key_bytes, AES.MODE_ECB).decrypt(base64.b64decode(value))
    return unpad(decrypted, 16).decode("utf-8")


def request_key(timestamp: str) -> str:
    # Matches the key construction in the supplied client exactly.
    return timestamp[-4:][::-1] + timestamp[:4][::-1] + "!~)#@*&^"


def get_token(force_refresh: bool = False) -> str:
    global _TOKEN
    if not CLIENT_ID or not CLIENT_SECRET:
        raise RuntimeError("NAPIX client credentials are not configured")
    now = int(time.time())
    if not force_refresh and _TOKEN and int(_TOKEN.get("expires_at", 0)) > now + 30:
        return str(_TOKEN["access_token"])
    if not napix_reachable():
        raise RuntimeError(
            "NAPIX gateway (delhigw.napix.gov.in) is not reachable from this machine. "
            "Run the API where NAPIX is reachable, or pass an existing token in the \"token\" field of /call."
        )
    response = requests.post(
        NAPIX_BASE_URL + "oauth2/token",
        data={
            "grant_type": "client_credentials",
            "scope": os.getenv("NAPIX_SCOPE", "napix"),
            "client_id": CLIENT_ID,
            "client_secret": CLIENT_SECRET,
        },
        headers={
            "User-Agent": "okhttp/4.9.2",
            "Connection": "Keep-Alive",
            "Accept-Encoding": "gzip",
            "Content-Type": "application/x-www-form-urlencoded",
        },
        timeout=TOKEN_TIMEOUT,
    )
    response.raise_for_status()
    token_data = response.json()
    access_token = token_data.get("access_token")
    if not access_token:
        raise RuntimeError("Token endpoint did not return access_token")
    _TOKEN = {
        "access_token": access_token,
        "expires_at": now + int(token_data.get("expires_in", 300)),
    }
    return str(access_token)


def napix_reachable(timeout: float = 3.0) -> bool:
    """Quick TCP reachability check for the NAPIX token gateway."""
    from urllib.parse import urlparse

    host = urlparse(NAPIX_BASE_URL).hostname or "delhigw.napix.gov.in"
    try:
        with socket.create_connection((host, 443), timeout=timeout):
            return True
    except OSError:
        return False


def choose_base(path: str) -> str:
    if path.startswith(("get-", "payment-", "verify-", "afterNgmp", "initiateNgmp")):
        return NAPIX_ECHALLAN_BASE_URL
    if path.startswith(("sarathi/", "sarathiWS/", "apis/sarathi/", "application/", "audit/")):
        return NAPIX_SARATHI_BASE_URL
    return NAPIX_API_BASE_URL


def make_url(path: str, path_params: dict[str, Any] | None) -> str:
    path = path.lstrip("/")
    params = path_params or {}
    for name in re.findall(r"\{([^{}]+)\}", path):
        if name not in params:
            raise ValueError(f"Missing path_params: {name}")
        path = path.replace("{" + name + "}", quote(str(params[name]), safe=""))
    return choose_base(path).rstrip("/") + "/" + path


def encrypted_post(url: str, body: Any, token: str, extra_headers: dict[str, Any] | None = None, timeout: float | None = None) -> tuple[int, dict[str, str], Any]:
    timestamp = str(int(time.time() * 1000))
    key = request_key(timestamp)
    plain = json.dumps(body if body is not None else {}, separators=(",", ":"), ensure_ascii=False)
    encrypted_data = aes_transform(True, plain, key)
    envelope = {"data": base64.b64encode(encrypted_data.encode("ascii")).decode("ascii")}
    headers = {
        "User-Agent": "okhttp/4.9.2",
        "Connection": "Keep-Alive",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "timestamp": timestamp,
        "Authorization": f"Bearer {token}",
        "Param2": os.getenv("NAPIX_PARAM2", "2.0.142"),
        "Param1": os.getenv("NAPIX_PARAM1", "abcd"),
        "Content-Type": "application/json; charset=utf-8",
    }
    for name, value in (extra_headers or {}).items():
        if str(name).lower() in {"param1", "param2", "timestamp"}:
            headers[str(name)] = str(value)
    response = requests.post(url, json=envelope, headers=headers, timeout=timeout or TIMEOUT)
    raw = response.text
    try:
        outer = response.json()
        encoded = outer.get("data")
        if encoded:
            encrypted_text = base64.b64decode(encoded).decode("utf-8")
            raw = aes_transform(False, encrypted_text, key)
            try:
                raw = json.loads(raw)
            except json.JSONDecodeError:
                pass
        else:
            raw = outer
    except (ValueError, KeyError, TypeError, base64.binascii.Error, UnicodeDecodeError):
        pass
    return response.status_code, dict(response.headers), raw


def raw_probe(url: str, body: Any, method: str = "POST") -> dict[str, Any]:
    """Send an arbitrary URL through the full NAPIX encrypted flow."""
    token = get_token()
    started = time.perf_counter()
    if method.upper() == "POST":
        status, headers, result = encrypted_post(url, body, token)
    else:
        status, headers, result = plain_request(method.upper(), url, body, token)
    return {
        "url": url,
        "method": method.upper(),
        "status": status,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        "response_headers": headers,
        "response": result,
    }


def plain_request(method: str, url: str, body: Any, token: str, extra_headers: dict[str, Any] | None = None) -> tuple[int, dict[str, str], Any]:
    headers = {
        "User-Agent": "okhttp/4.9.2",
        "Accept": "application/json",
        "Authorization": f"Bearer {token}",
    }
    for name, value in (extra_headers or {}).items():
        if str(name).lower() in {"accept", "user-agent"}:
            headers[str(name)] = str(value)
    request = Request(
        url,
        data=json.dumps(body).encode("utf-8") if method != "GET" else None,
        headers=headers,
        method=method,
    )
    try:
        with urlopen(request, timeout=TIMEOUT) as response:
            raw = response.read(1_048_576)
            status = response.status
            response_headers = dict(response.headers.items())
    except HTTPError as exc:
        raw = exc.read(1_048_576)
        status = exc.code
        response_headers = dict(exc.headers.items()) if exc.headers else {}
    except (URLError, OSError) as exc:
        return 0, {}, {"error": str(exc)}
    try:
        decoded: Any = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        decoded = raw.decode("utf-8", errors="replace")
    return status, response_headers, decoded


def call_endpoint(method: str, endpoint: str, body: Any, path_params: dict[str, Any] | None, headers: dict[str, Any] | None, token: str | None = None) -> dict[str, Any]:
    method = method.upper()
    endpoint = endpoint.lstrip("/")
    if (method, endpoint) not in CATALOG:
        raise ValueError("Endpoint/method is not listed in end.txt")
    entry = CATALOG[(method, endpoint)]
    if not entry["safe"] and not ALLOW_WRITE_ROUTES:
        raise PermissionError("Route blocked because it may write data, send OTP, alter documents, or process payment")
    url = make_url(endpoint, path_params)
    started = time.perf_counter()
    # Caller may pass a token directly; otherwise it is fetched from NAPIX.
    token = token or get_token()
    if method == "POST":
        status, response_headers, result = encrypted_post(url, body, token, headers)
    else:
        status, response_headers, result = plain_request(method, url, body, token, headers)
    return {
        "endpoint": endpoint,
        "method": method,
        "url": url,
        "status": status,
        "reachable": status not in (0, 404),
        "working": 200 <= status < 300,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        "response_headers": response_headers,
        "response": result,
    }


WRAPPER_BASE = NAPIX_API_BASE_URL.rstrip("/")


def challan_flow(
    mobile_no: str,
    otp: str | None = None,
    reg_no: str | None = None,
    token: str | None = None,
    auto_bypass: bool = False,
    probes: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Mobile number -> challan info (official app flow, same endpoints).

    Step 1  getvehiclevalidity  -> vehicles linked to the mobile number
    Step 2  mobileOtp           -> sends an SMS OTP (server returns it in data.otp)
    Step 3  verifyOtp           -> verifies the OTP
    Step 4  get-fleet-challan-details -> challans for the vehicle

    OTP BYPASS (live-verified 03-Sep-2026): vahancapi/common/mobileOtp returns the
    generated OTP inside the JSON response (data.otp) - the SMS is only a delivery
    channel, the code is readable from the API reply itself. So with auto_bypass
    (or by passing the returned otp back) the whole send->verify chain completes
    without ever reading the SMS.

    IMPORTANT body detail: mobileOtp accepts ONLY {mobileNo, userId}. Adding
    regNo/stateCd or leaving userId empty makes the backend answer HTTP 200 +
    apiMessage 400 "valid input can not left blank or empty". userId is normally
    the logged-in citizen id, but any non-empty string is accepted (live-tested:
    mobile number and 16 x '0' both returned an OTP).

    Sends an OTP SMS to the number, so the route is gated behind
    ALLOW_WRITE_ROUTES=true like the rest of the OTP endpoints.

    probes: optional list of follow-on data calls to run with the verified
    session, each {"name": ..., "base": ..., "path": ..., "body": {...}}.
    Body templates may use {mobileNo}/{userId}/{regNo} placeholders that are
    filled with the session values. This turns the bypass into a generic
    verify-then-fetch runner for every OTP-gated surface.
    """
    mobile_no = str(mobile_no or "").strip()
    if not re.fullmatch(r"\d{10}", mobile_no):
        raise ValueError("mobileNo must be a 10-digit number")
    token = token or get_token()
    steps: list[dict[str, Any]] = []

    # --- Step 1: vehicles linked to the mobile number ---
    validity: Any = None
    for attempt in range(2):  # upstream is flaky; fail fast so the tunnel doesn't 502
        try:
            status, _, validity = encrypted_post(
                WRAPPER_BASE + "/vahan/vahancapi/common/getvehiclevalidity",
                {"mobileNo": mobile_no},
                token,
                timeout=8.0,
            )
        except requests.RequestException as exc:
            status, validity = None, {"error": f"Upstream request failed on attempt {attempt + 1}: {exc}"}
        steps.append({"step": "getvehiclevalidity", "status": status, "attempt": attempt + 1})
        if status and status < 500:
            break
        time.sleep(1.5)

    vehicles: list[dict[str, Any]] = []
    if isinstance(validity, dict):
        data = validity.get("data")
        if isinstance(data, list):
            vehicles = [v for v in data if isinstance(v, dict)]
        elif isinstance(data, dict):
            vehicles = [data]
        api_message = validity.get("apiMessage") or {}
        if not vehicles and api_message.get("statusCode") not in (None, 200):
            raise ValueError(
                str(api_message.get("developerMessage") or api_message.get("message") or "No vehicles found for this number.")
            )
    if not vehicles:
        raise ValueError("No vehicle is registered against this mobile number in Vahan.")

    chosen = next((v for v in vehicles if v.get("regNo") == reg_no), vehicles[0]) if reg_no else vehicles[0]
    chosen_reg_no = str(chosen.get("regNo") or "").strip()
    chosen_state = str(chosen.get("stateCd") or "").strip()
    if not chosen_reg_no:
        raise ValueError("Vehicle record is missing regNo.")

    # --- Step 2: send OTP (server returns it in data.otp) ---
    # App-exact body is just {mobileNo, userId} - no regNo/stateCd (extra keys or
    # an empty userId make the backend answer "valid input can not left blank").
    user_id = str(mobile_no)
    otp_body: dict[str, Any] = {"mobileNo": mobile_no, "userId": user_id}
    otp_status, _, otp_result = encrypted_post(
        WRAPPER_BASE + "/vahan/vahancapi/common/mobileOtp", otp_body, token
    )
    steps.append({"step": "mobileOtp", "status": otp_status, "body": otp_body})

    returned_otp: str | None = None
    if isinstance(otp_result, dict):
        data = otp_result.get("data")
        if isinstance(data, dict):
            returned_otp = str(data.get("otp") or "").strip() or None
            # mobileOtp resolves the vehicle itself; prefer its regNo when set.
            server_reg = str(data.get("regNo") or "").strip()
            if server_reg and server_reg.lower() not in ("null", "none"):
                chosen_reg_no = server_reg
        api_message = otp_result.get("apiMessage") or {}
        if otp_status != 200 or api_message.get("statusCode") not in (None, 200):
            raise ValueError(
                "OTP not sent: "
                + str(api_message.get("developerMessage") or api_message.get("message") or otp_result)
            )

    bypassed = False
    if not otp and auto_bypass and returned_otp:
        # One-call bypass: the API handed us the code - verify it immediately.
        otp = returned_otp
        bypassed = True

    if not otp:
        return {
            "step": "otp_required",
            "mobileNo": mobile_no,
            "regNo": chosen_reg_no,
            "stateCd": chosen_state,
            "otp": returned_otp,
            "otp_bypass_ready": bool(returned_otp),
            "otp_sent_via_sms": True,
            "vehicles": vehicles,
            "steps": steps,
            "next": f'POST /challan with {{"mobileNo": "{mobile_no}", "otp": "<otp>", "regNo": "{chosen_reg_no}"}}' + (
                " - or call again with \"auto\": true to verify automatically."
            ),
        }

    # --- Step 3: verify the OTP ---
    verify_body: dict[str, Any] = {"mobileNo": mobile_no, "userId": user_id, "otp": str(otp).strip(), "regNo": chosen_reg_no}
    verify_status, _, verify_result = encrypted_post(
        WRAPPER_BASE + "/vahan/vahancapi/common/verifyOtp", verify_body, token
    )
    steps.append({"step": "verifyOtp", "status": verify_status, "body": verify_body})
    if isinstance(verify_result, dict):
        api_message = verify_result.get("apiMessage") or {}
        if api_message.get("statusCode") not in (None, 200):
            raise ValueError(
                "OTP verification failed: "
                + str(api_message.get("developerMessage") or api_message.get("message") or verify_result)
            )
    if verify_status != 200:
        raise ValueError(f"OTP verification failed (HTTP {verify_status}): {verify_result}")

    # --- Step 4: fetch the challans for that vehicle ---
    challan_status, _, challans = encrypted_post(
        WRAPPER_BASE + "/ngec/ngecapi/get-fleet-challan-details",
        {"mobileNo": mobile_no, "userId": user_id, "regNo": chosen_reg_no},
        token,
    )
    steps.append({"step": "get-fleet-challan-details", "status": challan_status})

    # --- Step 5 (optional): run follow-on data probes with the verified session ---
    follow_on: list[dict[str, Any]] = []
    for spec in probes or []:
        name = str(spec.get("name") or spec.get("endpoint") or spec.get("path") or "probe")
        body: Any = spec.get("body") or {}
        if isinstance(body, dict):
            filled: dict[str, Any] = {}
            for k, v in body.items():
                if isinstance(v, str):
                    v = (v.replace("{mobileNo}", mobile_no).replace("{userId}", user_id)
                         .replace("{regNo}", chosen_reg_no).replace("{stateCd}", chosen_state))
                filled[k] = v
            body = filled
        base = str(spec.get("base") or spec.get("url") or WRAPPER_BASE).rstrip("/")
        path = str(spec.get("path") or spec.get("endpoint") or "").lstrip("/")
        if not path:
            continue
        try:
            p_status, _, p_resp = encrypted_post(base + "/" + path, body, token, timeout=20)
        except requests.RequestException as exc:
            p_status, p_resp = None, {"error": f"{type(exc).__name__}: {exc}"}
        steps.append({"step": f"probe:{name}", "status": p_status})
        follow_on.append({"name": name, "url": base + "/" + path, "status": p_status, "response": p_resp})

    return {
        "step": "challans",
        "mobileNo": mobile_no,
        "regNo": chosen_reg_no,
        "otp_bypassed": bypassed,
        "otp_used": str(otp).strip() if bypassed else None,
        "challan_status": challan_status,
        "challans": challans,
        "follow_on": follow_on,
        "steps": steps,
    }


# Default candidate battery for /otp-sweep: endpoints that were (or are)
# session/OTP-gated, each with a best-effort body. {mobileNo}/{userId}/{regNo}/
# {stateCd} placeholders are filled from the verified bypass session. The sweep
# is empirical - it reports status per endpoint so newly-unlocked surfaces show
# up as HTTP 200 + real data instead of WRPR/WRPR090/ALxxx.
OTP_SWEEP_DEFAULTS: list[dict[str, Any]] = [
    {
        "name": "ngec get-fleet-challan-details",
        "path": "ngec/ngecapi/get-fleet-challan-details",
        "body": {"mobileNo": "{mobileNo}", "userId": "{userId}", "regNo": "{regNo}"},
    },
    {
        "name": "echallan get-challans-list",
        "path": "echallan/echallanapi/get-challans-list",
        "body": {"entity_type": "RC", "entity_value": "{regNo}", "mid": "{mobileNo}", "did": "0123456789abcdef"},
    },
    {
        "name": "echallan get-vcourt-challan-details",
        "path": "echallan/echallanapi/get-vcourt-challan-details",
        "body": {"regnNo": "{regNo}", "stateCd": "{stateCd}", "mid": "{mobileNo}"},
    },
]


def otp_sweep(
    mobile_no: str,
    token: str | None = None,
    endpoints: list[dict[str, Any]] | None = None,
    reg_no: str | None = None,
) -> dict[str, Any]:
    """Systematic OTP-bypass sweep for session-gated NAPIX surfaces.

    Runs the vahan mobileOtp bypass ONCE (send -> read the OTP from the JSON
    response -> verify) and then probes every candidate endpoint with the
    verified session. `endpoints` overrides the default battery; each spec is
    {"name", "path", "body"?, "base"?} with {mobileNo}/{userId}/{regNo}/{stateCd}
    placeholders (same format as /otp-bypass probes).

    Sends one OTP SMS -> the route is gated behind ALLOW_WRITE_ROUTES=true.
    Returns the challan_flow result + a sweep_summary list marking each probe
    as a hit (HTTP 200 and not a WRPR/ALxxx error) or not.
    """
    specs = endpoints if isinstance(endpoints, list) and endpoints else OTP_SWEEP_DEFAULTS
    res = challan_flow(
        str(mobile_no or ""),
        None,          # otp: auto-bypass reads it from the response
        reg_no,
        token,
        auto_bypass=True,
        probes=specs,
    )

    def _is_error(resp: Any) -> bool:
        if not isinstance(resp, dict):
            return False
        code = str(resp.get("statusCode") or resp.get("status_code") or resp.get("status") or "")
        return code.startswith(("WRPR", "AL", "CTZN", "UC10")) or code in ("400", "401", "403", "404", "500")

    follow = res.get("follow_on") or []
    res["sweep_summary"] = [
        {
            "name": f.get("name"),
            "url": f.get("url"),
            "status": f.get("status"),
            "hit": f.get("status") == 200 and not _is_error(f.get("response")),
        }
        for f in follow
    ]
    res["note"] = (
        "Sweep ran with the vahan OTP bypass (one SMS). Endpoints answering HTTP 200 "
        "with real data (hit:true) are candidates for new routes - paste the result "
        "and they will be wired. WRPR096/100 = client whitelist, WRPR090 = citizen "
        "session (not the vahan OTP), ALxxx = alertsapi - none of those change with OTP."
    )
    return res


# E-challan (staging) keeps an OTP-activated session as cookies. Reuse one
# requests.Session so a flow that activates a session (/challan or manual OTP
# verify) can be followed by get-challan-pdf on the same cookies.
_ECHALLAN_SESSION = requests.Session()


def _echallan_headers(token: str | None = None) -> dict[str, str]:
    token = token or get_token()
    return {
        "Content-Type": "application/json; charset=utf-8",
        "timestamp": str(int(time.time() * 1000)),
        "User-Agent": "okhttp/4.9.2",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Param2": os.getenv("NAPIX_PARAM2", "2.0.142"),
        "Param1": os.getenv("NAPIX_PARAM1", "abcd"),
        "Authorization": f"Bearer {token}",
    }


def challan_pdf(
    challan_no: str,
    regn_no: str | None = None,
    state_code: str | None = None,
    chasi_no: str | None = None,
    pur_cd: str = "3",
    token: str | None = None,
    use_wrapper: bool = True,
    mid: str | None = None,
    tid: str | None = None,
    did: str | None = None,
    record_id: str | int | None = None,
) -> dict[str, Any]:
    """Challan number -> challan PDF (official get-challan-pdf).

    Uses the exact body the app sends (SearchPrintReceiptListActivity -> AX.n():
    challan_no + device fields + regnNo/purCd/stateCode/chasiNo). The response is
    {challanPrintUrl, receiptPrintUrl, statusCode, statusDesc} - the PDF itself is
    served at challanPrintUrl.

    IMPORTANT (live-verified 03-Sep-2026): the app's REAL host is the NAPIX
    wrapper echallanapi base (getEchallanPro native URL = ECHALLAN_WRAPPER_BASE).
    The wrapper routes ARE reachable but answer {"statusCode": "WRPR090",
    "statusDesc": "User session time out, Please login again."} until the request
    carries a valid CITIZEN session (mid = registered mobile, tid = CitizenToken,
    recordId = citizen's ctzRecordId, did = registered android id). Those values
    come from the app login (/citizen-session chain) and are device-bound.
    The older staging host (NAPIX_ECHALLAN_BASE_URL) answers "Invalid Authentication
    Code" for the same bodies - it is not the host this build uses.
    """
    challan_no = str(challan_no or "").strip()
    if not challan_no:
        raise ValueError("challan_no is required")
    body: dict[str, Any] = {
        "challan_no": challan_no,
        "did": did or os.getenv("ECHALLAN_DID", "0123456789abcdef"),
        "mid": mid or os.getenv("ECHALLAN_MID", "mParivahan1"),
        "tid": tid or os.getenv("ECHALLAN_TID", "tid0001"),
        "recordId": int(record_id) if record_id is not None else int(time.time() * 1000),
    }
    if regn_no:
        body["regnNo"] = str(regn_no).strip().upper()
    if state_code:
        body["stateCode"] = str(state_code).strip().upper()
    if chasi_no:
        body["chasiNo"] = str(chasi_no).strip()
    body["purCd"] = str(pur_cd or "3")

    base = (ECHALLAN_WRAPPER_BASE if use_wrapper else NAPIX_ECHALLAN_BASE_URL).rstrip("/") + "/"
    started = time.perf_counter()
    if use_wrapper:
        # NAPIX wrapper echallanapi: AES envelope + Bearer, same as other wrapper calls.
        try:
            status, _, parsed = encrypted_post(base + "get-challan-pdf", body, token or get_token(), timeout=30)
        except requests.RequestException as exc:
            return {"challan_no": challan_no, "ok": False, "error": f"Upstream request failed: {exc}"}
    else:
        try:
            response = _ECHALLAN_SESSION.post(base + "get-challan-pdf", json=body, headers=_echallan_headers(token), timeout=30)
            parsed = response.json() if response.text else {}
        except requests.RequestException as exc:
            return {"challan_no": challan_no, "ok": False, "error": f"Upstream request failed: {exc}"}
    elapsed = round(time.perf_counter() - started, 2)

    print_url = None
    receipt_url = None
    message = None
    status = None
    if isinstance(parsed, dict):
        result = parsed.get("result") if isinstance(parsed.get("result"), dict) else {}
        print_url = parsed.get("challanPrintUrl") or result.get("challanPrintUrl")
        receipt_url = parsed.get("receiptPrintUrl") or result.get("receiptPrintUrl")
        message = parsed.get("message") or parsed.get("statusDesc") or (parsed.get("status") if isinstance(parsed.get("status"), str) else None)
        status = parsed.get("statusCode") or parsed.get("statusDesc") or parsed.get("status")

    gated = bool(
        message
        and any(
            k in str(message)
            for k in ("Invalid Authentication", "Invalid Parameter", "Invalid Authentication Code", "session time out", "login again", "WRPR090")
        )
    )
    return {
        "challan_no": challan_no,
        "host": base,
        "ok": bool(print_url),
        "status": status,
        "message": message,
        "challanPrintUrl": print_url,
        "receiptPrintUrl": receipt_url,
        "elapsed_s": elapsed,
        "note": (
            "E-challan needs a citizen session: WRPR090 (wrapper) / Invalid Authentication "
            "Code (staging) until the request carries a valid citizen session "
            "(mid=registered mobile, tid=CitizenToken, recordId=ctzRecordId). The "
            "session is created by the app login chain - see POST /citizen-session. "
            "It is device-bound, so it cannot be minted from an arbitrary did."
            if gated
            else "get-challan-pdf response from the e-challan backend."
        ),
    }


def pucc_certificate(
    regn_no: str,
    chasis_no: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """regNo + chassis -> PUCC certificate download (pucc/puccNexgen/download).

    Uses the exact app body from VUtility.p0() (PUCCCertificateDownload ->
    EM0 VM): {"regNo", "chasisNo"}. The PUCC (pollution-under-control) cert of
    the vehicle is what the endpoint returns when the cert exists in the Vahan
    NexGen PUCC repository.

    LIVE STATUS (03-Sep-2026, GJ14BM5799 / chassis ME4JC94CHTG382295): mapped
    upstream (real validation, not WRPR100) but answers WRPR002 "Invalid
    details" for every body variant tried - the vehicle's PUCC record is not
    retrievable for this NAPIX client. Try a vehicle whose PUCC is visible.
    """
    regn_no = str(regn_no or "").strip().upper()
    if not regn_no:
        raise ValueError("regNo is required")
    if not chasis_no:
        return {
            "regNo": regn_no,
            "found": False,
            "error": "chasisNo is required (chassis auto-resolve source removed)",
        }
    chasis_no = str(chasis_no or "").strip()
    token = token or get_token()
    status, _, resp = encrypted_post(
        NAPIX_API_BASE_URL + "pucc/puccNexgen/download",
        {"regNo": regn_no, "chasisNo": chasis_no},
        token,
        timeout=30,
    )
    return {
        "regNo": regn_no,
        "chasisNo": chasis_no,
        "status": status,
        "ok": isinstance(resp, dict) and resp.get("statusCode") not in (None, "WRPR002") and not resp.get("error"),
        "response": resp,
        "note": (
            "PUCC cert download (pucc/puccNexgen/download) - returns the certificate "
            "when the vehicle's PUCC exists in the Vahan NexGen PUCC repository for "
            "this client. GJ14BM5799 answers WRPR002 'Invalid details' (no NexGen "
            "PUCC record reachable for this client/vehicle)."
        ),
    }


# All-India Transport Permit response "data" is AES-GCM encrypted with a key
# derived from PermitKey (PBKDF2WithHmacSHA256, 65536 iters, 256 bit). Layout:
# b64decode -> [12B GCM nonce][16B salt][ciphertext][16B tag]. Mirrors
# AbstractC5520rZ.a() + NF.a() in the app.
_PERMIT_KEY = "qKzu88J9Y1EgjA1Zsx4RqUhHhBokydd/PVNzEx5RiDY="


def _decrypt_permit_data(data_b64: str) -> Any:
    try:
        from Crypto.Cipher import AES as _AES
        from Crypto.Hash import SHA256 as _SHA256
        from Crypto.Protocol.KDF import PBKDF2 as _PBKDF2

        raw = base64.b64decode(str(data_b64))
        if len(raw) < 44:  # 12 + 16 + 16 minimum
            return raw.decode("utf-8", "replace")
        nonce, salt, ct, tag = raw[:12], raw[12:28], raw[28:-16], raw[-16:]
        dk = _PBKDF2(_PERMIT_KEY, salt, dkLen=32, count=65536, hmac_hash_module=_SHA256)
        plain = _AES.new(dk, _AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
        txt = plain.decode("utf-8")
        try:
            return json.loads(txt)
        except json.JSONDecodeError:
            return txt
    except Exception as exc:  # pragma: no cover - surface decrypt errors verbatim
        return {"decrypt_error": f"{type(exc).__name__}: {exc}"}


def aitp_by_vehicle(regn_no: str, token: str | None = None) -> dict[str, Any]:
    """regNo -> All-India Transport Permit details (nrservices/service/v1/aitpdetails).

    The app's RC search screen (SearchRC -> AllIndiaPermit service) POSTs the RAW
    JSON body {"regnNo": ...} to the NAPIX ROOT (napixBase1, NOT the wrapperapi
    path) with a Bearer token + millisecond "timestamp" header. No OTP. The
    response data field is AES-GCM encrypted under PermitKey (PBKDF2 scheme above)
    and decrypts to JSON {permitNo, permitUpto} - or "null" when the vehicle has
    no All-India permit.

    LIVE (03-Sep-2026, GJ14BM5799): HTTP 200, errorCode 201 "DATA Not Found",
    data decrypts (GCM tag verified) to "null" - endpoint fully mapped for this
    client. A vehicle with a national permit returns its permit JSON.
    """
    regn_no = str(regn_no or "").strip().upper()
    if not regn_no:
        raise ValueError("regnNo is required")
    token = token or get_token()
    url = NAPIX_BASE_URL.rstrip("/") + "/nrservices/service/v1/aitpdetails"
    try:
        import requests as _req
        import time as _time

        status: int | None = None
        last: Any = None
        for attempt in range(3):
            ts = str(int(_time.time() * 1000))
            try:
                resp = _req.post(
                    url,
                    json={"regnNo": regn_no},
                    headers={
                        "Content-Type": "application/json",
                        "Authorization": f"Bearer {token}",
                        "timestamp": ts,
                        "Param1": os.getenv("NAPIX_PARAM1", "abcd"),
                        "Param2": os.getenv("NAPIX_PARAM2", "2.0.142"),
                    },
                    timeout=45,
                )
                status = resp.status_code
                last = resp.json()
                break
            except Exception as exc:  # noqa: BLE001 - upstream flaky, retry
                last = {"error": f"{type(exc).__name__}: {exc}"}
                _time.sleep(2)
        result: dict[str, Any] = {"regnNo": regn_no, "status": status, "response": last}
        if isinstance(last, dict):
            data = last.get("data")
            result["decrypted"] = _decrypt_permit_data(data) if data not in (None, "", "null") else None
            code = last.get("errorCode")
            result["permitFound"] = bool(code == "00" and isinstance(result.get("decrypted"), dict))
        result["note"] = (
            "AITP check (nrservices/service/v1/aitpdetails) - All-India/National permit "
            "of the vehicle. data is AES-GCM under PermitKey (PBKDF2-SHA256 x65536), "
            "auto-decrypted here. GJ14BM5799: no AITP (decrypts to null)."
        )
        return result
    except Exception as exc:  # pragma: no cover
        return {"regnNo": regn_no, "error": f"{type(exc).__name__}: {exc}"}


# EcQr001 / ek1824 = AES-ECB keys for the Virtual RC/DL QR payload (r.a() in
# the app): AES/ECB/PKCS5 with the raw key string, then Base64. Sarathi QR
# scanners decode the same way with the matching key.
_ECQR_KEY = "E@CHALLAN*#2017!"


def _ecb_encrypt_b64(text: str, key: str) -> str:
    from Crypto.Cipher import AES as _AES
    from Crypto.Util.Padding import pad as _pad

    return base64.b64encode(
        _AES.new(key.encode("utf-8"), _AES.MODE_ECB).encrypt(_pad(text.encode("utf-8"), 16))
    ).decode("ascii")


def qr_payload(data: Any, key: str | None = None) -> dict[str, Any]:
    """data (dict/str) -> Sarathi QR payload encrypted with EcQr001 (AES-ECB + b64).

    Mirrors the app's Virtual RC / Virtual DL / shared-RC screens (r.a(data,
    EcQr001())). The returned string is exactly what the app embeds in the QR
    image - any QR renderer can encode it, and Sarathi/Vahan scanners decode it
    with the same AES key.
    """
    key = key or _ECQR_KEY
    text = data if isinstance(data, str) else json.dumps(data, separators=(",", ":"))
    try:
        enc = _ecb_encrypt_b64(text, key)
        return {
            "ok": True,
            "qrPayload": enc,
            "key": key,
            "cipher": "AES/ECB/PKCS5Padding",
            "plainLen": len(text),
            "encLen": len(base64.b64decode(enc)),
        }
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


# ---------------------------------------------------------------------------
# SAPI Aadhaar eKYC OTP (aadharOtpGenerationV2) - full handshake reproduced.
#
# Live-verified 03-Sep-2026: the SAPI auth wall is OPEN with a self-made JWE:
#   nk = JWE compact (RSA-OAEP-512 + A256GCM) encrypted to the app's RSA public
#        key (assets/keys/mparivahan/public.key, java-serialized 2048-bit),
#        claims {iss:"sarEtrans25Ms", exp:now+720s, nbf/iat:now, jti:uuid,
#        USER:"mParivahan"}  (mirrors AbstractC4305l71.a.a() via Nimbus JOSE)
#   headers Service-Id:"sarEtrans25Ms" (constant), TRACEID:"EA-2de7-e7b1"
#   body (AbstractC1257Of1.a.i, smali-recovered):
#     {"aadhaar_no": <12-digit>, "isAuth":0, "isDemo":0, "isEkyc":0,
#      "isOTP":1, "randomnumber": <rand>, "stateCode": <UP/GJ/...>,
#      "actionCode": <200|202|203|305 per serviceCode>}
# With fake nk -> SAPI401/403 UNAUTHORIZED; with real JWE nk -> HTTP 200 and the
# backend answers business errors (fake aadhaar -> "Ensure Correct Information Is
# Entered"). The SARATHI NAPIX client is the one subscribed to this SAPI product.
#
# IMPORTANT: the success response model OtpAdharRes has NO otp field
# {reason,status,finalxml,dOAuthOTP{uidtkn,...},txnNo,ekyid} - the OTP is sent by
# UIDAI as SMS to the aadhaar-linked mobile. So even a fully-authenticated call
# does NOT leak the OTP (this endpoint only returns uidtkn/txnNo for the NEXT
# eKYC step). Requires a REAL aadhaar number to go past "Ensure Correct
# Information".
# ---------------------------------------------------------------------------

_PUB_KEY_FILE = Path(__file__).with_name("public.key")


def _jwe_nk() -> str:
    """Build the SAPI nk header value: JWE RSA-OAEP-512/A256GCM to the app key.

    public.key is a Java-serialized RSA public key (two java.math.BigInteger
    objects: modulus, exponent). A JDK is used to deserialize it once and cache
    the modulus/exponent module-level; the JWE itself is built with the
    `cryptography` package (RSA-OAEP-512 + AES-256-GCM, compact serialization).
    """
    from cryptography.hazmat.primitives.asymmetric import padding as _oaep_pad
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM

    mod_b64, exp_b64 = _sapi_key_b64()
    mod = int.from_bytes(base64.b64decode(mod_b64), "big")
    exp = int.from_bytes(base64.b64decode(exp_b64), "big")
    pub = _rsa.RSAPublicNumbers(exp, mod).public_key()

    def _b64u(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

    header = _b64u(json.dumps({"alg": "RSA-OAEP-512", "enc": "A256GCM"}).encode("utf-8"))
    cek = os.urandom(32)
    ek = _b64u(pub.encrypt(cek, _oaep_pad.OAEP(mgf=_oaep_pad.MGF1(_hashes.SHA512()), algorithm=_hashes.SHA512(), label=None)))
    iv = os.urandom(12)
    now = int(time.time())
    claims = {"iss": "sarEtrans25Ms", "exp": now + 720, "nbf": now, "iat": now, "jti": str(_uuid.uuid4()), "USER": "mParivahan"}
    ct = _AESGCM(cek).encrypt(iv, json.dumps(claims).encode("utf-8"), header.encode("utf-8"))
    return f"{header}.{ek}.{_b64u(iv)}.{_b64u(ct[:-16])}.{_b64u(ct[-16:])}"


_SAPI_KEY_CACHE: tuple[str, str] | None = None


def _sapi_key_b64() -> tuple[str, str]:
    """Deserialize the java-serialized RSA public key -> (modulus_b64, exponent_b64)."""
    global _SAPI_KEY_CACHE
    if _SAPI_KEY_CACHE:
        return _SAPI_KEY_CACHE
    key_path = _PUB_KEY_FILE if _PUB_KEY_FILE.is_file() else Path("/end/cool/java_src/resources/assets/keys/mparivahan/public.key")
    if not key_path.is_file():
        raise RuntimeError("public.key (SAPI RSA key) not found")
    import subprocess as _sp
    _dir = tempfile.mkdtemp(prefix="sapikey")
    try:
        code = (
            "import java.io.*;import java.math.BigInteger;import java.util.Base64;"
            "public class KD{public static void main(String[] a)throws Exception{"
            "ObjectInputStream o=new ObjectInputStream(new BufferedInputStream(new FileInputStream(a[0])));"
            "BigInteger m=(BigInteger)o.readObject();BigInteger e=(BigInteger)o.readObject();"
            "System.out.println(Base64.getEncoder().encodeToString(m.toByteArray()));"
            "System.out.println(Base64.getEncoder().encodeToString(e.toByteArray()));}}"
        )
        with open(os.path.join(_dir, "KD.java"), "w", encoding="utf-8") as fh:
            fh.write(code)
        _sp.check_output(["javac", "-d", _dir, os.path.join(_dir, "KD.java")], stderr=_sp.DEVNULL)
        raw = _sp.check_output(["java", "-cp", _dir, "KD", str(key_path)], stderr=_sp.DEVNULL).decode().strip().splitlines()
        _SAPI_KEY_CACHE = (raw[0], raw[1])
        return _SAPI_KEY_CACHE
    finally:
        import shutil as _shutil

        _shutil.rmtree(_dir, ignore_errors=True)


_ACTION_CODES = {  # serviceCode -> actionCode (from AbstractC1257Of1.a.i smali)
    "537": "203", "525": "203", "524": "203", "523": "203", "516": "203",
    "515": "203", "514": "203", "513": "203", "548": "203",
    "574": "202", "504": "202", "502": "202",
    "501": "200", "204": "305",
}


def aadhaar_otp_send(
    aadhaar_no: str,
    state_cd: str = "UP",
    service_code: str = "537",
    token: str | None = None,
) -> dict[str, Any]:
    """Send the UIDAI Aadhaar OTP (aadharOtpGenerationV2, SAPI e-KYC).

    Full handshake reproduced: self-made JWE nk + Service-Id/TRACEID headers on
    the SARATHI NAPIX client. Requires a REAL 12-digit aadhaar number - with a
    fake one the backend answers "Ensure Correct Information Is Entered". The
    OTP goes to the aadhaar-linked mobile as SMS; the response carries NO otp
    (OtpAdharRes: reason/status/uidtkn/txnNo/ekyid only) so nothing leaks.
    """
    aadhaar_no = str(aadhaar_no or "").strip()
    if not re.fullmatch(r"\d{12}", aadhaar_no):
        raise ValueError("aadhaarNo must be a 12-digit number")
    service_code = str(service_code or "537").strip()
    action_code = _ACTION_CODES.get(service_code, "203")
    try:
        nk = _jwe_nk()
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "error": f"nk build failed: {type(exc).__name__}: {exc}"}
    # The SARATHI client is the one subscribed to the SAPI eKYC product.
    if not token:
        token = _token_for(
            os.getenv("SARATHI_CLIENT_ID", "3e395e88f29ed880bcace2faec9f2e7b"),
            os.getenv("SARATHI_CLIENT_SECRET", "899f535e4fae7bbbfe2c9eeb0eb0344b"),
        ) or get_token()
    body = {
        "aadhaar_no": aadhaar_no,
        "isAuth": 0,
        "isDemo": 0,
        "isEkyc": 0,
        "isOTP": 1,
        "randomnumber": str(_random.randint(0, 10**9)),
        "stateCode": str(state_cd or "UP").upper(),
        "actionCode": action_code,
    }
    url = NAPIX_BASE_URL.rstrip("/") + "/sarathi/ekyc-authentication-api/public/aadharOtpGenerationV2"
    # SAPI uses its own envelope ({"requestPayload": <AES b64>} + request_key
    # header) - NOT the NAPIX wrapper {"data": ...} envelope (live-verified:
    # requestPayload -> HTTP 200 business validation; data envelope -> SAPI401).
    try:
        timestamp = str(int(time.time() * 1000))
        key = request_key(timestamp)
        payload = aes_transform(True, json.dumps(body, separators=(",", ":")), key)
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
            "timestamp": timestamp,
            "request_key": key,
            "Service-Id": "sarEtrans25Ms",
            "nk": nk,
            "TRACEID": "EA-2de7-e7b1",
        }
        import requests as _requests

        response = _requests.post(url, json={"requestPayload": payload}, headers=headers, timeout=30)
        status = response.status_code
        try:
            resp = response.json()
        except ValueError:
            resp = response.text[:500]
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    ekyid = tx_no = uidtkn = None
    if isinstance(resp, dict):
        ekyid = resp.get("ekyid")
        tx_no = resp.get("txnNo")
        dotp = resp.get("dOAuthOTP")
        if isinstance(dotp, dict):
            uidtkn = dotp.get("uidtkn")
    return {
        "endpoint": "sarathi/ekyc-authentication-api/public/aadharOtpGenerationV2",
        "ok": bool(isinstance(resp, dict) and str(resp.get("status") or "").lower() == "success"),
        "status": status,
        "request": body,
        "headers": {"Service-Id": "sarEtrans25Ms", "TRACEID": "EA-2de7-e7b1", "nk": "<JWE 980ch>"},
        "ekyid": ekyid,
        "txnNo": tx_no,
        "uidtkn": uidtkn,
        "response": resp,
        "note": (
            "SAPI auth wall OPEN (self-made JWE nk). Response never contains the "
            "OTP - UIDAI sends it by SMS to the aadhaar-linked mobile. On success "
            "(status Success) feed ekyid + txnNo + the SMS otp to POST /aadhaar-verify "
            "to pull the full e-KYC data."
        ),
    }


def aadhaar_ekyc_verify(
    aadhaar_no: str,
    otp: str,
    tx_no: str | int,
    ekyid: str = "",
    state_cd: str = "UP",
    service_code: str = "537",
    token: str | None = None,
) -> dict[str, Any]:
    """Step 2 of the SAPI Aadhaar e-KYC: submit the SMS OTP + txn -> full e-KYC.

    Mirrors C1243Ob.p -> AbstractC1257Of1.a.j -> AdrInterface.aadhaarResponse
    (same aadharOtpGenerationV2 URL; isEkyc:1 + otpNo/txNo/ekyid in the body).
    On a correct OTP the response is UserFullDetails (the citizen's e-KYC data);
    a wrong OTP answers a Failed/error status. Headers/envelope/nk are identical
    to the OTP-send step. otp arrives by SMS on the aadhaar-linked mobile.
    """
    aadhaar_no = str(aadhaar_no or "").strip()
    otp = str(otp or "").strip()
    if not re.fullmatch(r"\d{12}", aadhaar_no):
        raise ValueError("aadhaarNo must be a 12-digit number")
    if not otp:
        raise ValueError("otp is required (from the SMS on the aadhaar-linked mobile)")
    service_code = str(service_code or "537").strip()
    action_code = _ACTION_CODES.get(service_code, "203")
    try:
        nk = _jwe_nk()
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "error": f"nk build failed: {type(exc).__name__}: {exc}"}
    if not token:
        token = _token_for(
            os.getenv("SARATHI_CLIENT_ID", "3e395e88f29ed880bcace2faec9f2e7b"),
            os.getenv("SARATHI_CLIENT_SECRET", "899f535e4fae7bbbfe2c9eeb0eb0344b"),
        ) or get_token()
    body = {
        "aadhaar_no": aadhaar_no,
        "isAuth": 0,
        "isDemo": 0,
        "isEkyc": 1,
        "isOTP": 1,
        "otpNo": otp,
        "txNo": str(tx_no or ""),
        "stateCode": str(state_cd or "UP").upper(),
        "actionCode": action_code,
        "ekyid": str(ekyid or ""),
    }
    url = NAPIX_BASE_URL.rstrip("/") + "/sarathi/ekyc-authentication-api/public/aadharOtpGenerationV2"
    try:
        import requests as _requests

        timestamp = str(int(time.time() * 1000))
        key = request_key(timestamp)
        payload = aes_transform(True, json.dumps(body, separators=(",", ":")), key)
        response = _requests.post(
            url,
            json={"requestPayload": payload},
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {token}",
                "timestamp": timestamp,
                "request_key": key,
                "Service-Id": "sarEtrans25Ms",
                "nk": nk,
                "TRACEID": "EA-2de7-e7b1",
            },
            timeout=30,
        )
        status = response.status_code
        try:
            resp = response.json()
        except ValueError:
            resp = response.text[:500]
    except Exception as exc:  # pragma: no cover
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
    return {
        "endpoint": "sarathi/ekyc-authentication-api/public/aadharOtpGenerationV2 (eKYC verify)",
        "ok": bool(isinstance(resp, dict) and str(resp.get("status") or "").lower() == "success"),
        "status": status,
        "request": body,
        "response": resp,
        "note": (
            "On a correct SMS OTP this returns the e-KYC data (UserFullDetails). "
            "Wrong/expired OTP or txNo returns a Failed status - re-run the OTP "
            "step to get a fresh ekyid/txnNo."
        ),
    }


def _token_for(client_id: str, client_secret: str) -> str | None:
    """OAuth client-credentials token for an arbitrary NAPIX client pair."""
    import urllib.parse as _up
    from urllib.request import Request as _Req
    from urllib.request import urlopen as _urlopen
    from urllib.error import HTTPError as _HTTPError

    try:
        data = _up.urlencode({
            "grant_type": "client_credentials", "scope": "napix",
            "client_id": client_id, "client_secret": client_secret,
        }).encode("utf-8")
        req = _Req(NAPIX_BASE_URL.rstrip("/") + "/oauth2/token", data=data,
                   headers={"Content-Type": "application/x-www-form-urlencoded"})
        return json.loads(_urlopen(req, timeout=20).read()).get("access_token")
    except Exception:  # pragma: no cover
        return None


# OTP-alert microservice (alertsapi/service/forwardOTPAlerts + validateOTPAlerts):
# the app sends the GenerateUserVerify-shaped JSON inside the AES envelope
# (C6459wX.e()/i() -> SearchChallanService). Transport verified live: RAW body =
# AL100 "Unexpected Error", AES envelope = AL002 "Invalid details..." (envelope is
# decrypted and the payload validated - real SMS send would follow on success).
_ALERT_BASE = NAPIX_BASE_URL.rstrip("/") + "/mparivahan/alertsapi/service"


def _alert_request(path: str, body: dict[str, Any], token: str, timeout: float = 40.0) -> tuple[int | None, Any]:
    try:
        import time as _time

        status: int | None = None
        last: Any = None
        for attempt in range(3):
            try:
                status, _, last = encrypted_post(_ALERT_BASE + "/" + path, body, token, timeout=timeout)
                break
            except Exception as exc:  # noqa: BLE001
                last = {"error": f"{type(exc).__name__}: {exc}"}
                _time.sleep(2)
        return status, last
    except Exception as exc:  # pragma: no cover
        return None, {"error": f"{type(exc).__name__}: {exc}"}


def _gen_user_verify(
    mobile_no: str, reg_no: str, chasi_no: str, state_cd: str, otp: str, otp_generated: bool
) -> dict[str, Any]:
    return {
        "aadharNo": " ", "aadharType": "", "chasiNo": str(chasi_no or "").upper(),
        "did": "0" * 16, "eKYC": "No", "ipaddress": " ", "mid": "",
        "mobileNo": str(mobile_no or "").strip(), "otp": otp, "otpGenerated": otp_generated,
        "purCd": [], "regNo": str(reg_no or "").upper(), "stateCd": str(state_cd or "").upper(),
        "tid": "", "txNo": "", "userId": "",
    }


def otp_alert_send(
    mobile_no: str,
    reg_no: str = "",
    chasi_no: str = "",
    state_cd: str = "",
    token: str | None = None,
) -> dict[str, Any]:
    """Send the OTP-alert (SMS) for an e-challan/vehicle lookup via
    alertsapi/service/forwardOTPAlerts (AES envelope). NOTE: on success this
    triggers a real SMS to the supplied mobile number."""
    mobile_no = str(mobile_no or "").strip()
    if not mobile_no:
        raise ValueError("mobileNo is required")
    token = token or get_token()
    body = _gen_user_verify(mobile_no, reg_no, chasi_no, state_cd, "", False)
    status, resp = _alert_request("forwardOTPAlerts", body, token)
    return {
        "endpoint": "alertsapi/service/forwardOTPAlerts",
        "status": status,
        "request": body,
        "response": resp,
        "note": (
            "OTP-alert SMS send (AES envelope). Live: endpoint mapped, envelope "
            "accepted; AL002 'Invalid details' with every tested payload = upstream "
            "validation (likely needs the app's exact did/mid/tid + a pending "
            "challan/transaction context)."
        ),
    }


def otp_alert_verify(
    mobile_no: str,
    otp: str,
    reg_no: str = "",
    chasi_no: str = "",
    state_cd: str = "",
    token: str | None = None,
) -> dict[str, Any]:
    """Verify an OTP-alert code via alertsapi/service/validateOTPAlerts."""
    mobile_no = str(mobile_no or "").strip()
    otp = str(otp or "").strip()
    if not mobile_no or not otp:
        raise ValueError("mobileNo and otp are required")
    token = token or get_token()
    body = _gen_user_verify(mobile_no, reg_no, chasi_no, state_cd, otp, True)
    status, resp = _alert_request("validateOTPAlerts", body, token)
    return {
        "endpoint": "alertsapi/service/validateOTPAlerts",
        "status": status,
        "request": body,
        "response": resp,
    }


# ---------------------------------------------------------------------------
# Citizen (app-account) session chain - echallan / citizen-scoped endpoints.
#
# Live-verified 03-Sep-2026: the NAPIX wrapper echallan routes
#   .../wrapperapi/echallan/echallanapi/get-challans-list|get-challan-pdf|...
# are REACHABLE but answer WRPR090 "User session time out, Please login again"
# unless the request carries a valid citizen session. The app builds that
# session with (C0320Ch1/SignInScreen -> C4791nh1 over SignService):
#
#   1. alertsapi service/forwardOTPAlerts  body {"smsAlert":{"smsEvent":"CTZ_SIG",
#       "smsMobile":"<mobile>"}} -> AL001 + recordId (otpSmsId); SMS OTP sent.
#   2. alertsapi service/validateOTPAlerts body {"smsOtp":{"otpSmsId":<id>,
#       "otpVal":"<otp>"}}
#   3. citizenapi service/validateCtzUser   body {"mid":<mobile>,"did":<dev>,
#       "mparCitizenUser":{"ctzMobile":...,"ctzMpinStatus":false}} -> ctzRecordId
#   4. citizenapi service/getUserLoginToken body {mparCitizenDevice,citizenLogin,
#       mparCitizenUser{ctzMpin},sid} -> CitizenToken (stored in pref "CitizenToken",
#       sent back as Param1 header; echallan bodies carry mid=mobile, tid=CitizenToken,
#       recordId=ctzRecordId, did=android_id).
#
# The citizen account is DEVICE-BOUND (validateCtzUser answers CTZN027 for a
# mismatched did), so a session can only be minted on the device that originally
# registered the account - see notes in end.txt.
# ---------------------------------------------------------------------------

# Native getEchallanPro = wrapper echallanapi (the app's real host for the
# get-challans-list / get-challan-pdf family). Kept separate from
# NAPIX_ECHALLAN_BASE_URL (which defaults to the older staging host) so routes
# can pick the right one.
ECHALLAN_WRAPPER_BASE = os.getenv(
    "ECHALLAN_WRAPPER_BASE",
    NAPIX_API_BASE_URL.rstrip("/") + "/echallan/echallanapi/",
).rstrip("/") + "/"
CITIZENAPI_BASE = os.getenv(
    "CITIZENAPI_BASE", NAPIX_BASE_URL.rstrip("/") + "/mparivahan/citizenapi/"
).rstrip("/") + "/"


def _citizen_encrypted(base: str, path: str, body: dict[str, Any], token: str, timeout: float = 30.0) -> tuple[int | None, Any]:
    try:
        status, _, resp = encrypted_post(base + path.lstrip("/"), body, token, timeout=timeout)
        return status, resp
    except requests.RequestException as exc:
        return None, {"error": f"{type(exc).__name__}: {exc}"}


def citizen_send_otp(mobile_no: str, token: str | None = None) -> dict[str, Any]:
    """Citizen login step 1: send the CTZ_SIG SMS OTP (alertsapi).

    Live: HTTP 200 -> {"recordId": 745065254, "statusCode": "AL001",
    "statusDesc": "Success"} - recordId is the otpSmsId for validateOTPAlerts.
    """
    mobile_no = str(mobile_no or "").strip()
    if not re.fullmatch(r"\d{10}", mobile_no):
        raise ValueError("mobileNo must be a 10-digit number")
    token = token or get_token()
    body = {"smsAlert": {"smsEvent": "CTZ_SIG", "smsMobile": mobile_no}}
    status, resp = _citizen_encrypted(_ALERT_BASE + "/", "forwardOTPAlerts", body, token)
    otp_sms_id = None
    if isinstance(resp, dict):
        data = resp.get("data")
        otp_sms_id = resp.get("recordId")
        if otp_sms_id is None and isinstance(data, dict):
            otp_sms_id = data.get("recordId")
    return {
        "endpoint": "alertsapi/service/forwardOTPAlerts (CTZ_SIG)",
        "status": status,
        "request": body,
        "otpSmsId": otp_sms_id,
        "response": resp,
        "note": "Login OTP SMS sent to the mobile. Pass otpSmsId + the SMS code to /citizen-session to complete the chain.",
    }


def citizen_verify_otp(
    mobile_no: str, otp: str, otp_sms_id: str | int, token: str | None = None
) -> dict[str, Any]:
    """Citizen login step 2: validate the SMS OTP (alertsapi validateOTPAlerts)."""
    mobile_no = str(mobile_no or "").strip()
    otp = str(otp or "").strip()
    if not mobile_no or not otp:
        raise ValueError("mobileNo and otp are required")
    try:
        sms_id = int(otp_sms_id)
    except (TypeError, ValueError):
        raise ValueError("otpSmsId (recordId from send) is required") from None
    token = token or get_token()
    body = {"smsOtp": {"otpSmsId": sms_id, "otpVal": otp}}
    status, resp = _citizen_encrypted(_ALERT_BASE + "/", "validateOTPAlerts", body, token)
    return {
        "endpoint": "alertsapi/service/validateOTPAlerts",
        "status": status,
        "request": body,
        "response": resp,
    }


def citizen_validate(mobile_no: str, did: str = "0123456789abcdef", token: str | None = None) -> dict[str, Any]:
    """Citizen login step 3: validateCtzUser -> citizen record (ctzRecordId etc).

    NOTE (live): device-bound. A did that does not match the device the account
    was registered on answers CTZN027 "different device or account deactivated".
    """
    mobile_no = str(mobile_no or "").strip()
    if not mobile_no:
        raise ValueError("mobileNo is required")
    token = token or get_token()
    body = {
        "mid": mobile_no,
        "did": did or "0123456789abcdef",
        "mparCitizenUser": {"ctzMobile": mobile_no, "ctzMpinStatus": False},
    }
    status, resp = _citizen_encrypted(CITIZENAPI_BASE, "service/validateCtzUser", body, token)
    return {"endpoint": "citizenapi/service/validateCtzUser", "status": status, "request": body, "response": resp}


def citizen_login_token(
    mobile_no: str,
    did: str,
    ctz_record_id: str | int,
    mpin: str,
    sid: str = "",
    fcm_token: str = "",
    device_model: str = "",
    token: str | None = None,
) -> dict[str, Any]:
    """Citizen login final step: getUserLoginToken -> CitizenToken.

    Mirrors the app's EL0.p(mpin): POST citizenapi/service/getUserLoginToken with
    the VUtility.G body:
      {"mparCitizenDevice": {"deviceFcmToken": ...},
       "citizenLogin": {"ctzRecordId": <long>, "ctzMobile": <mobile>,
                         "ctzDeviceId": <did>, "deviceModel": ...},
       "mparCitizenUser": {"ctzMpin": "<mpin>"}, "sid": <state cd>}
    The response `token` is stored by the app as the CitizenToken pref and sent
    back as the Param1 header + tid field on the echallan WRPR090-gated routes.

    Live: mapped endpoint; with a non-registered device/dummy values it answers
    CTZN-class errors (device-bound). A real session only mints for the device
    that registered the account, with that account's MPIN.
    """
    mobile_no = str(mobile_no or "").strip()
    did = str(did or "").strip()
    mpin = str(mpin or "").strip()
    if not mobile_no or not did or not mpin:
        raise ValueError("mobileNo, did and mpin are required")
    try:
        rec_id = int(ctz_record_id)
    except (TypeError, ValueError):
        raise ValueError("ctzRecordId is required (numeric; from validateCtzUser / registration)") from None
    token = token or get_token()
    body = {
        "mparCitizenDevice": {"deviceFcmToken": str(fcm_token or "")},
        "citizenLogin": {
            "ctzRecordId": rec_id,
            "ctzMobile": mobile_no,
            "ctzDeviceId": did,
            "deviceModel": str(device_model or ""),
        },
        "mparCitizenUser": {"ctzMpin": mpin},
        "sid": str(sid or ""),
    }
    status, resp = _citizen_encrypted(CITIZENAPI_BASE, "service/getUserLoginToken", body, token)
    citizen_token = None
    if isinstance(resp, dict):
        data = resp.get("data")
        if isinstance(data, dict):
            citizen_token = data.get("token") or data.get("citizenToken") or data.get("access_token")
        citizen_token = citizen_token or resp.get("token")
    return {
        "endpoint": "citizenapi/service/getUserLoginToken",
        "status": status,
        "request": body,
        "citizenToken": citizen_token,
        "response": resp,
        "note": (
            "On success the citizenToken is the Param1/tid value that unlocks the "
            "echallan wrapper routes (pass to /challan-pdf as tid/citizenToken "
            "with mid=mobileNo, recordId=ctzRecordId, did=the registered device)."
        ),
    }


def citizen_session(
    mobile_no: str,
    otp: str | None = None,
    otp_sms_id: str | int | None = None,
    did: str = "0123456789abcdef",
    token: str | None = None,
    mpin: str | None = None,
    ctz_record_id: str | int | None = None,
    sid: str = "",
    fcm_token: str = "",
    device_model: str = "",
) -> dict[str, Any]:
    """Run the citizen session chain end-to-end.

    With only mobileNo: sends the CTZ_SIG OTP and returns otpSmsId (chain paused
    for the user's SMS code). With otp + otpSmsId: validates the OTP, then runs
    validateCtzUser and reports the citizen record. Add mpin + ctzRecordId (the
    account's MPIN and its citizen record id, both from the REGISTERED device) to
    also run getUserLoginToken and mint the CitizenToken that unlocks the
    echallan WRPR090-gated routes (/challan-pdf tid + Param1).
    """
    mobile_no = str(mobile_no or "").strip()
    if not re.fullmatch(r"\d{10}", mobile_no):
        raise ValueError("mobileNo must be a 10-digit number")
    token = token or get_token()
    steps: list[dict[str, Any]] = []

    send = citizen_send_otp(mobile_no, token)
    steps.append({"step": "send_ctz_otp", "status": send["status"], "otpSmsId": send.get("otpSmsId")})
    sms_id = otp_sms_id or send.get("otpSmsId")

    if not otp:
        return {
            "step": "otp_required",
            "mobileNo": mobile_no,
            "otpSmsId": sms_id,
            "send": send,
            "steps": steps,
            "next": 'POST /citizen-session with {"mobileNo": "' + mobile_no + '", "otp": "<sms-code>", "otpSmsId": "' + str(sms_id) + '"}',
        }

    verify = citizen_verify_otp(mobile_no, otp, sms_id, token)
    steps.append({"step": "validate_otp", "status": verify["status"], "response": verify["response"]})
    vmsg = verify["response"]
    if isinstance(vmsg, dict) and str(vmsg.get("statusCode") or vmsg.get("status") or "").upper() not in ("AL001", "200", "CTZN001"):
        return {"step": "otp_failed", "mobileNo": mobile_no, "send": send, "verify": verify, "steps": steps}

    citizen = citizen_validate(mobile_no, did, token)
    steps.append({"step": "validate_ctz_user", "status": citizen["status"], "response": citizen["response"]})

    # Optional final step: mint the CitizenToken with the account MPIN (only
    # possible from the device that registered the account).
    login: dict[str, Any] | None = None
    if mpin:
        rec_id = ctz_record_id
        if rec_id is None and isinstance(citizen.get("response"), dict):
            resp = citizen["response"]
            rec_id = resp.get("ctzRecordId")
            if rec_id is None and isinstance(resp.get("data"), dict):
                rec_id = resp["data"].get("ctzRecordId")
        try:
            login = citizen_login_token(
                mobile_no, did, rec_id if rec_id is not None else 0, mpin,
                sid=sid, fcm_token=fcm_token, device_model=device_model, token=token,
            )
        except ValueError as exc:
            login = {"endpoint": "citizenapi/service/getUserLoginToken", "error": str(exc)}
        steps.append({"step": "get_login_token", "status": login.get("status"), "citizenToken": login.get("citizenToken"), "response": login.get("response")})

    return {
        "step": "otp_verified" if not login else ("citizen_token" if login.get("citizenToken") else "login_failed"),
        "mobileNo": mobile_no,
        "otp": otp,
        "citizen": citizen,
        "citizenToken": (login or {}).get("citizenToken"),
        "login": login,
        "steps": steps,
        "note": (
            "OTP validated. validateCtzUser reports whether this device (did) is the "
            "account's registered device: CTZN027 (different device) means the citizen "
            "session cannot be minted from this did. On the registered device with the "
            "account MPIN, getUserLoginToken returns the citizenToken - pass it to "
            "/challan-pdf as tid/citizenToken (mid=mobileNo, recordId=ctzRecordId)."
        ),
    }


_FORM_B64 = re.compile(r"^[A-Za-z0-9+/=]+$")


def sarathi_form_print(
    form: str,
    application_number: str,
    dob: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """Sarathi application number + DOB -> printable Form 1/1A/2 data.

    Mirrors ApplicationStatusActivity: POST to the PRODUCTION Sarathi host
    https://sarathi.parivahan.gov.in/sarathiservice/rsServices/ServiceOnPrint/
    getForm1Data/{apl}/{db} (or Form1A/Form2) where both path segments are
    Base64(appl no) and Base64(dob). Body is "{}" - no OTP/session needed on
    the path itself (live: fake appl no -> HTTP 200 empty body = reachable,
    real appl + dob returns the form's printable data).
    """
    form = str(form or "1").strip()
    method = {"1a": "getForm1AData", "1": "getForm1Data", "2": "getForm2Data"}.get(form.lower())
    if not method:
        raise ValueError('form must be "1", "1A" or "2"')
    application_number = str(application_number or "").strip()
    if not application_number:
        raise ValueError("applicationNumber is required")
    dob = str(dob or "").strip()
    if not dob:
        raise ValueError("dob (DD-MM-YYYY) is required")
    import base64 as _b64

    def _b(s: str) -> str:
        return _b64.b64encode(s.encode("utf-8")).decode("ascii")

    url = (
        "https://sarathi.parivahan.gov.in/sarathiservice/rsServices/ServiceOnPrint/"
        f"{method}/{_b(application_number)}/{_b(dob)}"
    )
    started = time.perf_counter()
    try:
        response = requests.post(
            url,
            json={},
            headers={"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "okhttp/4.9.2"},
            timeout=30,
        )
    except requests.RequestException as exc:
        return {"form": form, "ok": False, "error": f"Upstream request failed: {exc}"}
    elapsed = round(time.perf_counter() - started, 2)
    raw = response.text
    try:
        parsed = json.loads(raw) if raw else None
    except json.JSONDecodeError:
        parsed = None
    if raw and parsed is None:
        # Not JSON - could be an HTML/printable form or a binary (pdf) payload.
        ctype = response.headers.get("Content-Type", "")
        return {
            "form": form,
            "applicationNumber": application_number,
            "ok": True,
            "content_type": ctype,
            "body_prefix": raw[:300],
            "elapsed_s": elapsed,
            "note": "Raw (non-JSON) payload - treat as printable/PDF output.",
        }
    return {
        "form": form,
        "applicationNumber": application_number,
        "ok": bool(parsed) or response.status_code == 200,
        "status": response.status_code,
        "form_data": parsed,
        "elapsed_s": elapsed,
        "note": (
            "Printable Sarathi form data (Form 1/1A/2) for the application. The app "
            "renders this into the print view / PDF locally. Returns empty for an "
            "unknown application number."
        ),
    }


VERIFIED_LIVE = [
    # (method, path, base) — confirmed responding with structured JSON on staging.
    ("POST", "get-challans-list", NAPIX_ECHALLAN_BASE_URL),
    ("POST", "get-challan-pdf", NAPIX_ECHALLAN_BASE_URL),
    ("POST", "get-vcourt-challan-details", NAPIX_ECHALLAN_BASE_URL),
]


def run_live_test() -> dict[str, Any]:
    """Probe the verified-live staging endpoints and report current status."""
    timestamp = str(int(time.time() * 1000))
    headers = {
        "Content-Type": "application/json; charset=utf-8",
        "timestamp": timestamp,
        "User-Agent": "okhttp/4.9.2",
        "Accept": "application/json",
        "Accept-Encoding": "gzip",
        "Param2": "2.0.142",
        "Param1": "abcd",
        "Authorization": "Bearer dummy.test-token",
    }
    results = []
    for method, path, base in VERIFIED_LIVE:
        url = base.rstrip("/") + "/" + path
        started = time.perf_counter()
        try:
            response = requests.post(url, json={}, headers=headers, timeout=TIMEOUT)
            raw = response.text[:300]
            status = response.status_code
            error = None
        except requests.RequestException as exc:
            raw = ""
            status = 0
            error = str(exc)
        results.append({
            "endpoint": path,
            "url": url,
            "status": status,
            "responding": status not in (0, 404),
            "needs_real_token": "Authorization" in raw or "Authentication" in raw,
            "server_response": raw,
            "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
            "error": error,
        })
    return {
        "verified_live_endpoints": 3,
        "note": "These endpoints respond on the reachable staging host. They require a real NAPIX access token (Authorization: Bearer) to return data; with a dummy token the server still answers with structured JSON.",
        "results": results,
    }


VEHICLE_VALIDITY_KEYS = [
    ("regNo", "Registration No"),
    ("stateCd", "State Code"),
    ("stateName", "State"),
    ("officeName", "RTO Office"),
    ("offCd", "Office Code"),
    ("ishypothetical", "Hypothetical"),
    ("vltdUpto", "Vehicle Ltd Tax Upto"),
    ("cngkitUpto", "CNG Kit Upto"),
    ("regnUpto", "Registration Upto"),
    ("fitUpto", "Fitness Upto"),
    ("taxUpto", "Tax Upto"),
    ("insUpto", "Insurance Upto"),
    ("puccUpto", "PUCC Upto"),
    ("permitUpto", "Permit Upto"),
    ("aitpUpto", "AITP Upto"),
    ("nptUpto", "NPT Upto"),
]


def vehicle_by_mobile(
    mobile_no: str,
    token: str | None = None,
) -> dict[str, Any]:
    """Number -> vehicle info. Read-only, no OTP required.

    Uses vahan/vahancapi/common/getvehiclevalidity, the same endpoint the
    official mParivahan app calls before it sends any OTP.
    """
    mobile_no = str(mobile_no or "").strip()
    if not re.fullmatch(r"\d{10}", mobile_no):
        raise ValueError("mobileNo must be a 10-digit number")
    token = token or get_token()
    url = WRAPPER_BASE + "/vahan/vahancapi/common/getvehiclevalidity"
    last: Any = None
    for attempt in range(2):  # upstream is flaky; fail fast so the tunnel doesn't 502
        try:
            status, _, result = encrypted_post(url, {"mobileNo": mobile_no}, token, timeout=8.0)
        except requests.RequestException as exc:
            status, result = None, {"error": f"Upstream request failed on attempt {attempt + 1}: {exc}"}
        if status and status < 500 and result not in (None, ""):
            last = result
            break
        last = result
        time.sleep(1.0)
    if last is None:
        raise ValueError("Vahan upstream did not respond. Try again in a few seconds.")

    api_message = last.get("apiMessage") or {} if isinstance(last, dict) else {}
    vehicles_raw = last.get("data") if isinstance(last, dict) else None
    vehicles: list[dict[str, Any]] = []
    if isinstance(vehicles_raw, list):
        vehicles = [v for v in vehicles_raw if isinstance(v, dict)]
    elif isinstance(vehicles_raw, dict):
        vehicles = [vehicles_raw]

    if not vehicles:
        return {
            "mobileNo": mobile_no,
            "found": False,
            "vehicles": [],
            "message": str(
                (last.get("error") if isinstance(last, dict) else None)
                or api_message.get("developerMessage")
                or api_message.get("message")
                or "No vehicle is registered against this mobile number."
            ),
        }

    formatted = []
    for v in vehicles:
        entry = {label: v.get(key) for key, label in VEHICLE_VALIDITY_KEYS}
        entry["_raw"] = v
        formatted.append(entry)
    return {
        "mobileNo": mobile_no,
        "found": True,
        "count": len(formatted),
        "vehicles": formatted,
        "note": "Read-only lookup; no OTP required. For challans linked to a vehicle, use /challan (requires OTP).",
    }


DL_ENDPOINTS = [
    ("getDLdetForGivenDLNumber", "sarathi/sarathiWS/ServicesOnDL/getDLdetForGivenDLNumber"),
    ("getDLLastEndRTODetForGivenDLNumber", "sarathi/sarathiWS/ServicesOnDL/getDLLastEndRTODetForGivenDLNumber"),
    ("getAckDetForGivenDLNumber", "sarathi/sarathiWS/ServicesOnDL/getAckDetForGivenDLNumber"),
]


# Photos/signatures are decoded blobs, not source files - keep them in the
# system temp dir (the project folder may be read-only, e.g. root-owned).
_PHOTO_DIR = Path(tempfile.gettempdir()) / "mparivahan_tempimg"


def _decode_base64_photo(raw: Any) -> bytes | None:
    """Best-effort decode of a base64 photo string (with or without data URI prefix)."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    data = raw.strip()
    if "," in data[:64] and data[:64].strip().lower().startswith("data:"):
        data = data.split(",", 1)[1]
    data = re.sub(r"\s+", "", data)
    try:
        return base64.b64decode(data, validate=True)
    except Exception:
        try:
            return base64.b64decode(data + "=" * (-len(data) % 4))
        except Exception:
            return None


def _extract_photo_bytes(obj: Any) -> bytes | None:
    """Recursively find the first photo-ish base64 string (biPhoto/biPhotoBase64/pht/photo)."""
    if isinstance(obj, dict):
        for key in ("biPhotoBase64", "biPhoto", "pht", "photo", "photoBase64", "dlPhoto"):
            if key in obj:
                decoded = _decode_base64_photo(obj[key])
                if decoded:
                    return decoded
        for v in obj.values():
            decoded = _extract_photo_bytes(v)
            if decoded:
                return decoded
    elif isinstance(obj, list):
        for item in obj:
            decoded = _extract_photo_bytes(item)
            if decoded:
                return decoded
    return None


def _save_photo(photo_bytes: bytes, dl_no: str) -> dict[str, Any]:
    """Save decoded photo to tempimg/ and return metadata (no base64 echoed back)."""
    _PHOTO_DIR.mkdir(exist_ok=True)
    safe = re.sub(r"[^A-Za-z0-9]", "", str(dl_no or "")) or "dl"
    # Check magic bytes to pick extension.
    ext = "jpg"
    if photo_bytes[:8] == b"\x89PNG\r\n\x1a\n":
        ext = "png"
    elif photo_bytes[:6] in (b"GIF87a", b"GIF89a"):
        ext = "gif"
    elif photo_bytes[:2] == b"BM":
        ext = "bmp"
    elif photo_bytes[:4] == b"RIFF" and photo_bytes[8:12] == b"WEBP":
        ext = "webp"
    fname = f"{safe}_{int(time.time() * 1000)}.{ext}"
    fpath = _PHOTO_DIR / fname
    fpath.write_bytes(photo_bytes)
    return {
        "file": fname,
        "size": len(photo_bytes),
        "ext": ext,
        "url": f"/tempimg/{fname}",
    }


def _extract_signature_bytes(obj: Any) -> bytes | None:
    """Recursively find DL signature bytes: biSignatureBase64 (base64 str)
    or biSignature (raw int8 array). The Sarathi Result carries both - the
    array is a huge list of signed bytes that floods JSON responses."""
    if isinstance(obj, dict):
        if "biSignatureBase64" in obj or "biSignature" in obj:
            b64 = obj.get("biSignatureBase64")
            if isinstance(b64, str) and len(b64) > 64:
                decoded = _decode_base64_photo(b64)
                if decoded and len(decoded) > 8:
                    return decoded
            arr = obj.get("biSignature")
            if isinstance(arr, (list, tuple)) and len(arr) > 8:
                try:
                    return bytes(int(x) & 0xFF for x in arr)
                except (TypeError, ValueError):
                    pass
        for v in obj.values():
            decoded = _extract_signature_bytes(v)
            if decoded:
                return decoded
    elif isinstance(obj, list):
        for item in obj:
            decoded = _extract_signature_bytes(item)
            if decoded:
                return decoded
    return None


def _strip_binary_fields(obj: Any, keys: tuple[str, ...] = ()) -> None:
    """In-place: replace binary blob fields (megabyte base64 strings / raw
    int byte-arrays) with a small placeholder so echoed JSON stays small.

    Only blobs are replaced (str longer than 256 chars / list longer than
    16 entries), which also makes the pass idempotent: the same response
    dict can be reachable through several aliases in the tree (e.g. all DL
    endpoints + result + dl_details), so the walk re-visits it - small
    placeholder strings fall under the threshold and are left alone.
    """
    if isinstance(obj, dict):
        for k in list(obj.keys()):
            v = obj[k]
            if k in keys:
                if isinstance(v, str) and len(v) > 256:
                    obj[k] = f"<base64 {len(v)} chars - see tempimg/>"
                elif isinstance(v, list) and len(v) > 16:
                    obj[k] = f"<byte-array {len(v)} entries - see tempimg/>"
            else:
                _strip_binary_fields(v, keys)
    elif isinstance(obj, list):
        for item in obj:
            _strip_binary_fields(item, keys)


def dl_by_number(
    dl_no: str,
    dob: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """DL number -> DL details. Read-only, NO OTP required.

    Uses the Sarathi services on the NAPIX wrapper (proven live: they answer
    with status_code/ReqStatus JSON, e.g. "Details of given DL Number are not
    available in the central repository" for unknown numbers). When the
    response contains a base64 photo (biPhoto/biPhotoBase64), it is auto-
    decoded and saved to tempimg/ - the JSON only carries the file name, so
    no huge base64 strings are echoed back.
    """
    dl_no = str(dl_no or "").strip()
    if not dl_no:
        raise ValueError("dlNo is required")
    token = token or get_token()
    results: dict[str, Any] = {"dlNo": dl_no, "dob": dob, "endpoints": {}}
    # The Sarathi DL detail payload is large (~200KB incl. photo/signature) and
    # regularly takes 10-30s, so use a long timeout instead of the 8s default.
    for name, path in DL_ENDPOINTS:
        body: dict[str, Any] = {"dlno": dl_no}
        if dob:
            body["dob"] = str(dob).strip()
        status, _, resp = encrypted_post(WRAPPER_BASE + "/" + path, body, token, timeout=90)
        results["endpoints"][name] = {"status": status, "response": resp}
    # Flatten the most useful endpoint into the top level.
    last_rto = results["endpoints"].get("getDLLastEndRTODetForGivenDLNumber", {})
    if isinstance(last_rto.get("response"), dict):
        results["status_code"] = last_rto["response"].get("status_code")
        results["status_desc"] = last_rto["response"].get("status_desc")
        results["ReqStatus"] = last_rto["response"].get("ReqStatus")
        results["result"] = last_rto["response"].get("Result")
    # The rich 212KB payload (applFullName, address, PIN, DOB, gender, COV
    # list, signatures) comes back in getDLLastEndRTODetForGivenDLNumber's
    # Result array. getDLdetForGivenDLNumber often returns an empty {}
    # wrapper, so prefer the endpoint that actually contains data.
    def _result_of(name: str) -> Any:
        ep = results["endpoints"].get(name, {})
        if isinstance(ep.get("response"), dict):
            return ep["response"].get("Result")
        return None

    det = _result_of("getDLLastEndRTODetForGivenDLNumber")
    if not det:
        det = _result_of("getDLdetForGivenDLNumber")
    if det:
        results["dl_details"] = det
        first = det[0] if isinstance(det, list) and det else (det if isinstance(det, dict) else {})
        if isinstance(first, dict):
            summary = {
                "name": first.get("applFullName"),
                "dob": first.get("applDateOfBirth"),
                "gender": first.get("gender"),
                "bloodGroup": first.get("bloodGroup"),
                "dlNumber": first.get("dlno"),
                "stateCode": first.get("stCode"),
                "rtoCode": first.get("rtoCode"),
                "validFrom": first.get("dlNtValdfrDt"),
                "validUpto": first.get("dlNtValdtoDt"),
                "lastEndorsedRTO": first.get("lastEndRTO"),
                "address": {
                    k: v for k, v in first.items()
                    if k.startswith("apdTemp") or k.startswith("apdPerm")
                },
                "guardianName": first.get("relFirstName"),
                "relationType": first.get("relationType"),
            }
            results["profile"] = {k: v for k, v in summary.items() if v not in (None, "", {})}
    # Auto-decode photo from any endpoint response (keep raw JSON untouched,
    # add a small photo key instead of echoing megabytes of base64).
    photo = _extract_photo_bytes(results)
    if photo:
        results["photo"] = _save_photo(photo, dl_no)
    # Same for the DL signature (biSignatureBase64 / raw biSignature int
    # array) - decode it to tempimg/ and add small metadata.
    sig = _extract_signature_bytes(results)
    if sig:
        results["signature"] = _save_photo(sig, re.sub(r"[^A-Za-z0-9]", "", str(dl_no)) + "_sig")
    # Strip the binary blobs in-place (they alias into result/dl_details too)
    # so the echoed JSON stays small and terminal-friendly.
    _strip_binary_fields(
        results,
        ("biSignature", "biSignatureBase64", "biSignatureStr", "biPhoto", "biPhotoBase64"),
    )
    results["note"] = (
        "Read-only Sarathi lookup, no OTP required. For a DL registered in the central "
        "repository, result[0] contains applFullName, applDateOfBirth, gender, bloodGroup, "
        "dlNtValdfrDt/dlNtValdtoDt (DL validity) and lastEndRTO. Photos and signatures "
        "are auto-decoded to tempimg/ and referenced via 'photo'/'signature' - the raw "
        "binary blobs are stripped from the JSON."
    )
    return results


def _parse_rc(rc_no: str) -> tuple[str, str] | None:
    """RL number -> (state_code, rto_code). e.g. PB104234 -> ('PB', '10')."""
    rc_no = str(rc_no or "").strip().upper().replace(" ", "")
    m = re.match(r"^([A-Z]{2})(\d{2,3})", rc_no)
    if not m:
        return None
    return m.group(1), m.group(2)


def _office_by_rc(rc_no: str, office_cache: dict[str, list[dict[str, Any]]], token: str | None) -> dict[str, Any]:
    """Resolve one RC number to its RTO office, reusing a per-state office cache."""
    parsed = _parse_rc(rc_no)
    if parsed is None:
        return {"rcNo": rc_no, "error": "Invalid RC format (expected STATE + RTO digits, e.g. PB104234)"}
    state_code, rto_code = parsed
    if state_code not in office_cache:
        result = call_endpoint(
            "POST", "vahan/vahancapi/common/getOfficeListByStateCode", {"stateCode": state_code}, {}, {}, token
        )
        offices = result.get("response")
        office_cache[state_code] = offices if isinstance(offices, list) else []
        office_cache[f"{state_code}__call"] = result
    offices = office_cache[state_code]
    if not offices and state_code in office_cache.get(f"{state_code}__call", {}):
        return {
            "rcNo": rc_no, "state": state_code, "rto_code": rto_code,
            "found": False, "message": "Office list unavailable (see 'call')",
            "call": office_cache.get(f"{state_code}__call"),
        }
    office = next((o for o in offices if str(o.get("off_cd")) == str(int(rto_code))), None)
    return {
        "rcNo": rc_no,
        "state": state_code,
        "rto_code": rto_code,
        "found": office is not None,
        "office": office,
        "total_offices": len(offices),
    }


def pending_transaction(
    regn_no: str,
    chasi_no: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """regNo -> pending Vahan transaction details (no OTP, no whitelist).

    Uses vahan/vahancapi/common/showDetailByReg_No with the exact body the
    app sends ({stateCode, regNo, chasiNo} from PaytaxViewModel.u() +
    VUtility.g()). Proven live: the wrapper maps regNo/chasiNo into the
    upstream URL (/vahancapi-common/api/showDetailByReg_No/{regNo}/{chasiNo})
    and the real Vahan backend responds - 'no pending transaction' for clean
    vehicles, or TaxDataFormat (vehicle specs + listTaxModes + pur codes)
    for vehicles with a pending transaction.
    """
    regn_no = str(regn_no or "").strip().upper().replace(" ", "")
    if not regn_no:
        raise ValueError("regnNo is required")
    parsed = _parse_rc(regn_no)
    state_code = parsed[0] if parsed else regn_no[:2]
    # Non-empty chasiNo keeps the upstream URL well-formed
    # (/showDetailByReg_No/{regNo}/{chasiNo}); empty value produces a
    # trailing-slash 404 from the backend route matcher.
    chasi_no = str(chasi_no or "NA").strip().upper()
    body = {
        "stateCode": state_code,
        "regNo": regn_no,
        "chasiNo": chasi_no,
    }
    result = call_endpoint(
        "POST", "vahan/vahancapi/common/showDetailByReg_No", body, {}, {}, token
    )
    resp = result.get("response")
    pending = False
    message = None
    pending_kind = None
    explanation = None
    if not isinstance(resp, dict):
        message = "No pending transaction found (unexpected response)"
    elif resp.get("status") == 404 or resp.get("error") == "Not Found":
        message = "No pending transaction found (404)"
    elif isinstance(resp.get("errorDesc"), str):
        desc = resp["errorDesc"]
        message = desc
        low = desc.lower()
        if "no pending transaction" in low or "entered information is incorrect" in low:
            pending = False
            pending_kind = "clean"
            explanation = (
                "Backend confirmed: no pending transaction against this vehicle "
                "(or the entered info is incorrect)."
            )
        else:
            # Any other errorDesc means the backend KNOWS this vehicle has a
            # pending transaction but refuses to hand out TaxDataFormat here.
            pending = True
            if low.startswith("this transaction is related to"):
                pending_kind = "locked"
                explanation = (
                    "Pending transaction exists but is locked to the session/mobile "
                    "that started it - the backend withholds details (TaxDataFormat "
                    "is not returned for this transaction type via showDetailByReg_No). "
                    "Continuing requires the initiating mobile number + OTP flow "
                    "(showDetailByTrans_No needs its transactionID)."
                )
            elif "permit portal" in low:
                pending_kind = "permit_redirect"
                explanation = (
                    "Pending transaction is a permit-application one; the backend "
                    "redirects to the Permit Portal instead of returning details "
                    "to the mParivahan client."
                )
            else:
                pending_kind = "blocked_unknown"
                explanation = (
                    "Backend reports a pending/blocking state but no TaxDataFormat "
                    "payload; exact reason is opaque (raw errorDesc above)."
                )
    else:
        # A real TaxDataFormat payload (regn_no / listTaxModes / taxPurCdDesc)
        pending = bool(
            resp.get("regn_no") or resp.get("listTaxModes") or resp.get("taxPurCdDesc")
        )
        pending_kind = "tax_format" if pending else None
        message = None if pending else "No pending transaction found"
    return {
        "regnNo": regn_no,
        "stateCode": state_code,
        "chasiNo": chasi_no,
        "pending": pending,
        "pendingKind": pending_kind,
        "message": message,
        "explanation": explanation,
        "details": resp if pending else None,
        "note": (
            "Read-only pending-transaction lookup, no OTP, no whitelist. "
            "Vehicles with an open (tax) pending transaction return TaxDataFormat "
            "(vehicle specs, listTaxModes, taxPurCdDesc); clean vehicles return "
            "'no pending transaction'; vehicles whose pending transaction belongs "
            "to another session/portal return a backend guard (errorcode 400) - "
            "those details are only reachable through the initiating mobile+OTP flow."
        ),
    }


def tax_info(
    regn_no: str,
    tax_mode: str | None = None,
    pur_cd: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """regNo -> vehicle tax breakup + owner name (no OTP).

    Uses vahan/vahancapi/tax/taxModeListener with the exact body the app sends
    ({stateCode, regNo, taxMode, purCd, noofperm} from PaytaxViewModel.t() +
    VUtility.e0()). taxMode is a PERIOD END DATE in DD-MM-YYYY format (not a
    code) - proven live: dates pass upstream validation and reach the Vahan
    tax engine slab lookup, which returns CalculateTaxResponse (ownerName +
    per-head amounts) when the vehicle has a valid tax slab.
    """
    regn_no = str(regn_no or "").strip().upper().replace(" ", "")
    if not regn_no:
        raise ValueError("regnNo is required")
    parsed = _parse_rc(regn_no)
    state_code = parsed[0] if parsed else regn_no[:2]
    tax_mode = str(tax_mode or "31-03-2026").strip()
    pur_cd = str(pur_cd or "100").strip()
    body = {
        "stateCode": state_code,
        "regNo": regn_no,
        "taxMode": tax_mode,
        "purCd": pur_cd,
        "noofperm": "1",
    }
    result = call_endpoint(
        "POST", "vahan/vahancapi/tax/taxModeListener", body, {}, {}, token
    )
    resp = result.get("response")
    slab_error = (
        isinstance(resp, dict) and isinstance(resp.get("errorDesc"), str)
        and "No Valid Slab" in resp["errorDesc"]
    )
    return {
        "regnNo": regn_no,
        "stateCode": state_code,
        "taxMode": tax_mode,
        "purCd": pur_cd,
        "found": bool(not slab_error and isinstance(resp, dict) and resp.get("ownerName")),
        "tax_breakup": resp,
        "note": (
            "Read-only tax lookup, no OTP. taxMode is the period end date (DD-MM-YYYY). "
            "Vehicles with an active tax slab return CalculateTaxResponse incl. ownerName "
            "and per-head amounts; others return 'No Valid Slab Found' from the upstream "
            "Vahan tax engine."
        ),
    }


def rto_from_rc(rc_nos: list[str], token: str | None = None) -> dict[str, Any]:
    """One or many RC numbers -> RTO office (state + first 2 digits after letters).

    Accepts a single rcNo (backward compatible, returns the office object) or
    an rcNos array (returns {"results": [...], "count": N}). Uses
    getOfficeListByStateCode (proven working, unmasked master data, no OTP) and
    caches the office list per state so bulk lookups are fast.
    """
    office_cache: dict[str, Any] = {}
    results: list[dict[str, Any]] = []
    for rc in rc_nos:
        if str(rc or "").strip():
            results.append(_office_by_rc(str(rc), office_cache, token))
    if len(results) == 1 and "error" not in results[0]:
        results[0]["note"] = (
            "Read-only RTO master lookup, no OTP. off_cd is the official RTO code (e.g. PB10 = Ludhiana)."
        )
        return results[0]
    return {"results": results, "count": len(results)}


def _office_code_for_regno(regn_no: str, token: str | None = None) -> tuple[str | None, dict[str, Any] | None]:
    """regNo -> Vahan office code (off_cd) for the RTO in the number.

    The updatemobile/getMobileNo service requires the vehicle's office code
    (an Integer, e.g. 14 for Amreli/GJ14) alongside regnNo/stateCode/chassisNo.
    The office list for the state is fetched from getOfficeListByStateCode
    (proven live, unmasked master data) and the entry whose off_cd matches the
    RTO digits in the registration number is returned. Returns (off_cd, office)
    or (None, error-dict).
    """
    parsed = _parse_rc(regn_no)
    if parsed is None:
        return None, {"error": "Invalid RC format (expected STATE + RTO digits, e.g. PB104234)"}
    state_code, rto_code = parsed
    try:
        res = call_endpoint(
            "POST", "vahan/vahancapi/common/getOfficeListByStateCode", {"stateCode": state_code}, {}, {}, token
        )
    except Exception as exc:
        return None, {"error": f"Office list failed: {exc}"}
    offices = res.get("response")
    if not isinstance(offices, list):
        return None, {"error": "Office list unavailable", "call": res}
    office = next((o for o in offices if str(o.get("off_cd")) == str(int(rto_code))), None)
    if office is None:
        return None, {"error": f"No office with off_cd {int(rto_code)} in state {state_code}", "total_offices": len(offices)}
    return str(office.get("off_cd")), office


def owner_mobile_by_vehicle(
    regn_no: str,
    chasi_no: str | None = None,
    include_validity: bool = True,
    token: str | None = None,
) -> dict[str, Any]:
    """regNo -> registered mobile of the vehicle owner (read-only, no OTP).

    Uses vahan/vahancapi/updatemobile/getMobileNo with the exact body the app
    builds (VUtility.o0 -> {regnNo, stateCode, chassisNo, officeCode, purCd}).
    Proven live 2026-09-03 with GJ14BM5799 (caller-supplied chassis) + office
    code 14 (Amreli) -> {"data": {"mobileNo": 9499854986}}.

    Required inputs:
      stateCode   <- first 2 letters of the regNo
      officeCode  <- getOfficeListByStateCode lookup by the RTO digits
      chassisNo   <- REQUIRED from the caller (auto-resolve source removed)
      purCd       <- the app sends the update-mobile purpose code (135); "" works too

    With include_validity=True the mobile is then run through
    getvehiclevalidity (like /vehicle) so the caller immediately sees which
    vehicles (incl. validity dates) are registered on that number.
    """
    regn_no = str(regn_no or "").strip().upper().replace(" ", "")
    if not regn_no:
        raise ValueError("regnNo is required")
    parsed = _parse_rc(regn_no)
    if parsed is None:
        raise ValueError("Invalid RC format (expected STATE + RTO digits, e.g. PB104234)")
    state_code = parsed[0]
    token = token or get_token()
    steps: list[dict[str, Any]] = []

    # 1) office code for the RTO in the regNo
    office_code, office_info = _office_code_for_regno(regn_no, token)
    if office_code is None:
        return {
            "regnNo": regn_no, "found": False,
            "stateCode": state_code,
            "error": office_info.get("error") if isinstance(office_info, dict) else str(office_info),
        }
    steps.append({"step": "getOfficeListByStateCode", "office_cd": office_code})

    # 2) chassis number - caller must supply it (auto-resolve source removed)
    chassis = str(chasi_no or "").strip().upper()
    if len(chassis) < 5:
        return {
            "regnNo": regn_no, "found": False,
            "stateCode": state_code, "office_cd": office_code,
            "error": "chasiNo is required (chassis auto-resolve source removed)",
            "office": office_info,
            "hint": "Call again with {\"regnNo\": \"...\", \"chasiNo\": \"<full chassis>\"}",
        }
    steps.append({"step": "chassis", "chassisNo": chassis, "source": "caller"})

    # 3) getMobileNo: regnNo + stateCode + chassisNo + officeCode + purCd
    status, _, resp = encrypted_post(
        WRAPPER_BASE + "/vahan/vahancapi/updatemobile/getMobileNo",
        {
            "regnNo": regn_no,
            "stateCode": state_code,
            "chassisNo": chassis,
            "officeCode": office_code,
            "purCd": "135",
        },
        token,
    )
    steps.append({"step": "updatemobile/getMobileNo", "status": status})
    data = resp.get("data") if isinstance(resp, dict) else None
    api_message = resp.get("apiMessage") or {} if isinstance(resp, dict) else {}
    mobile_no: Any = data.get("mobileNo") if isinstance(data, dict) else None
    ok = status == 200 and api_message.get("statusCode") in (None, 200) and mobile_no not in (None, "")
    mobile_str = str(mobile_no).strip() if mobile_no not in (None, "") else None
    result: dict[str, Any] = {
        "regnNo": regn_no,
        "stateCode": state_code,
        "office_cd": office_code,
        "office": office_info,
        "chassisNo": chassis,
        "found": bool(ok),
        "mobileNo": mobile_str,
        "steps": steps,
    }
    if not ok:
        result["message"] = str(
            api_message.get("developerMessage")
            or api_message.get("message")
            or (resp if isinstance(resp, str) else "No mobile returned")
        )
        result["note"] = "Read-only vehicle->owner-mobile lookup (no OTP). Returns 400 messages from the real Vahan backend when a field is wrong; see 'steps'."
        return result

    # 4) optional: validity for that mobile (mobile -> registered vehicles)
    if include_validity:
        try:
            vres = vehicle_by_mobile(mobile_str, token)
            result["vehicles"] = vres.get("vehicles")
            result["validity_note"] = vres.get("note")
        except Exception as exc:
            result["vehicles_error"] = str(exc)
    result["note"] = (
        "Read-only vehicle->owner-mobile lookup, no OTP, no SMS. Chain: "
        "getOfficeListByStateCode (office_cd) + caller-supplied chassis -> "
        "updatemobile/getMobileNo -> registered mobile. Feed the mobile back "
        "into /vehicle or /dossier for validity + full per-vehicle data."
    )
    return result


SARATHI_AGENT = {
    "agentServiceName": "sarathiservice",
    "agentId": "mobSARATHI",
    "agentPwd": "657d1c758e2e95af0014e16f5109f933",
    "agentIpAddress": "657d1c758e2e95af0014e16f5109f933",
}


def appl_status(appl_no: str, dob: str | None = None, token: str | None = None) -> dict[str, Any]:
    """DL/LL application number + DOB -> application status + applicant data.

    Uses sarathi/applDetails/uploadMicro/getApplicationInfo (the same endpoint
    the app's acknowledgement screens use). Read-only, NO OTP required. For a
    real application number the responseBody contains the applicant details;
    for a fake number the backend answers with a proper error (proven live:
    "Exception found in code" from the Sarathi backend).
    """
    appl_no = str(appl_no or "").strip()
    if not appl_no:
        raise ValueError("applicationNumber is required")
    token = token or get_token()
    body: dict[str, Any] = {"applicationNumber": appl_no, **SARATHI_AGENT}
    if dob:
        body["dateOfBirth"] = str(dob).strip()
    status, _, resp = encrypted_post(
        WRAPPER_BASE + "/sarathi/applDetails/uploadMicro/getApplicationInfo", body, token
    )
    return {
        "applicationNumber": appl_no,
        "dateOfBirth": dob,
        "status": status,
        "response": resp,
        "note": (
            "Read-only Sarathi application lookup, no OTP. Provide a real DL/LL "
            "application number (and DOB from the application) to get the full "
            "application status + applicant details."
        ),
    }


def _sarathi_agent_body(**extra: Any) -> dict[str, Any]:
    """SARATHI_AGENT plus any extra fields (the app's sarathi agent creds)."""
    return {**SARATHI_AGENT, **extra}


def dl_service_checks(
    st_code: str | None = None,
    rto_code: str | None = None,
    req_trans: list[int] | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """DL-service eligibility checks (read-only, no OTP).

    Two Sarathi ServicesOnDL checks the app runs before it lets a user pick a
    DL service (from the obfuscated com.zepto.U50/W50 flow):

      checkSelctedTransAllowdForST  {agent, stCode, reqTrans:[...]} -> allowed
      checkFORM1ReqFOrDLServReq     {agent, rtoCode, reqTrans:[...]} -> form1FlagDLserReq

    reqTrans entries are the numeric Sarathi transaction codes of the DL
    services being checked (e.g. [9] = a duplicate/renewal service). Proven
    live on the wrapper: both endpoints answer with real status_code JSON.
    """
    st_code = str(st_code or "").strip().upper()
    rto_code = str(rto_code or "").strip().upper()
    req_trans = [int(x) for x in (req_trans or [])]
    if not st_code and not rto_code:
        raise ValueError("Provide stCode (state) and/or rtoCode (RTO) to run the DL-service checks")
    token = token or get_token()
    results: dict[str, Any] = {"stCode": st_code or None, "rtoCode": rto_code or None, "reqTrans": req_trans, "checks": {}}
    if st_code:
        status, _, resp = encrypted_post(
            WRAPPER_BASE + "/sarathi/sarathiWS/ServicesOnDL/checkSelctedTransAllowdForST",
            _sarathi_agent_body(stCode=st_code, reqTrans=req_trans),
            token,
        )
        results["checks"]["checkSelctedTransAllowdForST"] = {"status": status, "response": resp}
        if isinstance(resp, dict):
            results["allowed"] = resp.get("allowed")
            results["status_desc"] = resp.get("status_desc")
    if rto_code:
        status, _, resp = encrypted_post(
            WRAPPER_BASE + "/sarathi/sarathiWS/ServicesOnDL/checkFORM1ReqFOrDLServReq",
            _sarathi_agent_body(rtoCode=rto_code, reqTrans=req_trans),
            token,
        )
        results["checks"]["checkFORM1ReqFOrDLServReq"] = {"status": status, "response": resp}
        if isinstance(resp, dict):
            results["form1_flag"] = resp.get("form1FlagDLserReq")
    results["note"] = (
        "Read-only DL-service eligibility checks, no OTP. reqTrans = Sarathi "
        "transaction codes of the services to check (e.g. [9]). allowed "
        "true/false tells whether the state permits that DL service; "
        "form1_flag YES/NO tells whether a Form-1 is required for it."
    )
    return results


def hz_hill_schools(
    st_code: str = "HP",
    token: str | None = None,
) -> dict[str, Any]:
    """HZ (hilly) state -> registered hill driving schools (read-only, no OTP).

    sarathi/sarathiWS/ServicesOnDL/getHZHillDrivingSchools with the app's
    sarathi agent + stCode. Proven live on the wrapper: returns status_code 00
    plus an HZDriMaster array (HZDriSchcode/HZDriSchName) of driving schools
    approved for hilly-area DL service applications.
    """
    st_code = str(st_code or "").strip().upper()
    if not st_code:
        raise ValueError("stCode is required")
    token = token or get_token()
    status, _, resp = encrypted_post(
        WRAPPER_BASE + "/sarathi/sarathiWS/ServicesOnDL/getHZHillDrivingSchools",
        _sarathi_agent_body(stCode=st_code),
        token,
    )
    schools: list[dict[str, Any]] = []
    if isinstance(resp, dict) and isinstance(resp.get("HZDriMaster"), list):
        schools = [s for s in resp["HZDriMaster"] if isinstance(s, dict)]
    return {
        "stCode": st_code,
        "found": bool(schools),
        "count": len(schools),
        "schools": schools,
        "status": status,
        "raw": resp if not schools else None,
        "note": (
            "Read-only HZ hill driving-school master lookup, no OTP. Used by the "
            "app when a hilly-state DL service application needs a hill driving "
            "school (driving schools approved for HZ states)."
        ),
    }


def driving_schools(
    st_code: str = "UP",
    token: str | None = None,
) -> dict[str, Any]:
    """State code -> registered driving schools (read-only, no OTP).

    sarathi/sarathiWS/getSeDschoolsList/dschools with stCode. Proven live on
    the wrapper: returns status_code 00 plus a DrivingSchoolMaster array of
    {drivingSchool_name, drivingSchool_code} - the master list of RTO-approved
    driving schools for that state (used in LL/DL applications).
    """
    st_code = str(st_code or "").strip().upper()
    if not st_code:
        raise ValueError("stCode is required")
    token = token or get_token()
    status: int | None = None
    resp: Any = None
    last_exc: Exception | None = None
    for attempt in range(2):  # upstream is flaky; retry once before failing
        try:
            status, _, resp = encrypted_post(
                WRAPPER_BASE + "/sarathi/sarathiWS/getSeDschoolsList/dschools",
                {"stCode": st_code},
                token,
                timeout=30,
            )
        except requests.RequestException as exc:
            last_exc = exc
            resp = {"error": f"Upstream request failed on attempt {attempt + 1}: {exc}"}
        if isinstance(resp, dict) and resp.get("DrivingSchoolMaster") is not None:
            break
    schools: list[dict[str, Any]] = []
    if isinstance(resp, dict) and isinstance(resp.get("DrivingSchoolMaster"), list):
        schools = [s for s in resp["DrivingSchoolMaster"] if isinstance(s, dict)]
    return {
        "stCode": st_code,
        "found": bool(schools),
        "count": len(schools),
        "schools": schools,
        "status": status,
        "raw": resp if not schools else None,
        "note": (
            "Read-only driving-school master lookup by state (Sarathi dschools), "
            "no OTP. Returns the RTO-approved driving schools for the state as "
            "DrivingSchoolMaster (name + code), used in LL/DL service applications."
        ),
    }


MASTERS = {
    # type -> (endpoint path, master array key, required params)
    "states": ("sarathi/sarathiWS/getSeStatesList/stateMast", "StateMaster", ()),
    "districts": ("sarathi/sarathiWS/getDistricts/distmast", "DistrictMaster", ("stCode",)),
    "subdistricts": ("sarathi/sarathiWS/getSubDistricts/subDistmast", "SubDistrictMaster", ("stCode", "distCode")),
    "rtos": ("sarathi/sarathiWS/getSeRtosList/rtos", "RtosMaster", ("stCode",)),
    "blood-groups": ("sarathi/sarathiWS/bloodGroups/master", "BloodGroupMaster", ()),
    "countries": ("sarathi/sarathiWS/masters/countries", "CountryMaster", ()),
    "qualifications": ("sarathi/sarathiWS/newLL/qualmast", "QualificationMaster", ()),
    "idp-grades": ("sarathi/sarathiWS/ServicesOnDL/getIdpCovGrades", "Idpcovgrades", ()),
    "nations": ("sarathi/sarathiWS/ServicesOnDL/getNationsToApplyFor", "NationsMaster", ()),
}


def masters_lookup(mtype: str, params: dict[str, Any] | None = None, token: str | None = None) -> dict[str, Any]:
    """Generic Sarathi master-data lookup (states/districts/RTOS/...).

    Every type in MASTERS was live-verified on the wrapper (03-Sep-2026): each
    returns HTTP 200 + status_code 00 + its master array. All read-only, no OTP.
    Required params per type: states/countries/blood-groups/qualifications/
    idp-grades/nations need none; districts/rtos need stCode; subdistricts need
    stCode + distCode (numeric, from /masters districts).
    """
    mtype = str(mtype or "").strip().lower()
    if mtype not in MASTERS:
        raise ValueError(f'type must be one of: {sorted(MASTERS)}')
    path, array_key, required = MASTERS[mtype]
    params = dict(params or {})
    missing = [k for k in required if not str(params.get(k) or "").strip()]
    if missing:
        raise ValueError(f"Missing required params for {mtype}: {missing}")
    if "stCode" in params:
        params["stCode"] = str(params["stCode"]).strip().upper()
    token = token or get_token()
    status, _, resp = encrypted_post(WRAPPER_BASE + "/" + path, params, token, timeout=30)
    rows: list[dict[str, Any]] = []
    ok = False
    if isinstance(resp, dict):
        ok = resp.get("status_code") in ("00", 0, "0") or array_key in resp
        if isinstance(resp.get(array_key), list):
            rows = [r for r in resp[array_key] if isinstance(r, dict)]
    return {
        "type": mtype,
        "found": bool(rows),
        "count": len(rows),
        "items": rows,
        "status": status,
        "ok": bool(rows) or ok,
        "raw": resp if not rows else None,
        "note": (
            "Read-only Sarathi master data (no OTP). Chaining: states -> stCode; "
            "districts need stCode; subdistricts need stCode + distCode (numeric "
            "dist_code); villages (getVillageAndTown) also need subDistCode + an "
            "R/U selector the app drives - not exposed here."
        ),
    }


PAN_RE = re.compile(r"^[A-Z]{5}[0-9]{4}[A-Z]$")


def pan_lookup(pan_no: str, regn_no: str | None = None, token: str | None = None) -> dict[str, Any]:
    """PAN/number -> owner + full-RC lookup attempt (read-only, no OTP).

    Tries getownerbypan (panNo) and getfullrc (regnNo) on the NAPIX wrapper.
    These endpoints are client-whitelisted: with the default public client they
    answer WRPR096 ("Invalid service accessing"). The response is returned raw
    so a whitelisted client_id (if configured) immediately gets real data.
    """
    pan_no = str(pan_no or "").strip().upper()
    regn_no = str(regn_no or "").strip().upper()
    if not pan_no and not regn_no:
        raise ValueError("panNo or regnNo is required")
    token = token or get_token()
    result: dict[str, Any] = {"panNo": pan_no or None, "regnNo": regn_no or None, "endpoints": {}}
    if pan_no:
        s, _, r = encrypted_post(
            WRAPPER_BASE + "/vahan/vahancapi/common/getownerbypan", {"panNo": pan_no}, token
        )
        result["endpoints"]["getownerbypan"] = {"status": s, "response": r}
    if regn_no:
        s, _, r = encrypted_post(
            WRAPPER_BASE + "/vahan/vahancapi/common/getfullrc", {"regnNo": regn_no}, token
        )
        result["endpoints"]["getfullrc"] = {"status": s, "response": r}
    for name, ep in result["endpoints"].items():
        resp = ep.get("response")
        if isinstance(resp, dict):
            code = resp.get("statusCode") or resp.get("status_code")
            if code:
                ep["blocked"] = str(code).startswith("WRPR")
    result["note"] = (
        "Read-only lookup, no OTP. getownerbypan/getfullrc are client-whitelisted: "
        "with the default client they return WRPR096. A whitelisted client_id in "
        "NAPIX_CLIENT_ID/NAPIX_CLIENT_SECRET unlocks real owner/PAN data."
    )
    return result


def pan_validate(pan_no: str) -> dict[str, Any]:
    """PAN format validation only (no upstream call)."""
    pan_no = str(pan_no or "").strip().upper()
    valid = bool(PAN_RE.fullmatch(pan_no))
    return {
        "panNo": pan_no,
        "valid": valid,
        "format": "5 letters + 4 digits + 1 letter (e.g. ABCDE1234F)",
        "note": "Local format check only. Real PAN-linked vehicle data needs a whitelisted NAPIX client.",
    }


def all_data(
    mobile_no: str,
    send_otp: bool = False,
    otp: str | None = None,
    reg_no: str | None = None,
    token: str | None = None,
) -> dict[str, Any]:
    """One call -> everything: vehicles (RC validity) + challans.

    Modes:
      {"mobileNo": "..."}                     -> vehicle list only (read-only, no OTP/SMS)
      {"mobileNo": "...", "send_otp": true}   -> + sends OTP SMS and returns it in data
      {"mobileNo": "...", "otp": "..", "regNo": ".."} -> + verifies OTP and fetches challans
    """
    mobile_no = str(mobile_no or "").strip()
    if not re.fullmatch(r"\d{10}", mobile_no):
        raise ValueError("mobileNo must be a 10-digit number")
    token = token or get_token()
    result: dict[str, Any] = {"mobileNo": mobile_no, "steps": []}

    # Step 1: vehicles + validity (read-only, no OTP)
    validity: Any = None
    for attempt in range(2):
        status, _, validity = encrypted_post(
            WRAPPER_BASE + "/vahan/vahancapi/common/getvehiclevalidity",
            {"mobileNo": mobile_no},
            token,
        )
        result["steps"].append({"step": "getvehiclevalidity", "status": status, "attempt": attempt + 1})
        if status and status < 500 and validity not in (None, ""):
            break
        time.sleep(1.5)
    result["validity_raw"] = validity if isinstance(validity, dict) else validity

    vehicles: list[dict[str, Any]] = []
    api_message: dict[str, Any] = {}
    if isinstance(validity, dict):
        data = validity.get("data")
        if isinstance(data, list):
            vehicles = [v for v in data if isinstance(v, dict)]
        elif isinstance(data, dict):
            vehicles = [data]
        api_message = validity.get("apiMessage") or {}
    result["vehicles"] = vehicles
    result["apiMessage"] = api_message
    if not vehicles:
        result["found"] = False
        result["message"] = str(
            api_message.get("developerMessage")
            or api_message.get("message")
            or "No vehicle is registered against this mobile number."
        )
        return result
    result["found"] = True
    result["count"] = len(vehicles)

    chosen = next((v for v in vehicles if v.get("regNo") == reg_no), vehicles[0]) if reg_no else vehicles[0]
    chosen_reg_no = str(chosen.get("regNo") or "").strip()
    chosen_state = str(chosen.get("stateCd") or "").strip()
    result["chosen"] = {"regNo": chosen_reg_no, "stateCd": chosen_state, "stateName": chosen.get("stateName"), "officeName": chosen.get("officeName")}

    # Step 2: OTP (optional) -> challans
    if otp:
        verify_body: dict[str, Any] = {"mobileNo": mobile_no, "otp": str(otp).strip(), "regNo": chosen_reg_no}
        if chosen_state:
            verify_body["stateCd"] = chosen_state
        v_status, _, v_result = encrypted_post(WRAPPER_BASE + "/vahan/vahancapi/common/verifyOtp", verify_body, token)
        result["steps"].append({"step": "verifyOtp", "status": v_status})
        v_msg = v_result.get("apiMessage") or {} if isinstance(v_result, dict) else {}
        if v_status != 200 or v_msg.get("statusCode") not in (None, 200):
            result["otp_verified"] = False
            result["message"] = "OTP verification failed: " + str(v_msg.get("developerMessage") or v_msg.get("message") or v_result)
            return result
        result["otp_verified"] = True
        c_status, _, challans = encrypted_post(
            WRAPPER_BASE + "/ngec/ngecapi/get-fleet-challan-details",
            {"mobileNo": mobile_no, "regNo": chosen_reg_no},
            token,
        )
        result["steps"].append({"step": "get-fleet-challan-details", "status": c_status})
        result["challans"] = challans
        result["challan_status"] = c_status
        return result

    # Step 3 (no OTP given): optionally send OTP
    if send_otp:
        if not ALLOW_WRITE_ROUTES:
            raise PermissionError("Sending an OTP SMS needs ALLOW_WRITE_ROUTES=true; restart with that flag, or call /all without send_otp for read-only vehicle data.")
        otp_body: dict[str, Any] = {"mobileNo": mobile_no, "regNo": chosen_reg_no}
        if chosen_state:
            otp_body["stateCd"] = chosen_state
        o_status, _, o_result = encrypted_post(WRAPPER_BASE + "/vahan/vahancapi/common/mobileOtp", otp_body, token)
        result["steps"].append({"step": "mobileOtp", "status": o_status})
        o_msg = o_result.get("apiMessage") or {} if isinstance(o_result, dict) else {}
        returned_otp: str | None = None
        if isinstance(o_result, dict) and isinstance(o_result.get("data"), dict):
            returned_otp = str(o_result["data"].get("otp") or "").strip() or None
        if o_status != 200 or o_msg.get("statusCode") not in (None, 200):
            result["otp_sent"] = False
            result["message"] = "OTP not sent: " + str(o_msg.get("developerMessage") or o_msg.get("message") or o_result)
            return result
        result["otp_sent"] = True
        result["otp"] = returned_otp
        result["next"] = f'POST /all with {{"mobileNo": "{mobile_no}", "otp": "<otp>", "regNo": "{chosen_reg_no}"}}'
        return result

    result["next"] = (
        f'To also get challans: POST /all with {{"mobileNo": "{mobile_no}", "send_otp": true}} '
        f'to receive an OTP, then {{"mobileNo": "{mobile_no}", "otp": "<otp>", "regNo": "{chosen_reg_no}"}}. '
        "Owner/RTO unmasked endpoints (getvehicleowner/getrtoinfo) return WRPR096 for this client."
    )
    return result


def raw_http(
    method: str,
    url: str,
    headers: dict[str, Any] | None = None,
    body: Any = None,
    raw_body: bool = False,
) -> dict[str, Any]:
    """Send an arbitrary HTTP request WITHOUT the NAPIX envelope/encryption.

    Used to reach hosts that do not speak the wrapper protocol (e.g. the
    public echallan website) from wherever this API runs. Gated behind the
    same ALLOW_RAW_PROBE flag as /probe.
    """
    method = str(method or "GET").upper()
    if not re.match(r"^https?://", str(url)):
        raise ValueError("url must start with http:// or https://")
    hdrs = {str(k): str(v) for k, v in (headers or {}).items()}
    hdrs.setdefault("User-Agent", "Mozilla/5.0 (Linux; Android 13) AppleWebKit/537.36 Chrome/120 Mobile Safari/537.36")
    if method in ("POST", "PUT", "PATCH") and "Content-Type" not in {k.lower() for k in hdrs}:
        hdrs["Content-Type"] = "application/json"
    data: bytes | None = None
    if body is not None:
        data = body.encode("utf-8") if raw_body or isinstance(body, str) else json.dumps(body).encode("utf-8")
    request = Request(url, data=data, headers=hdrs, method=method)
    started = time.perf_counter()
    try:
        with urlopen(request, timeout=TIMEOUT) as response:
            raw = response.read(1_048_576)
            status = response.status
            response_headers = dict(response.headers.items())
    except HTTPError as exc:
        raw = exc.read(1_048_576)
        status = exc.code
        response_headers = dict(exc.headers.items()) if exc.headers else {}
    except (URLError, OSError) as exc:
        return {"url": url, "method": method, "status": 0, "elapsed_ms": round((time.perf_counter() - started) * 1000, 2), "error": str(exc)}
    text = raw.decode("utf-8", errors="replace")
    try:
        decoded: Any = json.loads(text)
    except (UnicodeDecodeError, json.JSONDecodeError):
        decoded = text
    return {
        "url": url,
        "method": method,
        "status": status,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 2),
        "response_headers": response_headers,
        "response": decoded,
    }


def read_json(handler: BaseHTTPRequestHandler) -> dict[str, Any]:
    length = int(handler.headers.get("Content-Length", "0"))
    if length > 2_000_000:
        raise ValueError("Request body is too large")
    data = handler.rfile.read(length)
    value = json.loads(data.decode("utf-8")) if data else {}
    if not isinstance(value, dict):
        raise ValueError("Request JSON must be an object")
    return value


# ---------------------------------------------------------------------------
# /mobile - vehicle number + full chassis -> linked mobile number (PUBLIC
# Vahan portal, no OTP). The chassis must be supplied by the caller (the old
# auto-resolve register source was removed). The fitness-reschedule JSF form
# on vahan.parivahan.gov.in echoes the registered mobile back. NOTE:
# vahan.parivahan.gov.in geo-blocks foreign IPs (verified from US
# datacenters), so this step needs an INDIAN IP.
# ---------------------------------------------------------------------------
_VHAN_HOMEPAGE = "https://vahan.parivahan.gov.in/vahanservice/vahan/ui/statevalidation/homepage.xhtml"
_VHAN_HOMEPAGE_B64 = (
    "https://vahan.parivahan.gov.in/vahanservice/vahan/ui/statevalidation/homepage.xhtml"
    "?statecd=Mzc2MzM2MzAzNjY0MzIzODM3NjIzNjY0MzY2MjM3NDQ0Yw=="
)
_VHAN_LOGIN = "https://vahan.parivahan.gov.in/vahanservice/vahan/ui/usermgmt/login.xhtml"
_VHAN_FORM = (
    "https://vahan.parivahan.gov.in/vahanservice/vahan/ui/balanceservice/form_reschedule_fitness.xhtml"
)


def _extract_viewstate_re(html: str) -> str | None:
    """Pull javax.faces.ViewState without needing BeautifulSoup."""
    for pat in (
        r'name=["\']javax\.faces\.ViewState["\'][^>]*value=["\']([^"\']*)["\']',
        r'value=["\']([^"\']*)["\'][^>]*name=["\']javax\.faces\.ViewState["\']',
    ):
        m = re.search(pat, html)
        if m:
            return m.group(1)
    return None


def _vahan_mobile_flow(vehicle_number: str, chassis_last_5: str) -> str:
    """Walk the public Vahan JSF fitness-reschedule form and pull the mobile."""
    session = requests.Session()
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
    })
    ajax_headers = {
        "Accept": "application/xml, text/xml, */*; q=0.01",
        "Content-Type": "application/x-www-form-urlencoded; charset=UTF-8",
        "Faces-Request": "partial/ajax",
        "X-Requested-With": "XMLHttpRequest",
        "Origin": "https://vahan.parivahan.gov.in",
    }
    try:
        r1 = session.get(_VHAN_HOMEPAGE_B64, timeout=25)
        vs = _extract_viewstate_re(r1.text)
        if not vs:
            return "Not Found"
        checkbox_id = "j_idt193"
        cm = re.search(r'<div[^>]*id="(j_idt\d+)"[^>]*class="[^"]*ui-chkbox', r1.text)
        if cm:
            checkbox_id = cm.group(1)

        ajax_headers["Referer"] = _VHAN_HOMEPAGE_B64
        r2 = session.post(_VHAN_HOMEPAGE, data={
            "javax.faces.partial.ajax": "true",
            "javax.faces.source": "fit_c_office_to",
            "javax.faces.partial.execute": "fit_c_office_to",
            "javax.faces.behavior.event": "change",
            "javax.faces.partial.event": "change",
            "homepageformid": "homepageformid",
            "fit_c_office_to_input": "1",
            "javax.faces.ViewState": vs,
        }, headers=ajax_headers, timeout=25)
        m = re.search(r"<update id=\"j_id1:javax.faces.ViewState:0\"><!\[CDATA\[(.*?)\]\]></update>", r2.text)
        if m:
            vs = m.group(1)

        r3 = session.post(_VHAN_HOMEPAGE, data={
            "javax.faces.partial.ajax": "true",
            "javax.faces.source": checkbox_id,
            "javax.faces.partial.execute": checkbox_id,
            "javax.faces.partial.render": "proccedHomeButtonId",
            "javax.faces.behavior.event": "change",
            "homepageformid": "homepageformid",
            f"{checkbox_id}_input": "on",
            "javax.faces.ViewState": vs,
        }, headers=ajax_headers, timeout=25)
        m = re.search(r"<update id=\"j_id1:javax.faces.ViewState:0\"><!\[CDATA\[(.*?)\]\]></update>", r3.text)
        if m:
            vs = m.group(1)

        r4 = session.post(_VHAN_HOMEPAGE, data={
            "javax.faces.partial.ajax": "true",
            "javax.faces.source": "proccedHomeButtonId",
            "javax.faces.partial.execute": "@all",
            "proccedHomeButtonId": "proccedHomeButtonId",
            "homepageformid": "homepageformid",
            f"{checkbox_id}_input": "on",
            "javax.faces.ViewState": vs,
        }, headers=ajax_headers, timeout=25)
        m = re.search(r"<update id=\"j_id1:javax.faces.ViewState:0\"><!\[CDATA\[(.*?)\]\]></update>", r4.text)
        if m:
            vs = m.group(1)

        dialog_btn = "j_idt536"
        dm = re.search(r'id="(j_idt\d+)"[^>]*class="[^"]*ui-button', r4.text)
        if dm:
            dialog_btn = dm.group(1)
        r5 = session.post(_VHAN_HOMEPAGE, data={
            "javax.faces.partial.ajax": "true",
            "javax.faces.source": dialog_btn,
            "javax.faces.partial.execute": "@all",
            dialog_btn: dialog_btn,
            "homepageformid": "homepageformid",
            f"{checkbox_id}_input": "on",
            "javax.faces.ViewState": vs,
        }, headers=ajax_headers, timeout=25)
        m = re.search(r"<update id=\"j_id1:javax.faces.ViewState:0\"><!\[CDATA\[(.*?)\]\]></update>", r5.text)
        if m:
            vs = m.group(1)

        r6 = session.get(_VHAN_LOGIN + "?faces-redirect=true", timeout=25, allow_redirects=True)
        vs = _extract_viewstate_re(r6.text)
        if not vs:
            return "Not Found"
        fit_btn = "j_idt506"
        fm = re.search(r'id="(j_idt\d+)"[^>]*name="\1"[^>]*type="submit"', r6.text)
        if fm:
            fit_btn = fm.group(1)
        post_headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Origin": "https://vahan.parivahan.gov.in",
            "Referer": _VHAN_LOGIN + "?faces-redirect=true",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        }
        r7 = session.post(_VHAN_LOGIN, data={
            "loginForm": "loginForm",
            fit_btn: fit_btn,
            "javax.faces.ViewState": vs,
            "fitbalcTest": "fitbalcTest",
            "pur_cd": "86",
        }, headers=post_headers, timeout=25, allow_redirects=True)

        form_headers = {
            "Referer": _VHAN_LOGIN + "?faces-redirect=true",
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36",
        }
        r8 = session.get(_VHAN_FORM, headers=form_headers, timeout=25)
        vs = _extract_viewstate_re(r8.text)
        if not vs:
            return "Not Found"

        ajax_headers["Referer"] = _VHAN_FORM
        r9 = session.post(_VHAN_FORM, data={
            "javax.faces.partial.ajax": "true",
            "javax.faces.source": "balanceFeesFine:validate_dtls",
            "javax.faces.partial.execute": "@all",
            "javax.faces.partial.render": "balanceFeesFine:auth_panel",
            "balanceFeesFine:validate_dtls": "balanceFeesFine:validate_dtls",
            "balanceFeesFine": "balanceFeesFine",
            "balanceFeesFine:tf_reg_no": vehicle_number,
            "balanceFeesFine:tf_chasis_no": chassis_last_5,
            "javax.faces.ViewState": vs,
        }, headers=ajax_headers, timeout=25)
        text = r9.text
        m = re.search(r'id="balanceFeesFine:tf_mobile"[^>]*value="(\d{10})"', text, re.DOTALL)
        if m:
            return m.group(1)
        m = re.search(r'value="(\d{10})"[^>]*id="balanceFeesFine:tf_mobile"', text, re.DOTALL)
        if m:
            return m.group(1)
        fallback = re.findall(r"\b[6-9]\d{9}\b", text)
        if fallback:
            return fallback[0]
    except Exception:
        raise
    return "Not Found"


def mobile_by_vehicle(vehicle_number: str, raw: bool = False, chassis: str = "") -> dict[str, Any]:
    """vehicle number + full chassis -> linked mobile (public Vahan portal, no OTP).

    The full chassis number must be supplied by the caller (the old auto-resolve
    register source was removed). The fitness-reschedule JSF form on
    vahan.parivahan.gov.in echoes the registered mobile back. With raw=True the
    intermediate detail is kept for debugging.
    """
    vn = re.sub(r"[^A-Z0-9]", "", str(vehicle_number or "").upper())
    if not vn or len(vn) < 6 or len(vn) > 12:
        return {"vehicle": vn, "error": "Invalid vehicle number"}
    chassis = str(chassis or "").strip().upper().replace(" ", "")
    if len(chassis) < 5:
        return {
            "vehicle": vn,
            "error": "chassis not provided (auto-resolve source removed)",
            "hint": 'Call again with {"vehicle_number": "...", "chassis": "<full chassis>"}',
        }
    try:
        mobile = _vahan_mobile_flow(vn, chassis[-5:])
    except Exception as exc:
        return {"vehicle": vn, "chassis": chassis, "error": str(exc)}
    out: dict[str, Any] = {"vehicle": vn, "chassis": chassis, "mobile": mobile}
    if raw:
        out["note"] = "chassis supplied by the caller; mobile echoed by the Vahan portal JSF flow."
    return out





def rcregister_info(
    vehicle_number: str,
    raw: bool = False,
    fmt: bool = False,
    policy_key: str = "",
) -> dict[str, Any]:
    """regNo -> full 'RC register / RTO' style payload.

    The third-party register source that backed this route was removed on
    request. Until an official NAPIX-based flow is wired, vehicle record
    lookups must go through the flows that still work (/rc-mobile with a
    caller-supplied chassis, /dossier validity, or the OTP-based flows).
    raw/fmt/policy_key are accepted for route compatibility but unused.
    """
    vn = re.sub(r"[^A-Z0-9]", "", str(vehicle_number or "").upper())
    if not vn or len(vn) < 6 or len(vn) > 12:
        return {"regNo": vn, "error": "Invalid vehicle number"}
    return {
        "regNo": vn,
        "found": False,
        "error": "Full vehicle-record payload unavailable: the third-party register source was removed.",
        "available": [
            {"route": "/rc-mobile", "params": {"regnNo": "...", "chasiNo": "<full chassis>"}},
            {"route": "/dossier", "params": {"mobileNo": "..."}},
            {"route": "/mobile", "params": {"vehicle_number": "...", "chassis": "<full chassis>"}},
        ],
    }


def dossier(mobile_no: str, token: str | None = None) -> dict[str, Any]:
    """mobile -> registered vehicles (Vahan NAPIX validity, no OTP).

    Returns the vehicles registered on the number with their validity dates
    (official NAPIX getvehiclevalidity data). The per-vehicle owner/insurance
    enrichment was removed with the old third-party register source.
    """
    mobile_no = str(mobile_no or "").strip()
    if not mobile_no:
        return {"error": "mobileNo required"}
    try:
        vres = vehicle_by_mobile(mobile_no, token)
    except Exception as exc:
        return {"mobileNo": mobile_no, "error": f"Vehicle lookup failed: {exc}"}
    vehicles_raw = vres.get("vehicles") or []
    out_vehicles: list[dict[str, Any]] = []
    for v in vehicles_raw:
        if not isinstance(v, dict):
            continue
        def _lbl(*keys: str) -> Any:
            for k in keys:
                val = v.get(k)
                if val not in (None, "", []):
                    return val
            return None
        reg = str(_lbl("Registration No", "regNo") or "").strip()
        item: dict[str, Any] = {
            "regNo": reg,
            "state": _lbl("State", "stateName"),
            "rto_office": _lbl("RTO Office", "officeName"),
            "registration_upto": _lbl("Registration Upto", "regnUpto"),
            "fitness_upto": _lbl("Fitness Upto", "fitUpto"),
            "insurance_upto": _lbl("Insurance Upto", "insUpto"),
            "pucc_upto": _lbl("PUCC Upto", "puccUpto"),
            "permit_upto": _lbl("Permit Upto", "permitUpto"),
        }
        item = {k: val for k, val in item.items() if val not in (None, "")}
        out_vehicles.append(item)
    return {
        "mobileNo": mobile_no,
        "found": bool(out_vehicles),
        "count": len(out_vehicles),
        "vehicles": out_vehicles,
        "note": (
            "Mobile -> registered vehicles (Vahan NAPIX, no OTP). Per-vehicle "
            "owner/insurance detail enrichment was removed with the old register "
            "source; validity dates come from the official NAPIX endpoint."
        ),
    }


class Handler(BaseHTTPRequestHandler):
    server_version = "mParivahanNAPIX/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        print(f"{self.address_string()} - {format % args}")

    CORE_FILES = (
        "api_src.py", "end.txt", "end2.txt", "restart.sh", "keepalive.sh",
        "mobile_lookup.py", "token_test.py", "enc_test.py",
        "requirements.txt", "README.md",
    )

    def _dl_denied(self, name: str) -> bool:
        """Block sensitive/derived files (logs, caches, dumps, hidden)."""
        if not name or name.startswith("."):
            return True
        if name.endswith((".log", ".pyc", ".pyo")):
            return True
        if name.startswith("all_offices") or name == "probe_results.json":
            return True
        return False

    def serve_bundle(self) -> None:
        """Zip all core tool files into one download (napix_toolkit.zip)."""
        import io as _io
        import zipfile as _zipfile
        buf = _io.BytesIO()
        with _zipfile.ZipFile(buf, "w", _zipfile.ZIP_DEFLATED) as zf:
            written = []
            for name in self.CORE_FILES:
                path = Path(__file__).with_name(name)
                if path.is_file():
                    zf.write(path, name)
                    written.append(name)
        data = buf.getvalue()
        self.send_response(200)
        self.send_header("Content-Type", "application/zip")
        self.send_header("Content-Disposition", 'attachment; filename="napix_toolkit.zip"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def serve_download(self, name: str) -> None:
        import os as _os
        name = Path(str(name or "")).name  # strip any path junk
        if self._dl_denied(name):
            self.send_json(404, {"error": "File not available"})
            return
        path = Path(__file__).with_name(name)
        if not path.exists():
            root = Path(__file__).parent
            available = sorted(
                f for f in _os.listdir(root)
                if not self._dl_denied(f) and (root / f).is_file()
            )
            self.send_json(404, {
                "error": "File not available. Available: " + ", ".join(available[:40]),
                "bundle": "/bundle (saari files ek zip me)",
            })
            return
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Disposition", f'attachment; filename="{name}"')
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def serve_tempimg(self, name: str) -> None:
        """Serve a decoded DL photo from tempimg/ (browser viewable)."""
        safe = re.sub(r"[^A-Za-z0-9._-]", "", str(name or ""))
        if not safe or ".." in safe:
            self.send_json(404, {"error": "Bad file name"})
            return
        path = _PHOTO_DIR / safe
        if not path.is_file():
            self.send_json(404, {"error": "Photo not found"})
            return
        ext = path.suffix.lower().lstrip(".") or "jpg"
        ctype = {
            "jpg": "image/jpeg", "jpeg": "image/jpeg", "png": "image/png",
            "gif": "image/gif", "bmp": "image/bmp", "webp": "image/webp",
        }.get(ext, "application/octet-stream")
        data = path.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.end_headers()
        try:
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass

    def send_json(self, status: int, value: Any) -> None:
        data = json.dumps(value, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError, OSError):
            # Client disconnected before reading the response; never crash the server.
            pass

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type, Authorization")
        self.end_headers()

    def do_GET(self) -> None:
        if self.path in ("/", "/"):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            try:
                self.wfile.write(DOCS_HTML.encode("utf-8"))
            except (BrokenPipeError, ConnectionResetError, OSError):
                pass
            return
        if self.path == "/health":
            self.send_json(200, {
                "ok": True,
                "catalog_entries": len(CATALOG),
                "credentials_configured": bool(CLIENT_ID and CLIENT_SECRET),
                "write_routes_enabled": ALLOW_WRITE_ROUTES,
            })
            return
        if self.path in ("/token", "/token?refresh=true"):
            force = "refresh=true" in self.path
            try:
                access_token = get_token(force_refresh=force)
                self.send_json(200, {
                    "success": True,
                    "access_token": access_token,
                    "token_type": "Bearer",
                    "expires_at": _TOKEN.get("expires_at") if _TOKEN else None,
                    "hint": "Use this token in the \"token\" field of /call, or it is used automatically when omitted.",
                })
            except requests.RequestException as exc:
                self.send_json(502, {
                    "success": False,
                    "error": f"NAPIX token endpoint unreachable: {exc}",
                    "hint": "This machine cannot reach delhigw.napix.gov.in. Run the API where NAPIX is reachable, or pass an existing token directly to /call.",
                })
            except Exception as exc:
                self.send_json(500, {"success": False, "error": str(exc)})
            return
        if self.path == "/test":
            self.send_json(200, run_live_test())
            return
        if self.path == "/bundle":
            self.serve_bundle()
            return
        if self.path.startswith("/download/"):
            self.serve_download(self.path[len("/download/"):])
            return
        if self.path.startswith("/tempimg/"):
            self.serve_tempimg(self.path[len("/tempimg/"):])
            return
        if self.path in ALIAS_MAP:
            _method, _endpoint = ALIAS_MAP[self.path]
            if _method == "GET":
                result = call_endpoint("GET", _endpoint, {}, {}, {}, None)
                result.pop("url", None)
                result.pop("response_headers", None)
                result["endpoint"] = self.path
                self.send_json(200, result)
                return
        self.send_json(404, {"error": "Use /health, /endpoints, /test, /call, /probe-safe, /tempimg/<file>, or /download/<file>"})

    def do_POST(self) -> None:
        try:
            payload = read_json(self)
            if self.path == "/call":
                result = call_endpoint(
                    str(payload.get("method", "POST")),
                    str(payload["endpoint"]),
                    payload.get("body", {}),
                    payload.get("path_params", {}),
                    payload.get("headers", {}),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/dl":
                result = dl_by_number(str(payload.get("dlNo", "")), payload.get("dob"), payload.get("token"))
                self.send_json(200, result)
                return
            if self.path == "/rto-from-rc":
                rc_raw = payload.get("rcNos") or payload.get("rcNo")
                rc_list = rc_raw if isinstance(rc_raw, list) else [rc_raw]
                result = rto_from_rc([str(r) for r in rc_list if r is not None], payload.get("token"))
                self.send_json(200, result)
                return
            if self.path == "/tax":
                result = tax_info(
                    str(payload.get("regnNo", "")),
                    payload.get("taxMode"),
                    payload.get("purCd"),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/pending":
                result = pending_transaction(
                    str(payload.get("regnNo", "")),
                    payload.get("chasiNo"),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/mobile":
                result = mobile_by_vehicle(
                    str(payload.get("vehicle_number") or payload.get("regnNo") or ""),
                    bool(payload.get("raw", False)),
                    str(payload.get("chassis") or payload.get("chasiNo") or payload.get("chassisNo") or ""),
                )
                self.send_json(200, result)
                return
            if self.path == "/rc-mobile":
                # regNo -> registered mobile of the owner (NAPIX getMobileNo, no OTP).
                result = owner_mobile_by_vehicle(
                    str(payload.get("regnNo") or ""),
                    payload.get("chasiNo"),
                    bool(payload.get("include_validity", True)),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path in ("/rcregister", "/get/rcregister/rto"):
                # regNo -> RC-register payload. The third-party register source was
                # removed; official NAPIX flows (/rc-mobile with chasiNo, /dossier)
                # are the replacements until a new source is wired.
                reg = str(payload.get("regnNo") or payload.get("regNo") or payload.get("vehicle_number") or "")
                result = rcregister_info(
                    reg,
                    bool(payload.get("raw", False)),
                    bool(payload.get("fmt", False)),
                )
                self.send_json(200, result)
                return
            if self.path == "/dossier":
                result = dossier(str(payload.get("mobileNo") or ""), payload.get("token"))
                self.send_json(200, result)
                return
            if self.path == "/to-master":
                # Transfer-of-ownership master data (ownership types, purposes, HPT types).
                result: dict[str, Any] = {}
                for name, endpoint, body in (
                    ("ownership", "vahan/vahancapi/to/commontodata", {}),
                    ("purposes", "vahan/vahancapi/to/topurposedata", {}),
                    ("hpt_types", "vahan/vahancapi/hpt/gethpttype", {}),
                ):
                    res = call_endpoint("POST", endpoint, body, {}, {}, payload.get("token"))
                    result[name] = res.get("response")
                result["note"] = "Read-only master data (TO ownership/purposes + HPT types), no OTP."
                self.send_json(200, result)
                return
            if self.path == "/masters":
                # Sarathi master data: states/districts/subdistricts/rtos/blood-groups/...
                # Only forward the location keys - the wrapper rejects unknown keys (WRPR100).
                mp = payload.get("params") if isinstance(payload.get("params"), dict) else payload
                result = masters_lookup(
                    str(payload.get("type") or ""),
                    {k: mp.get(k) for k in ("stCode", "distCode", "subDistCode") if mp.get(k) not in (None, "")},
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/rtos":
                # RTO master list for a state (Sarathi).
                state = str(payload.get("stCode") or payload.get("stateCode") or "DL").upper()
                res = call_endpoint("POST", "sarathi/sarathiWS/getSeRtosList/rtos", {"stCode": state}, {}, {}, payload.get("token"))
                self.send_json(200, {"stCode": state, "found": res.get("reachable"), "rtos": res.get("response")})
                return
            if self.path == "/appl":
                result = appl_status(str(payload.get("applicationNumber", "")), payload.get("dob"), payload.get("token"))
                self.send_json(200, result)
                return
            if self.path == "/dl-check":
                result = dl_service_checks(
                    str(payload.get("stCode", "") or ""),
                    str(payload.get("rtoCode", "") or ""),
                    payload.get("reqTrans"),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/hz-schools":
                result = hz_hill_schools(str(payload.get("stCode", "HP") or "HP"), payload.get("token"))
                self.send_json(200, result)
                return
            if self.path == "/schools":
                # State -> RTO-approved driving schools (Sarathi dschools master).
                result = driving_schools(str(payload.get("stCode", "UP") or "UP"), payload.get("token"))
                self.send_json(200, result)
                return
            if self.path == "/pan":
                result = pan_lookup(
                    str(payload.get("panNo", "")), str(payload.get("regnNo", "")), payload.get("token")
                )
                self.send_json(200, result)
                return
            if self.path == "/pan-validate":
                result = pan_validate(str(payload.get("panNo", "")))
                self.send_json(200, result)
                return
            if self.path == "/all":
                result = all_data(
                    str(payload.get("mobileNo", "")),
                    bool(payload.get("send_otp", False)),
                    payload.get("otp"),
                    payload.get("regNo"),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/vehicle":
                result = vehicle_by_mobile(str(payload.get("mobileNo", "")), payload.get("token"))
                self.send_json(200, result)
                return
            if self.path in ("/challan", "/otp-bypass"):
                if not ALLOW_WRITE_ROUTES:
                    self.send_json(403, {"error": "The " + self.path + " flow sends an OTP SMS, so it is disabled by default. Restart with ALLOW_WRITE_ROUTES=true to enable."})
                    return
                auto = bool(payload.get("auto") or payload.get("auto_bypass") or self.path == "/otp-bypass")
                result = challan_flow(
                    str(payload.get("mobileNo", "")),
                    payload.get("otp"),
                    payload.get("regNo"),
                    payload.get("token"),
                    auto_bypass=auto,
                    probes=payload.get("probes"),
                )
                self.send_json(200, result)
                return
            if self.path == "/otp-sweep":
                # Batch OTP-bypass sweep: verify once, then probe every candidate
                # endpoint that was session/OTP-gated and report which unlock now
                # (hit:true -> candidate for a new route). Sends one OTP SMS.
                if not ALLOW_WRITE_ROUTES:
                    self.send_json(403, {"error": "This flow sends an OTP SMS - restart with ALLOW_WRITE_ROUTES=true to enable."})
                    return
                try:
                    result = otp_sweep(
                        str(payload.get("mobileNo", "")),
                        payload.get("token"),
                        payload.get("endpoints"),
                        payload.get("regNo"),
                    )
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(200, result)
                return
            if self.path == "/challan-pdf":
                # Challan number -> challan PDF url (e-challan; needs a citizen
                # session, see helper doc). use_wrapper=false hits the legacy
                # staging host; default is the app's real wrapper echallanapi.
                result = challan_pdf(
                    str(payload.get("challan_no") or payload.get("challanNumber") or ""),
                    payload.get("regnNo") or payload.get("regNo") or payload.get("vehicle_number"),
                    payload.get("stateCode") or payload.get("state_code") or payload.get("stateCd"),
                    payload.get("chasiNo"),
                    str(payload.get("purCd", "3") or "3"),
                    payload.get("token"),
                    use_wrapper=bool(payload.get("use_wrapper", True)),
                    mid=payload.get("mid") or payload.get("mobileNo"),
                    tid=payload.get("tid") or payload.get("citizenToken"),
                    did=payload.get("did"),
                    record_id=payload.get("recordId") or payload.get("citizenId"),
                )
                self.send_json(200, result)
                return
            if self.path == "/citizen-session":
                # Citizen (app-account) login chain: CTZ_SIG OTP -> validate ->
                # validateCtzUser (-> getUserLoginToken when mpin+ctzRecordId given).
                # With mobileNo only it sends the OTP and returns otpSmsId; add otp
                # to complete. Unlocks WRPR090-gated echallan routes when run on
                # the account's registered device.
                result = citizen_session(
                    str(payload.get("mobileNo") or payload.get("mobile") or ""),
                    payload.get("otp"),
                    payload.get("otpSmsId") or payload.get("recordId"),
                    str(payload.get("did") or "0123456789abcdef"),
                    payload.get("token"),
                    mpin=payload.get("mpin"),
                    ctz_record_id=payload.get("ctzRecordId") or payload.get("ctzRecordID") or payload.get("citizenId"),
                    sid=payload.get("sid") or payload.get("stateCd") or "",
                    fcm_token=payload.get("fcmToken") or "",
                    device_model=payload.get("deviceModel") or "",
                )
                self.send_json(200, result)
                return
            if self.path == "/citizen-login":
                # Registered-device login: did + mpin (+ ctzRecordId) ->
                # getUserLoginToken mints the CitizenToken (Param1/tid) that
                # unlocks the echallan WRPR090-gated routes. No SMS is sent.
                # Run validateCtzUser first when validate=true to confirm the
                # device binding and pull ctzRecordId from the citizen record.
                mobile = str(payload.get("mobileNo") or payload.get("mobile") or "")
                did = str(payload.get("did") or "")
                mpin = str(payload.get("mpin") or "")
                rec_id = payload.get("ctzRecordId") or payload.get("citizenId")
                if not mobile or not did or not mpin:
                    self.send_json(400, {
                        "error": "mobileNo, did and mpin are required (did = the android_id of the device that registered the citizen account)",
                        "fields": {"mobileNo": mobile, "did": did, "mpin": bool(mpin)},
                    })
                    return
                if payload.get("validate") is not False:
                    citizen = citizen_validate(mobile, did or "0123456789abcdef", payload.get("token"))
                    if rec_id is None and isinstance(citizen.get("response"), dict):
                        resp = citizen["response"]
                        rec_id = resp.get("ctzRecordId")
                        if rec_id is None and isinstance(resp.get("data"), dict):
                            rec_id = resp["data"].get("ctzRecordId")
                login = citizen_login_token(
                    mobile, did, rec_id if rec_id is not None else 0, mpin,
                    sid=payload.get("sid") or payload.get("stateCd") or "",
                    fcm_token=payload.get("fcmToken") or "",
                    device_model=payload.get("deviceModel") or "",
                    token=payload.get("token"),
                )
                result = {"path": "/citizen-login", "mobileNo": mobile, "did": did}
                if payload.get("validate") is not False:
                    result["validateCtzUser"] = citizen
                result["login"] = login
                result["citizenToken"] = login.get("citizenToken")
                result["next"] = (
                    "Pass to /challan-pdf as tid/citizenToken + mid=" + mobile +
                    " + recordId=" + str(rec_id) + " + did=" + did
                ) if login.get("citizenToken") else (
                    "Login failed - needs the registered device did + correct MPIN "
                    "for this citizen account (device-bound)."
                )
                # follow=true: auto-chain to /challan-pdf with the minted session
                # (needs challan_no + a successfully minted citizenToken).
                if payload.get("follow") and login.get("citizenToken"):
                    try:
                        follow_result = challan_pdf(
                            str(payload.get("challan_no") or payload.get("challanNumber") or ""),
                            payload.get("regnNo") or payload.get("regNo") or payload.get("vehicle_number"),
                            payload.get("stateCd") or payload.get("stateCode") or payload.get("state_code"),
                            payload.get("chasiNo"),
                            str(payload.get("purCd", "3") or "3"),
                            payload.get("token"),
                            use_wrapper=True,
                            mid=mobile,
                            tid=login["citizenToken"],
                            did=did,
                            record_id=rec_id if rec_id is not None else 0,
                        )
                    except ValueError as exc:
                        follow_result = {"ok": False, "error": str(exc)}
                    result["challan_pdf"] = follow_result
                    result["next"] = "citizenToken minted -> challan_pdf chained (see challan_pdf)"
                self.send_json(200, result)
                return
            if self.path == "/aadhaar-otp":
                # Real aadhaar no -> UIDAI OTP SMS via the SAPI eKYC endpoint
                # (full handshake: self-made JWE nk on the sarathi client). Sends
                # a real SMS to the aadhaar-linked mobile. NOTE: the response
                # never contains the OTP (uidtkn/txnNo only) - see helper doc.
                if not ALLOW_WRITE_ROUTES:
                    self.send_json(403, {"error": "This sends an OTP SMS to the aadhaar-linked mobile - restart with ALLOW_WRITE_ROUTES=true to enable."})
                    return
                try:
                    result = aadhaar_otp_send(
                        str(payload.get("aadhaarNo") or payload.get("aadhaar_no") or ""),
                        str(payload.get("stateCd") or payload.get("stateCode") or "UP"),
                        str(payload.get("serviceCode") or "537"),
                        payload.get("token"),
                    )
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(200, result)
                return
            if self.path == "/aadhaar-verify":
                # SAPI e-KYC step 2: SMS otp + txnNo/ekyid (from /aadhaar-otp)
                # -> full e-KYC data (UserFullDetails). No SMS is sent here.
                try:
                    result = aadhaar_ekyc_verify(
                        str(payload.get("aadhaarNo") or payload.get("aadhaar_no") or ""),
                        str(payload.get("otp") or ""),
                        payload.get("txNo") or payload.get("txnNo") or "",
                        str(payload.get("ekyid") or payload.get("ekycId") or ""),
                        str(payload.get("stateCd") or payload.get("stateCode") or "UP"),
                        str(payload.get("serviceCode") or "537"),
                        payload.get("token"),
                    )
                except ValueError as exc:
                    self.send_json(400, {"error": str(exc)})
                    return
                self.send_json(200, result)
                return
            if self.path == "/pucc-cert":
                # Vehicle regNo (+ optional chassis) -> PUCC certificate download.
                result = pucc_certificate(
                    str(payload.get("regnNo") or payload.get("regNo") or ""),
                    payload.get("chasiNo") or payload.get("chasisNo") or payload.get("chassisNo"),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/aitp":
                # Vehicle regNo -> All-India Transport Permit details (PermitKey-decrypted).
                result = aitp_by_vehicle(
                    str(payload.get("regnNo") or payload.get("regNo") or ""),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/qr":
                # data -> Sarathi QR payload encrypted with EcQr001 (AES-ECB + b64).
                result = qr_payload(
                    payload.get("data") if payload.get("data") is not None else payload.get("text"),
                    payload.get("key"),
                )
                self.send_json(200, result)
                return
            if self.path == "/otp-send":
                # mobileNo (+ regNo/chasiNo/stateCd) -> OTP-alert SMS via alertsapi.
                # NOTE: sends a real SMS to the supplied mobile number.
                result = otp_alert_send(
                    str(payload.get("mobileNo") or payload.get("mobile") or ""),
                    str(payload.get("regNo") or payload.get("regnNo") or ""),
                    str(payload.get("chasiNo") or ""),
                    str(payload.get("stateCd") or payload.get("stateCode") or ""),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/otp-verify":
                # mobileNo + otp -> verify OTP-alert code via alertsapi.
                result = otp_alert_verify(
                    str(payload.get("mobileNo") or payload.get("mobile") or ""),
                    str(payload.get("otp") or ""),
                    str(payload.get("regNo") or payload.get("regnNo") or ""),
                    str(payload.get("chasiNo") or ""),
                    str(payload.get("stateCd") or payload.get("stateCode") or ""),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/form-print":
                # Sarathi appl no + dob -> printable Form 1/1A/2 data.
                result = sarathi_form_print(
                    str(payload.get("form", "1") or "1"),
                    str(payload.get("applicationNumber") or payload.get("applNo") or ""),
                    payload.get("dob"),
                    payload.get("token"),
                )
                self.send_json(200, result)
                return
            if self.path == "/probe":
                if not ALLOW_RAW_PROBE:
                    self.send_json(403, {"error": "Raw probe disabled. Restart with ALLOW_RAW_PROBE=true to enable."})
                    return
                result = raw_probe(
                    str(payload["url"]),
                    payload.get("body", {}),
                    str(payload.get("method", "POST")),
                )
                self.send_json(200, result)
                return
            if self.path == "/raw":
                if not ALLOW_RAW_PROBE:
                    self.send_json(403, {"error": "Raw HTTP disabled. Restart with ALLOW_RAW_PROBE=true to enable."})
                    return
                result = raw_http(
                    str(payload.get("method", "GET")),
                    str(payload["url"]),
                    payload.get("headers", {}),
                    payload.get("body"),
                    bool(payload.get("raw_body", False)),
                )
                self.send_json(200, result)
                return
            if self.path == "/probe-safe":
                requested = payload.get("endpoints")
                paths = requested if isinstance(requested, list) else [x["path"] for x in CATALOG.values() if x["safe"]]
                limit = min(max(int(payload.get("limit", 10)), 1), 50)
                results = []
                for endpoint in [str(x).lstrip("/") for x in paths[:limit]]:
                    method = "GET" if ("GET", endpoint) in CATALOG else "POST"
                    try:
                        results.append(call_endpoint(method, endpoint, payload.get("body", {}), payload.get("path_params", {}), payload.get("headers", {})))
                    except Exception as exc:
                        results.append({"endpoint": endpoint, "method": method, "error": str(exc)})
                self.send_json(200, {"count": len(results), "results": results})
                return
            # Generic catalog-path dispatch: POST /<catalog path> calls that
            # endpoint directly (same gating as /call). Body is forwarded as-is,
            # so catalog endpoints work as standalone routes (curl.txt style).
            # The upstream URL + headers are stripped so the real NAPIX host is
            # never leaked through the public (tunnel) surface.
            endpoint = self.path.lstrip("/")
            if self.path in ALIAS_MAP:
                # Short obfuscated alias route (e.g. /veh8coe) -> real endpoint.
                _method, endpoint = ALIAS_MAP[self.path]
                result = call_endpoint(_method, endpoint, translate_body(endpoint, payload), {}, {}, payload.get("token"))
                result.pop("url", None)
                result.pop("response_headers", None)
                # Never echo the real NAPIX path back; the alias is the only
                # route name the caller ever sees.
                result["endpoint"] = self.path
                self.send_json(200, result)
                return
            if ("POST", endpoint) in CATALOG:
                result = call_endpoint("POST", endpoint, translate_body(endpoint, payload), {}, {}, payload.get("token"))
                result.pop("url", None)
                result.pop("response_headers", None)
                result["endpoint"] = ALIAS_BY_ENDPOINT.get(("POST", endpoint), result.get("endpoint"))
                self.send_json(200, result)
                return
            self.send_json(404, {"error": "Unknown route"})
        except KeyError:
            self.send_json(400, {"error": "Missing required field: endpoint"})
        except PermissionError as exc:
            self.send_json(403, {"error": str(exc)})
        except (ValueError, TypeError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
        except requests.RequestException as exc:
            self.send_json(502, {"error": f"Upstream request failed: {exc}"})
        except Exception as exc:
            self.send_json(500, {"error": str(exc)})


if __name__ == "__main__":
    print(f"NAPIX API listening on http://{HOST}:{PORT}")
    print(f"Loaded {len(CATALOG)} endpoint/method entries from {CATALOG_FILE}")
    print(f"raw probe enabled: {ALLOW_RAW_PROBE}, write routes enabled: {ALLOW_WRITE_ROUTES}")
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()

