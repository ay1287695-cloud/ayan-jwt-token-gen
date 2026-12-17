"""
================================================
  Ayan Bro | Free Fire JWT Token API
  Authentication : UID : PASSWORD
  Developer      : Ayan Bro
================================================
"""

import os
import time
import json
import base64
from typing import Any, Dict, Optional, Tuple

import httpx
from flask import Flask, request, jsonify
from flask_cors import CORS
from Crypto.Cipher import AES
from google.protobuf import json_format
from google.protobuf.message import Message

from MajoRLoGinrEs_pb2 import LoginReq, LoginRes


# ============================================================
#  PART 1 — SETTINGS & CONFIGURATION
# ============================================================

DEVELOPER = "Ayan Bro"
SERVICE_NAME = "Ayan Bro Free Fire JWT API"

# চাইলে এখানে "ayan" দিলে ?key=ayan বাধ্যতামূলক হবে; "" রাখলে key ছাড়াই চলবে
API_KEY = os.environ.get("API_KEY", "")

# AES Key & IV
MAIN_KEY = base64.b64decode("WWcmdGMlREV1aDYlWmNeOA==")
MAIN_IV = base64.b64decode("Nm95WkRyMjJFM3ljaGpNJQ==")

# Garena OAuth Settings (সাধারণত পরিবর্তন লাগে না)
CLIENT_ID = "100067"
CLIENT_SECRET = "2ee44819e9b4598845141067b281621874d0d5d7af9d8f7e00c1e54715b7d1e3"
OAUTH_URL = "https://ffmconnect.live.gop.garenanow.com/oauth/guest/token/grant"

# ------------------------------------------------------------
#  ⚠️ OB55 বন্ধ হয়ে গেলে শুধু নিচের এই ৪টি ভ্যালু আপডেট করবেন:
# ------------------------------------------------------------

# [OB55 বন্ধ হলে পরিবর্তন করুন] নতুন OB ভার্সন বসান (যেমন: "OB56")
RELEASE_VERSION = "OB55"

# [OB55 বন্ধ হলে পরিবর্তন করুন] নতুন Free Fire গেম অ্যাপ ভার্সন বসান (যেমন: "1.132.12")
APP_VERSION = "1.132.1"

# [OB55 বন্ধ হলে প্রয়োজনে পরিবর্তন করুন] নতুন আপডেটের X-Ga-Sv ভ্যালু বসান
X_GA_SV = "1789534056"

# [OB55 বন্ধ হলে হোস্ট বদলালে পরিবর্তন করুন] নতুন MajorLogin ডোমেইন বসান
LOGIN_HOST = "https://loginbp.ppmainecoonghj.com"

# ------------------------------------------------------------

USER_AGENT = "UnityPlayer/2018.4.12f1 (UnityWebRequest/1.0, libcurl/8.5.0-DEV)"
PROFILE_AGENT = "Dalvik/2.1.0 (Linux; U; Android 9; ASUS_Z01QD Build/PI)"

HTTP_LIMITS = httpx.Limits(max_keepalive_connections=20, max_connections=50)
HTTP_TIMEOUT = httpx.Timeout(15.0, connect=5.0)
_http_client = httpx.Client(limits=HTTP_LIMITS, timeout=HTTP_TIMEOUT)


# ============================================================
#  PART 2 — FLASK APP (সিরিয়াল ও ইমোজি সাপোর্ট সহ)
# ============================================================

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False
app.config["JSON_AS_ASCII"] = False
if hasattr(app, "json"):
    app.json.sort_keys = False
    app.json.ensure_ascii = False
CORS(app)


# ============================================================
#  PART 3 — CRYPTO & PROTOBUF HELPERS
# ============================================================

def pad_pkcs7(data: bytes) -> bytes:
    pad_len = AES.block_size - (len(data) % AES.block_size)
    return data + bytes([pad_len] * pad_len)


def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad_pkcs7(plaintext))


def encode_varint(value: int) -> bytes:
    buf = bytearray()
    while True:
        chunk = value & 0x7F
        value >>= 7
        if value:
            chunk |= 0x80
        buf.append(chunk)
        if not value:
            break
    return bytes(buf)


def decode_varint(buf: bytes, pos: int) -> Tuple[Optional[int], int]:
    result = 0
    shift = 0
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 64:
            return None, pos
    return None, pos


def parse_proto_fields(buf: bytes) -> Dict[int, Any]:
    fields: Dict[int, Any] = {}
    pos = 0
    limit = len(buf)
    while pos < limit:
        tag, pos = decode_varint(buf, pos)
        if tag is None:
            break
        wtype = tag & 0x07
        fnum = tag >> 3
        if fnum == 0:
            break
        if wtype == 0:
            val, pos = decode_varint(buf, pos)
            if val is None:
                break
            fields[fnum] = val
        elif wtype == 1:
            pos += 8
        elif wtype == 2:
            ln, pos = decode_varint(buf, pos)
            if ln is None or ln < 0 or pos + ln > limit:
                break
            fields[fnum] = buf[pos : pos + ln]
            pos += ln
        elif wtype == 5:
            pos += 4
        else:
            break
    return fields


def dict_to_proto(payload_dict: Dict[str, Any], proto_message: Message) -> bytes:
    json_format.ParseDict(payload_dict, proto_message)
    return proto_message.SerializeToString()


def try_parse_login_res(data: bytes) -> Optional[Dict[str, Any]]:
    try:
        msg = LoginRes()
        msg.ParseFromString(data)
        if msg.account_id and msg.account_id > 0:
            return json.loads(json_format.MessageToJson(msg))
    except Exception:
        pass
    return None


def extract_login_res(raw: bytes) -> Dict[str, Any]:
    parsed = try_parse_login_res(raw)
    if parsed:
        return parsed

    idx = 0
    while True:
        idx = raw.find(b"\x08", idx)
        if idx == -1:
            break
        parsed = try_parse_login_res(raw[idx:])
        if parsed:
            return parsed
        idx += 1

    jwt_marker = raw.find(b"eyJhbGciOiJIUzI1NiIs")
    if jwt_marker != -1:
        for i in range(jwt_marker - 1, max(jwt_marker - 300, -1), -1):
            if raw[i] == 0x42:
                parsed = try_parse_login_res(raw[i:])
                if parsed:
                    return parsed
                break

    raise RuntimeError(f"Could not parse LoginRes. Raw: {raw[:200]}")


# ============================================================
#  PART 4 — PROFILE INFO (Nickname & Level)
# ============================================================

def _get_profile_url(region: str) -> str:
    reg = (region or "").upper()
    if reg == "IND":
        return "https://client.ind.freefiremobile.com/GetPlayerPersonalShow"
    if reg in {"BR", "US", "SAC", "NA"}:
        return "https://client.us.freefiremobile.com/GetPlayerPersonalShow"
    return "https://clientbp.ppmainecoonghj.com/GetPlayerPersonalShow"


def fetch_player_profile(real_uid: str, jwt_token: str, region: str) -> Tuple[str, Optional[int]]:
    if not real_uid or not str(real_uid).isdigit() or not jwt_token:
        return "", None

    try:
        req_proto = b"\x08" + encode_varint(int(real_uid)) + b"\x10\x01"
        encrypted_req = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, req_proto)

        headers = {
            "User-Agent": PROFILE_AGENT,
            "Authorization": f"Bearer {jwt_token}",
            "Content-Type": "application/x-www-form-urlencoded",
            "X-GA": "v1 1",
            "ReleaseVersion": RELEASE_VERSION,
        }

        resp = _http_client.post(
            _get_profile_url(region),
            data=encrypted_req,
            headers=headers,
            timeout=5.0,
        )
        if resp.status_code != 200 or not resp.content:
            return "", None

        info_fields = parse_proto_fields(resp.content)
        account_info_raw = info_fields.get(1)
        if not isinstance(account_info_raw, bytes):
            return "", None

        basic = parse_proto_fields(account_info_raw)
        nick_raw = basic.get(3)
        level_raw = basic.get(6)

        nickname = nick_raw.decode("utf-8", errors="ignore") if isinstance(nick_raw, bytes) else ""
        level = int(level_raw) if isinstance(level_raw, int) else None
        return nickname, level
    except Exception:
        return "", None


# ============================================================
#  PART 5 — GARENA OAUTH & MAJOR LOGIN
# ============================================================

def get_access_token(uid: str, password: str) -> Tuple[str, str]:
    payload = (
        f"uid={uid}&password={password}"
        f"&response_type=token&client_type=2"
        f"&client_secret={CLIENT_SECRET}"
        f"&client_id={CLIENT_ID}"
    )
    headers = {
        "User-Agent": USER_AGENT,
        "Connection": "Keep-Alive",
        "Accept-Encoding": "gzip",
        "Content-Type": "application/x-www-form-urlencoded",
    }
    resp = _http_client.post(OAUTH_URL, data=payload, headers=headers)
    data = resp.json()
    return str(data.get("access_token", "0")), str(data.get("open_id", "0"))


def generate_jwt_token(uid: str, password: str) -> Dict[str, Any]:
    start_time = time.time()

    access_token, open_id = get_access_token(uid, password)
    if access_token == "0" or open_id == "0":
        raise ValueError("Invalid UID or Password — access token not received")

    login_dict = {
        "open_id": open_id,
        "open_id_type": "4",
        "login_token": access_token,
        "orign_platform_type": "4",
    }
    proto_bytes = dict_to_proto(login_dict, LoginReq())
    encrypted_payload = aes_cbc_encrypt(MAIN_KEY, MAIN_IV, proto_bytes)

    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Accept-Encoding": "deflate, gzip",
        "X-Ga-Sv": X_GA_SV,               # [OB55 বন্ধ হলে উপরের X_GA_SV বদলাবেন]
        "Authorization": "Bearer",
        "X-Ga": "v1 1",
        "Releaseversion": RELEASE_VERSION,  # [OB55 বন্ধ হলে উপরের RELEASE_VERSION বদলাবেন]
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Unity-Version": "2018.4.12f1",
        "PlAy_VeR": APP_VERSION,          # [OB55 বন্ধ হলে উপরের APP_VERSION বদলাবেন]
        "Ob_VeR": RELEASE_VERSION,        # [OB55 বন্ধ হলে উপরের RELEASE_VERSION বদলাবেন]
    }

    resp = _http_client.post(
        f"{LOGIN_HOST}/MajorLogin",
        data=encrypted_payload,
        headers=headers,
    )
    msg = extract_login_res(resp.content)

    real_uid = str(msg.get("accountId", ""))
    jwt_token = str(msg.get("token", ""))
    region = str(msg.get("lockRegion") or msg.get("notiRegion") or "")

    nickname, level = fetch_player_profile(real_uid, jwt_token, region)
    elapsed = time.time() - start_time

    return {
        "status": "✅ success",
        "developer": f"👑 {DEVELOPER}",
        "time": f"⚡ {elapsed:.2f}s",
        "region": f"🌍 {region}" if region else "",
        "level": level,
        "nickname": nickname,
        "real_uid": real_uid,
        "open_id": open_id,
        "access_token": access_token,
        "token": jwt_token,
    }


# ============================================================
#  PART 6 — ROUTES
# ============================================================

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "status": "🟢 online",
        "service": f"🔥 {SERVICE_NAME}",
        "developer": f"👑 {DEVELOPER}",
        "version": f"🎮 {RELEASE_VERSION}",
        "endpoint": "/token?uid=UID&password=PASS",
        "example": "/token?uid=18097039025&password=yourpass",
    }), 200


@app.route("/token", methods=["GET", "POST"])
def token_route():
    body = request.get_json(silent=True) or {}

    if API_KEY:
        provided_key = request.args.get("key") or request.headers.get("X-API-Key") or body.get("key")
        if provided_key != API_KEY:
            return jsonify({
                "status": "❌ error",
                "developer": f"👑 {DEVELOPER}",
                "error": "🔒 Invalid API Key",
            }), 403

    uid = str(request.args.get("uid") or body.get("uid") or "").strip()
    password = str(request.args.get("password") or body.get("password") or "").strip()

    if not uid or not password:
        return jsonify({
            "status": "❌ error",
            "developer": f"👑 {DEVELOPER}",
            "error": "⚠️ Both uid and password parameters are required",
        }), 400

    try:
        token_data = generate_jwt_token(uid, password)
        return jsonify(token_data), 200
    except Exception as exc:
        return jsonify({
            "status": "❌ error",
            "developer": f"👑 {DEVELOPER}",
            "error": f"Failed to generate token: {str(exc)}",
        }), 500


# ============================================================
#  ENTRY POINT
# ============================================================

if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5002))
    app.run(host="0.0.0.0", port=port, debug=False)