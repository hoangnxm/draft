from fastapi import FastAPI, Request, HTTPException, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response
import httpx
import uvicorn
import traceback
import ssl
import jwt
import hmac
import hashlib
import time
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# --- CẤU HÌNH SECRET KEYS ---
JWT_SECRET = "your-super-secret-jwt-key" 
INTERNAL_HMAC_SECRET = "secret-key-between-gateway-and-orchestrator" # Dùng để ký request nội bộ

# --- KHỞI TẠO RATE LIMITER ---
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(title="Payment API Gateway")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- CẤU HÌNH mTLS CLIENT ---
ssl_ctx = ssl.create_default_context(cafile='/certs/ca.crt')
ssl_ctx.load_cert_chain(certfile='/certs/client.crt', keyfile='/certs/client.key')
ssl_ctx.post_handshake_auth = True 
client = httpx.AsyncClient(verify=ssl_ctx)

SERVICES = {
    "payment": "https://payment-orchestrator-service:80",
}

# KIỂM TRA JWT
def verify_jwt(request: Request):
    # Bypass webhook
    if "webhook" in request.url.path:
        return None
    
    auth_header = request.headers.get("Authorization")
    if not auth_header or not auth_header.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Thiếu hoặc sai định dạng Access Token")
    token = auth_header.split(" ")[1]
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        return payload 
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="Token đã hết hạn")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Token không hợp lệ")
    
# 2. XÁC MINH CHỮ KÝ HMAC (Từ Order Service gửi sang)
def verify_hmac(body: bytes, timestamp: str, signature: str):
    if not timestamp or not signature:
        raise HTTPException(status_code=401, detail="Từ chối truy cập: Thiếu chữ ký HMAC")
    
    # Chống Replay attack (giới hạn request trong 5 phút)
    if abs(int(time.time()) - int(timestamp)) > 300:
        raise HTTPException(status_code=401, detail="Request quá hạn (Khả năng bị Replay Attack)")
        
    message = f"{timestamp}.{body.hex()}".encode('utf-8')
    expected_sig = hmac.new(INTERNAL_HMAC_SECRET, message, hashlib.sha256).hexdigest()
    
    if not hmac.compare_digest(expected_sig, signature):
        raise HTTPException(status_code=401, detail="Chữ ký HMAC không hợp lệ")

# --- ROUTER ĐIỀU HƯỚNG CHÍNH ---
@app.api_route("/{service_name}/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
@limiter.limit("100/minute")
async def dynamic_router(service_name: str, path: str, request: Request):
    if service_name not in SERVICES:
        raise HTTPException(status_code=404, detail="Service không tồn tại")
        
    target_url = f"{SERVICES[service_name]}/{path}"
    body = await request.body() # Lấy byte thô để giữ nguyên chữ ký Stripe

    # KIỂM TRA BẢO MẬT (Chỉ áp dụng nếu không phải webhook)
    user_payload = None
    if "webhook" not in path:
        # Bước 1: Xác thực Merchant bằng JWT
        user_payload = verify_jwt(request)
        
        # Bước 2: Xác thực tính toàn vẹn bằng HMAC
        timestamp = request.headers.get("X-Internal-Timestamp")
        signature = request.headers.get("X-Internal-Signature")
        verify_hmac(body, timestamp, signature)
        
        print(f"DEBUG: JWT & HMAC Verified. Forwarding to -> {target_url} (Merchant: {user_payload})")
      
    # Lọc header an toàn từ client 
    headers = {}
    for k, v in request.headers.items():
        if k.lower() not in ["host", "content-length", "transfer-encoding", "connection", "keep-alive"]:
            headers[k] = v
            
    # Gắn thêm Merchant ID vào header nếu có JWT
    if user_payload:
        headers["X-Merchant-Id"] = user_payload.get("merchant_id", "")

    try:
        response = await client.request(
            method=request.method,
            url=target_url,
            headers=headers,
            content=body,
            params=request.query_params
        )
        return Response(
            content=response.content, 
            status_code=response.status_code, 
            headers=dict(response.headers)
        )
    except Exception as e:
        print("🔥 LỖI GATEWAY BẮT ĐƯỢC:")
        traceback.print_exc()
        raise HTTPException(status_code=503, detail=f"Lỗi khớp nối: {repr(e)}")

if __name__ == "__main__":
    uvicorn.run(
        app, 
        host="0.0.0.0", 
        port=8443,
        ssl_keyfile="/certs/server.key",
        ssl_certfile="/certs/server.crt",
        ssl_ca_certs="/certs/ca.crt"
    )