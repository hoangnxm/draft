from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import uuid
import httpx
import time
import hmac
import hashlib
import json
import jwt
from sqlalchemy import Column, String, Integer, create_engine
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker
import os
from requests.adapters import HTTPAdapter
import requests
import ssl
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

DATABASE_URL = "sqlite:///./orders.db"
engine = create_engine(DATABASE_URL, connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

PAYMENT_ORCHESTRATOR_URL = "https://howard-unmonotonous-cristen.ngrok-free.dev/payment/api/payments/charge"
PAYMENT_CHECK_URL = "https://howard-unmonotonous-cristen.ngrok-free.dev/payment/api/payments/status/"

JWT_SECRET = "your-super-secret-jwt-key"
INTERNAL_HMAC_SECRET = b"secret-key-between-gateway-and-orchestrator"


# 1. Hàm tự cấp JWT cho Order Service
def get_merchant_jwt():
    payload = {
        "merchant_id": "merchant_NT219",
        "role": "merchant",
        "exp": int(time.time()) + (10 * 365 * 24 * 3600) # 10 năm
    }
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

# 2. Hàm ký HMAC chống giả mạo
def generate_hmac(body_bytes: bytes, timestamp: str) -> str:
    message = f"{timestamp}.{body_bytes.hex()}".encode('utf-8')
    return hmac.new(INTERNAL_HMAC_SECRET, message, hashlib.sha256).hexdigest()

class Product(Base):
    __tablename__ = "products"
    id = Column(String, primary_key=True)
    name = Column(String)
    stock = Column(Integer)
    price = Column(Integer)

class Order(Base):
    __tablename__ = "orders"
    id = Column(String, primary_key=True)
    product_id = Column(String)
    email = Column(String)
    quantity = Column(Integer)
    amount = Column(Integer)
    status = Column(String, default="PENDING")  

Base.metadata.create_all(bind=engine)

app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

class CheckoutRequest(BaseModel):
    product_id: str
    quantity: int
    email: str

class ConfirmRequest(BaseModel):
    order_id: str

# ==========================================
# MODULE 1: KHỞI TẠO ĐƠN HÀNG (CHƯA KÝ SOFTHSM)
# ==========================================
@app.post("/api/orders/create")
async def create_order(request: CheckoutRequest):
    db = SessionLocal()

    try:
        product = db.query(Product).filter(Product.id == request.product_id).with_for_update().first()
        if not product:
            db.close()
            raise HTTPException(status_code=404, detail="Không tìm thấy sản phẩm")
        if product.stock < request.quantity:
            db.close()
            raise HTTPException(status_code=400, detail="Hết hàng!")

        order_id = f"ORD-{uuid.uuid4().hex[:8].upper()}"    
        total_amount = product.price * request.quantity

        async with httpx.AsyncClient(verify=False, timeout=30.0) as client:
            pay_payload = {
                "order_id": order_id,
                "amount": total_amount,
                "email": request.email,
            }
            # TẠO CHỮ KÝ VÀ JWT ---
            body_bytes = json.dumps(pay_payload).encode('utf-8')
            timestamp = str(int(time.time()))
            signature = generate_hmac(body_bytes, timestamp)
            merchant_jwt = get_merchant_jwt() 
            
            # NHÉT TẤT CẢ VÀO HEADER
            headers = {
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Authorization": f"Bearer {merchant_jwt}", 
                "X-Internal-Timestamp": timestamp,
                "X-Internal-Signature": signature
            }
            
            print("🚀 ĐANG GỬI HEADERS NÀY ĐI:", headers)
            
            response = await client.post(PAYMENT_ORCHESTRATOR_URL, content=body_bytes, headers=headers)
            
            if response.status_code != 200:
                raise Exception(f"Thanh toán bị từ chối: {response.text}")
            client_secret = response.json().get("client_secret")

        new_order = Order(
            id=order_id,
            product_id=request.product_id, 
            email=request.email, 
            quantity=request.quantity, 
            amount=total_amount, 
            status="PENDING"
        )
        
        db.add(new_order)
        db.commit()
        return {
            "status": "success", 
            "order_id": order_id, 
            "amount": total_amount, 
            "client_secret": client_secret
            }
    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Lỗi khởi tạo đơn: {str(e)}")
    finally:
        db.close()

# ==========================================
# PHẦN API QUẢN LÝ SẢN PHẨM & ĐỐI SOÁT
# ==========================================
class ProductCreateRequest(BaseModel):
    id: str
    name: str
    stock: int
    price: int

@app.post("/api/products")
async def add_product(request: ProductCreateRequest):
    db = SessionLocal()
    try:
        existing = db.query(Product).filter(Product.id == request.id).first()
        if existing:
            existing.stock += request.stock
            existing.price = request.price
            existing.name = request.name
        else:
            new_prod = Product(
                id = request.id,
                name = request.name,
                stock = request.stock,
                price = request.price
            )
            db.add(new_prod)
        db.commit()

        return {"status":"success","message":f"Đã nhập kho {request.name}"}

    except Exception as e:
        db.rollback()
        raise HTTPException(status_code=500, detail=f"Lỗi thêm sản phẩm: {str(e)}")
    finally:
        db.close()

@app.get("/api/products")
async def get_products():
    db = SessionLocal()
    products =  db.query(Product).filter(Product.stock > 0).all() 
    db.close()

    result =  []
    for p in products:
        result.append({
            "id": p.id,
            "name": p.name,
            "stock": p.stock,
            "price": p.price
        })
        
    return {"status":"success","data": result}

@app.get("/api/orders/{order_id}/verify")
def verify_order_payment(order_id: str):
    db = SessionLocal()
    try:
        order = db.query(Order).filter(Order.id == order_id).first()
        if not order:
            raise HTTPException(status_code=404, detail="Không tìm thấy đơn hàng")
        
       # KÝ HMAC VÀ CẤP JWT CHO YÊU CẦU LẤY BIÊN LAI
        timestamp = str(int(time.time()))
        signature = generate_hmac(b"", timestamp)
        merchant_jwt = get_merchant_jwt()
        
        headers = {
            "Authorization": f"Bearer {merchant_jwt}",
            "X-Internal-Timestamp": timestamp, 
            "X-Internal-Signature": signature
        }
        
        res = requests.get(f"{PAYMENT_CHECK_URL}{order_id}", headers=headers, timeout=5)
        if res.status_code == 200:
            data = res.json()
            # Nếu Gateway báo đã SUCCESS thì cập nhật Order luôn
            if data.get("status") in ["SUCCESS", "succeeded", "COMPLETED"]:
                if order.status != "SUCCESS":
                    order.status = "SUCCESS"
                    # TÌM SẢN PHẨM VÀ TRỪ KHO
                    product = db.query(Product).filter(Product.id == order.product_id).first()
                    if product and product.stock >= order.quantity:
                        product.stock -= order.quantity  
                    db.commit()
            return {"status": order.status, "jws_signature": data.get("jws_signature")}
            
        return {"status": order.status, "jws_signature": None}

    except Exception as e:
        print(f"Lỗi gọi Gateway từ Order Service: {e}")
        return {"status": order.status if 'order' in locals() and order else "PENDING", "jws_signature": None}
    finally:
        db.close() 

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=5000)