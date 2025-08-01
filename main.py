import os
import json
import hmac
import hashlib
import base64
from datetime import datetime, timedelta
from typing import Optional

import jwt
from fastapi import FastAPI, HTTPException, Depends, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

app = FastAPI(
    title="Secure Backend API",
    description="""
    A secure backend API with comprehensive authentication and security features.
    
    ## Features
    
    * **Basic Authentication**: Username/password authentication
    * **HMAC Signature Verification**: Request integrity verification using HMAC-SHA256
    * **JWT Token Generation**: Access tokens for subsequent API calls
    * **RSA Challenge Signing**: Server signs challenges using private key
    * **Timestamp Validation**: Prevents replay attacks
    
    ## Security Flow
    
    1. Client sends login request with basic auth credentials
    2. Request body is signed with HMAC-SHA256 for integrity
    3. Server validates credentials and HMAC signature
    4. Server generates JWT access token
    5. Server signs the challenge with RSA private key
    6. Client receives access token and signed challenge
    
    ## Authentication
    
    Use HTTP Basic Authentication with:
    - Username: `admin`
    - Password: `password`
    """,
    version="1.0.0",
    contact={
        "name": "Backend API Support",
        "email": "support@example.com",
    },
    license_info={
        "name": "MIT",
        "url": "https://opensource.org/licenses/MIT",
    },
)

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Security
security = HTTPBasic()

# Configuration from environment
JWT_SECRET = os.getenv("JWT_SECRET")
HMAC_SECRET = os.getenv("HMAC_SECRET")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")
PRIVATE_KEY_PEM = os.getenv("PRIVATE_KEY")
PUBLIC_KEY_PEM = os.getenv("PUBLIC_KEY")

# Load private key for signing
private_key = serialization.load_pem_private_key(
    PRIVATE_KEY_PEM.encode(),
    password=None,
)

# Request/Response models
class LoginRequest(BaseModel):
    """Login request model with security fields"""
    serialNumber: str = Field(
        ...,
        description="Device serial number for identification",
        example="DEVICE123456",
        min_length=1,
        max_length=50
    )
    timestamp: str = Field(
        ...,
        description="ISO 8601 timestamp of the request (UTC)",
        example="2025-08-01T16:43:01.371Z",
        pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{3})?Z$"
    )
    challenge: str = Field(
        ...,
        description="UUID challenge string to be signed by server",
        example="ba535ed9-ec97-495c-8e5d-3141d88dde6b",
        min_length=36,
        max_length=36
    )
    publicKey: str = Field(
        "",
        description="Client's public key (optional for this implementation)",
        example=""
    )
    signature: str = Field(
        ...,
        description="HMAC-SHA256 signature of the request body (excluding this field)",
        example="d3dfb1f41d62a89b285901fb8996f71a36f8c658731e6984d4faa660427325b1",
        min_length=64,
        max_length=64
    )

    class Config:
        schema_extra = {
            "example": {
                "serialNumber": "DEVICE123456",
                "timestamp": "2025-08-01T16:43:01.371Z",
                "challenge": "ba535ed9-ec97-495c-8e5d-3141d88dde6b",
                "publicKey": "",
                "signature": "d3dfb1f41d62a89b285901fb8996f71a36f8c658731e6984d4faa660427325b1"
            }
        }

class LoginResponse(BaseModel):
    """Login response model with authentication tokens"""
    success: bool = Field(
        ...,
        description="Indicates if login was successful",
        example=True
    )
    accessToken: str = Field(
        ...,
        description="JWT access token for authenticated requests",
        example="eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9..."
    )
    signedChallenge: str = Field(
        ...,
        description="Base64-encoded RSA signature of the challenge",
        example="jKPru8meZkoOGB+JeSFhB/TpvPVwQzd1eAll8gwkZ7E..."
    )
    message: str = Field(
        ...,
        description="Human-readable response message",
        example="Login successful"
    )

    class Config:
        schema_extra = {
            "example": {
                "success": True,
                "accessToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VybmFtZSI6ImFkbWluIiwic2VyaWFsTnVtYmVyIjoiREVWSUNFMTIzNDU2IiwiZXhwIjoxNzU0MTYwMDU2LCJpYXQiOjE3NTQwNzM2NTYsImlzcyI6ImJhY2tlbmQtYXBpIn0.CvVWUeto85f3abmYrz4dXquYC43muXka_lhTj-05MO4",
                "signedChallenge": "jKPru8meZkoOGB+JeSFhB/TpvPVwQzd1eAll8gwkZ7ESkcewSjGJxTLNOr+qzZawv0+3v07wml9hqgz4w6u+sovvUdZcrEMc8SClpMf0bvQ2iaAAEYh1Lj+d0YpuZlANa8nYIYv/jSgSs1rrJ95qZCS33V18lBYJAxyTCArnoMeXwWh97Mf94JDvuon0Po37r60K7ahyxQ8vWP+G6fxmR+eniFC0nq7yx7f1aXVE7PRL/T3am0RsIHKZO2/EZUMbN6QQGK8IEhu715KESD/uG/R08paogNMffrtO/tHpDncAwekHg+jIbORQscE3MFYiTRAvTku/JrxuLfMMSPKhog==",
                "message": "Login successful"
            }
        }

class HealthResponse(BaseModel):
    """Health check response model"""
    status: str = Field(
        ...,
        description="Service health status",
        example="healthy"
    )
    timestamp: str = Field(
        ...,
        description="Current server timestamp",
        example="2025-08-01T18:40:48.851197"
    )
    version: str = Field(
        ...,
        description="API version",
        example="1.0.0"
    )

class ErrorResponse(BaseModel):
    """Error response model"""
    detail: str = Field(
        ...,
        description="Error message",
        example="Invalid authentication credentials"
    )

# Helper functions
def verify_basic_auth(credentials: HTTPBasicCredentials = Depends(security)):
    """Verify basic authentication credentials"""
    correct_username = credentials.username == ADMIN_USERNAME
    correct_password = credentials.password == ADMIN_PASSWORD
    
    if not (correct_username and correct_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication credentials",
            headers={"WWW-Authenticate": "Basic"},
        )
    return credentials.username

def verify_hmac_signature(request_data: dict, provided_signature: str) -> bool:
    """Verify HMAC signature of the request body"""
    # Create a copy of the request data without the signature
    data_to_sign = request_data.copy()
    data_to_sign.pop('signature', None)
    
    # Convert to JSON string (sorted keys for consistency)
    json_string = json.dumps(data_to_sign, sort_keys=True, separators=(',', ':'))
    
    # Generate HMAC signature
    expected_signature = hmac.new(
        HMAC_SECRET.encode(),
        json_string.encode(),
        hashlib.sha256
    ).hexdigest()
    
    # Compare signatures
    return hmac.compare_digest(expected_signature, provided_signature)

def generate_access_token(username: str, serial_number: str) -> str:
    """Generate JWT access token"""
    payload = {
        "username": username,
        "serialNumber": serial_number,
        "exp": datetime.utcnow() + timedelta(hours=24),
        "iat": datetime.utcnow(),
        "iss": "backend-api"
    }
    
    return jwt.encode(payload, JWT_SECRET, algorithm="HS256")

def sign_challenge(challenge: str) -> str:
    """Sign the challenge with private key"""
    challenge_bytes = challenge.encode('utf-8')
    
    signature = private_key.sign(
        challenge_bytes,
        padding.PKCS1v15(),
        hashes.SHA256()
    )
    
    # Return base64 encoded signature
    return base64.b64encode(signature).decode('utf-8')

# API Endpoints
@app.post(
    "/login",
    response_model=LoginResponse,
    responses={
        200: {
            "description": "Successful login",
            "model": LoginResponse
        },
        400: {
            "description": "Bad request - Invalid signature, timestamp, or request format",
            "model": ErrorResponse,
            "content": {
                "application/json": {
                    "examples": {
                        "invalid_signature": {
                            "summary": "Invalid HMAC signature",
                            "value": {"detail": "Invalid HMAC signature"}
                        },
                        "old_timestamp": {
                            "summary": "Timestamp too old",
                            "value": {"detail": "Request timestamp is too old"}
                        },
                        "invalid_timestamp": {
                            "summary": "Invalid timestamp format",
                            "value": {"detail": "Invalid timestamp format"}
                        }
                    }
                }
            }
        },
        401: {
            "description": "Unauthorized - Invalid basic authentication credentials",
            "model": ErrorResponse,
            "content": {
                "application/json": {
                    "example": {"detail": "Invalid authentication credentials"}
                }
            }
        },
        500: {
            "description": "Internal server error",
            "model": ErrorResponse,
            "content": {
                "application/json": {
                    "example": {"detail": "Internal server error: <error_message>"}
                }
            }
        }
    },
    summary="Authenticate and get access token",
    description="""
    **Secure login endpoint with multiple security layers:**
    
    ## Security Features:
    1. **Basic Authentication**: HTTP Basic Auth with username/password
    2. **HMAC Signature**: Request body integrity verification
    3. **Timestamp Validation**: Prevents replay attacks (5-minute tolerance)
    4. **JWT Generation**: Creates access token for subsequent requests
    5. **Challenge Signing**: Signs challenge with RSA private key
    
    ## HMAC Signature Generation:
    1. Remove the `signature` field from request body
    2. Convert to JSON string with sorted keys
    3. Generate HMAC-SHA256 using the secret key
    4. Include hex digest as `signature` field
    
    ## Challenge Signing:
    Server signs the challenge using RSA-PKCS1v15 with SHA-256 and returns base64-encoded signature.
    
    ## Authentication:
    - Username: `admin`
    - Password: `password`
    """,
    tags=["Authentication"]
)
async def login(
    request: LoginRequest,
    username: str = Depends(verify_basic_auth)
):
    """
    Login endpoint with comprehensive security features
    """
    try:
        # Convert request to dict for signature verification
        request_dict = request.dict()
        
        # Verify HMAC signature
        if not verify_hmac_signature(request_dict, request.signature):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid HMAC signature"
            )
        
        # Validate timestamp (optional - check if not too old)
        try:
            timestamp = datetime.fromisoformat(request.timestamp.replace('Z', '+00:00'))
            current_time = datetime.now(timestamp.tzinfo)
            time_diff = abs((current_time - timestamp).total_seconds())
            
            # Allow 5 minutes tolerance
            if time_diff > 300:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Request timestamp is too old"
                )
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid timestamp format"
            )
        
        # Generate access token
        access_token = generate_access_token(username, request.serialNumber)
        
        # Sign the challenge
        signed_challenge = sign_challenge(request.challenge)
        
        return LoginResponse(
            success=True,
            accessToken=access_token,
            signedChallenge=signed_challenge,
            message="Login successful"
        )
        
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Internal server error: {str(e)}"
        )

@app.get(
    "/",
    summary="Root endpoint",
    description="Simple health check endpoint that returns basic API status",
    tags=["Health"],
    responses={
        200: {
            "description": "API is running",
            "content": {
                "application/json": {
                    "example": {"message": "Backend API is running", "status": "healthy"}
                }
            }
        }
    }
)
async def root():
    """Root health check endpoint"""
    return {"message": "Backend API is running", "status": "healthy"}

@app.get(
    "/health",
    response_model=HealthResponse,
    summary="Detailed health check",
    description="""
    Comprehensive health check endpoint that provides:
    - Service status
    - Current server timestamp
    - API version information
    
    This endpoint can be used for monitoring and load balancer health checks.
    """,
    tags=["Health"],
    responses={
        200: {
            "description": "Service is healthy",
            "model": HealthResponse
        }
    }
)
async def health_check():
    """Detailed health check with timestamp and version"""
    return {
        "status": "healthy",
        "timestamp": datetime.utcnow().isoformat(),
        "version": "1.0.0"
    }

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=12000,
        reload=True,
        access_log=True
    )