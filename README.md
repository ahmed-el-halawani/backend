# Secure Backend API

A FastAPI-based secure backend with JWT authentication, HMAC signature verification, and RSA challenge signing.

## 🚀 Features

- **Multi-layer Authentication**: Basic Auth + HMAC + JWT + RSA signing
- **HMAC Signature Verification**: Request body integrity verification using SHA-256
- **JWT Token Generation**: Secure access tokens with 24-hour expiration
- **RSA Challenge Signing**: Cryptographic challenge-response authentication
- **Comprehensive Swagger Documentation**: Interactive API documentation
- **Input Validation**: Strict Pydantic models with detailed validation
- **Security Headers**: CORS, security headers, and proper error handling
- **Comprehensive Test Suite**: Unit tests and integration tests
- **Performance Monitoring**: Response time tracking and concurrent request handling

## 📋 API Endpoints

### 🔐 POST /login

Secure login endpoint with multiple authentication layers.

**Authentication Required:**
- HTTP Basic Authentication (username/password)
- HMAC signature verification
- Timestamp validation (within 5 minutes)

**Request Body:**
```json
{
  "serialNumber": "DEVICE123456",
  "timestamp": "2025-08-01T16:43:01.371Z",
  "challenge": "ba535ed9-ec97-495c-8e5d-3141d88dde6b",
  "publicKey": "",
  "signature": "hmac_signature_here"
}
```

**Success Response (200):**
```json
{
  "success": true,
  "message": "Login successful",
  "accessToken": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...",
  "signedChallenge": "base64_encoded_rsa_signature"
}
```

**Error Responses:**
- `401`: Invalid credentials or missing authentication
- `400`: Invalid HMAC signature or timestamp
- `422`: Invalid request format or validation errors

### 🏥 GET /health

Detailed health check endpoint returning service status, timestamp, and version.

**Response:**
```json
{
  "status": "healthy",
  "timestamp": "2025-08-01T16:43:01.371Z",
  "version": "1.0.0"
}
```

### 🏠 GET /

Simple health check endpoint for basic status verification.

## 🔒 Security Architecture

### 1. Basic Authentication
- HTTP Basic Auth with configurable credentials
- Secure credential verification with timing-attack resistance

### 2. HMAC Signature Verification
- Request body signed with HMAC-SHA256
- Signature excludes the signature field itself
- Uses configurable HMAC secret key
- Timing-attack resistant comparison

### 3. Timestamp Validation
- Requests must include ISO 8601 timestamp
- Must be within 5-minute window (configurable)
- Prevents replay attacks

### 4. JWT Token Generation
- HS256 algorithm with configurable secret
- 24-hour expiration (configurable)
- Includes username, serial number, and issuer claims

### 5. RSA Challenge Signing
- Challenge signed with RSA private key
- PKCS1v15 padding with SHA-256 hashing
- Base64 encoded signature response

## 🛠️ Setup & Installation

### Prerequisites
- Python 3.8+
- pip package manager

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Environment Configuration

Create a `.env` file with the following variables:

```env
# JWT Configuration
JWT_SECRET=your_jwt_secret_key_here

# HMAC Configuration  
HMAC_SECRET=your_hmac_secret_key_here

# Authentication Credentials
ADMIN_USERNAME=admin
ADMIN_PASSWORD=password

# RSA Key Pair (PEM format)
PRIVATE_KEY="-----BEGIN PRIVATE KEY-----
MIICdQIBADANBgkqhkiG9w0BAQEFAASCAl8wggJbAgEAAoGBAI8rKWGV96sBUir1...
-----END PRIVATE KEY-----"

PUBLIC_KEY="-----BEGIN PUBLIC KEY-----
MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCPKylhlferAVIq9fc6UmoQQzz+...
-----END PUBLIC KEY-----"
```

### 3. Start the Server

```bash
# Development mode
python main.py

# Production mode with Uvicorn
uvicorn main:app --host 0.0.0.0 --port 12000
```

The server will start on `http://localhost:12000`

## 🧪 Testing

### Comprehensive Test Suite

The project includes both unit tests and integration tests:

- **Unit Tests** (`test_units.py`): Test individual functions and components
- **Integration Tests** (`test_integration.py`): Test complete API workflows
- **Test Coverage**: Comprehensive coverage of security features

### Running Tests

```bash
# Run all tests
python run_tests.py

# Run unit tests only
python -m pytest test_units.py -v

# Run integration tests (requires running server)
python -m pytest test_integration.py -v

# Run with coverage
python -m pytest test_units.py --cov=main --cov-report=html
```

### Test Client

Use the provided test client to verify functionality:

```bash
python test_client.py
```

### Manual Testing

```bash
# Test with curl
curl -X POST "http://localhost:12000/login" \
  -H "Content-Type: application/json" \
  -u "admin:password" \
  -d '{
    "serialNumber": "DEVICE123456",
    "timestamp": "2025-08-01T16:43:01.371Z",
    "challenge": "ba535ed9-ec97-495c-8e5d-3141d88dde6b",
    "publicKey": "",
    "signature": "your_hmac_signature_here"
  }'
```

## 📚 Documentation

### Interactive Documentation
- **Swagger UI**: `http://localhost:12000/docs`
- **ReDoc**: `http://localhost:12000/redoc`
- **OpenAPI Schema**: `http://localhost:12000/openapi.json`

### API Documentation Features
- Detailed endpoint descriptions
- Request/response examples
- Error code explanations
- Security scheme documentation
- Interactive testing interface

## 🏗️ Project Structure

```
project/
├── main.py                 # Main FastAPI application
├── .env                    # Environment configuration
├── requirements.txt        # Python dependencies
├── pytest.ini            # Pytest configuration
├── run_tests.py           # Test runner script
├── test_units.py          # Unit tests
├── test_integration.py    # Integration tests
├── test_client.py         # Manual test client
├── verify_challenge.py    # Challenge verification utility
├── start_server.py        # Server startup script
└── README.md              # This file
```

## 🔧 Configuration

### Environment Variables

| Variable | Description | Default |
|----------|-------------|---------|
| `JWT_SECRET` | Secret key for JWT signing | Required |
| `HMAC_SECRET` | Secret key for HMAC signing | Required |
| `ADMIN_USERNAME` | Basic auth username | Required |
| `ADMIN_PASSWORD` | Basic auth password | Required |
| `PRIVATE_KEY` | RSA private key (PEM format) | Required |
| `PUBLIC_KEY` | RSA public key (PEM format) | Required |

### Security Considerations

1. **Key Management**: Store keys securely in production
2. **HTTPS**: Always use HTTPS in production
3. **Rate Limiting**: Implement rate limiting for production
4. **Monitoring**: Monitor for security events and anomalies
5. **Key Rotation**: Regularly rotate cryptographic keys

## 🚀 Deployment

### Production Deployment

```bash
# Using Uvicorn with multiple workers
uvicorn main:app --host 0.0.0.0 --port 12000 --workers 4

# Using Gunicorn with Uvicorn workers
gunicorn main:app -w 4 -k uvicorn.workers.UvicornWorker --bind 0.0.0.0:12000
```

### Docker Deployment

```dockerfile
FROM python:3.11-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt

COPY . .
EXPOSE 12000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "12000"]
```

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch
3. Add tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## 📄 License

This project is licensed under the MIT License.

## 🆘 Support

For issues and questions:
1. Check the interactive documentation at `/docs`
2. Review the test cases for usage examples
3. Check server logs for debugging information