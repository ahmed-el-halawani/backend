import pytest
import json
import hmac
import hashlib
import base64
import uuid
import jwt
import time
import requests
from datetime import datetime, timedelta
from freezegun import freeze_time

from main import JWT_SECRET, HMAC_SECRET, ADMIN_USERNAME, ADMIN_PASSWORD, private_key

# Base URL for the running server
BASE_URL = "http://localhost:12000"

class TestHelpers:
    """Helper functions for testing"""
    
    @staticmethod
    def generate_hmac_signature(data: dict) -> str:
        """Generate HMAC signature for test data"""
        data_to_sign = data.copy()
        data_to_sign.pop('signature', None)
        json_string = json.dumps(data_to_sign, sort_keys=True, separators=(',', ':'))
        signature = hmac.new(
            HMAC_SECRET.encode(),
            json_string.encode(),
            hashlib.sha256
        ).hexdigest()
        return signature
    
    @staticmethod
    def create_valid_request_data() -> dict:
        """Create valid request data for testing"""
        # Format timestamp to match the expected pattern (3 decimal places)
        now = datetime.utcnow()
        timestamp = now.strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z'
        
        data = {
            "serialNumber": "DEVICE123456",
            "timestamp": timestamp,
            "challenge": str(uuid.uuid4()),
            "publicKey": "",
            "signature": ""
        }
        data["signature"] = TestHelpers.generate_hmac_signature(data)
        return data
    
    @staticmethod
    def verify_jwt_token(token: str) -> dict:
        """Verify and decode JWT token"""
        return jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
    
    @staticmethod
    def verify_challenge_signature(challenge: str, signature: str) -> bool:
        """Verify RSA signature of challenge"""
        try:
            public_key = private_key.public_key()
            signature_bytes = base64.b64decode(signature)
            from cryptography.hazmat.primitives import hashes
            from cryptography.hazmat.primitives.asymmetric import padding
            public_key.verify(
                signature_bytes,
                challenge.encode('utf-8'),
                padding.PKCS1v15(),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
    
    @staticmethod
    def is_server_running() -> bool:
        """Check if the server is running"""
        try:
            response = requests.get(f"{BASE_URL}/health", timeout=2)
            return response.status_code == 200
        except:
            return False

@pytest.fixture(scope="session", autouse=True)
def check_server():
    """Check if server is running before tests"""
    if not TestHelpers.is_server_running():
        pytest.skip("Server is not running. Start the server with 'python main.py' before running integration tests.")

class TestHealthEndpointsIntegration:
    """Test health check endpoints with real HTTP requests"""
    
    def test_root_endpoint(self):
        """Test root endpoint returns correct response"""
        response = requests.get(f"{BASE_URL}/")
        assert response.status_code == 200
        data = response.json()
        assert data["message"] == "Backend API is running"
        assert data["status"] == "healthy"
    
    def test_health_endpoint(self):
        """Test health endpoint returns detailed information"""
        response = requests.get(f"{BASE_URL}/health")
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "healthy"
        assert "timestamp" in data
        assert data["version"] == "1.0.0"
        
        # Verify timestamp format
        timestamp = datetime.fromisoformat(data["timestamp"])
        assert isinstance(timestamp, datetime)

class TestLoginEndpointIntegration:
    """Test login endpoint functionality with real HTTP requests"""
    
    def test_successful_login(self):
        """Test successful login with valid credentials and signature"""
        request_data = TestHelpers.create_valid_request_data()
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        assert response.status_code == 200
        data = response.json()
        
        # Verify response structure
        assert data["success"] is True
        assert "accessToken" in data
        assert "signedChallenge" in data
        assert data["message"] == "Login successful"
        
        # Verify JWT token
        token_payload = TestHelpers.verify_jwt_token(data["accessToken"])
        assert token_payload["username"] == ADMIN_USERNAME
        assert token_payload["serialNumber"] == request_data["serialNumber"]
        assert token_payload["iss"] == "backend-api"
        
        # Verify challenge signature
        assert TestHelpers.verify_challenge_signature(
            request_data["challenge"],
            data["signedChallenge"]
        )
    
    def test_login_without_auth(self):
        """Test login fails without basic authentication"""
        request_data = TestHelpers.create_valid_request_data()
        
        response = requests.post(f"{BASE_URL}/login", json=request_data)
        
        assert response.status_code == 401
        assert "Not authenticated" in response.json()["detail"]
    
    def test_login_with_invalid_credentials(self):
        """Test login fails with invalid basic auth credentials"""
        request_data = TestHelpers.create_valid_request_data()
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=("wrong_user", "wrong_pass")
        )
        
        assert response.status_code == 401
        assert "Invalid authentication credentials" in response.json()["detail"]
    
    def test_login_with_invalid_hmac_signature(self):
        """Test login fails with invalid HMAC signature"""
        request_data = TestHelpers.create_valid_request_data()
        request_data["signature"] = "invalid_signature"
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        # Could be 400 (HMAC validation) or 422 (Pydantic validation)
        assert response.status_code in [400, 422]
        if response.status_code == 400:
            assert "Invalid HMAC signature" in response.json()["detail"]
    
    def test_login_with_missing_signature(self):
        """Test login fails with missing signature field"""
        request_data = TestHelpers.create_valid_request_data()
        del request_data["signature"]
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        assert response.status_code == 422  # Validation error
    
    def test_login_with_invalid_timestamp_format(self):
        """Test login fails with invalid timestamp format"""
        request_data = TestHelpers.create_valid_request_data()
        request_data["timestamp"] = "invalid-timestamp"
        request_data["signature"] = TestHelpers.generate_hmac_signature(request_data)
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        # Could be 400 (timestamp validation) or 422 (Pydantic validation)
        assert response.status_code in [400, 422]
        if response.status_code == 400:
            assert "Invalid timestamp format" in response.json()["detail"]
    
    def test_login_with_invalid_serial_number(self):
        """Test login with invalid serial number format"""
        request_data = TestHelpers.create_valid_request_data()
        request_data["serialNumber"] = ""  # Empty serial number
        request_data["signature"] = TestHelpers.generate_hmac_signature(request_data)
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        assert response.status_code == 422  # Validation error
    
    def test_login_with_invalid_challenge_format(self):
        """Test login with invalid challenge format"""
        request_data = TestHelpers.create_valid_request_data()
        request_data["challenge"] = "invalid-uuid"  # Invalid UUID format
        request_data["signature"] = TestHelpers.generate_hmac_signature(request_data)
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        assert response.status_code == 422  # Validation error

class TestSwaggerDocumentationIntegration:
    """Test Swagger/OpenAPI documentation with real HTTP requests"""
    
    def test_openapi_schema_available(self):
        """Test OpenAPI schema is accessible"""
        response = requests.get(f"{BASE_URL}/openapi.json")
        assert response.status_code == 200
        
        schema = response.json()
        assert "openapi" in schema
        assert "info" in schema
        assert schema["info"]["title"] == "Secure Backend API"
        assert schema["info"]["version"] == "1.0.0"
    
    def test_swagger_ui_available(self):
        """Test Swagger UI is accessible"""
        response = requests.get(f"{BASE_URL}/docs")
        assert response.status_code == 200
        assert "swagger-ui" in response.text.lower()
    
    def test_redoc_available(self):
        """Test ReDoc documentation is accessible"""
        response = requests.get(f"{BASE_URL}/redoc")
        assert response.status_code == 200
        assert "redoc" in response.text.lower()

class TestSecurityFeaturesIntegration:
    """Test security-related functionality with real HTTP requests"""
    
    def test_jwt_token_structure(self):
        """Test JWT token contains correct claims"""
        request_data = TestHelpers.create_valid_request_data()
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        token = response.json()["accessToken"]
        payload = TestHelpers.verify_jwt_token(token)
        
        # Check required claims
        assert "username" in payload
        assert "serialNumber" in payload
        assert "exp" in payload  # Expiration
        assert "iat" in payload  # Issued at
        assert "iss" in payload  # Issuer
        
        # Check expiration is 24 hours from now
        exp_time = datetime.fromtimestamp(payload["exp"])
        iat_time = datetime.fromtimestamp(payload["iat"])
        time_diff = exp_time - iat_time
        assert abs(time_diff.total_seconds() - 86400) < 60  # 24 hours ± 1 minute
    
    def test_challenge_signing_verification(self):
        """Test RSA challenge signing and verification"""
        challenge = str(uuid.uuid4())
        request_data = TestHelpers.create_valid_request_data()
        request_data["challenge"] = challenge
        request_data["signature"] = TestHelpers.generate_hmac_signature(request_data)
        
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        
        signed_challenge = response.json()["signedChallenge"]
        
        # Verify the signature
        assert TestHelpers.verify_challenge_signature(challenge, signed_challenge)
        
        # Verify signature is base64 encoded
        try:
            base64.b64decode(signed_challenge)
        except Exception:
            pytest.fail("Signed challenge is not valid base64")

class TestPerformanceIntegration:
    """Test performance-related aspects"""
    
    def test_response_time(self):
        """Test API response time is reasonable"""
        request_data = TestHelpers.create_valid_request_data()
        
        start_time = time.time()
        response = requests.post(
            f"{BASE_URL}/login",
            json=request_data,
            auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
        )
        end_time = time.time()
        
        response_time = end_time - start_time
        assert response.status_code == 200
        assert response_time < 2.0  # Should respond within 2 seconds
    
    def test_concurrent_requests(self):
        """Test handling of concurrent requests"""
        import threading
        import time
        
        results = []
        
        def make_request():
            request_data = TestHelpers.create_valid_request_data()
            response = requests.post(
                f"{BASE_URL}/login",
                json=request_data,
                auth=(ADMIN_USERNAME, ADMIN_PASSWORD)
            )
            results.append(response.status_code)
        
        # Create multiple threads
        threads = []
        for _ in range(5):
            thread = threading.Thread(target=make_request)
            threads.append(thread)
            thread.start()
        
        # Wait for all threads to complete
        for thread in threads:
            thread.join()
        
        # All requests should succeed
        assert all(status == 200 for status in results)
        assert len(results) == 5

if __name__ == "__main__":
    pytest.main([__file__, "-v"])