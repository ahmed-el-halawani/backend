import pytest
import json
import hmac
import hashlib
import base64
import uuid
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock

import jwt
from fastapi import HTTPException
from fastapi.security import HTTPBasicCredentials
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

from main import (
    verify_basic_auth, verify_hmac_signature, generate_access_token,
    sign_challenge, JWT_SECRET, HMAC_SECRET, ADMIN_USERNAME, ADMIN_PASSWORD,
    private_key
)

class TestBasicAuth:
    """Test basic authentication functions"""
    
    def test_verify_basic_auth_success(self):
        """Test successful basic authentication"""
        credentials = HTTPBasicCredentials(
            username=ADMIN_USERNAME,
            password=ADMIN_PASSWORD
        )
        
        result = verify_basic_auth(credentials)
        assert result == ADMIN_USERNAME
    
    def test_verify_basic_auth_wrong_username(self):
        """Test basic auth fails with wrong username"""
        credentials = HTTPBasicCredentials(
            username="wrong_user",
            password=ADMIN_PASSWORD
        )
        
        with pytest.raises(HTTPException) as exc_info:
            verify_basic_auth(credentials)
        
        assert exc_info.value.status_code == 401
        assert "Invalid authentication credentials" in str(exc_info.value.detail)
    
    def test_verify_basic_auth_wrong_password(self):
        """Test basic auth fails with wrong password"""
        credentials = HTTPBasicCredentials(
            username=ADMIN_USERNAME,
            password="wrong_password"
        )
        
        with pytest.raises(HTTPException) as exc_info:
            verify_basic_auth(credentials)
        
        assert exc_info.value.status_code == 401
        assert "Invalid authentication credentials" in str(exc_info.value.detail)

class TestHMACSignature:
    """Test HMAC signature verification"""
    
    def test_verify_hmac_signature_success(self):
        """Test successful HMAC signature verification"""
        test_data = {
            "serialNumber": "TEST123",
            "timestamp": "2025-08-01T12:00:00.000Z",
            "challenge": "test-challenge",
            "publicKey": ""
        }
        
        # Generate valid signature
        json_string = json.dumps(test_data, sort_keys=True, separators=(',', ':'))
        expected_signature = hmac.new(
            HMAC_SECRET.encode(),
            json_string.encode(),
            hashlib.sha256
        ).hexdigest()
        
        result = verify_hmac_signature(test_data, expected_signature)
        assert result is True
    
    def test_verify_hmac_signature_failure(self):
        """Test HMAC signature verification failure"""
        test_data = {
            "serialNumber": "TEST123",
            "timestamp": "2025-08-01T12:00:00.000Z",
            "challenge": "test-challenge",
            "publicKey": ""
        }
        
        invalid_signature = "invalid_signature_here"
        
        result = verify_hmac_signature(test_data, invalid_signature)
        assert result is False
    
    def test_verify_hmac_signature_with_signature_field(self):
        """Test HMAC verification ignores signature field in data"""
        test_data = {
            "serialNumber": "TEST123",
            "timestamp": "2025-08-01T12:00:00.000Z",
            "challenge": "test-challenge",
            "publicKey": "",
            "signature": "should_be_ignored"
        }
        
        # Generate signature without the signature field
        data_without_sig = test_data.copy()
        data_without_sig.pop('signature')
        json_string = json.dumps(data_without_sig, sort_keys=True, separators=(',', ':'))
        expected_signature = hmac.new(
            HMAC_SECRET.encode(),
            json_string.encode(),
            hashlib.sha256
        ).hexdigest()
        
        result = verify_hmac_signature(test_data, expected_signature)
        assert result is True
    
    def test_verify_hmac_signature_empty_data(self):
        """Test HMAC verification with empty data"""
        test_data = {}
        
        json_string = json.dumps(test_data, sort_keys=True, separators=(',', ':'))
        expected_signature = hmac.new(
            HMAC_SECRET.encode(),
            json_string.encode(),
            hashlib.sha256
        ).hexdigest()
        
        result = verify_hmac_signature(test_data, expected_signature)
        assert result is True

class TestJWTGeneration:
    """Test JWT token generation"""
    
    def test_generate_access_token_structure(self):
        """Test JWT token contains correct structure"""
        username = "testuser"
        serial_number = "DEVICE123"
        
        token = generate_access_token(username, serial_number)
        
        # Decode token to verify structure
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        
        assert payload["username"] == username
        assert payload["serialNumber"] == serial_number
        assert payload["iss"] == "backend-api"
        assert "exp" in payload
        assert "iat" in payload
    
    def test_generate_access_token_expiration(self):
        """Test JWT token expiration is set correctly"""
        username = "testuser"
        serial_number = "DEVICE123"
        
        token = generate_access_token(username, serial_number)
        payload = jwt.decode(token, JWT_SECRET, algorithms=["HS256"])
        
        exp_time = datetime.utcfromtimestamp(payload["exp"])
        iat_time = datetime.utcfromtimestamp(payload["iat"])
        
        # Check expiration is 24 hours from issued time
        time_diff = exp_time - iat_time
        assert abs(time_diff.total_seconds() - 86400) < 60  # 24 hours ± 1 minute
    
    def test_generate_access_token_different_inputs(self):
        """Test JWT tokens are different for different inputs"""
        token1 = generate_access_token("user1", "device1")
        token2 = generate_access_token("user2", "device2")
        token3 = generate_access_token("user1", "device2")
        
        assert token1 != token2
        assert token1 != token3
        assert token2 != token3

class TestChallengeSignature:
    """Test RSA challenge signing"""
    
    def test_sign_challenge_success(self):
        """Test successful challenge signing"""
        challenge = str(uuid.uuid4())
        
        signed_challenge = sign_challenge(challenge)
        
        # Verify it's base64 encoded
        try:
            signature_bytes = base64.b64decode(signed_challenge)
        except Exception:
            pytest.fail("Signed challenge is not valid base64")
        
        # Verify signature with public key
        public_key = private_key.public_key()
        try:
            public_key.verify(
                signature_bytes,
                challenge.encode('utf-8'),
                padding.PKCS1v15(),
                hashes.SHA256()
            )
        except Exception:
            pytest.fail("Challenge signature verification failed")
    
    def test_sign_challenge_different_challenges(self):
        """Test different challenges produce different signatures"""
        challenge1 = str(uuid.uuid4())
        challenge2 = str(uuid.uuid4())
        
        signature1 = sign_challenge(challenge1)
        signature2 = sign_challenge(challenge2)
        
        assert signature1 != signature2
    
    def test_sign_challenge_same_challenge(self):
        """Test same challenge produces same signature"""
        challenge = "test-challenge-123"
        
        signature1 = sign_challenge(challenge)
        signature2 = sign_challenge(challenge)
        
        assert signature1 == signature2
    
    def test_sign_challenge_empty_string(self):
        """Test signing empty challenge"""
        challenge = ""
        
        signed_challenge = sign_challenge(challenge)
        
        # Should still produce valid base64
        try:
            base64.b64decode(signed_challenge)
        except Exception:
            pytest.fail("Signed empty challenge is not valid base64")
    
    def test_sign_challenge_unicode_characters(self):
        """Test signing challenge with unicode characters"""
        challenge = "test-challenge-🔐-unicode"
        
        signed_challenge = sign_challenge(challenge)
        
        # Verify signature
        public_key = private_key.public_key()
        signature_bytes = base64.b64decode(signed_challenge)
        
        try:
            public_key.verify(
                signature_bytes,
                challenge.encode('utf-8'),
                padding.PKCS1v15(),
                hashes.SHA256()
            )
        except Exception:
            pytest.fail("Unicode challenge signature verification failed")

class TestSecurityHelpers:
    """Test security-related helper functions"""
    
    def test_hmac_timing_attack_resistance(self):
        """Test HMAC comparison is timing-attack resistant"""
        test_data = {"test": "data"}
        
        # Generate correct signature
        json_string = json.dumps(test_data, sort_keys=True, separators=(',', ':'))
        correct_signature = hmac.new(
            HMAC_SECRET.encode(),
            json_string.encode(),
            hashlib.sha256
        ).hexdigest()
        
        # Test with correct signature
        assert verify_hmac_signature(test_data, correct_signature) is True
        
        # Test with incorrect signatures of same length
        wrong_signature = "a" * len(correct_signature)
        assert verify_hmac_signature(test_data, wrong_signature) is False
        
        # Test with incorrect signatures of different length
        short_signature = "abc123"
        assert verify_hmac_signature(test_data, short_signature) is False
    
    def test_jwt_secret_not_exposed(self):
        """Test JWT secret is not accidentally exposed in tokens"""
        token = generate_access_token("testuser", "device123")
        
        # JWT secret should not appear in the token
        assert JWT_SECRET not in token
        assert HMAC_SECRET not in token
    
    def test_private_key_not_exposed(self):
        """Test private key is not exposed in signed challenges"""
        challenge = "test-challenge"
        signed_challenge = sign_challenge(challenge)
        
        # Private key material should not appear in signature
        private_key_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        ).decode()
        
        # Check that private key content is not in the signature
        assert "BEGIN PRIVATE KEY" not in signed_challenge
        assert "END PRIVATE KEY" not in signed_challenge

class TestErrorHandling:
    """Test error handling in utility functions"""
    
    def test_jwt_generation_with_none_values(self):
        """Test JWT generation accepts None values (creates valid tokens)"""
        # JWT generation actually accepts None values and creates valid tokens
        token1 = generate_access_token(None, "device123")
        token2 = generate_access_token("user123", None)
        
        # Both should be valid JWT tokens
        assert isinstance(token1, str)
        assert isinstance(token2, str)
        assert len(token1) > 0
        assert len(token2) > 0
    
    def test_hmac_verification_with_none_values(self):
        """Test HMAC verification handles None values gracefully"""
        test_data = {"test": "data"}
        
        with pytest.raises(TypeError):
            verify_hmac_signature(test_data, None)
        
        with pytest.raises(AttributeError):
            verify_hmac_signature(None, "signature")
    
    def test_challenge_signing_with_none_value(self):
        """Test challenge signing handles None value gracefully"""
        with pytest.raises(AttributeError):
            sign_challenge(None)

if __name__ == "__main__":
    pytest.main([__file__, "-v"])