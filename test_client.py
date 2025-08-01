import json
import hmac
import hashlib
import base64
import uuid
from datetime import datetime
import requests
from dotenv import load_dotenv
import os

# Load environment variables
load_dotenv()

HMAC_SECRET = os.getenv("HMAC_SECRET")
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD")

def generate_hmac_signature(data: dict) -> str:
    """Generate HMAC signature for the request data"""
    # Remove signature field if present
    data_to_sign = data.copy()
    data_to_sign.pop('signature', None)
    
    # Convert to JSON string (sorted keys for consistency)
    json_string = json.dumps(data_to_sign, sort_keys=True, separators=(',', ':'))
    
    # Generate HMAC signature
    signature = hmac.new(
        HMAC_SECRET.encode(),
        json_string.encode(),
        hashlib.sha256
    ).hexdigest()
    
    return signature

def test_login_api():
    """Test the login API endpoint"""
    
    # Prepare request data
    request_data = {
        "serialNumber": "DEVICE123456",
        "timestamp": datetime.utcnow().strftime('%Y-%m-%dT%H:%M:%S.%f')[:-3] + 'Z',
        "challenge": str(uuid.uuid4()),
        "publicKey": "",
        "signature": ""  # Will be filled after generating
    }
    
    # Generate HMAC signature
    request_data["signature"] = generate_hmac_signature(request_data)
    
    print("Request data:")
    print(json.dumps(request_data, indent=2))
    print()
    
    # Make the API call
    url = "http://localhost:12000/login"
    auth = (ADMIN_USERNAME, ADMIN_PASSWORD)
    
    try:
        response = requests.post(
            url,
            json=request_data,
            auth=auth,
            headers={"Content-Type": "application/json"}
        )
        
        print(f"Status Code: {response.status_code}")
        print("Response:")
        print(json.dumps(response.json(), indent=2))
        
    except requests.exceptions.ConnectionError:
        print("Error: Could not connect to the server. Make sure the server is running on port 12000.")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == "__main__":
    test_login_api()