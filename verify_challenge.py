import base64
import os
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from dotenv import load_dotenv

# Load environment variables
load_dotenv()

def verify_signed_challenge(challenge: str, signed_challenge: str, public_key_pem: str) -> bool:
    """
    Verify a signed challenge using the public key
    
    Args:
        challenge: Original challenge string
        signed_challenge: Base64-encoded signature
        public_key_pem: Public key in PEM format
    
    Returns:
        bool: True if signature is valid, False otherwise
    """
    try:
        # Load public key
        public_key = serialization.load_pem_public_key(public_key_pem.encode())
        
        # Decode the signature
        signature = base64.b64decode(signed_challenge)
        
        # Verify the signature
        public_key.verify(
            signature,
            challenge.encode('utf-8'),
            padding.PKCS1v15(),
            hashes.SHA256()
        )
        return True
    except Exception as e:
        print(f"Verification failed: {e}")
        return False

if __name__ == "__main__":
    # Example usage
    challenge = "92df9be6-54b5-4057-ba21-b236cbd39763"
    signed_challenge = "jKPru8meZkoOGB+JeSFhB/TpvPVwQzd1eAll8gwkZ7ESkcewSjGJxTLNOr+qzZawv0+3v07wml9hqgz4w6u+sovvUdZcrEMc8SClpMf0bvQ2iaAAEYh1Lj+d0YpuZlANa8nYIYv/jSgSs1rrJ95qZCS33V18lBYJAxyTCArnoMeXwWh97Mf94JDvuon0Po37r60K7ahyxQ8vWP+G6fxmR+eniFC0nq7yx7f1aXVE7PRL/T3am0RsIHKZO2/EZUMbN6QQGK8IEhu715KESD/uG/R08paogNMffrtO/tHpDncAwekHg+jIbORQscE3MFYiTRAvTku/JrxuLfMMSPKhog=="
    public_key_pem = os.getenv("PUBLIC_KEY")
    
    is_valid = verify_signed_challenge(challenge, signed_challenge, public_key_pem)
    print(f"Challenge verification: {'VALID' if is_valid else 'INVALID'}")