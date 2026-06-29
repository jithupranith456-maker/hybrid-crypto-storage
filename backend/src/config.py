"""
Configuration module for Hybrid Cryptographic Secure Cloud File Storage System.

This module contains all configuration settings for the system including
AWS S3 cloud storage connection settings, cryptographic parameters, and file paths.
"""

import os
from pathlib import Path
from typing import Dict, Any


class Config:
    """Configuration class containing all system settings."""
    
    # Application Settings
    APP_NAME = "Hybrid Cryptographic Secure Cloud File Storage System"
    VERSION = "1.0.0"
    
    # AWS S3 Configuration (Only supported storage backend)
    AWS_S3_BUCKET_NAME = os.getenv("AWS_S3_BUCKET_NAME", "hybrid-crypto-storage-encrypted-files")
    AWS_ACCESS_KEY_ID = os.getenv("AWS_ACCESS_KEY_ID", "")
    AWS_SECRET_ACCESS_KEY = os.getenv("AWS_SECRET_ACCESS_KEY", "")
    AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
    
    # Cryptographic Settings
    RSA_KEY_SIZE = 2048
    RSA_PADDING_ALGORITHM = "OAEP"  # OAEP padding for RSA encryption
    
    # Algorithm mapping for sensitivity levels
    ENCRYPTION_ALGORITHMS = {
        "high": "AES-GCM",
        "medium": "ChaCha20",
        "low": "Blowfish"
    }
    
    # Key sizes for symmetric algorithms (in bits)
    SYMMETRIC_KEY_SIZES = {
        "AES-GCM": 256,
        "ChaCha20": 256,
        "Blowfish": 128
    }
    
    # File and Directory Paths
    BASE_DIR = Path(__file__).parent.parent
    DATA_DIR = BASE_DIR / "data"
    KEYS_DIR = DATA_DIR / "keys"
    METADATA_DIR = DATA_DIR / "metadata"
    
    # RSA Key Files
    RSA_PRIVATE_KEY_FILE = KEYS_DIR / "rsa_private_key.pem"
    RSA_PUBLIC_KEY_FILE = KEYS_DIR / "rsa_public_key.pem"
    
    # Metadata Storage
    METADATA_FILE = METADATA_DIR / "file_metadata.json"
    
    # Security Settings
    RSA_PRIVATE_KEY_PERMISSIONS = 0o600  # Read/write for owner only
    METADATA_FILE_PERMISSIONS = 0o644    # Read/write for owner, read for group/others
    
    # File Upload Limits
    MAX_FILE_SIZE_MB = 100  # Maximum file size in MB
    MAX_FILE_SIZE_BYTES = MAX_FILE_SIZE_MB * 1024 * 1024
    
    @classmethod
    def ensure_directories_exist(cls) -> None:
        """Create necessary directories if they don't exist."""
        cls.DATA_DIR.mkdir(exist_ok=True)
        cls.KEYS_DIR.mkdir(exist_ok=True, mode=0o700)  # Secure permissions for keys directory
        cls.METADATA_DIR.mkdir(exist_ok=True)
    
    @classmethod
    def get_storage_config(cls) -> Dict[str, Any]:
        """Get AWS S3 storage configuration."""
        return {
            "mode": "aws_s3",
            "bucket_name": cls.AWS_S3_BUCKET_NAME,
            "access_key": cls.AWS_ACCESS_KEY_ID,
            "secret_key": cls.AWS_SECRET_ACCESS_KEY,
            "region": cls.AWS_REGION,
            "secure": True
        }
    
    @classmethod
    def get_algorithm_for_sensitivity(cls, sensitivity_level: str) -> str:
        """Get encryption algorithm for given sensitivity level."""
        if sensitivity_level not in cls.ENCRYPTION_ALGORITHMS:
            raise ValueError(f"Invalid sensitivity level: {sensitivity_level}")
        return cls.ENCRYPTION_ALGORITHMS[sensitivity_level]
    
    @classmethod
    def get_key_size_for_algorithm(cls, algorithm: str) -> int:
        """Get key size for given encryption algorithm."""
        if algorithm not in cls.SYMMETRIC_KEY_SIZES:
            raise ValueError(f"Invalid algorithm: {algorithm}")
        return cls.SYMMETRIC_KEY_SIZES[algorithm]
    
    @classmethod
    def validate_aws_config(cls) -> Dict[str, Any]:
        """Validate AWS S3 configuration and return status."""
        config = cls.get_storage_config()
        validation_result = {
            "valid": False,
            "mode": "aws_s3",
            "issues": [],
            "config": config
        }
        
        if not config["access_key"]:
            validation_result["issues"].append("AWS_ACCESS_KEY_ID not set")
        if not config["secret_key"]:
            validation_result["issues"].append("AWS_SECRET_ACCESS_KEY not set")
        if not config["bucket_name"]:
            validation_result["issues"].append("AWS_S3_BUCKET_NAME not set")
                
        validation_result["valid"] = len(validation_result["issues"]) == 0
        return validation_result


# Environment-specific overrides
if os.getenv("ENVIRONMENT") == "testing":
    # Use temporary directories for testing
    import tempfile
    temp_dir = Path(tempfile.mkdtemp())
    Config.DATA_DIR = temp_dir / "data"
    Config.KEYS_DIR = Config.DATA_DIR / "keys"
    Config.METADATA_DIR = Config.DATA_DIR / "metadata"
    Config.RSA_PRIVATE_KEY_FILE = Config.KEYS_DIR / "rsa_private_key.pem"
    Config.RSA_PUBLIC_KEY_FILE = Config.KEYS_DIR / "rsa_public_key.pem"
    Config.METADATA_FILE = Config.METADATA_DIR / "file_metadata.json"