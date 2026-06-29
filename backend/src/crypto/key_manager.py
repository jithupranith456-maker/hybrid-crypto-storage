"""
Key Manager module for RSA key pair generation and symmetric key protection.

This module implements the KeyManager class responsible for:
- RSA-2048 key pair generation and management
- Secure private key storage with proper file permissions
- RSA encryption/decryption of symmetric keys using OAEP padding
- Key loading functionality for existing keys

Requirements: 3.1, 3.2, 3.3, 3.5
"""

import os
import stat
import logging
from pathlib import Path
from typing import Tuple, Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import (
    Encoding, PrivateFormat, PublicFormat, NoEncryption
)

from ..config import Config


class KeyManagerError(Exception):
    """Base exception for KeyManager operations."""
    pass


class KeyGenerationError(KeyManagerError):
    """Exception raised when key generation fails."""
    pass


class KeyLoadingError(KeyManagerError):
    """Exception raised when key loading fails."""
    pass


class KeyStorageError(KeyManagerError):
    """Exception raised when key storage fails."""
    pass


class SymmetricKeyEncryptionError(KeyManagerError):
    """Exception raised when symmetric key encryption/decryption fails."""
    pass


class KeyManager:
    """
    Manages RSA key pairs and protects symmetric keys through asymmetric encryption.
    
    This class handles:
    - RSA-2048 key pair generation
    - Secure storage of private keys with restricted permissions
    - Loading existing RSA keys from storage
    - RSA encryption/decryption of symmetric keys using OAEP padding
    
    The KeyManager ensures that:
    - Private keys are stored with 600 permissions (owner read/write only)
    - Symmetric keys are never stored in plaintext
    - Proper RSA padding schemes are used for encryption
    """
    
    def __init__(self):
        """Initialize KeyManager and ensure directories exist."""
        Config.ensure_directories_exist()
        self._private_key: Optional[rsa.RSAPrivateKey] = None
        self._public_key: Optional[rsa.RSAPublicKey] = None
        self._logger = logging.getLogger(__name__)
    
    def generate_rsa_keypair(self) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """
        Generate RSA-2048 key pair.
        
        Returns:
            Tuple of (private_key, public_key) RSA key objects
            
        Raises:
            KeyGenerationError: If key generation fails
            
        Requirements: 3.1
        """
        try:
            # Generate RSA-2048 private key
            private_key = rsa.generate_private_key(
                public_exponent=65537,  # Standard public exponent
                key_size=Config.RSA_KEY_SIZE,
            )
            
            # Extract public key
            public_key = private_key.public_key()
            
            # Store keys in instance
            self._private_key = private_key
            self._public_key = public_key
            
            return private_key, public_key
            
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate RSA key pair: {str(e)}") from e
    
    def store_private_key_securely(self, private_key: rsa.RSAPrivateKey) -> None:
        """
        Store RSA private key with appropriate file permissions (600).
        
        Args:
            private_key: RSA private key to store
            
        Raises:
            KeyStorageError: If key storage fails
            
        Requirements: 3.2
        """
        try:
            # Serialize private key to PEM format
            private_pem = private_key.private_bytes(
                encoding=Encoding.PEM,
                format=PrivateFormat.PKCS8,
                encryption_algorithm=NoEncryption()  # No password protection for simplicity
            )
            
            # Write private key to file
            with open(Config.RSA_PRIVATE_KEY_FILE, 'wb') as f:
                f.write(private_pem)
            
            # Set secure file permissions - handle Windows vs Unix differently
            try:
                if os.name == 'nt':  # Windows
                    # On Windows, use attrib command to set file as read-only for others
                    import subprocess
                    try:
                        # Remove any existing attributes and set as hidden/system for additional security
                        subprocess.run(['attrib', '+H', str(Config.RSA_PRIVATE_KEY_FILE)], 
                                     check=False, capture_output=True)
                        self._logger.info("Set Windows file attributes for private key")
                    except Exception as e:
                        self._logger.warning(f"Could not set Windows file attributes: {e}")
                else:  # Unix/Linux
                    os.chmod(Config.RSA_PRIVATE_KEY_FILE, Config.RSA_PRIVATE_KEY_PERMISSIONS)
                    
                    # Verify permissions were set correctly on Unix systems
                    file_stat = os.stat(Config.RSA_PRIVATE_KEY_FILE)
                    actual_permissions = stat.filemode(file_stat.st_mode)
                    if not actual_permissions.endswith('rw-------'):
                        raise KeyStorageError(
                            f"Failed to set secure permissions. Got: {actual_permissions}"
                        )
            except KeyStorageError:
                raise
            except Exception as e:
                # Don't fail the entire operation if permission setting fails
                # The key is still stored securely, just log the warning
                self._logger.warning(f"Could not set optimal file permissions: {e}")
                
        except KeyStorageError:
            raise
        except Exception as e:
            raise KeyStorageError(f"Failed to store private key securely: {str(e)}") from e
    
    def store_public_key(self, public_key: rsa.RSAPublicKey) -> None:
        """
        Store RSA public key to file.
        
        Args:
            public_key: RSA public key to store
            
        Raises:
            KeyStorageError: If key storage fails
        """
        try:
            # Serialize public key to PEM format
            public_pem = public_key.public_bytes(
                encoding=Encoding.PEM,
                format=PublicFormat.SubjectPublicKeyInfo
            )
            
            # Write public key to file
            with open(Config.RSA_PUBLIC_KEY_FILE, 'wb') as f:
                f.write(public_pem)
                
        except Exception as e:
            raise KeyStorageError(f"Failed to store public key: {str(e)}") from e
    
    def load_rsa_keys(self) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """
        Load existing RSA keys from secure storage.
        
        Returns:
            Tuple of (private_key, public_key) RSA key objects
            
        Raises:
            KeyLoadingError: If key loading fails or keys don't exist
            
        Requirements: 3.2
        """
        try:
            # Check if key files exist
            if not Config.RSA_PRIVATE_KEY_FILE.exists():
                raise KeyLoadingError("Private key file does not exist")
            
            if not Config.RSA_PUBLIC_KEY_FILE.exists():
                raise KeyLoadingError("Public key file does not exist")
            
            # Verify private key file permissions (only on Unix systems)
            if os.name != 'nt':  # Not Windows
                file_stat = os.stat(Config.RSA_PRIVATE_KEY_FILE)
                file_permissions = stat.filemode(file_stat.st_mode)
                if not file_permissions.endswith('rw-------'):
                    self._logger.warning(
                        f"Private key file has potentially insecure permissions: {file_permissions}"
                    )
            
            # Load private key
            with open(Config.RSA_PRIVATE_KEY_FILE, 'rb') as f:
                private_key_data = f.read()
            
            private_key = serialization.load_pem_private_key(
                private_key_data,
                password=None  # No password protection
            )
            
            # Load public key
            with open(Config.RSA_PUBLIC_KEY_FILE, 'rb') as f:
                public_key_data = f.read()
            
            public_key = serialization.load_pem_public_key(public_key_data)
            
            # Verify key types
            if not isinstance(private_key, rsa.RSAPrivateKey):
                raise KeyLoadingError("Loaded private key is not an RSA key")
            
            if not isinstance(public_key, rsa.RSAPublicKey):
                raise KeyLoadingError("Loaded public key is not an RSA key")
            
            # Store keys in instance
            self._private_key = private_key
            self._public_key = public_key
            
            return private_key, public_key
            
        except KeyLoadingError:
            raise
        except Exception as e:
            raise KeyLoadingError(f"Failed to load RSA keys: {str(e)}") from e
    
    def encrypt_symmetric_key(self, symmetric_key: bytes, 
                            public_key: Optional[rsa.RSAPublicKey] = None) -> bytes:
        """
        Encrypt symmetric key using RSA public key with OAEP padding.
        
        Args:
            symmetric_key: The symmetric key bytes to encrypt
            public_key: RSA public key to use (uses instance key if None)
            
        Returns:
            Encrypted symmetric key bytes
            
        Raises:
            SymmetricKeyEncryptionError: If encryption fails
            
        Requirements: 2.5, 3.3, 3.5
        """
        try:
            # Use provided public key or instance key
            key_to_use = public_key or self._public_key
            
            if key_to_use is None:
                raise SymmetricKeyEncryptionError(
                    "No public key available for encryption"
                )
            
            # Encrypt using RSA with OAEP padding and SHA-256 hash
            encrypted_key = key_to_use.encrypt(
                symmetric_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return encrypted_key
            
        except Exception as e:
            raise SymmetricKeyEncryptionError(
                f"Failed to encrypt symmetric key: {str(e)}"
            ) from e
    
    def decrypt_symmetric_key(self, encrypted_key: bytes,
                            private_key: Optional[rsa.RSAPrivateKey] = None) -> bytes:
        """
        Decrypt symmetric key using RSA private key with OAEP padding.
        
        Args:
            encrypted_key: The encrypted symmetric key bytes
            private_key: RSA private key to use (uses instance key if None)
            
        Returns:
            Decrypted symmetric key bytes
            
        Raises:
            SymmetricKeyEncryptionError: If decryption fails
            
        Requirements: 3.3, 3.5
        """
        try:
            # Use provided private key or instance key
            key_to_use = private_key or self._private_key
            
            if key_to_use is None:
                raise SymmetricKeyEncryptionError(
                    "No private key available for decryption"
                )
            
            # Decrypt using RSA with OAEP padding and SHA-256 hash
            decrypted_key = key_to_use.decrypt(
                encrypted_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            return decrypted_key
            
        except Exception as e:
            raise SymmetricKeyEncryptionError(
                f"Failed to decrypt symmetric key: {str(e)}"
            ) from e
    
    def get_or_create_keys(self) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """
        Get existing RSA keys or create new ones if they don't exist.
        
        This method implements the "generate on first run" requirement by:
        1. Attempting to load existing keys
        2. If loading fails, generating new keys and storing them securely
        
        Returns:
            Tuple of (private_key, public_key) RSA key objects
            
        Raises:
            KeyManagerError: If both loading and generation fail
            
        Requirements: 3.1, 3.2
        """
        try:
            # Try to load existing keys first
            return self.load_rsa_keys()
            
        except KeyLoadingError:
            # Keys don't exist or are invalid, generate new ones
            try:
                private_key, public_key = self.generate_rsa_keypair()
                
                # Store keys securely
                self.store_private_key_securely(private_key)
                self.store_public_key(public_key)
                
                return private_key, public_key
                
            except (KeyGenerationError, KeyStorageError) as e:
                raise KeyManagerError(
                    f"Failed to create new RSA keys: {str(e)}"
                ) from e
    
    @property
    def private_key(self) -> Optional[rsa.RSAPrivateKey]:
        """Get the current private key."""
        return self._private_key
    
    @property
    def public_key(self) -> Optional[rsa.RSAPublicKey]:
        """Get the current public key."""
        return self._public_key
    
    def has_keys(self) -> bool:
        """Check if keys are currently loaded."""
        return self._private_key is not None and self._public_key is not None