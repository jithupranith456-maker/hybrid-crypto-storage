"""
Cryptographic Engine module for hybrid encryption with algorithm rotation.

This module implements the CryptographicEngine class responsible for:
- Algorithm selection based on sensitivity levels
- File encryption using AES-GCM, ChaCha20, or Blowfish
- Symmetric key generation for each algorithm
- In-memory encryption operations without plaintext persistence

Requirements: 2.1, 2.2, 2.3, 2.4, 2.6, 6.4
"""

import os
import secrets
from typing import Tuple, Dict, Any
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.fernet import Fernet
import blowfish

from ..config import Config


class CryptographicEngineError(Exception):
    """Base exception for CryptographicEngine operations."""
    pass


class AlgorithmSelectionError(CryptographicEngineError):
    """Exception raised when algorithm selection fails."""
    pass


class KeyGenerationError(CryptographicEngineError):
    """Exception raised when symmetric key generation fails."""
    pass


class EncryptionError(CryptographicEngineError):
    """Exception raised when file encryption fails."""
    pass


class DecryptionError(CryptographicEngineError):
    """Exception raised when file decryption fails."""
    pass


@dataclass
class EncryptionContext:
    """
    Container for encryption context and metadata.
    
    This class holds all the information needed for encryption/decryption
    operations including the algorithm, keys, and cryptographic parameters.
    """
    algorithm: str                  # Selected encryption algorithm
    symmetric_key: bytes           # Generated symmetric key
    initialization_vector: bytes   # IV for algorithms that need it
    authentication_tag: bytes      # For authenticated encryption modes
    encrypted_data: bytes          # The encrypted file data


class CryptographicEngine:
    """
    Handles all encryption operations using hybrid cryptography with algorithm rotation.
    
    This class implements:
    - Algorithm selection based on sensitivity levels (high=AES-GCM, medium=ChaCha20, low=Blowfish)
    - Secure symmetric key generation for each algorithm
    - File encryption using the selected algorithm
    - File decryption for testing and potential future use
    - In-memory operations to prevent plaintext persistence
    
    The engine ensures that:
    - Each file gets a unique symmetric key
    - Algorithm selection follows sensitivity-based rotation policy
    - All operations are performed in memory
    - Proper cryptographic parameters are used for each algorithm
    """
    
    def __init__(self):
        """Initialize the CryptographicEngine."""
        pass
    
    def get_algorithm_for_sensitivity(self, sensitivity_level: str) -> str:
        """
        Return encryption algorithm based on sensitivity level.
        
        Args:
            sensitivity_level: One of 'low', 'medium', 'high'
            
        Returns:
            Algorithm name string
            
        Raises:
            AlgorithmSelectionError: If sensitivity level is invalid
            
        Requirements: 2.2, 2.3, 2.4, 6.4
        """
        try:
            return Config.get_algorithm_for_sensitivity(sensitivity_level)
        except ValueError as e:
            raise AlgorithmSelectionError(str(e)) from e
    
    def generate_symmetric_key(self, algorithm: str) -> bytes:
        """
        Generate random symmetric key for specified algorithm.
        
        Args:
            algorithm: Encryption algorithm name
            
        Returns:
            Random symmetric key bytes
            
        Raises:
            KeyGenerationError: If key generation fails
            
        Requirements: 2.1
        """
        try:
            key_size_bits = Config.get_key_size_for_algorithm(algorithm)
            key_size_bytes = key_size_bits // 8
            
            # Generate cryptographically secure random key
            symmetric_key = secrets.token_bytes(key_size_bytes)
            
            return symmetric_key
            
        except ValueError as e:
            raise KeyGenerationError(f"Invalid algorithm: {algorithm}") from e
        except Exception as e:
            raise KeyGenerationError(f"Failed to generate key for {algorithm}: {str(e)}") from e
    
    def _encrypt_aes_gcm(self, file_bytes: bytes, key: bytes) -> EncryptionContext:
        """
        Encrypt file using AES-GCM (high sensitivity).
        
        Args:
            file_bytes: File content to encrypt
            key: 256-bit AES key
            
        Returns:
            EncryptionContext with encrypted data and metadata
            
        Raises:
            EncryptionError: If encryption fails
        """
        try:
            # Generate random 96-bit nonce for GCM
            nonce = secrets.token_bytes(12)  # 96 bits
            
            # Create AESGCM cipher
            aesgcm = AESGCM(key)
            
            # Encrypt and authenticate
            encrypted_data_with_tag = aesgcm.encrypt(nonce, file_bytes, None)
            
            # Prepend nonce to encrypted data for storage
            final_encrypted_data = nonce + encrypted_data_with_tag
            
            # For AESGCM, the authentication tag is included in encrypted_data
            # We need to separate it for our EncryptionContext
            ciphertext = encrypted_data_with_tag[:-16]  # All but last 16 bytes
            auth_tag = encrypted_data_with_tag[-16:]    # Last 16 bytes
            
            return EncryptionContext(
                algorithm="AES-GCM",
                symmetric_key=key,
                initialization_vector=nonce,
                authentication_tag=auth_tag,
                encrypted_data=final_encrypted_data  # Nonce + encrypted data with tag
            )
            
        except Exception as e:
            raise EncryptionError(f"AES-GCM encryption failed: {str(e)}") from e
    
    def _encrypt_chacha20(self, file_bytes: bytes, key: bytes) -> EncryptionContext:
        """
        Encrypt file using ChaCha20-Poly1305 (medium sensitivity).
        
        Args:
            file_bytes: File content to encrypt
            key: 256-bit ChaCha20 key
            
        Returns:
            EncryptionContext with encrypted data and metadata
            
        Raises:
            EncryptionError: If encryption fails
        """
        try:
            # Generate random 96-bit nonce for ChaCha20-Poly1305
            nonce = secrets.token_bytes(12)  # 96 bits
            
            # Create ChaCha20Poly1305 cipher
            chacha = ChaCha20Poly1305(key)
            
            # Encrypt and authenticate
            encrypted_data_with_tag = chacha.encrypt(nonce, file_bytes, None)
            
            # Prepend nonce to encrypted data for storage
            final_encrypted_data = nonce + encrypted_data_with_tag
            
            # For ChaCha20Poly1305, the authentication tag is included in encrypted_data
            # We need to separate it for our EncryptionContext
            ciphertext = encrypted_data_with_tag[:-16]  # All but last 16 bytes
            auth_tag = encrypted_data_with_tag[-16:]    # Last 16 bytes
            
            return EncryptionContext(
                algorithm="ChaCha20",
                symmetric_key=key,
                initialization_vector=nonce,
                authentication_tag=auth_tag,
                encrypted_data=final_encrypted_data  # Nonce + encrypted data with tag
            )
            
        except Exception as e:
            raise EncryptionError(f"ChaCha20 encryption failed: {str(e)}") from e
    
    def _encrypt_blowfish(self, file_bytes: bytes, key: bytes) -> EncryptionContext:
        """
        Encrypt file using Blowfish-CBC (low sensitivity).
        
        Args:
            file_bytes: File content to encrypt
            key: 128-bit Blowfish key
            
        Returns:
            EncryptionContext with encrypted data and metadata
            
        Raises:
            EncryptionError: If encryption fails
        """
        try:
            # Generate random 64-bit IV for CBC mode
            iv = secrets.token_bytes(8)  # 64 bits for Blowfish
            
            # Create Blowfish cipher in CBC mode
            cipher = blowfish.Cipher(key)
            
            # Pad data to block size (8 bytes for Blowfish)
            block_size = 8
            padding_length = block_size - (len(file_bytes) % block_size)
            padded_data = file_bytes + bytes([padding_length] * padding_length)
            
            # Encrypt in CBC mode
            encrypted_blocks = []
            previous_block = iv
            
            for i in range(0, len(padded_data), block_size):
                block = padded_data[i:i + block_size]
                # XOR with previous ciphertext block (CBC mode)
                xor_block = bytes(a ^ b for a, b in zip(block, previous_block))
                # Encrypt the XORed block
                encrypted_block = b''.join(cipher.encrypt_ecb(xor_block))
                encrypted_blocks.append(encrypted_block)
                previous_block = encrypted_block
            
            encrypted_data_only = b''.join(encrypted_blocks)
            
            # Prepend IV to encrypted data for storage
            final_encrypted_data = iv + encrypted_data_only
            
            return EncryptionContext(
                algorithm="Blowfish",
                symmetric_key=key,
                initialization_vector=iv,
                authentication_tag=b'',  # Blowfish-CBC doesn't provide authentication
                encrypted_data=final_encrypted_data  # IV + encrypted data
            )
            
        except Exception as e:
            raise EncryptionError(f"Blowfish encryption failed: {str(e)}") from e
    
    def encrypt_file(self, file_bytes: bytes, key: bytes, algorithm: str) -> EncryptionContext:
        """
        Encrypt file using specified symmetric algorithm.
        
        Args:
            file_bytes: File content to encrypt
            key: Symmetric encryption key
            algorithm: Encryption algorithm to use
            
        Returns:
            EncryptionContext with encrypted data and metadata
            
        Raises:
            EncryptionError: If encryption fails
            
        Requirements: 2.2, 2.3, 2.4, 2.6
        """
        if not file_bytes:
            raise EncryptionError("Cannot encrypt empty file")
        
        if not key:
            raise EncryptionError("Encryption key cannot be empty")
        
        # Route to appropriate encryption method
        if algorithm == "AES-GCM":
            return self._encrypt_aes_gcm(file_bytes, key)
        elif algorithm == "ChaCha20":
            return self._encrypt_chacha20(file_bytes, key)
        elif algorithm == "Blowfish":
            return self._encrypt_blowfish(file_bytes, key)
        else:
            raise EncryptionError(f"Unsupported encryption algorithm: {algorithm}")
    
    def _decrypt_aes_gcm(self, encrypted_data: bytes, key: bytes, nonce: bytes) -> bytes:
        """
        Decrypt file using AES-GCM.
        
        Args:
            encrypted_data: Encrypted file data with authentication tag
            key: 256-bit AES key
            nonce: 96-bit nonce used for encryption
            
        Returns:
            Decrypted file bytes
            
        Raises:
            DecryptionError: If decryption fails
        """
        try:
            # Create AESGCM cipher
            aesgcm = AESGCM(key)
            
            # Decrypt and verify
            decrypted_data = aesgcm.decrypt(nonce, encrypted_data, None)
            
            return decrypted_data
            
        except Exception as e:
            raise DecryptionError(f"AES-GCM decryption failed: {str(e)}") from e
    
    def _decrypt_chacha20(self, encrypted_data: bytes, key: bytes, nonce: bytes) -> bytes:
        """
        Decrypt file using ChaCha20-Poly1305.
        
        Args:
            encrypted_data: Encrypted file data with authentication tag
            key: 256-bit ChaCha20 key
            nonce: 96-bit nonce used for encryption
            
        Returns:
            Decrypted file bytes
            
        Raises:
            DecryptionError: If decryption fails
        """
        try:
            # Create ChaCha20Poly1305 cipher
            chacha = ChaCha20Poly1305(key)
            
            # Decrypt and verify
            decrypted_data = chacha.decrypt(nonce, encrypted_data, None)
            
            return decrypted_data
            
        except Exception as e:
            raise DecryptionError(f"ChaCha20 decryption failed: {str(e)}") from e
    
    def _decrypt_blowfish(self, encrypted_data: bytes, key: bytes, iv: bytes) -> bytes:
        """
        Decrypt file using Blowfish-CBC.
        
        Args:
            encrypted_data: Encrypted file data
            key: 128-bit Blowfish key
            iv: 64-bit initialization vector
            
        Returns:
            Decrypted file bytes
            
        Raises:
            DecryptionError: If decryption fails
        """
        try:
            # Create Blowfish cipher
            cipher = blowfish.Cipher(key)
            
            # Decrypt in CBC mode
            decrypted_blocks = []
            previous_block = iv
            block_size = 8
            
            for i in range(0, len(encrypted_data), block_size):
                encrypted_block = encrypted_data[i:i + block_size]
                # Decrypt the block
                decrypted_block = b''.join(cipher.decrypt_ecb(encrypted_block))
                # XOR with previous ciphertext block (CBC mode)
                plaintext_block = bytes(a ^ b for a, b in zip(decrypted_block, previous_block))
                decrypted_blocks.append(plaintext_block)
                previous_block = encrypted_block
            
            padded_data = b''.join(decrypted_blocks)
            
            # Remove padding
            padding_length = padded_data[-1]
            if padding_length > block_size or padding_length == 0:
                raise DecryptionError("Invalid padding")
            
            decrypted_data = padded_data[:-padding_length]
            
            return decrypted_data
            
        except Exception as e:
            raise DecryptionError(f"Blowfish decryption failed: {str(e)}") from e
    
    def decrypt_file(self, encryption_context: EncryptionContext) -> bytes:
        """
        Decrypt file using the provided encryption context.
        
        Args:
            encryption_context: EncryptionContext with all decryption parameters
            
        Returns:
            Decrypted file bytes
            
        Raises:
            DecryptionError: If decryption fails
        """
        algorithm = encryption_context.algorithm
        encrypted_data = encryption_context.encrypted_data
        key = encryption_context.symmetric_key
        iv_or_nonce = encryption_context.initialization_vector
        
        # Route to appropriate decryption method
        if algorithm == "AES-GCM":
            return self._decrypt_aes_gcm(encrypted_data, key, iv_or_nonce)
        elif algorithm == "ChaCha20":
            return self._decrypt_chacha20(encrypted_data, key, iv_or_nonce)
        elif algorithm == "Blowfish":
            return self._decrypt_blowfish(encrypted_data, key, iv_or_nonce)
        else:
            raise DecryptionError(f"Unsupported decryption algorithm: {algorithm}")
    
    def encrypt_file_by_sensitivity(self, file_bytes: bytes, sensitivity_level: str) -> EncryptionContext:
        """
        Encrypt file based on sensitivity level (convenience method).
        
        This method combines algorithm selection, key generation, and encryption
        into a single operation based on the sensitivity level.
        
        Args:
            file_bytes: File content to encrypt
            sensitivity_level: One of 'low', 'medium', 'high'
            
        Returns:
            EncryptionContext with encrypted data and metadata
            
        Raises:
            CryptographicEngineError: If any step fails
            
        Requirements: 2.1, 2.2, 2.3, 2.4, 6.4
        """
        # Select algorithm based on sensitivity
        algorithm = self.get_algorithm_for_sensitivity(sensitivity_level)
        
        # Generate unique symmetric key
        symmetric_key = self.generate_symmetric_key(algorithm)
        
        # Encrypt file
        encryption_context = self.encrypt_file(file_bytes, symmetric_key, algorithm)
        
        return encryption_context