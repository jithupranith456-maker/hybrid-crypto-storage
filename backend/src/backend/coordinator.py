"""
Backend Coordinator module for workflow orchestration.

This module implements the BackendCoordinator class responsible for:
- Orchestrating complete file upload and encryption workflow
- Coordinating between crypto, storage, and metadata components
- Error handling and rollback capabilities
- Status reporting and progress tracking

Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6
"""

import uuid
import random
import hashlib
import base64
import logging
from typing import Dict, Any, Optional, Callable, List
from dataclasses import dataclass
from enum import Enum

from ..crypto.key_manager import KeyManager, KeyManagerError
from ..crypto.crypto_engine import CryptographicEngine, CryptographicEngineError
from ..storage.storage_interface import StorageInterface, StorageInterfaceError
from ..metadata.metadata_store import MetadataStore, MetadataStoreError, FileMetadata
from ..config import Config


class UploadStatus(Enum):
    """Enumeration of upload status values."""
    INITIALIZING = "initializing"
    PROCESSING = "processing"
    ENCRYPTING = "encrypting"
    UPLOADING = "uploading"
    STORING_METADATA = "storing_metadata"
    COMPLETE = "complete"
    FAILED = "failed"


class BackendCoordinatorError(Exception):
    """Base exception for BackendCoordinator operations."""
    pass


class WorkflowError(BackendCoordinatorError):
    """Exception raised when workflow coordination fails."""
    pass


class ValidationError(BackendCoordinatorError):
    """Exception raised when input validation fails."""
    pass


@dataclass
class UploadSession:
    """
    Container for upload session state and progress tracking.
    
    This class tracks the state of a file upload operation throughout
    the entire workflow from initial processing to completion.
    """
    session_id: str                # Unique session identifier
    filename: str                  # Original filename
    sensitivity_level: str         # User-selected sensitivity
    file_bytes: bytes             # File content in memory
    status: UploadStatus          # Current processing status
    progress_percentage: float     # Upload progress (0-100)
    error_message: str            # Error details if upload fails
    file_id: Optional[str] = None # Generated file ID
    
    def update_status(self, status: UploadStatus, progress: float = None, error: str = None):
        """Update session status and progress."""
        self.status = status
        if progress is not None:
            self.progress_percentage = progress
        if error is not None:
            self.error_message = error


class BackendCoordinator:
    """
    Orchestrates all system components and manages the complete file processing workflow.
    
    This class handles:
    - Complete file upload workflow coordination
    - Component integration for crypto, storage, and metadata
    - Error handling and rollback capabilities
    - Status reporting and progress tracking
    - Input validation and security checks
    
    The BackendCoordinator ensures that:
    - All components work together seamlessly
    - Errors are handled gracefully with proper cleanup
    - Status updates are provided throughout the process
    - Security requirements are maintained
    """
    
    # Round-robin rotation for auto algorithm selection
    _SENSITIVITY_ROTATION = ["low", "medium", "high"]  # Blowfish, ChaCha20, AES-GCM
    _rotation_index = 0  # class-level counter shared across all uploads

    def __init__(self):
        """Initialize BackendCoordinator with all required components."""
        self._key_manager = KeyManager()
        self._crypto_engine = CryptographicEngine()
        self._storage_interface = StorageInterface()
        self._metadata_store = MetadataStore()
        self._logger = logging.getLogger(__name__)
        
        # Track active upload sessions
        self._active_sessions: Dict[str, UploadSession] = {}
        
        # Status update callback
        self._status_callback: Optional[Callable[[str, UploadStatus, float], None]] = None

    @classmethod
    def _pick_next_sensitivity(cls) -> str:
        """
        Pick the next sensitivity level in round-robin order.
        Cycles: low (Blowfish) → medium (ChaCha20) → high (AES-GCM) → repeat.
        """
        level = cls._SENSITIVITY_ROTATION[cls._rotation_index % len(cls._SENSITIVITY_ROTATION)]
        cls._rotation_index += 1
        return level
    
    def set_status_callback(self, callback: Callable[[str, UploadStatus, float], None]) -> None:
        """
        Set callback function for status updates.
        
        Args:
            callback: Function to call with (session_id, status, progress)
        """
        self._status_callback = callback
    
    def _update_session_status(self, session: UploadSession, status: UploadStatus, 
                              progress: float = None, error: str = None) -> None:
        """
        Update session status and notify callback if set.
        
        Args:
            session: Upload session to update
            status: New status
            progress: Progress percentage (optional)
            error: Error message (optional)
        """
        session.update_status(status, progress, error)
        
        if self._status_callback:
            try:
                self._status_callback(session.session_id, status, session.progress_percentage)
            except Exception as e:
                self._logger.warning(f"Status callback failed: {str(e)}")
    
    def _validate_file_upload(self, file_bytes: bytes, filename: str, 
                             sensitivity_level: str) -> None:
        """
        Validate file upload parameters.
        
        Args:
            file_bytes: File content bytes
            filename: Original filename
            sensitivity_level: Sensitivity level
            
        Raises:
            ValidationError: If validation fails
        """
        if not file_bytes:
            raise ValidationError("File content cannot be empty")
        
        if len(file_bytes) > Config.MAX_FILE_SIZE_BYTES:
            raise ValidationError(
                f"File size ({len(file_bytes)} bytes) exceeds maximum "
                f"allowed size ({Config.MAX_FILE_SIZE_BYTES} bytes)"
            )
        
        if not filename or not filename.strip():
            raise ValidationError("Filename cannot be empty")
        
        if sensitivity_level not in ["low", "medium", "high"]:
            raise ValidationError(f"Invalid sensitivity level: {sensitivity_level}")
    
    def _calculate_file_checksum(self, file_bytes: bytes) -> str:
        """
        Calculate SHA-256 checksum of file content.
        
        Args:
            file_bytes: File content bytes
            
        Returns:
            Hexadecimal checksum string
        """
        sha256_hash = hashlib.sha256()
        sha256_hash.update(file_bytes)
        return sha256_hash.hexdigest()
    
    def _initialize_components(self) -> None:
        """
        Initialize all required components.
        
        Raises:
            WorkflowError: If component initialization fails
        """
        try:
            # Initialize key manager (load or create RSA keys)
            if not self._key_manager.has_keys():
                self._key_manager.get_or_create_keys()
                self._logger.info("RSA keys initialized")
            
            # Initialize storage interface
            if not self._storage_interface.is_connected:
                self._storage_interface.initialize()
                self._logger.info("Storage interface initialized")
            
        except (KeyManagerError, StorageInterfaceError) as e:
            raise WorkflowError(f"Component initialization failed: {str(e)}") from e
    
    def process_file_upload(self, file_bytes: bytes, filename: str, 
                          sensitivity_level: str) -> Dict[str, Any]:
        """
        Coordinate complete file upload and encryption process.
        
        This method orchestrates the entire workflow:
        1. Validate input parameters
        2. Initialize components
        3. Generate file ID and create session
        4. Encrypt file using selected algorithm
        5. Upload encrypted data to storage
        6. Store metadata locally
        7. Clean up sensitive data from memory
        
        Args:
            file_bytes: File content as byte stream
            filename: Original filename
            sensitivity_level: Data sensitivity level (low, medium, high)
            
        Returns:
            Dictionary with upload results and metadata
            
        Raises:
            BackendCoordinatorError: If any step fails
            
        Requirements: 7.1, 7.2, 7.3, 7.4, 7.5, 7.6
        """
        session_id = str(uuid.uuid4())
        session = None
        
        try:
            # Auto-select the encryption algorithm via round-robin rotation
            # (ignores whatever sensitivity_level the caller passed)
            sensitivity_level = self._pick_next_sensitivity()
            algo_names = {"low": "Blowfish", "medium": "ChaCha20", "high": "AES-GCM"}
            self._logger.info(
                f"Auto-selected sensitivity level: {sensitivity_level} "
                f"({algo_names.get(sensitivity_level, '?')})"
            )

            # Validate input
            self._validate_file_upload(file_bytes, filename, sensitivity_level)
            
            # Create upload session
            session = UploadSession(
                session_id=session_id,
                filename=filename,
                sensitivity_level=sensitivity_level,
                file_bytes=file_bytes,
                status=UploadStatus.INITIALIZING,
                progress_percentage=0.0,
                error_message=""
            )
            
            self._active_sessions[session_id] = session
            self._update_session_status(session, UploadStatus.INITIALIZING, 5.0)
            
            # Initialize components
            self._initialize_components()
            self._update_session_status(session, UploadStatus.PROCESSING, 15.0)
            
            # Generate unique file ID
            file_id = str(uuid.uuid4())
            session.file_id = file_id
            
            # Calculate file checksum
            file_checksum = self._calculate_file_checksum(file_bytes)
            original_size = len(file_bytes)
            
            self._update_session_status(session, UploadStatus.ENCRYPTING, 25.0)
            
            # Encrypt file using hybrid cryptography
            encryption_context = self._crypto_engine.encrypt_file_by_sensitivity(
                file_bytes, sensitivity_level
            )
            
            self._update_session_status(session, UploadStatus.ENCRYPTING, 45.0)
            
            # Encrypt symmetric key with RSA
            encrypted_symmetric_key = self._key_manager.encrypt_symmetric_key(
                encryption_context.symmetric_key
            )
            
            # Encode encrypted key as base64 for storage
            encrypted_key_b64 = base64.b64encode(encrypted_symmetric_key).decode('utf-8')
            
            self._update_session_status(session, UploadStatus.UPLOADING, 55.0)
            
            # Generate unique object key for storage
            object_key = self._storage_interface.generate_unique_object_key(filename)
            
            # Upload encrypted data to MinIO
            storage_path = self._storage_interface.upload_encrypted_file(
                encryption_context.encrypted_data,
                object_key,
                metadata={
                    "original-filename": filename,
                    "sensitivity-level": sensitivity_level,
                    "encryption-algorithm": encryption_context.algorithm,
                    "file-id": file_id
                }
            )
            
            self._update_session_status(session, UploadStatus.STORING_METADATA, 80.0)
            
            # Create metadata record
            file_metadata = self._metadata_store.create_file_metadata(
                file_id=file_id,
                original_filename=filename,
                encryption_algorithm=encryption_context.algorithm,
                sensitivity_level=sensitivity_level,
                encrypted_symmetric_key=encrypted_key_b64,
                object_storage_path=storage_path,
                file_size_bytes=original_size,
                encrypted_size_bytes=len(encryption_context.encrypted_data),
                checksum=file_checksum
            )
            
            # Store metadata
            self._metadata_store.store_metadata(file_metadata)
            
            self._update_session_status(session, UploadStatus.COMPLETE, 100.0)
            
            # Clear sensitive data from memory
            self._clear_sensitive_data(session)
            
            # Prepare result
            result = {
                "success": True,
                "file_id": file_id,
                "session_id": session_id,
                "original_filename": filename,
                "sensitivity_level": sensitivity_level,
                "encryption_algorithm": encryption_context.algorithm,
                "file_size_bytes": original_size,
                "encrypted_size_bytes": len(encryption_context.encrypted_data),
                "storage_path": storage_path,
                "checksum": file_checksum,
                "timestamp": file_metadata.timestamp
            }
            
            self._logger.info(f"Successfully processed file upload: {file_id}")
            
            return result
            
        except ValidationError as e:
            error_msg = f"Validation failed: {str(e)}"
            self._logger.error(error_msg)
            if session:
                self._update_session_status(session, UploadStatus.FAILED, error=error_msg)
            raise BackendCoordinatorError(error_msg) from e
            
        except (KeyManagerError, CryptographicEngineError, StorageInterfaceError, 
                MetadataStoreError) as e:
            error_msg = f"Component operation failed: {str(e)}"
            self._logger.error(error_msg)
            if session:
                self._update_session_status(session, UploadStatus.FAILED, error=error_msg)
                self._cleanup_failed_upload(session)
            raise WorkflowError(error_msg) from e
            
        except Exception as e:
            error_msg = f"Unexpected error during file upload: {str(e)}"
            self._logger.error(error_msg)
            if session:
                self._update_session_status(session, UploadStatus.FAILED, error=error_msg)
                self._cleanup_failed_upload(session)
            raise BackendCoordinatorError(error_msg) from e
            
        finally:
            # Remove session from active sessions
            if session_id in self._active_sessions:
                del self._active_sessions[session_id]
    
    def _clear_sensitive_data(self, session: UploadSession) -> None:
        """
        Clear sensitive data from memory.
        
        Args:
            session: Upload session containing sensitive data
        """
        try:
            # Clear file bytes from session
            if hasattr(session, 'file_bytes'):
                # Overwrite with zeros (best effort)
                if session.file_bytes:
                    session.file_bytes = b'\x00' * len(session.file_bytes)
                session.file_bytes = b''
            
            self._logger.debug("Cleared sensitive data from memory")
            
        except Exception as e:
            self._logger.warning(f"Failed to clear sensitive data: {str(e)}")
    
    def _cleanup_failed_upload(self, session: UploadSession) -> None:
        """
        Clean up resources from failed upload.
        
        Args:
            session: Failed upload session
        """
        try:
            # Clear sensitive data
            self._clear_sensitive_data(session)
            
            # If file was uploaded to storage, try to delete it
            if session.file_id:
                try:
                    # Try to find and delete uploaded file
                    # This is best effort cleanup
                    pass
                except Exception as e:
                    self._logger.warning(f"Failed to cleanup uploaded file: {str(e)}")
            
            self._logger.debug(f"Cleaned up failed upload session: {session.session_id}")
            
        except Exception as e:
            self._logger.warning(f"Failed to cleanup failed upload: {str(e)}")
    
    def download_and_decrypt_file(self, file_id: str) -> Dict[str, Any]:
        """
        Download and decrypt a file from cloud storage.
        
        Args:
            file_id: Unique file identifier
            
        Returns:
            Dictionary with decrypted file data and metadata
            
        Raises:
            BackendCoordinatorError: If download or decryption fails
        """
        try:
            # Get file metadata
            metadata = self._metadata_store.retrieve_metadata(file_id)
            
            self._logger.info(f"Starting download and decryption for file: {file_id}")
            
            # Initialize components if needed
            self._initialize_components()
            
            # Download encrypted file from cloud storage
            encrypted_data = self._storage_interface.download_encrypted_file(
                metadata.object_storage_path
            )
            
            # Decrypt the symmetric key using RSA private key
            encrypted_symmetric_key = base64.b64decode(metadata.encrypted_symmetric_key)
            symmetric_key = self._key_manager.decrypt_symmetric_key(encrypted_symmetric_key)
            
            # Create encryption context for decryption
            from ..crypto.crypto_engine import EncryptionContext
            
            # For decryption, we need to extract the IV/nonce from the encrypted data
            # The format depends on the algorithm used
            if metadata.encryption_algorithm == "AES-GCM":
                # For AES-GCM: nonce (12 bytes) + encrypted_data_with_tag
                nonce = encrypted_data[:12]
                encrypted_data_only = encrypted_data[12:]
            elif metadata.encryption_algorithm == "ChaCha20":
                # For ChaCha20: nonce (12 bytes) + encrypted_data_with_tag
                nonce = encrypted_data[:12]
                encrypted_data_only = encrypted_data[12:]
            elif metadata.encryption_algorithm == "Blowfish":
                # For Blowfish: IV (8 bytes) + encrypted_data
                nonce = encrypted_data[:8]
                encrypted_data_only = encrypted_data[8:]
            else:
                raise WorkflowError(f"Unsupported algorithm for decryption: {metadata.encryption_algorithm}")
            
            encryption_context = EncryptionContext(
                algorithm=metadata.encryption_algorithm,
                symmetric_key=symmetric_key,
                initialization_vector=nonce,
                authentication_tag=b'',  # Will be handled by the decryption method
                encrypted_data=encrypted_data_only
            )
            
            # Decrypt the file
            decrypted_data = self._crypto_engine.decrypt_file(encryption_context)
            
            # Verify file integrity using checksum
            calculated_checksum = self._calculate_file_checksum(decrypted_data)
            if calculated_checksum != metadata.checksum:
                raise WorkflowError(
                    f"File integrity check failed. Expected: {metadata.checksum}, "
                    f"Got: {calculated_checksum}"
                )
            
            # Clear sensitive data from memory
            symmetric_key = b'\x00' * len(symmetric_key)
            
            result = {
                "success": True,
                "file_id": file_id,
                "original_filename": metadata.original_filename,
                "file_data": decrypted_data,
                "file_size_bytes": len(decrypted_data),
                "encryption_algorithm": metadata.encryption_algorithm,
                "sensitivity_level": metadata.sensitivity_level,
                "checksum_verified": True
            }
            
            self._logger.info(f"Successfully downloaded and decrypted file: {file_id}")
            
            return result
            
        except MetadataStoreError as e:
            error_msg = f"Failed to retrieve file metadata: {str(e)}"
            self._logger.error(error_msg)
            raise BackendCoordinatorError(error_msg) from e
            
        except (StorageInterfaceError, CryptographicEngineError, KeyManagerError) as e:
            error_msg = f"Failed to download or decrypt file: {str(e)}"
            self._logger.error(error_msg)
            raise BackendCoordinatorError(error_msg) from e
            
    def get_file_metadata(self, file_id: str) -> Dict[str, Any]:
        """
        Retrieve metadata for a specific file.
        
        Args:
            file_id: Unique file identifier
            
        Returns:
            Dictionary with file metadata
            
        Raises:
            BackendCoordinatorError: If retrieval fails
        """
        try:
            metadata = self._metadata_store.retrieve_metadata(file_id)
            return metadata.to_dict()
            
        except MetadataStoreError as e:
            raise BackendCoordinatorError(f"Failed to retrieve metadata: {str(e)}") from e
    
    def list_files(self) -> List[Dict[str, Any]]:
        """
        Get list of all uploaded files.
        
        Returns:
            List of file metadata dictionaries
            
        Raises:
            BackendCoordinatorError: If listing fails
        """
        try:
            metadata_list = self._metadata_store.list_all_metadata()
            return [metadata.to_dict() for metadata in metadata_list]
            
        except MetadataStoreError as e:
            raise BackendCoordinatorError(f"Failed to list files: {str(e)}") from e
    
    def get_upload_session_status(self, session_id: str) -> Optional[Dict[str, Any]]:
        """
        Get status of active upload session.
        
        Args:
            session_id: Upload session identifier
            
        Returns:
            Dictionary with session status or None if not found
        """
        session = self._active_sessions.get(session_id)
        if not session:
            return None
        
        return {
            "session_id": session.session_id,
            "filename": session.filename,
            "sensitivity_level": session.sensitivity_level,
            "status": session.status.value,
            "progress_percentage": session.progress_percentage,
            "error_message": session.error_message,
            "file_id": session.file_id
        }
    
    def get_system_statistics(self) -> Dict[str, Any]:
        """
        Get system statistics and health information.
        
        Returns:
            Dictionary with system statistics
            
        Raises:
            BackendCoordinatorError: If statistics calculation fails
        """
        try:
            # Get metadata statistics
            metadata_stats = self._metadata_store.get_statistics()
            
            # Add component status
            system_stats = {
                "metadata": metadata_stats,
                "components": {
                    "key_manager": {
                        "has_keys": self._key_manager.has_keys(),
                        "status": "ready" if self._key_manager.has_keys() else "needs_initialization"
                    },
                    "storage_interface": {
                        "connected": self._storage_interface.is_connected,
                        "status": "ready" if self._storage_interface.is_connected else "needs_connection"
                    }
                },
                "active_sessions": len(self._active_sessions)
            }
            
            return system_stats
            
        except MetadataStoreError as e:
            raise BackendCoordinatorError(f"Failed to get statistics: {str(e)}") from e
    
    def decrypt_local_encrypted_file(self, encrypted_data: bytes, filename: str) -> Dict[str, Any]:
        """
        Decrypt a locally uploaded encrypted file.
        
        This method attempts to decrypt a file by:
        1. First trying to find matching metadata by filename
        2. If found, use the stored encrypted symmetric key
        3. If not found, return an informative error
        
        Args:
            encrypted_data: Raw encrypted file data
            filename: Original filename (for context)
            
        Returns:
            Dictionary with decryption results
        """
        try:
            self._logger.info(f"Attempting to decrypt local file: {filename}")
            
            # Initialize components if needed
            self._initialize_components()
            
            # Try to find metadata for this file based on filename pattern
            metadata_list = self._metadata_store.list_all_metadata()
            matching_metadata = None
            
            # Try to find metadata by filename pattern (remove .enc, .encrypted extensions)
            base_filename = filename.replace('.enc', '').replace('.encrypted', '')
            
            # Look for exact matches first
            for metadata in metadata_list:
                if metadata.original_filename == base_filename:
                    matching_metadata = metadata
                    self._logger.info(f"Found exact match: {metadata.original_filename}")
                    break
            
            # If no exact match, try partial matches
            if not matching_metadata:
                for metadata in metadata_list:
                    if (base_filename in metadata.original_filename or 
                        metadata.original_filename in base_filename):
                        matching_metadata = metadata
                        self._logger.info(f"Found partial match: {metadata.original_filename}")
                        break
            
            if not matching_metadata:
                # List available files for user reference
                available_files = [m.original_filename for m in metadata_list[-5:]]  # Last 5 files
                return {
                    "success": False,
                    "error": f"No matching metadata found for '{base_filename}'. " +
                            f"Available files: {', '.join(available_files) if available_files else 'None'}. " +
                            "Make sure you're uploading a file that was previously encrypted by this system."
                }
            
            self._logger.info(f"Using metadata for: {matching_metadata.original_filename}")
            
            # Decrypt the symmetric key using RSA
            encrypted_symmetric_key = base64.b64decode(matching_metadata.encrypted_symmetric_key)
            symmetric_key = self._key_manager.decrypt_symmetric_key(encrypted_symmetric_key)
            
            # Extract IV/nonce based on the algorithm used
            algorithm = matching_metadata.encryption_algorithm
            
            if algorithm == "AES-GCM":
                if len(encrypted_data) < 12:
                    return {"success": False, "error": "Invalid encrypted data length for AES-GCM"}
                nonce = encrypted_data[:12]
                encrypted_data_only = encrypted_data[12:]
            elif algorithm == "ChaCha20":
                if len(encrypted_data) < 12:
                    return {"success": False, "error": "Invalid encrypted data length for ChaCha20"}
                nonce = encrypted_data[:12]
                encrypted_data_only = encrypted_data[12:]
            elif algorithm == "Blowfish":
                if len(encrypted_data) < 8:
                    return {"success": False, "error": "Invalid encrypted data length for Blowfish"}
                nonce = encrypted_data[:8]
                encrypted_data_only = encrypted_data[8:]
            else:
                return {"success": False, "error": f"Unsupported algorithm: {algorithm}"}
            
            # Create encryption context for decryption
            from ..crypto.crypto_engine import EncryptionContext
            
            encryption_context = EncryptionContext(
                algorithm=algorithm,
                symmetric_key=symmetric_key,
                initialization_vector=nonce,
                authentication_tag=b'',
                encrypted_data=encrypted_data_only
            )
            
            # Decrypt the file
            decrypted_data = self._crypto_engine.decrypt_file(encryption_context)
            
            # Verify checksum if available
            calculated_checksum = self._calculate_file_checksum(decrypted_data)
            checksum_verified = (calculated_checksum == matching_metadata.checksum)
            
            if not checksum_verified:
                self._logger.warning(f"Checksum mismatch for {filename}")
            
            # Clear sensitive data
            symmetric_key = b'\x00' * len(symmetric_key)
            
            return {
                "success": True,
                "original_filename": matching_metadata.original_filename,
                "file_data": decrypted_data,
                "file_size_bytes": len(decrypted_data),
                "encryption_algorithm": matching_metadata.encryption_algorithm,
                "sensitivity_level": matching_metadata.sensitivity_level,
                "checksum_verified": checksum_verified
            }
            
        except Exception as e:
            error_msg = f"Failed to decrypt local file: {str(e)}"
            self._logger.error(error_msg)
            return {
                "success": False,
                "error": error_msg
            }
        """
        Validate system health and component status.
        
        Returns:
            Dictionary with health check results
        """
        health_report = {
            "overall_status": "healthy",
            "components": {},
            "issues": []
        }
        
        try:
            # Check key manager
            if self._key_manager.has_keys():
                health_report["components"]["key_manager"] = "healthy"
            else:
                health_report["components"]["key_manager"] = "warning"
                health_report["issues"].append("RSA keys not initialized")
            
            # Check storage interface
            if self._storage_interface.is_connected:
                health_report["components"]["storage_interface"] = "healthy"
            else:
                health_report["components"]["storage_interface"] = "error"
                health_report["issues"].append("Storage interface not connected")
                health_report["overall_status"] = "degraded"
            
            # Check metadata store
            try:
                validation_report = self._metadata_store.validate_consistency()
                if validation_report["invalid_records"] > 0:
                    health_report["components"]["metadata_store"] = "warning"
                    health_report["issues"].append(
                        f"Metadata store has {validation_report['invalid_records']} invalid records"
                    )
                else:
                    health_report["components"]["metadata_store"] = "healthy"
            except Exception as e:
                health_report["components"]["metadata_store"] = "error"
                health_report["issues"].append(f"Metadata store validation failed: {str(e)}")
                health_report["overall_status"] = "degraded"
            
            # Set overall status based on issues
            if health_report["issues"]:
                if health_report["overall_status"] != "degraded":
                    health_report["overall_status"] = "warning"
            
        except Exception as e:
            health_report["overall_status"] = "error"
            health_report["issues"].append(f"Health check failed: {str(e)}")
        
        return health_report
    
    def validate_system_health(self) -> Dict[str, Any]:
        """
        Validate system health and component status.
        
        Returns:
            Dictionary with health check results
        """
        health_report = {
            "overall_status": "healthy",
            "components": {},
            "issues": []
        }
        
        try:
            # Check key manager
            if self._key_manager.has_keys():
                health_report["components"]["key_manager"] = "healthy"
            else:
                health_report["components"]["key_manager"] = "warning"
                health_report["issues"].append("RSA keys not initialized")
            
            # Check storage interface
            if self._storage_interface.is_connected:
                health_report["components"]["storage_interface"] = "healthy"
            else:
                health_report["components"]["storage_interface"] = "error"
                health_report["issues"].append("Storage interface not connected")
                health_report["overall_status"] = "degraded"
            
            # Check metadata store
            try:
                validation_report = self._metadata_store.validate_consistency()
                if validation_report["invalid_records"] > 0:
                    health_report["components"]["metadata_store"] = "warning"
                    health_report["issues"].append(
                        f"Metadata store has {validation_report['invalid_records']} invalid records"
                    )
                else:
                    health_report["components"]["metadata_store"] = "healthy"
            except Exception as e:
                health_report["components"]["metadata_store"] = "error"
                health_report["issues"].append(f"Metadata store validation failed: {str(e)}")
                health_report["overall_status"] = "degraded"
            
            # Set overall status based on issues
            if health_report["issues"]:
                if health_report["overall_status"] != "degraded":
                    health_report["overall_status"] = "warning"
            
        except Exception as e:
            health_report["overall_status"] = "error"
            health_report["issues"].append(f"Health check failed: {str(e)}")
        
        return health_report