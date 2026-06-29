"""
Metadata Store module for JSON-based file metadata management.

This module implements the MetadataStore class responsible for:
- JSON metadata record creation and storage
- File metadata retrieval and listing
- Local filesystem-based metadata persistence
- Metadata consistency and validation

Requirements: 5.1, 5.2, 5.3, 5.4, 5.5
"""

import json
import os
import logging
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, asdict
from pathlib import Path
import uuid

from ..config import Config


class MetadataStoreError(Exception):
    """Base exception for MetadataStore operations."""
    pass


class MetadataCreationError(MetadataStoreError):
    """Exception raised when metadata creation fails."""
    pass


class MetadataRetrievalError(MetadataStoreError):
    """Exception raised when metadata retrieval fails."""
    pass


class MetadataStorageError(MetadataStoreError):
    """Exception raised when metadata storage fails."""
    pass


class MetadataValidationError(MetadataStoreError):
    """Exception raised when metadata validation fails."""
    pass


@dataclass
class FileMetadata:
    """
    Data model for file metadata records.
    
    This class represents all metadata stored for each uploaded file,
    including encryption details, storage information, and timestamps.
    """
    file_id: str                    # Unique identifier (UUID)
    original_filename: str          # Original file name
    encryption_algorithm: str       # AES-GCM, ChaCha20, or Blowfish
    sensitivity_level: str          # low, medium, high
    encrypted_symmetric_key: str    # Base64 encoded RSA-encrypted key
    object_storage_path: str        # MinIO object key
    timestamp: str                  # ISO format upload timestamp
    file_size_bytes: int           # Original file size
    encrypted_size_bytes: int      # Encrypted file size
    checksum: str                  # SHA-256 of original file
    
    def to_dict(self) -> Dict[str, Any]:
        """Convert metadata to dictionary."""
        return asdict(self)
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'FileMetadata':
        """Create metadata from dictionary."""
        return cls(**data)
    
    def validate(self) -> None:
        """
        Validate metadata fields.
        
        Raises:
            MetadataValidationError: If validation fails
        """
        if not self.file_id:
            raise MetadataValidationError("file_id cannot be empty")
        
        if not self.original_filename:
            raise MetadataValidationError("original_filename cannot be empty")
        
        if self.encryption_algorithm not in ["AES-GCM", "ChaCha20", "Blowfish"]:
            raise MetadataValidationError(f"Invalid encryption algorithm: {self.encryption_algorithm}")
        
        if self.sensitivity_level not in ["low", "medium", "high"]:
            raise MetadataValidationError(f"Invalid sensitivity level: {self.sensitivity_level}")
        
        if not self.encrypted_symmetric_key:
            raise MetadataValidationError("encrypted_symmetric_key cannot be empty")
        
        if not self.object_storage_path:
            raise MetadataValidationError("object_storage_path cannot be empty")
        
        if self.file_size_bytes < 0:
            raise MetadataValidationError("file_size_bytes cannot be negative")
        
        if self.encrypted_size_bytes < 0:
            raise MetadataValidationError("encrypted_size_bytes cannot be negative")


class MetadataStore:
    """
    Manages local JSON-based storage of file metadata and encryption details.
    
    This class handles:
    - Creation of metadata records with all required fields
    - Storage of metadata in JSON format on local filesystem
    - Retrieval and listing of metadata records
    - Metadata validation and consistency checking
    - Cleanup of orphaned metadata records
    
    The MetadataStore ensures that:
    - All required fields are present in metadata records
    - Metadata is stored persistently on local filesystem
    - Query operations are efficient and reliable
    - Data consistency is maintained
    """
    
    def __init__(self):
        """Initialize MetadataStore."""
        Config.ensure_directories_exist()
        self._metadata_file = Config.METADATA_FILE
        self._logger = logging.getLogger(__name__)
        
        # Initialize metadata file if it doesn't exist
        self._initialize_metadata_file()
    
    def _initialize_metadata_file(self) -> None:
        """Initialize metadata file with empty structure if it doesn't exist."""
        if not self._metadata_file.exists():
            try:
                initial_data = {
                    "version": "1.0",
                    "created": datetime.now().isoformat(),
                    "files": {}
                }
                
                with open(self._metadata_file, 'w', encoding='utf-8') as f:
                    json.dump(initial_data, f, indent=2, ensure_ascii=False)
                
                # Set appropriate file permissions
                os.chmod(self._metadata_file, Config.METADATA_FILE_PERMISSIONS)
                
                self._logger.info(f"Initialized metadata file: {self._metadata_file}")
                
            except Exception as e:
                raise MetadataStorageError(f"Failed to initialize metadata file: {str(e)}") from e
    
    def _load_metadata_file(self) -> Dict[str, Any]:
        """
        Load metadata from JSON file.
        
        Returns:
            Dictionary containing all metadata
            
        Raises:
            MetadataRetrievalError: If loading fails
        """
        try:
            if not self._metadata_file.exists():
                self._initialize_metadata_file()
            
            with open(self._metadata_file, 'r', encoding='utf-8') as f:
                data = json.load(f)
            
            # Ensure required structure exists
            if "files" not in data:
                data["files"] = {}
            
            return data
            
        except json.JSONDecodeError as e:
            raise MetadataRetrievalError(f"Invalid JSON in metadata file: {str(e)}") from e
        except Exception as e:
            raise MetadataRetrievalError(f"Failed to load metadata file: {str(e)}") from e
    
    def _save_metadata_file(self, data: Dict[str, Any]) -> None:
        """
        Save metadata to JSON file.
        
        Args:
            data: Dictionary containing all metadata
            
        Raises:
            MetadataStorageError: If saving fails
        """
        try:
            # Update last modified timestamp
            data["last_modified"] = datetime.now().isoformat()
            
            # Write to temporary file first for atomic operation
            temp_file = self._metadata_file.with_suffix('.tmp')
            
            with open(temp_file, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            
            # Atomic rename
            temp_file.replace(self._metadata_file)
            
            # Set appropriate file permissions
            os.chmod(self._metadata_file, Config.METADATA_FILE_PERMISSIONS)
            
        except Exception as e:
            # Clean up temporary file if it exists
            if temp_file.exists():
                temp_file.unlink()
            raise MetadataStorageError(f"Failed to save metadata file: {str(e)}") from e
    
    def store_metadata(self, metadata: FileMetadata) -> None:
        """
        Store file metadata in JSON format.
        
        Args:
            metadata: FileMetadata object to store
            
        Raises:
            MetadataStorageError: If storage fails
            MetadataValidationError: If metadata is invalid
            
        Requirements: 5.1, 5.2, 5.3
        """
        try:
            # Validate metadata
            metadata.validate()
            
            # Load existing metadata
            data = self._load_metadata_file()
            
            # Check for duplicate file_id
            if metadata.file_id in data["files"]:
                raise MetadataStorageError(f"File ID already exists: {metadata.file_id}")
            
            # Store metadata
            data["files"][metadata.file_id] = metadata.to_dict()
            
            # Save to file
            self._save_metadata_file(data)
            
            self._logger.info(f"Stored metadata for file: {metadata.file_id}")
            
        except MetadataValidationError:
            raise
        except (MetadataRetrievalError, MetadataStorageError):
            raise
        except Exception as e:
            raise MetadataStorageError(f"Unexpected error storing metadata: {str(e)}") from e
    
    def retrieve_metadata(self, file_id: str) -> FileMetadata:
        """
        Get metadata for specific file.
        
        Args:
            file_id: Unique file identifier
            
        Returns:
            FileMetadata object
            
        Raises:
            MetadataRetrievalError: If retrieval fails or file not found
            
        Requirements: 5.5
        """
        try:
            # Load metadata
            data = self._load_metadata_file()
            
            # Check if file exists
            if file_id not in data["files"]:
                raise MetadataRetrievalError(f"File not found: {file_id}")
            
            # Create FileMetadata object
            file_data = data["files"][file_id]
            metadata = FileMetadata.from_dict(file_data)
            
            return metadata
            
        except MetadataRetrievalError:
            raise
        except Exception as e:
            raise MetadataRetrievalError(f"Unexpected error retrieving metadata: {str(e)}") from e
    
    def list_all_metadata(self) -> List[FileMetadata]:
        """
        Return metadata for all stored files.
        
        Returns:
            List of FileMetadata objects
            
        Raises:
            MetadataRetrievalError: If retrieval fails
            
        Requirements: 5.5
        """
        try:
            # Load metadata
            data = self._load_metadata_file()
            
            # Convert all file records to FileMetadata objects
            metadata_list = []
            for file_id, file_data in data["files"].items():
                try:
                    metadata = FileMetadata.from_dict(file_data)
                    metadata_list.append(metadata)
                except Exception as e:
                    self._logger.warning(f"Skipping invalid metadata for file {file_id}: {str(e)}")
            
            return metadata_list
            
        except MetadataRetrievalError:
            raise
        except Exception as e:
            raise MetadataRetrievalError(f"Unexpected error listing metadata: {str(e)}") from e
    
    def delete_metadata(self, file_id: str) -> bool:
        """
        Remove metadata record.
        
        Args:
            file_id: Unique file identifier
            
        Returns:
            True if deletion was successful
            
        Raises:
            MetadataStorageError: If deletion fails
        """
        try:
            # Load metadata
            data = self._load_metadata_file()
            
            # Check if file exists
            if file_id not in data["files"]:
                self._logger.warning(f"File not found for deletion: {file_id}")
                return True  # Consider it successful if file doesn't exist
            
            # Remove metadata
            del data["files"][file_id]
            
            # Save to file
            self._save_metadata_file(data)
            
            self._logger.info(f"Deleted metadata for file: {file_id}")
            
            return True
            
        except (MetadataRetrievalError, MetadataStorageError):
            raise
        except Exception as e:
            raise MetadataStorageError(f"Unexpected error deleting metadata: {str(e)}") from e
    
    def update_metadata(self, file_id: str, updates: Dict[str, Any]) -> None:
        """
        Update existing metadata record.
        
        Args:
            file_id: Unique file identifier
            updates: Dictionary of fields to update
            
        Raises:
            MetadataStorageError: If update fails
            MetadataRetrievalError: If file not found
        """
        try:
            # Load metadata
            data = self._load_metadata_file()
            
            # Check if file exists
            if file_id not in data["files"]:
                raise MetadataRetrievalError(f"File not found: {file_id}")
            
            # Update fields
            data["files"][file_id].update(updates)
            
            # Validate updated metadata
            updated_metadata = FileMetadata.from_dict(data["files"][file_id])
            updated_metadata.validate()
            
            # Save to file
            self._save_metadata_file(data)
            
            self._logger.info(f"Updated metadata for file: {file_id}")
            
        except (MetadataRetrievalError, MetadataValidationError):
            raise
        except Exception as e:
            raise MetadataStorageError(f"Unexpected error updating metadata: {str(e)}") from e
    
    def search_metadata(self, **criteria) -> List[FileMetadata]:
        """
        Search metadata records by criteria.
        
        Args:
            **criteria: Search criteria (e.g., sensitivity_level="high")
            
        Returns:
            List of matching FileMetadata objects
            
        Raises:
            MetadataRetrievalError: If search fails
        """
        try:
            # Get all metadata
            all_metadata = self.list_all_metadata()
            
            # Filter by criteria
            matching_metadata = []
            for metadata in all_metadata:
                match = True
                for key, value in criteria.items():
                    if not hasattr(metadata, key) or getattr(metadata, key) != value:
                        match = False
                        break
                
                if match:
                    matching_metadata.append(metadata)
            
            return matching_metadata
            
        except MetadataRetrievalError:
            raise
        except Exception as e:
            raise MetadataRetrievalError(f"Unexpected error searching metadata: {str(e)}") from e
    
    def get_statistics(self) -> Dict[str, Any]:
        """
        Get statistics about stored files.
        
        Returns:
            Dictionary with statistics
            
        Raises:
            MetadataRetrievalError: If statistics calculation fails
        """
        try:
            all_metadata = self.list_all_metadata()
            
            if not all_metadata:
                return {
                    "total_files": 0,
                    "total_size_bytes": 0,
                    "total_encrypted_size_bytes": 0,
                    "algorithms": {},
                    "sensitivity_levels": {}
                }
            
            # Calculate statistics
            total_files = len(all_metadata)
            total_size = sum(m.file_size_bytes for m in all_metadata)
            total_encrypted_size = sum(m.encrypted_size_bytes for m in all_metadata)
            
            # Count by algorithm
            algorithms = {}
            for metadata in all_metadata:
                alg = metadata.encryption_algorithm
                algorithms[alg] = algorithms.get(alg, 0) + 1
            
            # Count by sensitivity level
            sensitivity_levels = {}
            for metadata in all_metadata:
                level = metadata.sensitivity_level
                sensitivity_levels[level] = sensitivity_levels.get(level, 0) + 1
            
            return {
                "total_files": total_files,
                "total_size_bytes": total_size,
                "total_encrypted_size_bytes": total_encrypted_size,
                "algorithms": algorithms,
                "sensitivity_levels": sensitivity_levels,
                "compression_ratio": total_encrypted_size / total_size if total_size > 0 else 0
            }
            
        except MetadataRetrievalError:
            raise
        except Exception as e:
            raise MetadataRetrievalError(f"Unexpected error calculating statistics: {str(e)}") from e
    
    def validate_consistency(self) -> Dict[str, Any]:
        """
        Validate metadata consistency and return report.
        
        Returns:
            Dictionary with validation results
            
        Raises:
            MetadataRetrievalError: If validation fails
        """
        try:
            data = self._load_metadata_file()
            
            validation_report = {
                "valid_records": 0,
                "invalid_records": 0,
                "errors": [],
                "warnings": []
            }
            
            for file_id, file_data in data["files"].items():
                try:
                    metadata = FileMetadata.from_dict(file_data)
                    metadata.validate()
                    validation_report["valid_records"] += 1
                    
                except Exception as e:
                    validation_report["invalid_records"] += 1
                    validation_report["errors"].append({
                        "file_id": file_id,
                        "error": str(e)
                    })
            
            return validation_report
            
        except MetadataRetrievalError:
            raise
        except Exception as e:
            raise MetadataRetrievalError(f"Unexpected error validating consistency: {str(e)}") from e
    
    def create_file_metadata(self, file_id: str, original_filename: str,
                           encryption_algorithm: str, sensitivity_level: str,
                           encrypted_symmetric_key: str, object_storage_path: str,
                           file_size_bytes: int, encrypted_size_bytes: int,
                           checksum: str) -> FileMetadata:
        """
        Create a new FileMetadata object with current timestamp.
        
        This is a convenience method for creating metadata with proper validation.
        
        Args:
            file_id: Unique file identifier
            original_filename: Original filename
            encryption_algorithm: Algorithm used for encryption
            sensitivity_level: Data sensitivity level
            encrypted_symmetric_key: Base64 encoded encrypted key
            object_storage_path: MinIO object key
            file_size_bytes: Original file size
            encrypted_size_bytes: Encrypted file size
            checksum: SHA-256 checksum of original file
            
        Returns:
            FileMetadata object
            
        Raises:
            MetadataCreationError: If creation fails
            
        Requirements: 5.1, 5.2, 5.3
        """
        try:
            metadata = FileMetadata(
                file_id=file_id,
                original_filename=original_filename,
                encryption_algorithm=encryption_algorithm,
                sensitivity_level=sensitivity_level,
                encrypted_symmetric_key=encrypted_symmetric_key,
                object_storage_path=object_storage_path,
                timestamp=datetime.now().isoformat(),
                file_size_bytes=file_size_bytes,
                encrypted_size_bytes=encrypted_size_bytes,
                checksum=checksum
            )
            
            # Validate before returning
            metadata.validate()
            
            return metadata
            
        except MetadataValidationError as e:
            raise MetadataCreationError(f"Invalid metadata: {str(e)}") from e
        except Exception as e:
            raise MetadataCreationError(f"Failed to create metadata: {str(e)}") from e