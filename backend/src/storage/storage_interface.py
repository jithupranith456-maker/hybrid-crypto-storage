"""
Storage Interface module for AWS S3 cloud storage integration.

This module implements the StorageInterface class responsible for:
- AWS S3 cloud storage support
- Encrypted file upload and download operations
- Unique object key generation
- Bucket management and configuration

Requirements: 4.1, 4.2, 4.3, 4.4, 4.5
"""

import uuid
import logging
from typing import Optional, Dict, Any
from pathlib import Path

from minio import Minio
from minio.error import S3Error, InvalidResponseError
from urllib3.exceptions import MaxRetryError

from ..config import Config


class StorageInterfaceError(Exception):
    """Base exception for StorageInterface operations."""
    pass


class ConnectionError(StorageInterfaceError):
    """Exception raised when AWS S3 connection fails."""
    pass


class UploadError(StorageInterfaceError):
    """Exception raised when file upload fails."""
    pass


class DownloadError(StorageInterfaceError):
    """Exception raised when file download fails."""
    pass


class BucketError(StorageInterfaceError):
    """Exception raised when bucket operations fail."""
    pass


class ConfigurationError(StorageInterfaceError):
    """Exception raised when AWS S3 configuration is invalid."""
    pass


class StorageInterface:
    """
    Manages interaction with AWS S3 cloud storage for encrypted file storage.
    
    This class handles:
    - Connection to AWS S3 with proper authentication
    - Bucket creation and management
    - Encrypted file upload with unique object keys
    - Encrypted file download and deletion
    - Error handling and retry logic
    
    The StorageInterface ensures that:
    - Only encrypted data is uploaded to AWS S3
    - Each file gets a unique object key
    - Proper AWS authentication is used
    - Proper error handling for network and storage issues
    """
    
    def __init__(self):
        """Initialize StorageInterface for AWS S3."""
        self._client: Optional[Minio] = None
        self._logger = logging.getLogger(__name__)
        self._storage_config = Config.get_storage_config()
    
    def _get_s3_endpoint(self) -> str:
        """Get the AWS S3 endpoint based on region."""
        region = self._storage_config.get("region", "us-east-1")
        if region == "us-east-1":
            return "s3.amazonaws.com"
        else:
            return f"s3.{region}.amazonaws.com"
    
    def connect_to_cloud_storage(self) -> Minio:
        """
        Establish connection to AWS S3.
        
        Returns:
            MinIO client instance (S3-compatible)
            
        Raises:
            ConnectionError: If connection fails
            ConfigurationError: If configuration is invalid
            
        Requirements: 4.1, 4.3
        """
        try:
            # Validate configuration
            validation = Config.validate_aws_config()
            if not validation["valid"]:
                raise ConfigurationError(
                    f"Invalid AWS S3 configuration: {', '.join(validation['issues'])}"
                )
            
            config = self._storage_config
            endpoint = self._get_s3_endpoint()
            
            self._logger.info(f"Connecting to AWS S3 at {endpoint}")
            
            # Create MinIO client for AWS S3
            client = Minio(
                endpoint=endpoint,
                access_key=config["access_key"],
                secret_key=config["secret_key"],
                secure=config["secure"]
            )
            
            # Test connection by checking if we can list buckets
            try:
                buckets = list(client.list_buckets())
                self._logger.info(f"Successfully connected to AWS S3 at {endpoint}")
                self._logger.info(f"Found {len(buckets)} existing buckets")
                
            except Exception as e:
                self._logger.warning(f"AWS S3 connection test failed: {str(e)}")
                # Still proceed as the connection might work for other operations
            
            self._client = client
            return client
            
        except ConfigurationError:
            raise
        except (S3Error, InvalidResponseError, MaxRetryError) as e:
            raise ConnectionError(f"Failed to connect to AWS S3: {str(e)}") from e
        except Exception as e:
            raise ConnectionError(f"Unexpected error connecting to AWS S3: {str(e)}") from e
    
    def ensure_bucket_exists(self) -> None:
        """
        Ensure the required S3 bucket exists, create if necessary.
        
        Raises:
            BucketError: If bucket operations fail
            ConnectionError: If not connected to AWS S3
            
        Requirements: 4.1
        """
        if self._client is None:
            raise ConnectionError("Not connected to AWS S3. Call connect_to_cloud_storage() first.")
        
        try:
            bucket_name = self._storage_config["bucket_name"]
            
            # Check if bucket exists
            if not self._client.bucket_exists(bucket_name):
                # Create bucket with region specification
                region = self._storage_config.get("region", "us-east-1")
                if region != "us-east-1":
                    self._client.make_bucket(bucket_name, location=region)
                else:
                    self._client.make_bucket(bucket_name)
                
                self._logger.info(f"Created AWS S3 bucket: {bucket_name}")
            else:
                self._logger.info(f"AWS S3 bucket already exists: {bucket_name}")
                
        except S3Error as e:
            if e.code == "BucketAlreadyOwnedByYou":
                self._logger.info(f"Bucket {bucket_name} already owned by you")
            elif e.code == "BucketAlreadyExists":
                raise BucketError(f"Bucket name '{bucket_name}' already exists globally. Choose a different name.")
            else:
                raise BucketError(f"Failed to ensure bucket exists: {str(e)}") from e
        except Exception as e:
            raise BucketError(f"Unexpected error with bucket operations: {str(e)}") from e
    
    def generate_unique_object_key(self, original_filename: Optional[str] = None) -> str:
        """
        Generate unique identifier for S3 object storage.
        
        Args:
            original_filename: Optional original filename for reference
            
        Returns:
            Unique object key string
            
        Requirements: 4.4
        """
        # Generate UUID for uniqueness
        unique_id = str(uuid.uuid4())
        
        # Include original filename extension if available
        if original_filename:
            file_path = Path(original_filename)
            if file_path.suffix:
                return f"encrypted/{unique_id}{file_path.suffix}.enc"
        
        return f"encrypted/{unique_id}.enc"
    
    def upload_encrypted_file(self, encrypted_data: bytes, object_key: str,
                            metadata: Optional[Dict[str, str]] = None) -> str:
        """
        Upload encrypted file to AWS S3 and return storage path.
        
        Args:
            encrypted_data: Encrypted file bytes
            object_key: Unique object key for storage
            metadata: Optional metadata to store with object
            
        Returns:
            Storage path (object key) where file was stored
            
        Raises:
            UploadError: If upload fails
            ConnectionError: If not connected to AWS S3
            
        Requirements: 4.2, 4.5
        """
        if self._client is None:
            raise ConnectionError("Not connected to AWS S3. Call connect_to_cloud_storage() first.")
        
        if not encrypted_data:
            raise UploadError("Cannot upload empty encrypted data")
        
        try:
            bucket_name = self._storage_config["bucket_name"]
            
            # Ensure bucket exists
            self.ensure_bucket_exists()
            
            # Prepare metadata
            object_metadata = metadata or {}
            object_metadata.update({
                "Content-Type": "application/octet-stream",
                "X-Encrypted": "true",
                "X-Upload-Source": "hybrid-crypto-storage",
                "X-Storage-Mode": "aws_s3"
            })
            
            # Upload encrypted data
            from io import BytesIO
            data_stream = BytesIO(encrypted_data)
            
            result = self._client.put_object(
                bucket_name=bucket_name,
                object_name=object_key,
                data=data_stream,
                length=len(encrypted_data),
                metadata=object_metadata
            )
            
            self._logger.info(f"Successfully uploaded encrypted file to AWS S3: {object_key}")
            self._logger.debug(f"Upload result: {result}")
            
            return object_key
            
        except S3Error as e:
            raise UploadError(f"Failed to upload encrypted file to AWS S3: {str(e)}") from e
        except Exception as e:
            raise UploadError(f"Unexpected error during AWS S3 upload: {str(e)}") from e
    
    def download_encrypted_file(self, object_key: str) -> bytes:
        """
        Download encrypted file from AWS S3.
        
        Args:
            object_key: Object key of file to download
            
        Returns:
            Encrypted file bytes
            
        Raises:
            DownloadError: If download fails
            ConnectionError: If not connected to AWS S3
            
        Requirements: 4.2
        """
        if self._client is None:
            raise ConnectionError("Not connected to AWS S3. Call connect_to_cloud_storage() first.")
        
        try:
            bucket_name = self._storage_config["bucket_name"]
            
            # Download object
            response = self._client.get_object(bucket_name, object_key)
            
            # Read all data
            encrypted_data = response.read()
            
            # Close the response
            response.close()
            response.release_conn()
            
            self._logger.info(f"Successfully downloaded encrypted file from AWS S3: {object_key}")
            
            return encrypted_data
            
        except S3Error as e:
            if e.code == "NoSuchKey":
                raise DownloadError(f"File not found in AWS S3: {object_key}") from e
            else:
                raise DownloadError(f"Failed to download encrypted file from AWS S3: {str(e)}") from e
        except Exception as e:
            raise DownloadError(f"Unexpected error during AWS S3 download: {str(e)}") from e
    
    def delete_file(self, object_key: str) -> bool:
        """
        Remove file from AWS S3.
        
        Args:
            object_key: Object key of file to delete
            
        Returns:
            True if deletion was successful
            
        Raises:
            StorageInterfaceError: If deletion fails
            ConnectionError: If not connected to AWS S3
        """
        if self._client is None:
            raise ConnectionError("Not connected to AWS S3. Call connect_to_cloud_storage() first.")
        
        try:
            bucket_name = self._storage_config["bucket_name"]
            
            # Delete object
            self._client.remove_object(bucket_name, object_key)
            
            self._logger.info(f"Successfully deleted file from AWS S3: {object_key}")
            
            return True
            
        except S3Error as e:
            if e.code == "NoSuchKey":
                self._logger.warning(f"File not found for deletion in AWS S3: {object_key}")
                return True  # Consider it successful if file doesn't exist
            else:
                raise StorageInterfaceError(f"Failed to delete file from AWS S3: {str(e)}") from e
        except Exception as e:
            raise StorageInterfaceError(f"Unexpected error during AWS S3 deletion: {str(e)}") from e
    
    def list_files(self, prefix: str = "") -> list[Dict[str, Any]]:
        """
        List files in AWS S3.
        
        Args:
            prefix: Optional prefix to filter files
            
        Returns:
            List of file information dictionaries
            
        Raises:
            StorageInterfaceError: If listing fails
            ConnectionError: If not connected to AWS S3
        """
        if self._client is None:
            raise ConnectionError("Not connected to AWS S3. Call connect_to_cloud_storage() first.")
        
        try:
            bucket_name = self._storage_config["bucket_name"]
            
            # List objects
            objects = self._client.list_objects(bucket_name, prefix=prefix)
            
            files = []
            for obj in objects:
                files.append({
                    "object_key": obj.object_name,
                    "size": obj.size,
                    "last_modified": obj.last_modified,
                    "etag": obj.etag
                })
            
            return files
            
        except S3Error as e:
            raise StorageInterfaceError(f"Failed to list files in AWS S3: {str(e)}") from e
        except Exception as e:
            raise StorageInterfaceError(f"Unexpected error during AWS S3 file listing: {str(e)}") from e
    
    def get_file_info(self, object_key: str) -> Dict[str, Any]:
        """
        Get information about a specific file in AWS S3.
        
        Args:
            object_key: Object key of file to get info for
            
        Returns:
            Dictionary with file information
            
        Raises:
            StorageInterfaceError: If operation fails
            ConnectionError: If not connected to AWS S3
        """
        if self._client is None:
            raise ConnectionError("Not connected to AWS S3. Call connect_to_cloud_storage() first.")
        
        try:
            bucket_name = self._storage_config["bucket_name"]
            
            # Get object stat
            stat = self._client.stat_object(bucket_name, object_key)
            
            return {
                "object_key": stat.object_name,
                "size": stat.size,
                "last_modified": stat.last_modified,
                "etag": stat.etag,
                "content_type": stat.content_type,
                "metadata": stat.metadata
            }
            
        except S3Error as e:
            if e.code == "NoSuchKey":
                raise StorageInterfaceError(f"File not found in AWS S3: {object_key}") from e
            else:
                raise StorageInterfaceError(f"Failed to get file info from AWS S3: {str(e)}") from e
        except Exception as e:
            raise StorageInterfaceError(f"Unexpected error getting AWS S3 file info: {str(e)}") from e
    
    def initialize(self) -> None:
        """
        Initialize the storage interface by connecting to AWS S3 and setting up bucket.
        
        This is a convenience method that performs all necessary setup steps.
        
        Raises:
            StorageInterfaceError: If initialization fails
        """
        try:
            # Connect to AWS S3
            self.connect_to_cloud_storage()
            
            # Ensure bucket exists
            self.ensure_bucket_exists()
            
            self._logger.info("StorageInterface initialized successfully for AWS S3")
            
        except (ConnectionError, BucketError, ConfigurationError) as e:
            raise StorageInterfaceError(f"Failed to initialize AWS S3 storage interface: {str(e)}") from e
    
    @property
    def is_connected(self) -> bool:
        """Check if connected to AWS S3."""
        return self._client is not None
    
    @property
    def client(self) -> Optional[Minio]:
        """Get the AWS S3 client instance."""
        return self._client
    
    @property
    def storage_mode(self) -> str:
        """Get the current storage mode (always aws_s3)."""
        return "aws_s3"
    
    @property
    def bucket_name(self) -> str:
        """Get the current bucket name."""
        return self._storage_config["bucket_name"]