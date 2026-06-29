"""
Storage components for MinIO object storage integration.

This package contains:
- StorageInterface: MinIO client and file operations
"""

from .storage_interface import StorageInterface, StorageInterfaceError

__all__ = [
    'StorageInterface',
    'StorageInterfaceError'
]