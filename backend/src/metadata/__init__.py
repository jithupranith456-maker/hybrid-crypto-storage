"""
Metadata management components for file tracking.

This package contains:
- MetadataStore: JSON-based metadata storage and retrieval
- FileMetadata: Data model for file metadata
"""

from .metadata_store import MetadataStore, MetadataStoreError, FileMetadata

__all__ = [
    'MetadataStore',
    'MetadataStoreError',
    'FileMetadata'
]