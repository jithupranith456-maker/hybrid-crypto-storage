"""
Backend coordination components for workflow orchestration.

This package contains:
- BackendCoordinator: Main workflow orchestration
- UploadSession: Upload session state tracking
"""

from .coordinator import BackendCoordinator, BackendCoordinatorError, UploadSession, UploadStatus

__all__ = [
    'BackendCoordinator',
    'BackendCoordinatorError',
    'UploadSession',
    'UploadStatus'
]