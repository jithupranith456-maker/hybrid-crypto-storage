# Hybrid Cryptographic Secure Cloud File Storage System

A secure file storage system that combines hybrid cryptography with cloud storage (AWS S3/MinIO) for encrypted file uploads and downloads.

## Features

- Hybrid cryptographic encryption (RSA + AES/ChaCha20/Blowfish)
- Secure cloud storage integration
- User authentication and authorization
- File metadata management
- React frontend with drag-and-drop uploads

## Architecture

- **Backend**: Flask API with Python
- **Frontend**: React with Tailwind CSS
- **Storage**: AWS S3 or MinIO-compatible storage
- **Encryption**: Hybrid RSA + symmetric algorithms

## Setup

### Backend

1. Install Python dependencies:
   ```bash
   pip install -r requirements.txt
   ```

2. Configure environment variables in `.env`:
   ```
   AWS_S3_BUCKET_NAME=your-bucket-name
   AWS_ACCESS_KEY_ID=your-access-key
   AWS_SECRET_ACCESS_KEY=your-secret-key
   AWS_REGION=us-east-1
   ```

3. Run the backend:
   ```bash
   python backend/backend_api.py
   ```

### Frontend

1. Install dependencies:
   ```bash
   cd frontend
   npm install
   ```

2. Start the development server:
   ```bash
   npm start
   ```

## API Endpoints

- `POST /api/auth/register` - User registration
- `POST /api/auth/login` - User login
- `POST /api/files/upload` - File upload
- `GET /api/files/list` - List user files
- `GET /api/files/download/<file_id>` - Download file

## Security

- Files are encrypted before upload using hybrid cryptography
- RSA keys are generated per user
- Symmetric encryption uses AES-GCM, ChaCha20, or Blowfish based on sensitivity level