import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

def _load_env_file(env_path):
    """Memuat variabel dari file .env ke os.environ jika belum diset."""
    if not os.path.isfile(env_path):
        return
    try:
        with open(env_path, 'r', encoding='utf-8') as f:
            for raw_line in f:
                line = raw_line.strip()
                if not line or line.startswith('#') or '=' not in line:
                    continue
                key, value = line.split('=', 1)
                key = key.strip()
                value = value.strip().strip('"').strip("'")
                if key and key not in os.environ:
                    os.environ[key] = value
    except OSError:
        pass

_load_env_file(os.path.join(BASE_DIR, '.env'))

class Config:
    """Konfigurasi aplikasi FaceAttend."""
    SECRET_KEY = os.environ.get('SECRET_KEY', 'faceattend-secret-key-2026-secure')
    DATABASE_PATH = os.path.join(BASE_DIR, 'faceattend.db')
    
    # Direktori untuk model Computer Vision & upload foto
    MODELS_DIR = os.path.join(BASE_DIR, 'models')
    UPLOAD_FOLDER = os.path.join(BASE_DIR, 'static', 'uploads')
    
    # Model YuNet & SFace
    YUNET_MODEL_PATH = os.path.join(MODELS_DIR, 'face_detection_yunet_2023mar.onnx')
    SFACE_MODEL_PATH = os.path.join(MODELS_DIR, 'face_recognition_sface_2021dec.onnx')
    
    # Ambang batas kemiripan wajah (Cosine Similarity SFace, default >= 0.363 dianggap cocok)
    FACE_SIMILARITY_THRESHOLD = 0.363
    
    # Session security & lifetime
    PERMANENT_SESSION_LIFETIME_DAYS = 7
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'

    # Konfigurasi SMTP Gmail & OTP Lupa Password
    SMTP_SERVER = os.environ.get('SMTP_SERVER', 'smtp.gmail.com')
    SMTP_PORT = int(os.environ.get('SMTP_PORT', 587))
    SMTP_USE_TLS = os.environ.get('SMTP_USE_TLS', 'true').lower() == 'true'
    SMTP_EMAIL = os.environ.get('SMTP_EMAIL', 'zazkiatkn@gmail.com')
    SMTP_PASSWORD = os.environ.get('SMTP_PASSWORD', 'zapubkuxjvttmzzp')
    SMTP_SENDER_NAME = os.environ.get('SMTP_SENDER_NAME', 'FaceAttend System')
    OTP_EXPIRY_MINUTES = int(os.environ.get('OTP_EXPIRY_MINUTES', 10))
    OTP_RESEND_COOLDOWN_SECONDS = int(os.environ.get('OTP_RESEND_COOLDOWN_SECONDS', 60))
    OTP_MAX_ATTEMPTS = int(os.environ.get('OTP_MAX_ATTEMPTS', 5))
    
    # Konfigurasi Google OAuth & Sign-In
    GOOGLE_CLIENT_ID = os.environ.get('GOOGLE_CLIENT_ID', '539143587568-8odfqn791dpkr4u1jmcr6vf6k23haqm9.apps.googleusercontent.com')
    GOOGLE_CLIENT_SECRET = os.environ.get('GOOGLE_CLIENT_SECRET', '')

    # Disable cache for static files in development
    SEND_FILE_MAX_AGE_DEFAULT = 0
    TEMPLATES_AUTO_RELOAD = True
