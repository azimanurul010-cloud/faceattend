"""
google_auth_service.py
Layanan autentikasi Google Sign-In untuk FaceAttend.
Mendukung verifikasi Google ID Token (Google Identity Services)
dan OAuth 2.0 Authorization Code flow.
"""

import time
import urllib.parse
import requests

try:
    from google.oauth2 import id_token
    from google.auth.transport import requests as google_requests
    GOOGLE_AUTH_AVAILABLE = True
except ImportError:
    GOOGLE_AUTH_AVAILABLE = False


def verify_google_id_token(token_str, client_id):
    """
    Memverifikasi keaslian Google ID Token (JWT).
    Mendukung verifikasi kriptografis lokal via google-auth
    dan verifikasi cadangan via endpoint resmi Google tokeninfo.

    Returns:
        tuple (bool, dict or str):
            - (True, payload_dict) jika valid
            - (False, error_message) jika gagal/tidak valid
    """
    token_str = (token_str or '').strip()
    client_id = (client_id or '').strip()

    if not token_str:
        return False, "Kredensial token Google tidak boleh kosong."

    if not client_id:
        return False, "Google Client ID belum dikonfigurasi di sistem."

    payload = None
    last_error = ""

    # 1. Metode Utama: Verifikasi kriptografis via google-auth
    if GOOGLE_AUTH_AVAILABLE:
        try:
            req = google_requests.Request()
            id_info = id_token.verify_oauth2_token(token_str, req, client_id)

            issuer = id_info.get('iss', '')
            if issuer not in ('accounts.google.com', 'https://accounts.google.com'):
                return False, f"Penerbit token ({issuer}) tidak valid."

            payload = id_info
        except Exception as e:
            last_error = f"Verifikasi offline gagal: {str(e)}"

    # 2. Metode Cadangan: Verifikasi via Google API tokeninfo
    if payload is None:
        try:
            resp = requests.get(
                "https://oauth2.googleapis.com/tokeninfo",
                params={"id_token": token_str},
                timeout=6
            )
            if resp.status_code == 200:
                data = resp.json()

                # Periksa audience
                aud = data.get('aud')
                if aud != client_id:
                    return False, f"Audience token tidak cocok dengan Client ID ({aud} != {client_id})."

                # Periksa issuer
                iss = data.get('iss', '')
                if iss not in ('accounts.google.com', 'https://accounts.google.com'):
                    return False, f"Penerbit token ({iss}) tidak valid."

                # Periksa masa berlaku
                exp = int(data.get('exp', 0))
                if exp and exp < time.time():
                    return False, "Token Google telah kadaluarsa."

                payload = data
            else:
                err_detail = resp.text
                return False, f"Google menolak token: {err_detail} ({last_error})"
        except Exception as e:
            return False, f"Gagal menghubungi server verifikasi Google: {str(e)} ({last_error})"

    # Validasi payload hasil verifikasi
    email = (payload.get('email') or '').strip().lower()
    if not email:
        return False, "Token Google tidak memuat informasi alamat email."

    email_verified = payload.get('email_verified')
    if email_verified not in (True, 'true', 'True', 1, '1'):
        return False, f"Alamat email Google ({email}) belum diverifikasi oleh Google."

    extracted = {
        'google_id': payload.get('sub', ''),
        'email': email,
        'full_name': payload.get('name', '') or payload.get('given_name', '') or email.split('@')[0],
        'picture': payload.get('picture', ''),
        'locale': payload.get('locale', 'id'),
        'raw_payload': payload
    }
    return True, extracted


def verify_google_access_token(access_token, client_id):
    """
    Memverifikasi access token Google yang diperoleh dari Google Identity Services Token Client
    (google.accounts.oauth2.initTokenClient) dan mengambil profil pengguna.

    Returns:
        tuple (bool, dict or str):
            - (True, profile_dict) jika valid
            - (False, error_message) jika gagal
    """
    access_token = (access_token or '').strip()
    client_id = (client_id or '').strip()

    if not access_token:
        return False, "Access token Google tidak boleh kosong."

    try:
        # 1. Verifikasi kepemilikan token melalui tokeninfo
        info_resp = requests.get(
            "https://oauth2.googleapis.com/tokeninfo",
            params={"access_token": access_token},
            timeout=6
        )
        if info_resp.status_code != 200:
            return False, f"Token Google tidak valid atau telah kadaluarsa: {info_resp.text}"

        info_data = info_resp.json()
        token_aud = info_data.get('aud') or info_data.get('azp', '')
        if client_id and token_aud and token_aud != client_id:
            return False, f"Audience token tidak cocok dengan konfigurasi aplikasi ({token_aud} != {client_id})."

        # 2. Ambil data profil terverifikasi dari userinfo endpoint
        user_resp = requests.get(
            "https://www.googleapis.com/oauth2/v3/userinfo",
            headers={"Authorization": f"Bearer {access_token}"},
            timeout=6
        )
        if user_resp.status_code != 200:
            return False, f"Gagal mengambil informasi profil dari Google: {user_resp.text}"

        user_data = user_resp.json()
        email = (user_data.get('email') or info_data.get('email') or '').strip().lower()
        if not email:
            return False, "Akun Google tidak memuat informasi alamat email."

        email_verified = user_data.get('email_verified', info_data.get('verified_email'))
        if email_verified not in (True, 'true', 'True', 1, '1'):
            return False, f"Email Google ({email}) belum diverifikasi oleh Google."

        extracted = {
            'google_id': user_data.get('sub', info_data.get('sub', '')),
            'email': email,
            'full_name': user_data.get('name', '') or user_data.get('given_name', '') or email.split('@')[0],
            'picture': user_data.get('picture', ''),
            'locale': user_data.get('locale', 'id'),
            'raw_payload': user_data
        }
        return True, extracted
    except Exception as e:
        return False, f"Kendala saat memverifikasi token Google: {str(e)}"


def get_google_auth_url(client_id, redirect_uri, state=''):
    """Membuat URL otorisasi Google OAuth 2.0 untuk alur redirect."""
    params = {
        'client_id': client_id,
        'redirect_uri': redirect_uri,
        'response_type': 'code',
        'scope': 'openid email profile',
        'access_type': 'online',
        'prompt': 'select_account',
    }
    if state:
        params['state'] = state
    return "https://accounts.google.com/o/oauth2/v2/auth?" + urllib.parse.urlencode(params)


def exchange_code_for_token(code, client_id, client_secret, redirect_uri):
    """Menukarkan kode otorisasi OAuth 2.0 dengan access token & id_token."""
    if not client_secret:
        return False, "Client Secret belum dikonfigurasi untuk alur redirect."

    try:
        data = {
            'code': code,
            'client_id': client_id,
            'client_secret': client_secret,
            'redirect_uri': redirect_uri,
            'grant_type': 'authorization_code'
        }
        resp = requests.post("https://oauth2.googleapis.com/token", data=data, timeout=8)
        if resp.status_code == 200:
            return True, resp.json()
        return False, f"Gagal menukar kode otorisasi: {resp.text}"
    except Exception as e:
        return False, f"Kendala koneksi ke server Google OAuth: {str(e)}"
