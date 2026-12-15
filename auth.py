from functools import wraps
from flask import session, redirect, url_for, flash
from werkzeug.security import check_password_hash
from database import get_db

def get_user_profile_data(conn, user):
    """Mengambil rincian profil spesifik peran pengguna (mahasiswa, dosen, admin)."""
    cursor = conn.cursor()
    profile_data = {}
    if user['role'] == 'mahasiswa':
        cursor.execute("""
            SELECT m.*, 
                   f.nama_fakultas, f.kode_fakultas,
                   ps.nama_prodi, ps.kode_prodi, ps.jenjang,
                   dw.nama AS nama_dosen_wali, dw.nip AS nip_dosen_wali, dw.email AS email_dosen_wali,
                   CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile,
                   fp.registered_at AS face_registered_at
            FROM mahasiswa m
            LEFT JOIN fakultas f ON f.id = m.fakultas_id
            LEFT JOIN program_studi ps ON ps.id = m.prodi_id
            LEFT JOIN dosen dw ON dw.id = m.dosen_wali_id
            LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
            WHERE m.user_id = ?
        """, (user['id'],))
        mhs = cursor.fetchone()
        if mhs:
            profile_data = {
                'mahasiswa_id': mhs['id'],
                'nim': mhs['nim'],
                'nama': mhs['nama'],
                'prodi': mhs['prodi'] or mhs['nama_prodi'],
                'prodi_id': mhs['prodi_id'],
                'fakultas_id': mhs['fakultas_id'],
                'nama_fakultas': mhs['nama_fakultas'] or 'Fakultas Ilmu Komputer & TI',
                'nama_prodi': mhs['nama_prodi'] or mhs['prodi'],
                'angkatan': mhs['angkatan'],
                'dosen_wali_id': mhs['dosen_wali_id'],
                'nama_dosen_wali': mhs['nama_dosen_wali'] or 'Belum Ditentukan',
                'email_dosen_wali': mhs['email_dosen_wali'] or '',
                'has_face_profile': bool(mhs['has_face_profile']),
                'face_registered_at': mhs['face_registered_at'],
                'is_demo': bool((mhs['is_demo'] if 'is_demo' in mhs.keys() else 0) or (user['is_demo'] if 'is_demo' in user.keys() else 0))
            }

    elif user['role'] == 'dosen':
        cursor.execute("""
            SELECT d.*, 
                   f.nama_fakultas, f.kode_fakultas,
                   ps.nama_prodi, ps.kode_prodi, ps.jenjang,
                   (SELECT COUNT(*) FROM mahasiswa WHERE dosen_wali_id = d.id) AS total_bimbingan,
                   (SELECT COUNT(*) FROM tim_pengajar WHERE dosen_id = d.id AND peran = 'koordinator') AS total_mk_koordinator,
                   (SELECT COUNT(*) FROM tim_pengajar WHERE dosen_id = d.id AND peran = 'anggota') AS total_mk_anggota
            FROM dosen d
            LEFT JOIN fakultas f ON f.id = d.fakultas_id
            LEFT JOIN program_studi ps ON ps.id = d.prodi_id
            WHERE d.user_id = ?
        """, (user['id'],))
        dsn = cursor.fetchone()
        if dsn:
            is_dosen_wali = (dsn['total_bimbingan'] or 0) > 0
            is_koordinator = (dsn['peran_struktural'] == 'koordinator') or ((dsn['total_mk_koordinator'] or 0) > 0)
            is_team_member = (dsn['total_mk_anggota'] or 0) > 0

            profile_data = {
                'dosen_id': dsn['id'],
                'nip': dsn['nip'],
                'nama': dsn['nama'],
                'email': dsn['email'],
                'fakultas_id': dsn['fakultas_id'],
                'prodi_id': dsn['prodi_id'],
                'nama_fakultas': dsn['nama_fakultas'] or 'Fakultas Ilmu Komputer & TI',
                'nama_prodi': dsn['nama_prodi'] or 'Teknik Informatika',
                'peran_struktural': dsn['peran_struktural'] or 'dosen_pengajar',
                'bidang_keahlian': dsn['bidang_keahlian'] or 'Bidang Keahlian Komputer',
                'is_dosen_wali': is_dosen_wali,
                'is_koordinator': is_koordinator,
                'is_team_member': is_team_member,
                'total_bimbingan': dsn['total_bimbingan'] or 0,
                'is_demo': bool((dsn['is_demo'] if 'is_demo' in dsn.keys() else 0) or (user['is_demo'] if 'is_demo' in user.keys() else 0))
            }

    elif user['role'] == 'admin':
        sub_role = user['sub_role'] if 'sub_role' in user.keys() and user['sub_role'] else 'admin_univ'
        fakultas_nama = ''
        if 'fakultas_id' in user.keys() and user['fakultas_id']:
            cursor.execute("SELECT nama_fakultas FROM fakultas WHERE id = ?", (user['fakultas_id'],))
            f_row = cursor.fetchone()
            if f_row:
                fakultas_nama = f_row['nama_fakultas']

        profile_data = {
            'sub_role': sub_role,
            'is_dekanat': (sub_role == 'dekanat'),
            'fakultas_id': user.get('fakultas_id') if hasattr(user, 'get') else user['fakultas_id'],
            'nama_fakultas': fakultas_nama or 'Seluruh Fakultas (Universitas)',
            'is_demo': bool(user['is_demo'] if 'is_demo' in user.keys() else 0)
        }
    return profile_data

def authenticate_user(identifier, password, requested_role=None):
    """
    Autentikasi pengguna berdasarkan identifier (username, NIM, atau NIP) dan password.
    Mendukung seleksi peran atau otomatis mendeteksi peran akun.
    Mengembalikan (True, user_data) jika sukses, atau (False, error_message) jika gagal.
    """
    if not identifier or not password:
        return False, "Mohon masukkan kredensial akun Anda secara lengkap."

    identifier = identifier.strip()
    conn = get_db()
    cursor = conn.cursor()

    # 1. Cari berdasarkan username langsung
    cursor.execute("SELECT * FROM users WHERE username = ?", (identifier,))
    user = cursor.fetchone()

    # 2. Jika tidak ditemukan, cari di tabel mahasiswa berdasarkan NIM
    if not user:
        cursor.execute("""
            SELECT u.* FROM users u
            JOIN mahasiswa m ON m.user_id = u.id
            WHERE m.nim = ?
        """, (identifier,))
        user = cursor.fetchone()

    # 3. Jika tidak ditemukan, cari di tabel dosen berdasarkan NIP
    if not user:
        cursor.execute("""
            SELECT u.* FROM users u
            JOIN dosen d ON d.user_id = u.id
            WHERE d.nip = ?
        """, (identifier,))
        user = cursor.fetchone()

    # Pengguna tidak ditemukan
    if not user:
        conn.close()
        return False, "Akun, NIM, atau NIP tidak ditemukan dalam sistem."

    # Periksa status akun aktif
    if not user['is_active']:
        conn.close()
        return False, "Akun Anda saat ini dinonaktifkan. Silakan hubungi Administrator."

    # Periksa kecocokan peran jika requested_role ditentukan
    if requested_role and requested_role in ('admin', 'dosen', 'mahasiswa'):
        if user['role'] != requested_role:
            conn.close()
            role_names = {'admin': 'Administrator', 'dosen': 'Dosen', 'mahasiswa': 'Mahasiswa'}
            return False, f"Akun ini terdaftar sebagai {role_names.get(user['role'])}, bukan {role_names.get(requested_role)}."

    # Verifikasi kata sandi
    if not check_password_hash(user['password_hash'], password):
        conn.close()
        return False, "Kata sandi yang Anda masukkan salah. Silakan coba lagi."

    # Ambil detail profil berdasarkan peran
    profile_data = get_user_profile_data(conn, user)
    user_dict = dict(user)
    user_dict.pop('password_hash', None)
    user_dict['profile'] = profile_data

    conn.close()
    return True, user_dict

def login_required(f):
    """Decorator untuk membatasi endpoint yang mewajibkan pengguna login."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash("Silakan masuk terlebih dahulu untuk mengakses sistem.", "warning")
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def role_required(*allowed_roles):
    """Decorator untuk otorisasi akses endpoint berdasarkan peran pengguna."""
    def decorator(f):
        @wraps(f)
        def decorated_function(*args, **kwargs):
            if 'user_id' not in session:
                flash("Silakan login terlebih dahulu.", "warning")
                return redirect(url_for('login'))
            user_role = session.get('role')
            if user_role not in allowed_roles:
                flash("Anda tidak memiliki hak akses untuk halaman tersebut.", "danger")
                if user_role == 'admin':
                    return redirect(url_for('dashboard_admin'))
                elif user_role == 'dosen':
                    return redirect(url_for('dashboard_dosen'))
                elif user_role == 'mahasiswa':
                    return redirect(url_for('dashboard_mahasiswa'))
                return redirect(url_for('login'))
            return f(*args, **kwargs)
        return decorated_function
    return decorator
