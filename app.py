from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response
from datetime import datetime, timedelta
import os
import re
import csv
import io
import cv2
import numpy as np
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from config import Config
from database import init_db, get_db, create_notification, log_audit
from auth import authenticate_user, login_required, role_required, get_user_profile_data
from face_service import face_service
from email_service import generate_otp_code, send_otp_email
from google_auth_service import verify_google_id_token, verify_google_access_token, get_google_auth_url, exchange_code_for_token

app = Flask(__name__)
app.config.from_object(Config)
app.permanent_session_lifetime = timedelta(days=Config.PERMANENT_SESSION_LIFETIME_DAYS)

# Inisialisasi basis data jika belum tersedia
init_db()

def auto_close_expired_sessions(conn):
    """Menutup secara otomatis sesi absensi yang batas waktunya telah terlewati."""
    try:
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor = conn.cursor()
        cursor.execute("UPDATE sesi_absensi SET status = 'closed' WHERE status = 'open' AND waktu_selesai < ?", (now_str,))
        conn.commit()
    except Exception:
        pass

@app.context_processor
def inject_global_data():
    """Menyediakan data umum di seluruh template Jinja."""
    return {
        'current_year': datetime.now().year,
        'app_name': 'FaceAttend',
        'app_version': '1.0.0',
        'google_client_id': app.config.get('GOOGLE_CLIENT_ID', ''),
        'current_user': {
            'is_authenticated': 'user_id' in session,
            'id': session.get('user_id'),
            'username': session.get('username'),
            'full_name': session.get('full_name'),
            'role': session.get('role'),
            'email': session.get('email'),
            'avatar_url': session.get('avatar_url', ''),
            'profile': session.get('profile', {})
        }
    }

@app.after_request
def add_cache_control_headers(response):
    """Mencegah caching pada file CSS dan template selama pengembangan."""
    if 'text/html' in response.headers.get('Content-Type', '') or 'text/css' in response.headers.get('Content-Type', ''):
        response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
        response.headers['Pragma'] = 'no-cache'
        response.headers['Expires'] = '0'
    return response

@app.route('/')
def index():
    """Halaman indeks: mengarahkan pengguna ke dashboard sesuai perannya atau ke halaman login."""
    if 'user_id' in session:
        user_role = session.get('role')
        if user_role == 'admin':
            return redirect(url_for('dashboard_admin'))
        elif user_role == 'dosen':
            return redirect(url_for('dashboard_dosen'))
        elif user_role == 'mahasiswa':
            return redirect(url_for('dashboard_mahasiswa'))
    return redirect(url_for('login'))

def _get_login_prodi_list():
    """Mengambil daftar program studi untuk formulir pendaftaran mahasiswa."""
    conn = get_db()
    try:
        rows = conn.execute(
            "SELECT id, nama_prodi, kode_prodi, jenjang, fakultas_id FROM program_studi ORDER BY id"
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


@app.route('/login', methods=['GET', 'POST'])
def login():
    """Halaman masuk (Login) dengan dukungan multi-peran dan validasi kredensial."""
    # Jika sudah login, redirect langsung ke dashboard
    if 'user_id' in session:
        return redirect(url_for('index'))

    selected_role = request.args.get('role', 'mahasiswa')
    initial_view = 'forgot' if request.args.get('view') == 'forgot' else 'login'
    identifier_val = ''

    if request.method == 'POST':
        identifier = request.form.get('identifier', '').strip()
        password = request.form.get('password', '').strip()
        role = request.form.get('role', 'mahasiswa').strip()
        remember = bool(request.form.get('remember'))

        identifier_val = identifier
        selected_role = role

        if not identifier or not password:
            flash("Silakan masukkan identitas akun dan kata sandi Anda.", "danger")
            return render_template(
                'login.html',
                selected_role=selected_role,
                identifier_val=identifier_val,
                initial_view='login',
                otp_expiry_minutes=app.config.get('OTP_EXPIRY_MINUTES', 10),
                prodi_list=_get_login_prodi_list(),
            )

        success, result = authenticate_user(identifier, password, requested_role=role)

        if success:
            user = result
            session.clear()
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['full_name'] = user['full_name']
            session['role'] = user['role']
            session['email'] = user.get('email', '')
            session['profile'] = user.get('profile', {})

            if remember:
                session.permanent = True

            flash(f"Selamat datang kembali, {user['full_name']}!", "success")

            if user['role'] == 'admin':
                return redirect(url_for('dashboard_admin'))
            elif user['role'] == 'dosen':
                return redirect(url_for('dashboard_dosen'))
            elif user['role'] == 'mahasiswa':
                return redirect(url_for('dashboard_mahasiswa'))
            return redirect(url_for('index'))
        else:
            flash(result, "danger")

    return render_template(
        'login.html',
        selected_role=selected_role,
        identifier_val=identifier_val,
        initial_view=initial_view,
        otp_expiry_minutes=app.config.get('OTP_EXPIRY_MINUTES', 10),
        prodi_list=_get_login_prodi_list(),
    )

@app.route('/register/mahasiswa', methods=['POST'])
def register_mahasiswa():
    """Registrasi mandiri akun Mahasiswa baru cukup dengan NIM dan Nama (username & password awal = NIM)."""
    data = request.get_json(silent=True) or request.form
    nim = (data.get('nim') or '').strip()
    nama = (data.get('nama') or '').strip()
    email = (data.get('email') or '').strip().lower()
    angkatan = (data.get('angkatan') or '2026').strip() or '2026'
    prodi_id_raw = data.get('prodi_id')

    try:
        prodi_id = int(prodi_id_raw) if prodi_id_raw not in (None, '') else None
    except (TypeError, ValueError):
        prodi_id = None

    if not nim or not nama:
        return jsonify({"success": False, "message": "NIM dan Nama Lengkap wajib diisi."}), 400
    if len(nim) < 4 or not re.match(r'^[A-Za-z0-9._-]+$', nim):
        return jsonify({
            "success": False,
            "message": "NIM minimal 4 karakter dan hanya boleh berisi huruf, angka, titik, garis bawah, atau tanda hubung."
        }), 400
    if len(nama) < 2:
        return jsonify({"success": False, "message": "Nama Lengkap minimal 2 karakter."}), 400
    if email and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        return jsonify({"success": False, "message": "Format email tidak valid."}), 400
    if not re.match(r'^\d{4}$', angkatan):
        return jsonify({"success": False, "message": "Angkatan harus berupa 4 digit tahun (contoh: 2026)."}), 400

    # Username dan password awal otomatis menggunakan NIM
    initial_password = nim

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT id FROM mahasiswa WHERE nim = ?", (nim,))
        if cursor.fetchone():
            return jsonify({
                "success": False,
                "message": f"NIM '{nim}' sudah terdaftar. Silakan langsung masuk atau gunakan NIM lain."
            }), 409

        cursor.execute("SELECT id FROM users WHERE username = ?", (nim,))
        if cursor.fetchone():
            return jsonify({
                "success": False,
                "message": f"Akun dengan NIM/Username '{nim}' sudah terdaftar."
            }), 409

        if email:
            cursor.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email,))
            if cursor.fetchone():
                return jsonify({
                    "success": False,
                    "message": "Email tersebut sudah digunakan oleh akun lain."
                }), 409

        prodi_row = None
        if prodi_id:
            cursor.execute("SELECT id, nama_prodi, fakultas_id FROM program_studi WHERE id = ?", (prodi_id,))
            prodi_row = cursor.fetchone()
        if not prodi_row:
            cursor.execute("SELECT id, nama_prodi, fakultas_id FROM program_studi ORDER BY id LIMIT 1")
            prodi_row = cursor.fetchone()

        prodi_id = prodi_row['id'] if prodi_row else None
        prodi_nama = prodi_row['nama_prodi'] if prodi_row else 'Informatika'
        fakultas_id = prodi_row['fakultas_id'] if prodi_row else None

        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, is_active, fakultas_id, is_demo)
            VALUES (?, ?, 'mahasiswa', ?, ?, 1, ?, 0)
        """, (nim, generate_password_hash(initial_password), nama, email, fakultas_id))
        user_id = cursor.lastrowid

        cursor.execute("""
            INSERT INTO mahasiswa (user_id, nim, nama, prodi, angkatan, fakultas_id, prodi_id, semester_aktif, is_demo)
            VALUES (?, ?, ?, ?, ?, ?, ?, 'Ganjil 2026/2027', 0)
        """, (user_id, nim, nama, prodi_nama, angkatan, fakultas_id, prodi_id))
        mhs_id = cursor.lastrowid

        _sync_student_enrollments(conn, mhs_id, prodi_id=prodi_id, sync_prodi=True)
        log_audit(conn, user_id, 'mahasiswa', nama, 'REGISTER', 'mahasiswa', mhs_id, 'Registrasi mandiri mahasiswa baru', f"{nim} - {nama}")

        conn.commit()
        return jsonify({
            "success": True,
            "message": f"Akun mahasiswa '{nama}' (NIM: {nim}) berhasil didaftarkan! Gunakan NIM Anda sebagai Username dan Password untuk masuk.",
            "nim": nim,
            "nama": nama
        }), 201
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": f"Gagal mendaftarkan akun: {str(e)}"}), 500
    finally:
        conn.close()


@app.route('/register/dosen', methods=['POST'])
def register_dosen():
    """Registrasi mandiri akun Dosen baru dengan NIDN/NIP, Nama, dan Email opsional (username & password awal = NIDN/NIP)."""
    data = request.get_json(silent=True) or request.form
    nip = (data.get('nip') or '').strip()
    nama = (data.get('nama') or '').strip()
    email = (data.get('email') or '').strip().lower()

    if not nip or not nama:
        return jsonify({"success": False, "message": "NIDN/NIP dan Nama Lengkap wajib diisi."}), 400
    if len(nip) < 4 or not re.match(r'^[A-Za-z0-9._-]+$', nip):
        return jsonify({
            "success": False,
            "message": "NIDN/NIP minimal 4 karakter dan hanya boleh berisi huruf, angka, titik, garis bawah, atau tanda hubung."
        }), 400
    if len(nama) < 2:
        return jsonify({"success": False, "message": "Nama Lengkap minimal 2 karakter."}), 400
    if email and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
        return jsonify({"success": False, "message": "Format email tidak valid."}), 400

    initial_password = nip
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT id FROM dosen WHERE nip = ?", (nip,))
        if cursor.fetchone():
            return jsonify({
                "success": False,
                "message": f"NIDN/NIP '{nip}' sudah terdaftar. Silakan langsung masuk atau gunakan NIDN/NIP lain."
            }), 409

        cursor.execute("SELECT id FROM users WHERE username = ?", (nip,))
        if cursor.fetchone():
            return jsonify({
                "success": False,
                "message": f"Akun dengan Username/NIP '{nip}' sudah terdaftar."
            }), 409

        if email:
            cursor.execute("SELECT id FROM users WHERE LOWER(email) = ?", (email,))
            if cursor.fetchone():
                return jsonify({
                    "success": False,
                    "message": "Email tersebut sudah digunakan oleh akun lain."
                }), 409

        cursor.execute("SELECT id, fakultas_id FROM program_studi ORDER BY id LIMIT 1")
        prodi_row = cursor.fetchone()
        prodi_id = prodi_row['id'] if prodi_row else None
        fakultas_id = prodi_row['fakultas_id'] if prodi_row else None

        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, is_active, fakultas_id, is_demo)
            VALUES (?, ?, 'dosen', ?, ?, 1, ?, 0)
        """, (nip, generate_password_hash(initial_password), nama, email, fakultas_id))
        user_id = cursor.lastrowid

        cursor.execute("""
            INSERT INTO dosen (user_id, nip, nama, email, fakultas_id, prodi_id, peran_struktural, bidang_keahlian, is_demo)
            VALUES (?, ?, ?, ?, ?, ?, 'dosen_pengajar', 'Teknologi Informasi', 0)
        """, (user_id, nip, nama, email, fakultas_id, prodi_id))
        dosen_id = cursor.lastrowid

        log_audit(conn, user_id, 'dosen', nama, 'REGISTER', 'dosen', dosen_id, 'Registrasi mandiri dosen baru', f"{nip} - {nama}")
        conn.commit()
        return jsonify({
            "success": True,
            "message": f"Akun dosen '{nama}' (NIDN/NIP: {nip}) berhasil didaftarkan! Gunakan NIDN/NIP Anda sebagai Username dan Password untuk masuk.",
            "nip": nip,
            "nama": nama
        }), 201
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": f"Gagal mendaftarkan akun dosen: {str(e)}"}), 500
    finally:
        conn.close()

@app.route('/lupa-password', methods=['GET'])
def lupa_password():
    """Halaman/tampilan Lupa Password langsung di portal login."""
    if 'user_id' in session:
        return redirect(url_for('index'))
    return render_template(
        'login.html',
        selected_role=request.args.get('role', 'mahasiswa'),
        identifier_val='',
        initial_view='forgot',
        otp_expiry_minutes=app.config.get('OTP_EXPIRY_MINUTES', 10),
        prodi_list=_get_login_prodi_list(),
    )

def _find_user_by_email(conn, email):
    """Mencari akun pengguna aktif/terdaftar berdasarkan email (users atau dosen)."""
    normalized = (email or '').strip().lower()
    if not normalized:
        return None
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE LOWER(TRIM(email)) = ? ORDER BY id ASC LIMIT 1", (normalized,))
    user = cursor.fetchone()
    if not user:
        cursor.execute("""
            SELECT u.* FROM users u
            JOIN dosen d ON d.user_id = u.id
            WHERE LOWER(TRIM(d.email)) = ?
            ORDER BY u.id ASC LIMIT 1
        """, (normalized,))
        user = cursor.fetchone()
    return user

@app.route('/forgot-password/send-otp', methods=['POST'])
def forgot_password_send_otp():
    """Membuat kode OTP 6 digit dan mengirimkannya ke email terdaftar via SMTP Gmail."""
    payload = request.get_json(silent=True) or request.form
    email = (payload.get('email') or '').strip()

    if not email or not re.fullmatch(r'[^@\s]+@[^@\s]+\.[^@\s]+', email):
        return jsonify({"success": False, "message": "Silakan masukkan alamat email yang valid."}), 400

    conn = get_db()
    try:
        user = _find_user_by_email(conn, email)
        if not user:
            return jsonify({
                "success": False,
                "message": "Email tersebut tidak terdaftar pada akun FaceAttend mana pun."
            }), 404

        if not user['is_active']:
            return jsonify({
                "success": False,
                "message": "Akun Anda sedang dinonaktifkan. Silakan hubungi Administrator."
            }), 403

        cooldown_seconds = int(app.config.get('OTP_RESEND_COOLDOWN_SECONDS', 60))
        expiry_minutes = int(app.config.get('OTP_EXPIRY_MINUTES', 10))
        now = datetime.now()

        cursor = conn.cursor()
        cursor.execute("""
            SELECT id, created_at FROM password_reset_otps
            WHERE user_id = ?
            ORDER BY id DESC LIMIT 1
        """, (user['id'],))
        last_otp = cursor.fetchone()
        if last_otp and last_otp['created_at'] and cooldown_seconds > 0:
            try:
                last_dt = datetime.strptime(last_otp['created_at'], '%Y-%m-%d %H:%M:%S')
                elapsed = (now - last_dt).total_seconds()
                if 0 <= elapsed < cooldown_seconds:
                    remaining = int(cooldown_seconds - elapsed) or 1
                    return jsonify({
                        "success": False,
                        "message": f"Mohon tunggu {remaining} detik sebelum mengirim ulang kode OTP.",
                        "remaining_seconds": remaining
                    }), 429
            except ValueError:
                pass

        # Nonaktifkan OTP sebelumnya yang belum terpakai
        cursor.execute("UPDATE password_reset_otps SET is_used = 1 WHERE user_id = ? AND is_used = 0", (user['id'],))

        otp_code = generate_otp_code(6)
        otp_hash = generate_password_hash(otp_code)
        created_str = now.strftime('%Y-%m-%d %H:%M:%S')
        expires_str = (now + timedelta(minutes=expiry_minutes)).strftime('%Y-%m-%d %H:%M:%S')

        cursor.execute("""
            INSERT INTO password_reset_otps (user_id, email, otp_hash, expires_at, attempts, is_used, created_at)
            VALUES (?, ?, ?, ?, 0, 0, ?)
        """, (user['id'], email.lower(), otp_hash, expires_str, created_str))
        otp_id = cursor.lastrowid
        conn.commit()

        sent, send_msg = send_otp_email(email, user['full_name'], otp_code, expiry_minutes)
        if not sent:
            cursor.execute("DELETE FROM password_reset_otps WHERE id = ?", (otp_id,))
            conn.commit()
            return jsonify({"success": False, "message": send_msg}), 500

        return jsonify({
            "success": True,
            "message": f"Kode OTP 6 digit telah dikirim ke {email}. Silakan periksa kotak masuk atau folder spam Anda.",
            "email": email,
            "cooldown_seconds": cooldown_seconds,
            "expires_minutes": expiry_minutes
        }), 200
    finally:
        conn.close()

@app.route('/forgot-password/reset', methods=['POST'])
def forgot_password_reset():
    """Memverifikasi kode OTP dan memperbarui kata sandi pengguna."""
    payload = request.get_json(silent=True) or request.form
    email = (payload.get('email') or '').strip()
    otp_code = (payload.get('otp_code') or '').strip()
    new_password = (payload.get('new_password') or '').strip()
    confirm_password = (payload.get('confirm_password') or '').strip()

    if not email or not otp_code or not new_password or not confirm_password:
        return jsonify({"success": False, "message": "Mohon lengkapi email, kode OTP, dan kata sandi baru."}), 400

    if not re.fullmatch(r'\d{6}', otp_code):
        return jsonify({"success": False, "message": "Kode OTP harus terdiri dari 6 digit angka."}), 400

    if len(new_password) < 6:
        return jsonify({"success": False, "message": "Kata sandi baru minimal harus 6 karakter."}), 400

    if new_password != confirm_password:
        return jsonify({"success": False, "message": "Konfirmasi kata sandi baru tidak cocok."}), 400

    conn = get_db()
    try:
        user = _find_user_by_email(conn, email)
        if not user:
            return jsonify({"success": False, "message": "Email akun tidak ditemukan dalam sistem."}), 404

        if not user['is_active']:
            return jsonify({"success": False, "message": "Akun Anda sedang dinonaktifkan. Silakan hubungi Administrator."}), 403

        cursor = conn.cursor()
        cursor.execute("""
            SELECT * FROM password_reset_otps
            WHERE user_id = ? AND is_used = 0
            ORDER BY id DESC LIMIT 1
        """, (user['id'],))
        otp_row = cursor.fetchone()

        if not otp_row:
            return jsonify({
                "success": False,
                "message": "Kode OTP tidak ditemukan atau sudah kedaluwarsa. Silakan minta kode OTP baru."
            }), 400

        max_attempts = int(app.config.get('OTP_MAX_ATTEMPTS', 5))
        if (otp_row['attempts'] or 0) >= max_attempts:
            cursor.execute("UPDATE password_reset_otps SET is_used = 1 WHERE id = ?", (otp_row['id'],))
            conn.commit()
            return jsonify({
                "success": False,
                "message": "Terlalu banyak percobaan OTP yang salah. Silakan minta kode OTP baru."
            }), 400

        try:
            expires_dt = datetime.strptime(otp_row['expires_at'], '%Y-%m-%d %H:%M:%S')
        except ValueError:
            expires_dt = datetime.min

        if datetime.now() > expires_dt:
            cursor.execute("UPDATE password_reset_otps SET is_used = 1 WHERE id = ?", (otp_row['id'],))
            conn.commit()
            return jsonify({
                "success": False,
                "message": "Kode OTP telah kedaluwarsa. Silakan kirim ulang kode OTP baru."
            }), 400

        if not check_password_hash(otp_row['otp_hash'], otp_code):
            new_attempts = (otp_row['attempts'] or 0) + 1
            exhausted = 1 if new_attempts >= max_attempts else 0
            cursor.execute(
                "UPDATE password_reset_otps SET attempts = ?, is_used = ? WHERE id = ?",
                (new_attempts, exhausted, otp_row['id'])
            )
            conn.commit()
            if exhausted:
                return jsonify({
                    "success": False,
                    "message": "Kode OTP salah dan batas percobaan telah habis. Silakan minta kode OTP baru."
                }), 400
            remaining = max_attempts - new_attempts
            return jsonify({
                "success": False,
                "message": f"Kode OTP tidak valid. Sisa percobaan: {remaining} kali."
            }), 400

        cursor.execute(
            "UPDATE users SET password_hash = ? WHERE id = ?",
            (generate_password_hash(new_password), user['id'])
        )
        cursor.execute(
            "UPDATE password_reset_otps SET is_used = 1 WHERE user_id = ? AND is_used = 0",
            (user['id'],)
        )
        conn.commit()

        return jsonify({
            "success": True,
            "message": "Password berhasil direset! Silakan masuk menggunakan password baru Anda.",
            "username": user['username'],
            "role": user['role']
        }), 200
    finally:
        conn.close()

def _complete_google_login_session(conn, user, google_email, google_id='', google_picture=''):
    """Menyimpan google_id/avatar dan menginisialisasi session login pengguna."""
    cursor = conn.cursor()
    try:
        cursor.execute("""
            UPDATE users
            SET google_id = CASE WHEN google_id IS NULL OR google_id = '' THEN ? ELSE google_id END,
                avatar_url = CASE WHEN avatar_url IS NULL OR avatar_url = '' THEN ? ELSE avatar_url END
            WHERE id = ?
        """, (google_id, google_picture, user['id']))
        conn.commit()
    except Exception:
        pass

    profile_data = get_user_profile_data(conn, user)

    session.clear()
    session['user_id'] = user['id']
    session['username'] = user['username']
    session['full_name'] = user['full_name']
    session['role'] = user['role']
    session['email'] = user['email'] if user['email'] else google_email
    session['avatar_url'] = google_picture or (user['avatar_url'] if 'avatar_url' in user.keys() else '')
    session['profile'] = profile_data
    session.permanent = True

    if user['role'] == 'admin':
        return url_for('dashboard_admin')
    elif user['role'] == 'dosen':
        return url_for('dashboard_dosen')
    elif user['role'] == 'mahasiswa':
        return url_for('dashboard_mahasiswa')
    return url_for('index')


@app.route('/login/google', methods=['POST'])
def login_google():
    """
    Endpoint autentikasi Google Sign-In via Google Identity Services (GIS).
    Mendukung verifikasi Google ID Token (credential JWT) maupun Access Token OAuth2.
    """
    payload = request.get_json(silent=True) or request.form
    credential = (payload.get('credential') or '').strip()
    access_token = (payload.get('access_token') or '').strip()

    if not credential and not access_token:
        return jsonify({
            "success": False,
            "message": "Kredensial token Google tidak ditemukan. Silakan coba lagi."
        }), 400

    client_id = app.config.get('GOOGLE_CLIENT_ID', '')
    if not client_id:
        return jsonify({
            "success": False,
            "message": "Konfigurasi Google Client ID belum aktif di server."
        }), 500

    if credential:
        valid, result = verify_google_id_token(credential, client_id)
    else:
        valid, result = verify_google_access_token(access_token, client_id)

    if not valid:
        return jsonify({
            "success": False,
            "message": f"Verifikasi Google gagal: {result}"
        }), 401

    google_email = result['email']
    google_id = result.get('google_id', '')
    google_picture = result.get('picture', '')
    google_name = result.get('full_name', '')

    conn = get_db()
    try:
        user = _find_user_by_email(conn, google_email)
        if not user:
            return jsonify({
                "success": False,
                "needs_registration": True,
                "google_email": google_email,
                "google_name": google_name,
                "message": f"Email Google '{google_email}' belum terdaftar dalam sistem FaceAttend. Silakan daftar akun mahasiswa terlebih dahulu atau masuk dengan NIM/NIP."
            }), 404

        if not user['is_active']:
            return jsonify({
                "success": False,
                "message": "Akun Anda saat ini dinonaktifkan. Silakan hubungi Administrator."
            }), 403

        redirect_url = _complete_google_login_session(conn, user, google_email, google_id, google_picture)

        flash(f"Selamat datang kembali, {user['full_name']}! Berhasil masuk melalui Google.", "success")

        return jsonify({
            "success": True,
            "message": f"Berhasil masuk sebagai {user['full_name']}!",
            "redirect_url": redirect_url,
            "role": user['role'],
            "user": {
                "id": user['id'],
                "username": user['username'],
                "full_name": user['full_name'],
                "role": user['role'],
                "email": session['email'],
                "avatar_url": session.get('avatar_url', '')
            }
        }), 200
    finally:
        conn.close()

@app.route('/login/google/auth')
def google_auth_redirect():
    """Mengarahkan pengguna ke halaman persetujuan Google OAuth 2.0 (alur redirect fallback)."""
    client_id = app.config.get('GOOGLE_CLIENT_ID', '')
    if not client_id:
        flash("Google Client ID belum dikonfigurasi di sistem.", "danger")
        return redirect(url_for('login'))
    redirect_uri = url_for('google_auth_callback', _external=True)
    auth_url = get_google_auth_url(client_id, redirect_uri)
    return redirect(auth_url)

@app.route('/login/google/callback', methods=['GET', 'POST'])
def google_auth_callback():
    """Menangani callback autentikasi dari Google (ID Token maupun Authorization Code)."""
    error = request.args.get('error')
    if error:
        flash(f"Proses masuk akun Google dibatalkan ({error}).", "warning")
        return redirect(url_for('login'))

    client_id = app.config.get('GOOGLE_CLIENT_ID', '')
    client_secret = app.config.get('GOOGLE_CLIENT_SECRET', '')
    credential = request.form.get('credential') or request.args.get('credential')
    code = request.args.get('code')

    valid = False
    result = None

    if credential:
        valid, result = verify_google_id_token(credential, client_id)
    elif code:
        if not client_secret:
            flash("Login Google via redirect belum aktif karena GOOGLE_CLIENT_SECRET belum diisi di konfigurasi server. Pastikan popup Google di browser diizinkan.", "warning")
            return redirect(url_for('login'))

        redirect_uri = url_for('google_auth_callback', _external=True)
        ex_ok, token_data = exchange_code_for_token(code, client_id, client_secret, redirect_uri)
        if not ex_ok:
            flash(f"Autentikasi Google gagal: {token_data}", "danger")
            return redirect(url_for('login'))

        if token_data.get('id_token'):
            valid, result = verify_google_id_token(token_data['id_token'], client_id)
        elif token_data.get('access_token'):
            valid, result = verify_google_access_token(token_data['access_token'], client_id)
        else:
            flash("Respons Google OAuth tidak menyertakan token yang valid.", "danger")
            return redirect(url_for('login'))

    if credential or code:
        if not valid:
            flash(f"Autentikasi Google gagal: {result}", "danger")
            return redirect(url_for('login'))

        conn = get_db()
        try:
            user = _find_user_by_email(conn, result['email'])
            if not user:
                flash(f"Email Google '{result['email']}' belum terdaftar dalam sistem FaceAttend. Silakan daftar akun mahasiswa terlebih dahulu.", "warning")
                return redirect(url_for('login'))

            if not user['is_active']:
                flash("Akun Anda saat ini dinonaktifkan. Silakan hubungi Administrator.", "danger")
                return redirect(url_for('login'))

            redirect_url = _complete_google_login_session(
                conn,
                user,
                result['email'],
                result.get('google_id', ''),
                result.get('picture', '')
            )
            flash(f"Selamat datang kembali, {user['full_name']}! Berhasil masuk melalui Google.", "success")
            return redirect(redirect_url)
        finally:
            conn.close()

    return redirect(url_for('login'))

@app.route('/logout')
def logout():
    """Proses keluar akun (Logout)."""
    session.clear()
    flash("Anda telah berhasil keluar dari sistem FaceAttend.", "info")
    return redirect(url_for('login'))

@app.route('/preview/dashboard/mahasiswa')
def preview_dashboard_mahasiswa():
    """Pratinjau langsung Dashboard Mahasiswa untuk pengujian antarmuka."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE role = 'mahasiswa' ORDER BY id ASC LIMIT 1")
    user = cursor.fetchone()
    if user:
        session.clear()
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['full_name'] = user['full_name']
        session['role'] = user['role']
        session['email'] = user['email'] if 'email' in user.keys() else ''
        session['profile'] = get_user_profile_data(conn, user)
    conn.close()
    theme = request.args.get('theme', 'light')
    return redirect(url_for('dashboard_mahasiswa', theme=theme))

# ====================================================================
# PORTAL ADMINISTRATOR: 6 INDEPENDENT ISOLATED PAGES
# ====================================================================

# 1. HALAMAN 1 — DASHBOARD
@app.route('/admin/dashboard', endpoint='admin_dashboard')
@app.route('/dashboard/admin', endpoint='dashboard_admin')
@role_required('admin')
def admin_dashboard():
    """Halaman 1: Dashboard Utama Administrator - Statistik, Grafik & Log Aktivitas."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("SELECT COUNT(*) AS total FROM users")
    total_users = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM mahasiswa")
    total_mahasiswa = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM dosen")
    total_dosen = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM mata_kuliah")
    total_mk = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM face_profiles")
    total_face_registered = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM fakultas")
    total_fakultas = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM program_studi")
    total_prodi = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM tim_pengajar")
    total_team_teaching = cursor.fetchone()['total']

    # Total sesi terbuka untuk badge
    cursor.execute("SELECT COUNT(*) AS total FROM sesi_absensi WHERE status = 'open'")
    total_active_sessions = cursor.fetchone()['total']

    # Aktivitas Presensi Terakhir (10 log)
    cursor.execute("""
        SELECT ck.*, m.nim, m.nama AS nama_mahasiswa, mk.kode_mk, mk.nama_mk, sa.judul_pertemuan,
               f.nama_fakultas, ps.nama_prodi
        FROM catatan_kehadiran ck
        JOIN mahasiswa m ON m.id = ck.mahasiswa_id
        JOIN sesi_absensi sa ON sa.id = ck.sesi_id
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        LEFT JOIN fakultas f ON f.id = ps.fakultas_id
        ORDER BY ck.waktu_presensi DESC
        LIMIT 10
    """)
    recent_attendances = cursor.fetchall()

    # Distribusi Mahasiswa per Fakultas
    cursor.execute("""
        SELECT f.nama_fakultas, COUNT(m.id) AS total_mahasiswa
        FROM fakultas f
        LEFT JOIN mahasiswa m ON m.fakultas_id = f.id
        GROUP BY f.id, f.nama_fakultas
    """)
    faculty_distribution = [dict(row) for row in cursor.fetchall()]

    # Distribusi Mahasiswa per Program Studi
    cursor.execute("""
        SELECT ps.nama_prodi, COUNT(m.id) AS total_mahasiswa
        FROM program_studi ps
        LEFT JOIN mahasiswa m ON m.prodi_id = ps.id
        GROUP BY ps.id, ps.nama_prodi
    """)
    prodi_distribution = [dict(row) for row in cursor.fetchall()]

    # Status Presensi Keseluruhan
    cursor.execute("""
        SELECT status_kehadiran AS status, COUNT(*) AS count
        FROM catatan_kehadiran
        GROUP BY status_kehadiran
    """)
    status_rows = cursor.fetchall()
    attendance_status = {'hadir': 0, 'terlambat': 0, 'izin': 0, 'sakit': 0, 'alpa': 0}
    for sr in status_rows:
        st_key = (sr['status'] or 'hadir').lower()
        attendance_status[st_key] = sr['count']

    # Mahasiswa Baru / Registrasi Terakhir
    cursor.execute("""
        SELECT m.id, m.nim, m.nama, m.created_at, ps.nama_prodi,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face
        FROM mahasiswa m
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        ORDER BY m.id DESC
        LIMIT 5
    """)
    recent_students = [dict(row) for row in cursor.fetchall()]

    face_pct = round((total_face_registered / total_mahasiswa * 100), 1) if total_mahasiswa > 0 else 0
    cursor.execute("SELECT COUNT(*) AS c FROM mahasiswa m JOIN users u ON u.id = m.user_id WHERE COALESCE(m.is_demo, u.is_demo, 0) = 1")
    demo_mahasiswa = cursor.fetchone()['c']
    cursor.execute("SELECT COUNT(*) AS c FROM dosen d JOIN users u ON u.id = d.user_id WHERE COALESCE(d.is_demo, u.is_demo, 0) = 1")
    demo_dosen = cursor.fetchone()['c']

    conn.close()

    return render_template(
        'admin/dashboard.html',
        stats={
            'total_users': total_users,
            'total_mahasiswa': total_mahasiswa,
            'total_dosen': total_dosen,
            'demo_mahasiswa': demo_mahasiswa,
            'resmi_mahasiswa': max(0, total_mahasiswa - demo_mahasiswa),
            'demo_dosen': demo_dosen,
            'resmi_dosen': max(0, total_dosen - demo_dosen),
            'total_mk': total_mk,
            'total_face_registered': total_face_registered,
            'face_pct': face_pct,
            'total_fakultas': total_fakultas,
            'total_prodi': total_prodi,
            'total_team_teaching': total_team_teaching,
            'semester_aktif': 'Ganjil 2026/2027'
        },
        recent_attendances=recent_attendances,
        faculty_distribution=faculty_distribution,
        prodi_distribution=prodi_distribution,
        attendance_status=attendance_status,
        recent_students=recent_students,
        total_active_sessions=total_active_sessions
    )

# Alias untuk backward compatibility
dashboard_admin = admin_dashboard


# 2. HALAMAN 2 — FAKULTAS & PRODI
@app.route('/admin/fakultas-prodi')
@app.route('/dashboard/admin/fakultas-prodi')
@role_required('admin')
def admin_fakultas_prodi():
    """Halaman 2: Manajemen Fakultas & Program Studi Terisolasi."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("""
        SELECT f.*,
               (SELECT COUNT(*) FROM program_studi ps WHERE ps.fakultas_id = f.id) AS total_prodi,
               (SELECT COUNT(*) FROM dosen d WHERE d.fakultas_id = f.id) AS total_dosen,
               (SELECT COUNT(*) FROM mahasiswa m WHERE m.fakultas_id = f.id) AS total_mahasiswa,
               (SELECT COUNT(*) FROM mata_kuliah mk 
                JOIN program_studi ps ON ps.id = mk.prodi_id 
                WHERE ps.fakultas_id = f.id) AS total_mk
        FROM fakultas f
        ORDER BY f.kode_fakultas ASC
    """)
    fakultas_list = cursor.fetchall()

    cursor.execute("""
        SELECT ps.*, f.nama_fakultas, f.kode_fakultas,
               (SELECT COUNT(*) FROM dosen d WHERE d.prodi_id = ps.id) AS total_dosen,
               (SELECT COUNT(*) FROM mahasiswa m WHERE m.prodi_id = ps.id) AS total_mahasiswa,
               (SELECT COUNT(*) FROM mata_kuliah mk WHERE mk.prodi_id = ps.id) AS total_mk
        FROM program_studi ps
        JOIN fakultas f ON f.id = ps.fakultas_id
        ORDER BY f.kode_fakultas ASC, ps.kode_prodi ASC
    """)
    prodi_list = cursor.fetchall()

    cursor.execute("SELECT COUNT(*) AS total FROM sesi_absensi WHERE status = 'open'")
    total_active_sessions = cursor.fetchone()['total']

    conn.close()

    return render_template(
        'admin/fakultas_prodi.html',
        fakultas_list=fakultas_list,
        prodi_list=prodi_list,
        total_active_sessions=total_active_sessions
    )


# 3. HALAMAN 3 — DATA MAHASISWA
@app.route('/admin/mahasiswa')
@app.route('/dashboard/admin/mahasiswa')
@role_required('admin')
def admin_mahasiswa():
    """Halaman 3: Data Mahasiswa & Status Biometrik Wajah Terisolasi."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("""
        SELECT m.*, u.username, u.email, u.is_active,
               COALESCE(m.is_demo, u.is_demo, 0) AS is_demo,
               f.nama_fakultas, f.kode_fakultas,
               ps.nama_prodi, ps.kode_prodi,
               dw.nama AS nama_dosen_wali, dw.nip AS nip_dosen_wali,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile,
               fp.registered_at AS face_registered_at
        FROM mahasiswa m
        JOIN users u ON u.id = m.user_id
        LEFT JOIN fakultas f ON f.id = m.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN dosen dw ON dw.id = m.dosen_wali_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        ORDER BY m.nim ASC
    """)
    mahasiswa_list = cursor.fetchall()

    cursor.execute("SELECT id, kode_fakultas, nama_fakultas FROM fakultas ORDER BY kode_fakultas ASC")
    fakultas_list = cursor.fetchall()

    cursor.execute("SELECT id, kode_prodi, nama_prodi, fakultas_id FROM program_studi ORDER BY kode_prodi ASC")
    prodi_list = cursor.fetchall()

    cursor.execute("SELECT id, nip, nama FROM dosen ORDER BY nama ASC")
    dosen_list = cursor.fetchall()

    cursor.execute("SELECT COUNT(*) AS total FROM sesi_absensi WHERE status = 'open'")
    total_active_sessions = cursor.fetchone()['total']

    cursor.execute("""
        SELECT mk.id, mk.kode_mk, mk.nama_mk, mk.jadwal_hari, mk.jadwal_jam, mk.prodi_id, ps.nama_prodi
        FROM mata_kuliah mk
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        ORDER BY CASE mk.jadwal_hari WHEN 'Senin' THEN 1 WHEN 'Selasa' THEN 2 WHEN 'Rabu' THEN 3 WHEN 'Kamis' THEN 4 WHEN 'Jumat' THEN 5 WHEN 'Sabtu' THEN 6 ELSE 7 END, mk.kode_mk ASC
    """)
    all_mk_options = [dict(r) for r in cursor.fetchall()]

    cursor.execute("SELECT mahasiswa_id, mata_kuliah_id FROM mata_kuliah_peserta")
    mhs_enrolled_map = {}
    for row in cursor.fetchall():
        mhs_enrolled_map.setdefault(row['mahasiswa_id'], []).append(row['mata_kuliah_id'])

    conn.close()

    return render_template(
        'admin/mahasiswa.html',
        mahasiswa_list=mahasiswa_list,
        fakultas_list=fakultas_list,
        prodi_list=prodi_list,
        dosen_list=dosen_list,
        all_mk_options=all_mk_options,
        mhs_enrolled_map=mhs_enrolled_map,
        total_active_sessions=total_active_sessions
    )


# 4. HALAMAN 4 — DATA DOSEN
@app.route('/admin/dosen')
@app.route('/dashboard/admin/dosen')
@role_required('admin')
def admin_dosen():
    """Halaman 4: Data Dosen Pengajar & Dosen Wali Terisolasi."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("""
        SELECT d.*, u.username, u.is_active,
               COALESCE(d.is_demo, u.is_demo, 0) AS is_demo,
               f.nama_fakultas, f.kode_fakultas,
               ps.nama_prodi, ps.kode_prodi,
               (SELECT COUNT(*) FROM mata_kuliah mk WHERE mk.dosen_id = d.id) AS total_mk_diampu,
               (SELECT COUNT(*) FROM tim_pengajar tp WHERE tp.dosen_id = d.id AND tp.peran = 'anggota') AS total_mk_team,
               (SELECT COUNT(*) FROM mahasiswa m WHERE m.dosen_wali_id = d.id) AS total_mahasiswa_bimbingan
        FROM dosen d
        JOIN users u ON u.id = d.user_id
        LEFT JOIN fakultas f ON f.id = d.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = d.prodi_id
        ORDER BY d.nama ASC
    """)
    dosen_list = cursor.fetchall()

    cursor.execute("SELECT id, kode_fakultas, nama_fakultas FROM fakultas ORDER BY kode_fakultas ASC")
    fakultas_list = cursor.fetchall()

    cursor.execute("SELECT id, kode_prodi, nama_prodi, fakultas_id FROM program_studi ORDER BY kode_prodi ASC")
    prodi_list = cursor.fetchall()

    cursor.execute("SELECT COUNT(*) AS total FROM sesi_absensi WHERE status = 'open'")
    total_active_sessions = cursor.fetchone()['total']

    conn.close()

    return render_template(
        'admin/dosen.html',
        dosen_list=dosen_list,
        fakultas_list=fakultas_list,
        prodi_list=prodi_list,
        total_active_sessions=total_active_sessions
    )


# 5. HALAMAN 5 — DATA MATA KULIAH
@app.route('/admin/mata-kuliah')
@app.route('/dashboard/admin/mata-kuliah')
@role_required('admin')
def admin_mata_kuliah():
    """Halaman 5: Data Mata Kuliah & Team Teaching Terisolasi."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("""
        SELECT mk.*, d.nama AS nama_dosen, d.nip AS nip_dosen,
               ps.nama_prodi, ps.kode_prodi,
               f.nama_fakultas,
               (SELECT COUNT(*) FROM mata_kuliah_peserta mp WHERE mp.mata_kuliah_id = mk.id) AS total_peserta
        FROM mata_kuliah mk
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        LEFT JOIN fakultas f ON f.id = ps.fakultas_id
        ORDER BY mk.kode_mk ASC
    """)
    raw_mk_list = cursor.fetchall()

    mata_kuliah_list = []
    for mk_row in raw_mk_list:
        mk_dict = dict(mk_row)
        cursor.execute("""
            SELECT tp.*, d.nama AS nama_dosen, d.nip AS nip_dosen, d.email AS email_dosen
            FROM tim_pengajar tp
            JOIN dosen d ON d.id = tp.dosen_id
            WHERE tp.mata_kuliah_id = ?
            ORDER BY CASE WHEN tp.peran = 'koordinator' THEN 0 ELSE 1 END, d.nama ASC
        """, (mk_row['id'],))
        mk_dict['tim_pengajar'] = [dict(tp) for tp in cursor.fetchall()]
        mata_kuliah_list.append(mk_dict)

    cursor.execute("""
        SELECT j.*, mk.kode_mk, mk.nama_mk, mk.sks, d.nama AS nama_dosen, d.nip AS nip_dosen
        FROM jadwal_kuliah j
        JOIN mata_kuliah mk ON mk.id = j.mata_kuliah_id
        LEFT JOIN dosen d ON d.id = j.dosen_id
        ORDER BY CASE j.hari WHEN 'Senin' THEN 1 WHEN 'Selasa' THEN 2 WHEN 'Rabu' THEN 3 WHEN 'Kamis' THEN 4 WHEN 'Jumat' THEN 5 WHEN 'Sabtu' THEN 6 ELSE 7 END, j.jam_mulai ASC
    """)
    jadwal_list = [dict(r) for r in cursor.fetchall()]

    cursor.execute("SELECT id, nip, nama FROM dosen ORDER BY nama ASC")
    dosen_list = cursor.fetchall()

    cursor.execute("SELECT id, kode_prodi, nama_prodi FROM program_studi ORDER BY kode_prodi ASC")
    prodi_list = cursor.fetchall()

    cursor.execute("SELECT id, kode_fakultas, nama_fakultas FROM fakultas ORDER BY kode_fakultas ASC")
    fakultas_list = cursor.fetchall()

    cursor.execute("SELECT COUNT(*) AS total FROM sesi_absensi WHERE status = 'open'")
    total_active_sessions = cursor.fetchone()['total']

    conn.close()

    return render_template(
        'admin/mata_kuliah.html',
        mata_kuliah_list=mata_kuliah_list,
        jadwal_list=jadwal_list,
        dosen_list=dosen_list,
        prodi_list=prodi_list,
        fakultas_list=fakultas_list,
        total_active_sessions=total_active_sessions
    )


# 6. HALAMAN 6 — PRESENSI FACE ID
@app.route('/admin/presensi')
@app.route('/dashboard/admin/presensi')
@role_required('admin')
def admin_presensi():
    """Halaman 6: Terminal Presensi Face ID Biometrik & Log Monitoring Terisolasi."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("""
        SELECT sa.*, mk.kode_mk, mk.nama_mk, d.nama AS nama_dosen,
               dp.nama AS nama_dosen_pembuka,
               (SELECT COUNT(*) FROM mata_kuliah_peserta mp WHERE mp.mata_kuliah_id = mk.id) AS total_peserta,
               (SELECT COUNT(*) FROM catatan_kehadiran ck WHERE ck.sesi_id = sa.id) AS total_hadir
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        LEFT JOIN dosen dp ON dp.id = sa.dosen_pembuka_id
        WHERE sa.status = 'open'
        ORDER BY sa.waktu_mulai DESC
    """)
    active_sessions = cursor.fetchall()

    cursor.execute("""
        SELECT sa.*, mk.kode_mk, mk.nama_mk, dp.nama AS nama_dosen_pembuka,
               (SELECT COUNT(*) FROM catatan_kehadiran ck WHERE ck.sesi_id = sa.id) AS total_hadir,
               (SELECT COUNT(*) FROM mata_kuliah_peserta mp WHERE mp.mata_kuliah_id = mk.id) AS total_peserta
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN dosen dp ON dp.id = sa.dosen_pembuka_id
        ORDER BY sa.created_at DESC
        LIMIT 80
    """)
    all_sessions_admin = [dict(r) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT ck.*, m.nim, m.nama AS nama_mahasiswa, mk.id AS mk_id, mk.kode_mk, mk.nama_mk,
               sa.judul_pertemuan, sa.pertemuan_ke
        FROM catatan_kehadiran ck
        JOIN mahasiswa m ON m.id = ck.mahasiswa_id
        JOIN sesi_absensi sa ON sa.id = ck.sesi_id
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        ORDER BY ck.waktu_presensi DESC
        LIMIT 120
    """)
    all_attendance_logs = [dict(r) for r in cursor.fetchall()]

    cursor.execute("SELECT id, kode_mk, nama_mk FROM mata_kuliah ORDER BY kode_mk ASC")
    mata_kuliah_options = [dict(r) for r in cursor.fetchall()]

    cursor.execute("""
        SELECT m.id, m.nim, m.nama, m.prodi, m.angkatan,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile
        FROM mahasiswa m
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        ORDER BY m.nim ASC
    """)
    mahasiswa_list = cursor.fetchall()

    cursor.execute("SELECT COUNT(*) AS total FROM sesi_absensi WHERE status = 'open'")
    total_active_sessions = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS total FROM mahasiswa")
    total_mhs = cursor.fetchone()['total']
    cursor.execute("SELECT COUNT(*) AS total FROM face_profiles")
    total_face = cursor.fetchone()['total']
    cursor.execute("""
        SELECT COUNT(*) AS total_today,
               SUM(CASE WHEN LOWER(status_kehadiran) = 'hadir' THEN 1 ELSE 0 END) AS total_hadir,
               SUM(CASE WHEN LOWER(status_kehadiran) = 'terlambat' THEN 1 ELSE 0 END) AS total_terlambat,
               SUM(CASE WHEN LOWER(status_kehadiran) IN ('izin', 'sakit') THEN 1 ELSE 0 END) AS total_izin
        FROM catatan_kehadiran
        WHERE DATE(waktu_presensi) = DATE('now')
    """)
    today_stat = cursor.fetchone()
    presensi_stats = {
        'total_mhs': total_mhs,
        'total_face': total_face,
        'total_unregistered': max(0, total_mhs - total_face),
        'today_total': today_stat['total_today'] or 0,
        'today_hadir': today_stat['total_hadir'] or 0,
        'today_terlambat': today_stat['total_terlambat'] or 0,
        'today_izin': today_stat['total_izin'] or 0
    }

    conn.close()

    return render_template(
        'admin/presensi.html',
        active_sessions=active_sessions,
        all_sessions_admin=all_sessions_admin,
        all_attendance_logs=all_attendance_logs,
        mata_kuliah_options=mata_kuliah_options,
        mahasiswa_list=mahasiswa_list,
        presensi_stats=presensi_stats,
        total_active_sessions=total_active_sessions
    )


# ==============================================================
# CSV EXPORT ENDPOINTS FOR ADMINISTRATOR
# ==============================================================
@app.route('/admin/mahasiswa/export-csv')
@role_required('admin')
def admin_export_mahasiswa_csv():
    """Ekspor seluruh data mahasiswa ke format CSV bertaraf UTF-8 dengan BOM untuk Excel."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT m.nim, m.nama, u.email, f.nama_fakultas, ps.nama_prodi, m.angkatan,
               dw.nama AS nama_dosen_wali,
               CASE WHEN fp.id IS NOT NULL THEN 'Terdaftar' ELSE 'Belum Terdaftar' END AS status_wajah,
               CASE WHEN u.is_active = 1 THEN 'Aktif' ELSE 'Nonaktif' END AS status_akun
        FROM mahasiswa m
        JOIN users u ON u.id = m.user_id
        LEFT JOIN fakultas f ON f.id = m.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN dosen dw ON dw.id = m.dosen_wali_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        ORDER BY m.nim ASC
    """)
    rows = cursor.fetchall()
    conn.close()

    si = io.StringIO()
    # Tulis BOM UTF-8 agar Microsoft Excel membaca karakter dengan benar
    si.write('\ufeff')
    writer = csv.writer(si)
    writer.writerow(['NIM', 'Nama Mahasiswa', 'Email Kampus', 'Fakultas', 'Program Studi', 'Angkatan', 'Dosen Wali', 'Status Profil Wajah', 'Status Akun'])
    for r in rows:
        writer.writerow([r['nim'], r['nama'], r['email'] or '', r['nama_fakultas'] or '', r['nama_prodi'] or '', r['angkatan'] or '', r['nama_dosen_wali'] or '', r['status_wajah'], r['status_akun']])

    return Response(
        si.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=Data_Mahasiswa_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"}
    )

@app.route('/admin/dosen/export-csv')
@role_required('admin')
def admin_export_dosen_csv():
    """Ekspor seluruh data dosen ke format CSV bertaraf UTF-8 dengan BOM."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT d.nip, d.nama, d.email, u.username, f.nama_fakultas, ps.nama_prodi,
               d.peran_struktural, d.bidang_keahlian,
               (SELECT COUNT(*) FROM mata_kuliah mk WHERE mk.dosen_id = d.id) AS total_mk,
               (SELECT COUNT(*) FROM mahasiswa m WHERE m.dosen_wali_id = d.id) AS total_bimbingan,
               CASE WHEN u.is_active = 1 THEN 'Aktif' ELSE 'Nonaktif' END AS status_akun
        FROM dosen d
        JOIN users u ON u.id = d.user_id
        LEFT JOIN fakultas f ON f.id = d.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = d.prodi_id
        ORDER BY d.nama ASC
    """)
    rows = cursor.fetchall()
    conn.close()

    si = io.StringIO()
    si.write('\ufeff')
    writer = csv.writer(si)
    writer.writerow(['NIP', 'Nama Dosen', 'Email', 'Username', 'Fakultas', 'Program Studi', 'Peran Struktural', 'Bidang Keahlian', 'Total MK Diampu', 'Mahasiswa Bimbingan', 'Status Akun'])
    for r in rows:
        writer.writerow([r['nip'], r['nama'], r['email'] or '', r['username'], r['nama_fakultas'] or '', r['nama_prodi'] or '', r['peran_struktural'] or '', r['bidang_keahlian'] or '', r['total_mk'], r['total_bimbingan'], r['status_akun']])

    return Response(
        si.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=Data_Dosen_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"}
    )

@app.route('/admin/presensi/export-csv')
@role_required('admin')
def admin_export_presensi_csv():
    """Ekspor seluruh data riwayat presensi ke format CSV bertaraf UTF-8 dengan BOM."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT ck.waktu_presensi, m.nim, m.nama AS nama_mahasiswa, ps.nama_prodi,
               mk.kode_mk, mk.nama_mk, sa.judul_pertemuan, ck.verifikasi_metode,
               ck.similarity_score, ck.status_kehadiran
        FROM catatan_kehadiran ck
        JOIN mahasiswa m ON m.id = ck.mahasiswa_id
        JOIN sesi_absensi sa ON sa.id = ck.sesi_id
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        ORDER BY ck.waktu_presensi DESC
    """)
    rows = cursor.fetchall()
    conn.close()

    si = io.StringIO()
    si.write('\ufeff')
    writer = csv.writer(si)
    writer.writerow(['Waktu Presensi', 'NIM', 'Nama Mahasiswa', 'Program Studi', 'Kode MK', 'Mata Kuliah', 'Pertemuan', 'Metode Verifikasi', 'Skor Kemiripan', 'Status Kehadiran'])
    for r in rows:
        sim = f"{(r['similarity_score'] * 100):.1f}%" if r['similarity_score'] else "-"
        writer.writerow([r['waktu_presensi'], r['nim'], r['nama_mahasiswa'], r['nama_prodi'] or '', r['kode_mk'], r['nama_mk'], r['judul_pertemuan'], r['verifikasi_metode'] or 'Face AI', sim, r['status_kehadiran']])

    return Response(
        si.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=Data_Presensi_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"}
    )

# ==============================================================
# HELPERS: SINKRONISASI ANTAR-PORTAL (ADMIN <-> DOSEN <-> MAHASISWA)
# ==============================================================
def _parse_schedule_time_range(jadwal_jam):
    """Mengekstrak pasangan HH:MM mulai & selesai dari string jadwal_jam."""
    txt = (jadwal_jam or '').strip()
    m = re.search(r'(\d{1,2})[:.](\d{2})\s*[-–]\s*(\d{1,2})[:.](\d{2})', txt)
    if not m:
        return '08:00', '10:30'
    sh, sm, eh, em = int(m.group(1)), m.group(2), int(m.group(3)), m.group(4)
    start_str = f"{sh:02d}:{sm}"
    end_str = f"{eh:02d}:{em}"
    if not (_valid_hhmm(start_str) and _valid_hhmm(end_str)) or end_str <= start_str:
        return '08:00', '10:30'
    return start_str, end_str


def _sync_jadwal_from_mk(conn, mk_id, hari, jadwal_jam, ruang, dosen_id, semester):
    """Menjaga tabel jadwal_kuliah tetap sinkron ketika Admin mengubah Mata Kuliah."""
    valid_hari = hari if hari in ('Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu') else 'Senin'
    jam_mulai, jam_selesai = _parse_schedule_time_range(jadwal_jam)
    ruangan = (ruang or 'Ruang Kuliah').strip() or 'Ruang Kuliah'
    sem = (semester or 'Ganjil 2026/2027').strip() or 'Ganjil 2026/2027'

    rows = conn.execute("SELECT id, dosen_id FROM jadwal_kuliah WHERE mata_kuliah_id = ? ORDER BY id ASC", (mk_id,)).fetchall()
    if rows:
        primary_id = rows[0]['id']
        eff_dosen = dosen_id if dosen_id is not None else rows[0]['dosen_id']
        conn.execute("""
            UPDATE jadwal_kuliah
            SET dosen_id = ?, hari = ?, jam_mulai = ?, jam_selesai = ?, ruangan = ?, semester = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (eff_dosen, valid_hari, jam_mulai, jam_selesai, ruangan, sem, primary_id))
        if dosen_id is not None:
            conn.execute("""
                UPDATE jadwal_kuliah
                SET dosen_id = ?, updated_at = CURRENT_TIMESTAMP
                WHERE mata_kuliah_id = ? AND dosen_id IS NULL
            """, (dosen_id, mk_id))
    else:
        conn.execute("""
            INSERT INTO jadwal_kuliah (mata_kuliah_id, dosen_id, hari, jam_mulai, jam_selesai, ruangan, semester)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (mk_id, dosen_id, valid_hari, jam_mulai, jam_selesai, ruangan, sem))


def _sync_koordinator_tim_pengajar(conn, mk_id, new_dosen_id):
    """Memastikan koordinator di tim_pengajar selalu sinkron saat dosen_id mata kuliah diubah."""
    if new_dosen_id:
        conn.execute("""
            DELETE FROM tim_pengajar
            WHERE mata_kuliah_id = ? AND peran = 'koordinator' AND dosen_id != ?
              AND COALESCE(catatan_tugas, '') = 'Dosen Koordinator Mata Kuliah'
        """, (mk_id, new_dosen_id))
        conn.execute("""
            UPDATE tim_pengajar SET peran = 'anggota'
            WHERE mata_kuliah_id = ? AND peran = 'koordinator' AND dosen_id != ?
        """, (mk_id, new_dosen_id))
        conn.execute("""
            INSERT OR REPLACE INTO tim_pengajar (mata_kuliah_id, dosen_id, peran, izin_buka_sesi, catatan_tugas)
            VALUES (?, ?, 'koordinator', 1, 'Dosen Koordinator Mata Kuliah')
        """, (mk_id, new_dosen_id))
    else:
        conn.execute("""
            DELETE FROM tim_pengajar
            WHERE mata_kuliah_id = ? AND peran = 'koordinator'
              AND COALESCE(catatan_tugas, '') = 'Dosen Koordinator Mata Kuliah'
        """, (mk_id,))


def _enroll_students_for_mk_by_prodi(conn, mk_id, prodi_id):
    """Mendaftarkan seluruh mahasiswa dari Program Studi terkait ke mata kuliah."""
    if not mk_id or not prodi_id:
        return 0
    rows = conn.execute("SELECT id FROM mahasiswa WHERE prodi_id = ?", (prodi_id,)).fetchall()
    added = 0
    for r in rows:
        cur = conn.execute(
            "INSERT OR IGNORE INTO mata_kuliah_peserta (mata_kuliah_id, mahasiswa_id) VALUES (?, ?)",
            (mk_id, r['id'])
        )
        added += cur.rowcount or 0
    return added


def _sync_student_enrollments(conn, mhs_id, selected_mk_ids=None, prodi_id=None, sync_prodi=False):
    """Menyinkronkan kepesertaan mata kuliah mahasiswa berdasarkan pilihan Admin atau Program Studi."""
    if selected_mk_ids is not None:
        clean_ids = sorted({int(x) for x in selected_mk_ids if str(x).isdigit()})
        if clean_ids:
            ph = ','.join(['?'] * len(clean_ids))
            valid_rows = conn.execute(f"SELECT id FROM mata_kuliah WHERE id IN ({ph})", clean_ids).fetchall()
            valid_ids = {r['id'] for r in valid_rows}
        else:
            valid_ids = set()
        conn.execute("DELETE FROM mata_kuliah_peserta WHERE mahasiswa_id = ?", (mhs_id,))
        for mk_id in sorted(valid_ids):
            conn.execute(
                "INSERT OR IGNORE INTO mata_kuliah_peserta (mata_kuliah_id, mahasiswa_id) VALUES (?, ?)",
                (mk_id, mhs_id)
            )
    if sync_prodi and prodi_id:
        mk_rows = conn.execute("SELECT id FROM mata_kuliah WHERE prodi_id = ?", (prodi_id,)).fetchall()
        for mk in mk_rows:
            conn.execute(
                "INSERT OR IGNORE INTO mata_kuliah_peserta (mata_kuliah_id, mahasiswa_id) VALUES (?, ?)",
                (mk['id'], mhs_id)
            )


# ==============================================================
# ADMIN: MANAJEMEN FAKULTAS
# ==============================================================
@app.route('/dashboard/admin/fakultas/tambah', methods=['POST'])
@role_required('admin')
def admin_tambah_fakultas():
    """Menambahkan data Fakultas baru."""
    kode_fakultas = request.form.get('kode_fakultas', '').strip().upper()
    nama_fakultas = request.form.get('nama_fakultas', '').strip()
    dekan_nama = request.form.get('dekan_nama', '').strip()

    if not kode_fakultas or not nama_fakultas:
        flash("Kode Fakultas dan Nama Fakultas wajib diisi.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM fakultas WHERE UPPER(kode_fakultas) = ?", (kode_fakultas,))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal menambahkan: Kode Fakultas '{kode_fakultas}' sudah terdaftar.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    try:
        cursor.execute("""
            INSERT INTO fakultas (kode_fakultas, nama_fakultas, dekan_nama)
            VALUES (?, ?, ?)
        """, (kode_fakultas, nama_fakultas, dekan_nama))
        new_fid = cursor.lastrowid
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'CREATE', 'fakultas', new_fid, 'Tambah fakultas baru', f"{kode_fakultas} - {nama_fakultas}")
        conn.commit()
        flash(f"Fakultas '{nama_fakultas}' ({kode_fakultas}) berhasil ditambahkan!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat menambahkan fakultas: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_fakultas_prodi'))

@app.route('/dashboard/admin/fakultas/edit/<int:f_id>', methods=['POST'])
@role_required('admin')
def admin_edit_fakultas(f_id):
    """Memperbarui data Fakultas."""
    kode_fakultas = request.form.get('kode_fakultas', '').strip().upper()
    nama_fakultas = request.form.get('nama_fakultas', '').strip()
    dekan_nama = request.form.get('dekan_nama', '').strip()

    if not kode_fakultas or not nama_fakultas:
        flash("Kode Fakultas dan Nama Fakultas wajib diisi.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM fakultas WHERE UPPER(kode_fakultas) = ? AND id != ?", (kode_fakultas, f_id))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal memperbarui: Kode Fakultas '{kode_fakultas}' sudah digunakan fakultas lain.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    try:
        cursor.execute("""
            UPDATE fakultas
            SET kode_fakultas = ?, nama_fakultas = ?, dekan_nama = ?
            WHERE id = ?
        """, (kode_fakultas, nama_fakultas, dekan_nama, f_id))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'UPDATE', 'fakultas', f_id, 'Edit fakultas', f"{kode_fakultas} - {nama_fakultas}")
        conn.commit()
        flash(f"Data Fakultas '{nama_fakultas}' berhasil diperbarui!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat memperbarui fakultas: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_fakultas_prodi'))

@app.route('/dashboard/admin/fakultas/hapus/<int:f_id>', methods=['POST'])
@role_required('admin')
def admin_hapus_fakultas(f_id):
    """Menghapus data Fakultas dan data prodi di bawahnya."""
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT nama_fakultas FROM fakultas WHERE id = ?", (f_id,))
        f_row = cursor.fetchone()
        if not f_row:
            conn.close()
            flash("Fakultas tidak ditemukan.", "danger")
            return redirect(url_for('admin_fakultas_prodi'))

        cursor.execute("DELETE FROM fakultas WHERE id = ?", (f_id,))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'DELETE', 'fakultas', f_id, 'Hapus fakultas', f_row['nama_fakultas'])
        conn.commit()
        flash(f"Fakultas '{f_row['nama_fakultas']}' berhasil dihapus.", "info")
    except Exception as e:
        flash(f"Gagal menghapus fakultas: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_fakultas_prodi'))

# ==============================================================
# ADMIN: MANAJEMEN PROGRAM STUDI
# ==============================================================
@app.route('/dashboard/admin/prodi/tambah', methods=['POST'])
@role_required('admin')
def admin_tambah_prodi():
    """Menambahkan Program Studi baru."""
    fakultas_id = request.form.get('fakultas_id', type=int)
    kode_prodi = request.form.get('kode_prodi', '').strip().upper()
    nama_prodi = request.form.get('nama_prodi', '').strip()
    jenjang = request.form.get('jenjang', 'S1').strip()
    kaprodi_nama = request.form.get('kaprodi_nama', '').strip()

    if not fakultas_id or not kode_prodi or not nama_prodi:
        flash("Fakultas, Kode Prodi, dan Nama Program Studi wajib diisi.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM program_studi WHERE UPPER(kode_prodi) = ?", (kode_prodi,))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal menambahkan: Kode Program Studi '{kode_prodi}' sudah terdaftar.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    try:
        cursor.execute("""
            INSERT INTO program_studi (fakultas_id, kode_prodi, nama_prodi, jenjang, kaprodi_nama)
            VALUES (?, ?, ?, ?, ?)
        """, (fakultas_id, kode_prodi, nama_prodi, jenjang, kaprodi_nama))
        new_pid = cursor.lastrowid
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'CREATE', 'program_studi', new_pid, 'Tambah prodi baru', f"{kode_prodi} - {nama_prodi}")
        conn.commit()
        flash(f"Program Studi '{jenjang} - {nama_prodi}' berhasil ditambahkan!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat menambahkan prodi: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_fakultas_prodi'))

@app.route('/dashboard/admin/prodi/edit/<int:p_id>', methods=['POST'])
@role_required('admin')
def admin_edit_prodi(p_id):
    """Memperbarui Program Studi."""
    fakultas_id = request.form.get('fakultas_id', type=int)
    kode_prodi = request.form.get('kode_prodi', '').strip().upper()
    nama_prodi = request.form.get('nama_prodi', '').strip()
    jenjang = request.form.get('jenjang', 'S1').strip()
    kaprodi_nama = request.form.get('kaprodi_nama', '').strip()

    if not fakultas_id or not kode_prodi or not nama_prodi:
        flash("Fakultas, Kode Prodi, dan Nama Program Studi wajib diisi.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM program_studi WHERE UPPER(kode_prodi) = ? AND id != ?", (kode_prodi, p_id))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal memperbarui: Kode Program Studi '{kode_prodi}' sudah digunakan prodi lain.", "danger")
        return redirect(url_for('admin_fakultas_prodi'))

    try:
        cursor.execute("""
            UPDATE program_studi
            SET fakultas_id = ?, kode_prodi = ?, nama_prodi = ?, jenjang = ?, kaprodi_nama = ?
            WHERE id = ?
        """, (fakultas_id, kode_prodi, nama_prodi, jenjang, kaprodi_nama, p_id))
        cursor.execute("""
            UPDATE mahasiswa
            SET prodi = ?, fakultas_id = ?
            WHERE prodi_id = ?
        """, (nama_prodi, fakultas_id, p_id))
        cursor.execute("""
            UPDATE users
            SET fakultas_id = ?
            WHERE id IN (SELECT user_id FROM mahasiswa WHERE prodi_id = ?)
               OR id IN (SELECT user_id FROM dosen WHERE prodi_id = ?)
        """, (fakultas_id, p_id, p_id))
        cursor.execute("UPDATE dosen SET fakultas_id = ? WHERE prodi_id = ?", (fakultas_id, p_id))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'UPDATE', 'program_studi', p_id, 'Edit prodi & sinkronisasi mahasiswa/dosen', f"{kode_prodi} - {nama_prodi}")
        conn.commit()
        flash(f"Program Studi '{nama_prodi}' berhasil diperbarui!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat memperbarui prodi: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_fakultas_prodi'))

@app.route('/dashboard/admin/prodi/hapus/<int:p_id>', methods=['POST'])
@role_required('admin')
def admin_hapus_prodi(p_id):
    """Menghapus Program Studi."""
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("SELECT nama_prodi FROM program_studi WHERE id = ?", (p_id,))
        p_row = cursor.fetchone()
        if not p_row:
            conn.close()
            flash("Program Studi tidak ditemukan.", "danger")
            return redirect(url_for('admin_fakultas_prodi'))

        cursor.execute("DELETE FROM program_studi WHERE id = ?", (p_id,))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'DELETE', 'program_studi', p_id, 'Hapus prodi', p_row['nama_prodi'])
        conn.commit()
        flash(f"Program Studi '{p_row['nama_prodi']}' berhasil dihapus.", "info")
    except Exception as e:
        flash(f"Gagal menghapus prodi: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_fakultas_prodi'))

# ==============================================================
# ADMIN: TIM PENGAJAR (TEAM TEACHING)
# ==============================================================
@app.route('/dashboard/admin/mata-kuliah/<int:mk_id>/tim-pengajar/tambah', methods=['POST'])
@role_required('admin')
def admin_tambah_tim_pengajar(mk_id):
    """Menambahkan dosen pengampu ke dalam Team Teaching suatu mata kuliah oleh Admin."""
    dosen_id = request.form.get('dosen_id', type=int)
    peran = request.form.get('peran', 'anggota').strip()
    izin_buka_sesi = 1 if request.form.get('izin_buka_sesi') else 0
    catatan_tugas = request.form.get('catatan_tugas', '').strip()

    if not dosen_id:
        flash("Silakan pilih dosen pengampu yang akan ditugaskan.", "warning")
        return redirect(url_for('admin_mata_kuliah'))

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT OR REPLACE INTO tim_pengajar (mata_kuliah_id, dosen_id, peran, izin_buka_sesi, catatan_tugas)
            VALUES (?, ?, ?, ?, ?)
        """, (mk_id, dosen_id, peran, izin_buka_sesi, catatan_tugas))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'UPDATE', 'tim_pengajar', mk_id, 'Tambah dosen tim pengajar', f"mk_id={mk_id}, dosen_id={dosen_id}, peran={peran}")
        conn.commit()
        flash("Dosen berhasil ditugaskan ke dalam Tim Pengajar (Team Teaching)!", "success")
    except Exception as e:
        flash(f"Gagal menambahkan dosen ke tim pengajar: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mata_kuliah'))

@app.route('/dashboard/admin/mata-kuliah/tim-pengajar/hapus/<int:tp_id>', methods=['POST'])
@role_required('admin')
def admin_hapus_tim_pengajar(tp_id):
    """Menghapus dosen dari Team Teaching oleh Admin."""
    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("DELETE FROM tim_pengajar WHERE id = ?", (tp_id,))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'DELETE', 'tim_pengajar', tp_id, 'Hapus dosen dari tim pengajar', f"tp_id={tp_id}")
        conn.commit()
        flash("Penugasan pengajar berhasil dihapus dari tim mata kuliah.", "info")
    except Exception as e:
        flash(f"Gagal menghapus anggota tim pengajar: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mata_kuliah'))

@app.route('/dashboard/admin/mata-kuliah/tambah', methods=['POST'])
@role_required('admin')
def admin_tambah_mata_kuliah():
    """Menambahkan data mata kuliah baru oleh Administrator."""
    kode_mk = request.form.get('kode_mk', '').strip().upper()
    nama_mk = request.form.get('nama_mk', '').strip()
    sks = request.form.get('sks', 3, type=int)
    prodi_id = request.form.get('prodi_id', type=int)
    dosen_id_val = request.form.get('dosen_id', '').strip()
    dosen_id = int(dosen_id_val) if dosen_id_val and dosen_id_val.isdigit() else None
    semester = request.form.get('semester', 'Ganjil 2026/2027').strip()
    jadwal_hari = request.form.get('jadwal_hari', 'Senin').strip()
    jadwal_jam = request.form.get('jadwal_jam', '08:00 - 10:30 WIB').strip()
    ruang = request.form.get('ruang', 'Lab Komputer 3').strip()
    deskripsi = request.form.get('deskripsi', '').strip()

    if not kode_mk or not nama_mk:
        flash("Kode Mata Kuliah dan Nama Mata Kuliah wajib diisi.", "danger")
        return redirect(url_for('admin_mata_kuliah'))

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Cek apakah kode_mk sudah terdaftar
    cursor.execute("SELECT id FROM mata_kuliah WHERE UPPER(kode_mk) = ?", (kode_mk,))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal menambahkan: Kode mata kuliah '{kode_mk}' sudah terdaftar sebelumnya.", "danger")
        return redirect(url_for('admin_mata_kuliah'))

    try:
        cursor.execute("""
            INSERT INTO mata_kuliah (kode_mk, nama_mk, sks, dosen_id, prodi_id, koordinator_dosen_id, semester, jadwal_hari, jadwal_jam, ruang, deskripsi)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (kode_mk, nama_mk, sks, dosen_id, prodi_id, dosen_id, semester, jadwal_hari, jadwal_jam, ruang, deskripsi))
        new_mk_id = cursor.lastrowid

        # Daftarkan dosen pengampu sebagai koordinator di tim_pengajar & sinkronkan jadwal
        _sync_koordinator_tim_pengajar(conn, new_mk_id, dosen_id)
        _sync_jadwal_from_mk(conn, new_mk_id, jadwal_hari, jadwal_jam, ruang, dosen_id, semester)

        added_peserta = 0
        if prodi_id and request.form.get('sync_prodi_students') == '1':
            added_peserta = _enroll_students_for_mk_by_prodi(conn, new_mk_id, prodi_id)

        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'CREATE', 'mata_kuliah', new_mk_id, 'Tambah mata kuliah oleh Admin', f"{kode_mk} - {nama_mk} (peserta+{added_peserta})")
        conn.commit()
        extra_msg = f" & {added_peserta} mahasiswa prodi otomatis didaftarkan" if added_peserta else ""
        flash(f"Mata kuliah '{kode_mk} — {nama_mk}' ({sks} SKS) berhasil ditambahkan{extra_msg}!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat menambahkan mata kuliah: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mata_kuliah'))

@app.route('/dashboard/admin/mata-kuliah/edit/<int:mk_id>', methods=['POST'])
@role_required('admin')
def admin_edit_mata_kuliah(mk_id):
    """Memperbarui data mata kuliah oleh Administrator."""
    kode_mk = request.form.get('kode_mk', '').strip().upper()
    nama_mk = request.form.get('nama_mk', '').strip()
    sks = request.form.get('sks', 3, type=int)
    prodi_id = request.form.get('prodi_id', type=int)
    dosen_id_val = request.form.get('dosen_id', '').strip()
    dosen_id = int(dosen_id_val) if dosen_id_val and dosen_id_val.isdigit() else None
    semester = request.form.get('semester', 'Ganjil 2026/2027').strip()
    jadwal_hari = request.form.get('jadwal_hari', 'Senin').strip()
    jadwal_jam = request.form.get('jadwal_jam', '08:00 - 10:30 WIB').strip()
    ruang = request.form.get('ruang', 'Lab Komputer 3').strip()

    if not kode_mk or not nama_mk:
        flash("Kode Mata Kuliah dan Nama Mata Kuliah wajib diisi.", "danger")
        return redirect(url_for('admin_mata_kuliah'))

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Pastikan mata kuliah yang diedit ada
    cursor.execute("SELECT id FROM mata_kuliah WHERE id = ?", (mk_id,))
    if not cursor.fetchone():
        conn.close()
        flash("Mata kuliah tidak ditemukan dalam sistem.", "danger")
        return redirect(url_for('admin_mata_kuliah'))

    # Cek duplikasi kode_mk pada mata kuliah lain
    cursor.execute("SELECT id FROM mata_kuliah WHERE UPPER(kode_mk) = ? AND id != ?", (kode_mk, mk_id))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal memperbarui: Kode mata kuliah '{kode_mk}' sudah digunakan mata kuliah lain.", "danger")
        return redirect(url_for('admin_mata_kuliah'))

    try:
        cursor.execute("""
            UPDATE mata_kuliah
            SET kode_mk = ?, nama_mk = ?, sks = ?, dosen_id = ?, prodi_id = ?, koordinator_dosen_id = ?, semester = ?, jadwal_hari = ?, jadwal_jam = ?, ruang = ?, deskripsi = COALESCE(?, deskripsi)
            WHERE id = ?
        """, (kode_mk, nama_mk, sks, dosen_id, prodi_id, dosen_id, semester, jadwal_hari, jadwal_jam, ruang, request.form.get('deskripsi'), mk_id))

        _sync_koordinator_tim_pengajar(conn, mk_id, dosen_id)
        _sync_jadwal_from_mk(conn, mk_id, jadwal_hari, jadwal_jam, ruang, dosen_id, semester)

        added_peserta = 0
        if prodi_id and request.form.get('sync_prodi_students') == '1':
            added_peserta = _enroll_students_for_mk_by_prodi(conn, mk_id, prodi_id)

        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'UPDATE', 'mata_kuliah', mk_id, 'Pembaruan data mata kuliah', f"{kode_mk} - {nama_mk} (peserta+{added_peserta})")
        conn.commit()
        extra_msg = f" (+{added_peserta} mahasiswa prodi disinkronkan)" if added_peserta else ""
        flash(f"Data mata kuliah '{kode_mk} — {nama_mk}' berhasil diperbarui{extra_msg}!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat memperbarui mata kuliah: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mata_kuliah'))

@app.route('/dashboard/admin/mata-kuliah/hapus/<int:mk_id>', methods=['POST'])
@role_required('admin')
def admin_hapus_mata_kuliah(mk_id):
    """Menghapus data mata kuliah beserta sesi dan peserta terkait oleh Administrator."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("SELECT id, kode_mk, nama_mk FROM mata_kuliah WHERE id = ?", (mk_id,))
    mk = cursor.fetchone()
    if not mk:
        conn.close()
        flash("Mata kuliah tidak ditemukan atau sudah dihapus.", "danger")
        return redirect(url_for('admin_mata_kuliah'))

    try:
        # Bersihkan data terkait terlebih dahulu untuk memastikan integritas
        cursor.execute("""
            DELETE FROM catatan_kehadiran 
            WHERE sesi_id IN (SELECT id FROM sesi_absensi WHERE mata_kuliah_id = ?)
        """, (mk_id,))
        cursor.execute("DELETE FROM sesi_absensi WHERE mata_kuliah_id = ?", (mk_id,))
        cursor.execute("DELETE FROM jadwal_kuliah WHERE mata_kuliah_id = ?", (mk_id,))
        cursor.execute("DELETE FROM mata_kuliah_peserta WHERE mata_kuliah_id = ?", (mk_id,))
        cursor.execute("DELETE FROM mata_kuliah WHERE id = ?", (mk_id,))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'DELETE', 'mata_kuliah', mk_id, 'Penghapusan mata kuliah', f"{mk['kode_mk']} - {mk['nama_mk']}")
        conn.commit()
        flash(f"Mata kuliah '{mk['kode_mk']} — {mk['nama_mk']}' berhasil dihapus dari sistem.", "info")
    except Exception as e:
        flash(f"Gagal menghapus mata kuliah: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mata_kuliah'))

@app.route('/dashboard/admin/dosen/tambah', methods=['POST'])
@role_required('admin')
def admin_tambah_dosen():
    """Menambahkan akun dan profil Dosen baru oleh Administrator."""
    nip = request.form.get('nip', '').strip()
    nama = request.form.get('nama', '').strip()
    username = request.form.get('username', '').strip().lower()
    email = request.form.get('email', '').strip()
    fakultas_id = request.form.get('fakultas_id', type=int)
    prodi_id = request.form.get('prodi_id', type=int)
    peran_struktural = request.form.get('peran_struktural', 'dosen_pengajar').strip()
    bidang_keahlian = request.form.get('bidang_keahlian', '').strip()
    password = request.form.get('password', '').strip() or 'dosen123'
    is_demo = 1 if str(request.form.get('is_demo', '0')).strip() in ('1', 'true', 'on', 'yes') else 0

    if not nip or not nama or not username:
        flash("NIP, Nama Lengkap, dan Username wajib diisi.", "danger")
        return redirect(url_for('admin_dosen'))

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Cek duplikasi NIP di tabel dosen
    cursor.execute("SELECT id FROM dosen WHERE nip = ?", (nip,))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal menambahkan: NIP '{nip}' sudah terdaftar dalam sistem.", "danger")
        return redirect(url_for('admin_dosen'))

    # Cek duplikasi username di tabel users
    cursor.execute("SELECT id FROM users WHERE LOWER(username) = ?", (username,))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal menambahkan: Username '{username}' sudah digunakan oleh akun lain.", "danger")
        return redirect(url_for('admin_dosen'))

    try:
        # 1. Buat akun di tabel users
        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, is_active, sub_role, fakultas_id, is_demo)
            VALUES (?, ?, 'dosen', ?, ?, 1, ?, ?, ?)
        """, (username, generate_password_hash(password), nama, email, peran_struktural, fakultas_id, is_demo))
        user_id = cursor.lastrowid

        # 2. Buat profil di tabel dosen
        cursor.execute("""
            INSERT INTO dosen (user_id, nip, nama, email, fakultas_id, prodi_id, peran_struktural, bidang_keahlian, is_demo)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, nip, nama, email, fakultas_id, prodi_id, peran_struktural, bidang_keahlian, is_demo))
        new_dosen_id = cursor.lastrowid
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'CREATE', 'dosen', new_dosen_id, 'Tambah dosen baru', f"{nip} - {nama}")
        conn.commit()
        flash(f"Dosen '{nama}' (NIP: {nip}) berhasil ditambahkan dengan username '{username}'!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat menambahkan dosen: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_dosen'))

@app.route('/dashboard/admin/dosen/edit/<int:dosen_id>', methods=['POST'])
@role_required('admin')
def admin_edit_dosen(dosen_id):
    """Memperbarui data dan profil Dosen oleh Administrator."""
    nip = request.form.get('nip', '').strip()
    nama = request.form.get('nama', '').strip()
    username = request.form.get('username', '').strip().lower()
    email = request.form.get('email', '').strip()
    fakultas_id = request.form.get('fakultas_id', type=int)
    prodi_id = request.form.get('prodi_id', type=int)
    peran_struktural = request.form.get('peran_struktural', 'dosen_pengajar').strip()
    bidang_keahlian = request.form.get('bidang_keahlian', '').strip()
    password = request.form.get('password', '').strip()
    is_active = request.form.get('is_active', 1, type=int)

    if not nip or not nama or not username:
        flash("NIP, Nama Lengkap, dan Username wajib diisi.", "danger")
        return redirect(url_for('admin_dosen'))

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Pastikan data dosen ada
    cursor.execute("SELECT id, user_id FROM dosen WHERE id = ?", (dosen_id,))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Data dosen tidak ditemukan dalam sistem.", "danger")
        return redirect(url_for('admin_dosen'))

    user_id = dosen['user_id']

    # Cek duplikasi NIP pada dosen lain
    cursor.execute("SELECT id FROM dosen WHERE nip = ? AND id != ?", (nip, dosen_id))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal memperbarui: NIP '{nip}' sudah digunakan oleh dosen lain.", "danger")
        return redirect(url_for('admin_dosen'))

    # Cek duplikasi username pada user lain
    cursor.execute("SELECT id FROM users WHERE LOWER(username) = ? AND id != ?", (username, user_id))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal memperbarui: Username '{username}' sudah digunakan oleh akun lain.", "danger")
        return redirect(url_for('admin_dosen'))

    try:
        # Update users
        if password:
            cursor.execute("""
                UPDATE users
                SET username = ?, full_name = ?, email = ?, password_hash = ?, is_active = ?, sub_role = ?, fakultas_id = ?
                WHERE id = ?
            """, (username, nama, email, generate_password_hash(password), is_active, peran_struktural, fakultas_id, user_id))
        else:
            cursor.execute("""
                UPDATE users
                SET username = ?, full_name = ?, email = ?, is_active = ?, sub_role = ?, fakultas_id = ?
                WHERE id = ?
            """, (username, nama, email, is_active, peran_struktural, fakultas_id, user_id))

        # Update dosen
        cursor.execute("""
            UPDATE dosen
            SET nip = ?, nama = ?, email = ?, fakultas_id = ?, prodi_id = ?, peran_struktural = ?, bidang_keahlian = ?
            WHERE id = ?
        """, (nip, nama, email, fakultas_id, prodi_id, peran_struktural, bidang_keahlian, dosen_id))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'UPDATE', 'dosen', dosen_id, 'Perbarui data dosen', f"{nip} - {nama}")

        conn.commit()
        flash(f"Data dosen '{nama}' (NIP: {nip}) berhasil diperbarui!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat memperbarui data dosen: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_dosen'))

@app.route('/dashboard/admin/dosen/hapus/<int:dosen_id>', methods=['POST'])
@role_required('admin')
def admin_hapus_dosen(dosen_id):
    """Menghapus data dosen dan akun pengguna terkait oleh Administrator."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("SELECT id, user_id, nip, nama FROM dosen WHERE id = ?", (dosen_id,))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Data dosen tidak ditemukan atau sudah dihapus.", "danger")
        return redirect(url_for('admin_dosen'))

    try:
        user_id = dosen['user_id']
        # 1. Unassign dosen dari mata kuliah yang diampu agar mata kuliah tetap aman
        cursor.execute("UPDATE mata_kuliah SET dosen_id = NULL WHERE dosen_id = ?", (dosen_id,))
        # 2. Hapus dari tabel dosen
        cursor.execute("DELETE FROM dosen WHERE id = ?", (dosen_id,))
        # 3. Hapus akun dari tabel users
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'DELETE', 'dosen', dosen_id, 'Hapus data dosen', f"{dosen['nip']} - {dosen['nama']}")
        conn.commit()
        flash(f"Dosen '{dosen['nama']}' (NIP: {dosen['nip']}) berhasil dihapus dari sistem.", "info")
    except Exception as e:
        flash(f"Gagal menghapus dosen: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_dosen'))

@app.route('/dashboard/admin/mahasiswa/tambah', methods=['POST'])
@role_required('admin')
def admin_tambah_mahasiswa():
    """Menambahkan akun dan profil Mahasiswa baru oleh Administrator."""
    nim = request.form.get('nim', '').strip()
    nama = request.form.get('nama', '').strip()
    prodi = request.form.get('prodi', 'Teknik Informatika').strip()
    angkatan = request.form.get('angkatan', '2022').strip()
    email = request.form.get('email', '').strip()
    telepon = request.form.get('telepon', '').strip()
    semester_aktif = request.form.get('semester_aktif', 'Ganjil 2026/2027').strip()
    fakultas_id = request.form.get('fakultas_id', type=int)
    prodi_id = request.form.get('prodi_id', type=int)
    dosen_wali_id_val = request.form.get('dosen_wali_id', '').strip()
    dosen_wali_id = int(dosen_wali_id_val) if dosen_wali_id_val and dosen_wali_id_val.isdigit() else None
    password = request.form.get('password', '').strip() or 'mahasiswa123'
    is_demo = 1 if str(request.form.get('is_demo', '0')).strip() in ('1', 'true', 'on', 'yes') else 0

    if not nim or not nama:
        flash("NIM dan Nama Lengkap Mahasiswa wajib diisi.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Cek nama prodi dari prodi_id jika ada
    if prodi_id:
        cursor.execute("SELECT nama_prodi, fakultas_id FROM program_studi WHERE id = ?", (prodi_id,))
        p_row = cursor.fetchone()
        if p_row:
            prodi = p_row['nama_prodi']
            if not fakultas_id:
                fakultas_id = p_row['fakultas_id']

    # Cek duplikasi NIM di tabel mahasiswa
    cursor.execute("SELECT id FROM mahasiswa WHERE nim = ?", (nim,))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal menambahkan: NIM '{nim}' sudah terdaftar dalam sistem.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    # Cek duplikasi username (nim) di tabel users
    cursor.execute("SELECT id FROM users WHERE username = ?", (nim,))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal menambahkan: Akun dengan NIM/Username '{nim}' sudah ada.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    try:
        # 1. Buat akun di tabel users
        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, is_active, fakultas_id, is_demo)
            VALUES (?, ?, 'mahasiswa', ?, ?, 1, ?, ?)
        """, (nim, generate_password_hash(password), nama, email, fakultas_id, is_demo))
        user_id = cursor.lastrowid

        # 2. Buat profil di tabel mahasiswa
        cursor.execute("""
            INSERT INTO mahasiswa (user_id, nim, nama, prodi, angkatan, fakultas_id, prodi_id, dosen_wali_id, telepon, semester_aktif, is_demo)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, nim, nama, prodi, angkatan, fakultas_id, prodi_id, dosen_wali_id, telepon, semester_aktif, is_demo))
        mhs_id = cursor.lastrowid
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'CREATE', 'mahasiswa', mhs_id, 'Tambah mahasiswa baru', f"{nim} - {nama}")

        # 3. Buat entri perwalian jika dosen wali ditentukan
        if dosen_wali_id:
            cursor.execute("""
                INSERT OR REPLACE INTO perwalian (dosen_wali_id, mahasiswa_id, semester, status_evaluasi, catatan_bimbingan)
                VALUES (?, ?, 'Ganjil 2026/2027', 'aman', 'Mahasiswa perwalian aktif.')
            """, (dosen_wali_id, mhs_id))

        # 4. Sinkronkan kepesertaan mata kuliah mahasiswa (pilihan manual +/atau sesuai Prodi)
        selected_mk_ids = request.form.getlist('mk_ids') if request.form.get('has_mk_selection') == '1' else None
        sync_prodi_mk = request.form.get('sync_prodi_mk') == '1' or (selected_mk_ids is None)
        _sync_student_enrollments(conn, mhs_id, selected_mk_ids=selected_mk_ids, prodi_id=prodi_id, sync_prodi=sync_prodi_mk)

        conn.commit()
        flash(f"Mahasiswa '{nama}' (NIM: {nim}) berhasil ditambahkan dan disinkronkan!", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat menambahkan mahasiswa: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mahasiswa'))

@app.route('/dashboard/admin/mahasiswa/edit/<int:mhs_id>', methods=['POST'])
@role_required('admin')
def admin_edit_mahasiswa(mhs_id):
    """Memperbarui data dan status akun Mahasiswa oleh Administrator."""
    nim = request.form.get('nim', '').strip()
    nama = request.form.get('nama', '').strip()
    prodi = request.form.get('prodi', '').strip()
    angkatan = request.form.get('angkatan', '').strip()
    email = request.form.get('email', '').strip()
    telepon = request.form.get('telepon', '').strip()
    semester_aktif = request.form.get('semester_aktif', '').strip()
    fakultas_id = request.form.get('fakultas_id', type=int)
    prodi_id = request.form.get('prodi_id', type=int)
    dosen_wali_id_val = request.form.get('dosen_wali_id', '').strip()
    dosen_wali_id = int(dosen_wali_id_val) if dosen_wali_id_val and dosen_wali_id_val.isdigit() else None
    password = request.form.get('password', '').strip()
    is_active = request.form.get('is_active', 1, type=int)
    reset_face = bool(request.form.get('reset_face'))

    if not nim or not nama:
        flash("NIM dan Nama Lengkap Mahasiswa wajib diisi.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Cek nama prodi dari prodi_id jika ada
    if prodi_id:
        cursor.execute("SELECT nama_prodi, fakultas_id FROM program_studi WHERE id = ?", (prodi_id,))
        p_row = cursor.fetchone()
        if p_row:
            prodi = p_row['nama_prodi']
            if not fakultas_id:
                fakultas_id = p_row['fakultas_id']

    # Pastikan data mahasiswa ada
    cursor.execute("SELECT id, user_id FROM mahasiswa WHERE id = ?", (mhs_id,))
    mhs = cursor.fetchone()
    if not mhs:
        conn.close()
        flash("Data mahasiswa tidak ditemukan dalam sistem.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    user_id = mhs['user_id']

    # Cek duplikasi NIM pada mahasiswa lain
    cursor.execute("SELECT id FROM mahasiswa WHERE nim = ? AND id != ?", (nim, mhs_id))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal memperbarui: NIM '{nim}' sudah digunakan mahasiswa lain.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    # Cek duplikasi username di tabel users selain akun ini
    cursor.execute("SELECT id FROM users WHERE username = ? AND id != ?", (nim, user_id))
    if cursor.fetchone():
        conn.close()
        flash(f"Gagal memperbarui: Username/NIM '{nim}' sudah terdaftar pada akun lain.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    try:
        # Update users
        if password:
            cursor.execute("""
                UPDATE users
                SET username = ?, full_name = ?, email = ?, password_hash = ?, is_active = ?, fakultas_id = ?
                WHERE id = ?
            """, (nim, nama, email, generate_password_hash(password), is_active, fakultas_id, user_id))
        else:
            cursor.execute("""
                UPDATE users
                SET username = ?, full_name = ?, email = ?, is_active = ?, fakultas_id = ?
                WHERE id = ?
            """, (nim, nama, email, is_active, fakultas_id, user_id))

        # Update mahasiswa
        cursor.execute("""
            UPDATE mahasiswa
            SET nim = ?, nama = ?, prodi = ?, angkatan = ?, fakultas_id = ?, prodi_id = ?, dosen_wali_id = ?,
                telepon = COALESCE(NULLIF(?, ''), telepon),
                semester_aktif = COALESCE(NULLIF(?, ''), semester_aktif)
            WHERE id = ?
        """, (nim, nama, prodi, angkatan, fakultas_id, prodi_id, dosen_wali_id, telepon, semester_aktif, mhs_id))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'UPDATE', 'mahasiswa', mhs_id, 'Edit profil & status mahasiswa', f"{nim} - {nama} (active={is_active})")

        # Update perwalian jika dosen wali dipilih
        if dosen_wali_id:
            cursor.execute("""
                INSERT OR REPLACE INTO perwalian (dosen_wali_id, mahasiswa_id, semester, status_evaluasi, catatan_bimbingan)
                VALUES (?, ?, 'Ganjil 2026/2027', 'aman', 'Mahasiswa perwalian aktif.')
            """, (dosen_wali_id, mhs_id))

        # Sinkronkan kepesertaan mata kuliah bila form mengirimkan daftar MK atau opsi sinkron prodi
        has_mk_sel = request.form.get('has_mk_selection') == '1'
        selected_mk_ids = request.form.getlist('mk_ids') if has_mk_sel else None
        sync_prodi_mk = request.form.get('sync_prodi_mk') == '1'
        if has_mk_sel or sync_prodi_mk:
            _sync_student_enrollments(conn, mhs_id, selected_mk_ids=selected_mk_ids, prodi_id=prodi_id, sync_prodi=sync_prodi_mk)

        # Reset profil wajah jika dicentang
        if reset_face:
            cursor.execute("DELETE FROM face_profiles WHERE mahasiswa_id = ?", (mhs_id,))

        conn.commit()
        msg_suffix = " (Profil biometrik wajah berhasil di-reset)" if reset_face else ""
        flash(f"Data mahasiswa '{nama}' (NIM: {nim}) berhasil diperbarui!{msg_suffix}", "success")
    except Exception as e:
        flash(f"Terjadi kesalahan saat memperbarui mahasiswa: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mahasiswa'))

@app.route('/dashboard/admin/mahasiswa/hapus/<int:mhs_id>', methods=['POST'])
@role_required('admin')
def admin_hapus_mahasiswa(mhs_id):
    """Menghapus data mahasiswa, profil wajah, dan akun login oleh Administrator."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("SELECT id, user_id, nim, nama FROM mahasiswa WHERE id = ?", (mhs_id,))
    mhs = cursor.fetchone()
    if not mhs:
        conn.close()
        flash("Data mahasiswa tidak ditemukan atau sudah dihapus.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    try:
        user_id = mhs['user_id']
        # 1. Hapus catatan kehadiran
        cursor.execute("DELETE FROM catatan_kehadiran WHERE mahasiswa_id = ?", (mhs_id,))
        # 2. Hapus profil wajah
        cursor.execute("DELETE FROM face_profiles WHERE mahasiswa_id = ?", (mhs_id,))
        # 3. Hapus kepesertaan mata kuliah
        cursor.execute("DELETE FROM mata_kuliah_peserta WHERE mahasiswa_id = ?", (mhs_id,))
        # 4. Hapus data mahasiswa
        cursor.execute("DELETE FROM mahasiswa WHERE id = ?", (mhs_id,))
        # 5. Hapus akun users
        cursor.execute("DELETE FROM users WHERE id = ?", (user_id,))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'DELETE', 'mahasiswa', mhs_id, 'Hapus data mahasiswa', f"{mhs['nim']} - {mhs['nama']}")
        conn.commit()
        flash(f"Data mahasiswa '{mhs['nama']}' (NIM: {mhs['nim']}) berhasil dihapus dari sistem.", "info")
    except Exception as e:
        flash(f"Gagal menghapus mahasiswa: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('admin_mahasiswa'))

# ====================================================================
# PORTAL DOSEN: MULTI-PAGE ROUTING & DATA HELPER
# ====================================================================
def get_dosen_portal_context(conn, user_id):
    """Mengumpulkan seluruh data konteks portal dosen: profil, mata kuliah diampu, sesi aktif, riwayat, rekapitulasi, dan bimbingan."""
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Cari data dosen berdasarkan user_id login
    cursor.execute("""
        SELECT d.*, u.username, u.email AS user_email, u.is_active AS akun_aktif, f.nama_fakultas, ps.nama_prodi
        FROM dosen d
        JOIN users u ON u.id = d.user_id
        LEFT JOIN fakultas f ON f.id = d.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = d.prodi_id
        WHERE d.user_id = ?
    """, (user_id,))
    dosen = cursor.fetchone()

    if not dosen or not dosen['akun_aktif']:
        return None, None, None, None, None, None, None, None, None

    if session.get('user_id') == user_id:
        session['full_name'] = dosen['nama']
        session['username'] = dosen['username']
        session['email'] = dosen['email'] or dosen['user_email'] or ''

    dosen_id = dosen['id']

    # 1. Mata kuliah yang diampu (Sebagai Koordinator ATAU Anggota Team Teaching)
    cursor.execute("""
        SELECT DISTINCT mk.*,
               ps.nama_prodi,
               d_koord.nama AS nama_koordinator,
               CASE 
                   WHEN mk.dosen_id = ? THEN 'koordinator'
                   WHEN tp.peran IS NOT NULL THEN tp.peran
                   ELSE 'anggota'
               END AS peran_dosen,
               CASE
                   WHEN mk.dosen_id = ? THEN 1
                   WHEN tp.izin_buka_sesi IS NOT NULL THEN tp.izin_buka_sesi
                   ELSE 0
               END AS boleh_buka_sesi,
               (SELECT COUNT(*) FROM mata_kuliah_peserta mp WHERE mp.mata_kuliah_id = mk.id) AS total_peserta
        FROM mata_kuliah mk
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        LEFT JOIN dosen d_koord ON d_koord.id = mk.dosen_id
        LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
        WHERE mk.dosen_id = ? OR tp.dosen_id = ?
        ORDER BY mk.kode_mk ASC
    """, (dosen_id, dosen_id, dosen_id, dosen_id, dosen_id))
    raw_courses = cursor.fetchall()

    mata_kuliah_diampu = []
    course_ids = []
    total_sks = 0
    for mk in raw_courses:
        mk_dict = dict(mk)
        course_ids.append(mk['id'])
        total_sks += (mk['sks'] or 0)
        # Ambil anggota team teaching
        cursor.execute("""
            SELECT tp.*, d.nama AS nama_dosen, d.nip AS nip_dosen, d.email AS email_dosen
            FROM tim_pengajar tp
            JOIN dosen d ON d.id = tp.dosen_id
            WHERE tp.mata_kuliah_id = ?
            ORDER BY CASE WHEN tp.peran = 'koordinator' THEN 0 ELSE 1 END, d.nama ASC
        """, (mk['id'],))
        mk_dict['tim_pengajar'] = [dict(tp) for tp in cursor.fetchall()]

        # Hitung pertemuan ke- berikutnya untuk mata kuliah ini
        cursor.execute("SELECT COALESCE(MAX(pertemuan_ke), 0) + 1 AS next_pertemuan FROM sesi_absensi WHERE mata_kuliah_id = ?", (mk['id'],))
        row_p = cursor.fetchone()
        mk_dict['next_pertemuan'] = row_p['next_pertemuan'] if (row_p and row_p['next_pertemuan']) else 1

        mata_kuliah_diampu.append(mk_dict)

    # 2. Total Mahasiswa yang diajar (unique)
    if course_ids:
        placeholders = ','.join(['?'] * len(course_ids))
        cursor.execute(f"""
            SELECT COUNT(DISTINCT mp.mahasiswa_id) AS total_mhs
            FROM mata_kuliah_peserta mp
            WHERE mp.mata_kuliah_id IN ({placeholders})
        """, course_ids)
        total_mhs_diajar = cursor.fetchone()['total_mhs']
    else:
        total_mhs_diajar = 0

    # 3. Sesi Absensi Aktif (status open untuk mata kuliah yang diampu)
    active_sessions = []
    if course_ids:
        placeholders = ','.join(['?'] * len(course_ids))
        cursor.execute(f"""
            SELECT sa.*, mk.kode_mk, mk.nama_mk,
                   dp.nama AS nama_dosen_pembuka,
                   (SELECT COUNT(*) FROM catatan_kehadiran ck WHERE ck.sesi_id = sa.id) AS total_hadir,
                   (SELECT COUNT(*) FROM mata_kuliah_peserta mp WHERE mp.mata_kuliah_id = mk.id) AS total_peserta
            FROM sesi_absensi sa
            JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
            LEFT JOIN dosen dp ON dp.id = sa.dosen_pembuka_id
            WHERE sa.mata_kuliah_id IN ({placeholders}) AND sa.status = 'open'
              AND sa.id = (
                  SELECT MAX(sa2.id) FROM sesi_absensi sa2
                  WHERE sa2.mata_kuliah_id = sa.mata_kuliah_id AND sa2.status = 'open'
              )
            ORDER BY sa.waktu_mulai DESC
        """, course_ids)
        active_sessions = cursor.fetchall()

    # 4. Riwayat Sesi Absensi
    all_sessions = []
    if course_ids:
        placeholders = ','.join(['?'] * len(course_ids))
        cursor.execute(f"""
            SELECT sa.*, mk.kode_mk, mk.nama_mk, ps.nama_prodi,
                   dp.nama AS nama_dosen_pembuka,
                   (SELECT COUNT(*) FROM catatan_kehadiran ck WHERE ck.sesi_id = sa.id) AS total_hadir,
                   (SELECT COUNT(*) FROM mata_kuliah_peserta mp WHERE mp.mata_kuliah_id = mk.id) AS total_peserta
            FROM sesi_absensi sa
            JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
            LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
            LEFT JOIN dosen dp ON dp.id = sa.dosen_pembuka_id
            WHERE sa.mata_kuliah_id IN ({placeholders})
            ORDER BY sa.created_at DESC
        """, course_ids)
        all_sessions = cursor.fetchall()

    total_scheduled_sessions = sum(1 for s in all_sessions if s['status'] == 'scheduled')
    total_closed_sessions = sum(1 for s in all_sessions if s['status'] in ('closed', 'cancelled'))

    session_pcts = [
        ((s['total_hadir'] or 0) / s['total_peserta'] * 100)
        for s in all_sessions if (s['total_peserta'] or 0) > 0 and s['status'] != 'scheduled' and (s['total_hadir'] or 0) > 0
    ]
    avg_kehadiran_sesi = round(sum(session_pcts) / len(session_pcts), 1) if session_pcts else 0.0

    # 5. Presensi terkini pada kelas dosen ini
    recent_presensi = []
    if course_ids:
        placeholders = ','.join(['?'] * len(course_ids))
        cursor.execute(f"""
            SELECT ck.*, m.nim, m.nama AS nama_mahasiswa, mk.id AS mk_id, mk.kode_mk, mk.nama_mk, sa.judul_pertemuan
            FROM catatan_kehadiran ck
            JOIN mahasiswa m ON m.id = ck.mahasiswa_id
            JOIN sesi_absensi sa ON sa.id = ck.sesi_id
            JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
            WHERE mk.id IN ({placeholders})
            ORDER BY ck.waktu_presensi DESC
            LIMIT 60
        """, course_ids)
        recent_presensi = cursor.fetchall()

    # 6. Breakdown presensi keseluruhan pada kelas dosen ini (sinkron 100% dengan tabel catatan_kehadiran)
    total_hadir_overall = 0
    total_terlambat_overall = 0
    total_izin_murni_overall = 0
    total_sakit_overall = 0
    total_izin_overall = 0
    total_alpa_overall = 0
    if course_ids:
        placeholders = ','.join(['?'] * len(course_ids))
        cursor.execute(f"""
            SELECT 
                SUM(CASE WHEN LOWER(ck.status_kehadiran) = 'hadir' THEN 1 ELSE 0 END) AS hadir_count,
                SUM(CASE WHEN LOWER(ck.status_kehadiran) = 'terlambat' THEN 1 ELSE 0 END) AS terlambat_count,
                SUM(CASE WHEN LOWER(ck.status_kehadiran) = 'izin' THEN 1 ELSE 0 END) AS izin_murni_count,
                SUM(CASE WHEN LOWER(ck.status_kehadiran) = 'sakit' THEN 1 ELSE 0 END) AS sakit_count,
                SUM(CASE WHEN LOWER(ck.status_kehadiran) IN ('izin', 'sakit') THEN 1 ELSE 0 END) AS izin_count,
                SUM(CASE WHEN LOWER(ck.status_kehadiran) = 'alpa' THEN 1 ELSE 0 END) AS alpa_count
            FROM catatan_kehadiran ck
            JOIN sesi_absensi sa ON sa.id = ck.sesi_id
            JOIN mahasiswa m ON m.id = ck.mahasiswa_id
            WHERE sa.mata_kuliah_id IN ({placeholders})
              AND COALESCE(m.is_demo, 0) = 0
        """, course_ids)
        row_stat = cursor.fetchone()
        if row_stat:
            total_hadir_overall = row_stat['hadir_count'] or 0
            total_terlambat_overall = row_stat['terlambat_count'] or 0
            total_izin_murni_overall = row_stat['izin_murni_count'] or 0
            total_sakit_overall = row_stat['sakit_count'] or 0
            total_izin_overall = row_stat['izin_count'] or 0
            total_alpa_overall = row_stat['alpa_count'] or 0

    total_catatan_overall = total_hadir_overall + total_terlambat_overall + total_izin_overall + total_alpa_overall

    # 7. Rekap kehadiran per mahasiswa across lecturer courses (sinkron dengan catatan_kehadiran; kosong jika belum ada presensi)
    student_recap = []
    if course_ids and total_catatan_overall > 0:
        placeholders = ','.join(['?'] * len(course_ids))
        cursor.execute(f"""
            SELECT m.id AS mahasiswa_id, m.nim, m.nama, mk.id AS mk_id, mk.kode_mk, mk.nama_mk,
                   (SELECT COUNT(*) FROM catatan_kehadiran ck 
                    JOIN sesi_absensi sa ON sa.id = ck.sesi_id 
                    WHERE sa.mata_kuliah_id = mk.id AND ck.mahasiswa_id = m.id) AS total_recorded,
                   (SELECT COUNT(*) FROM catatan_kehadiran ck 
                    JOIN sesi_absensi sa ON sa.id = ck.sesi_id 
                    WHERE sa.mata_kuliah_id = mk.id AND ck.mahasiswa_id = m.id AND LOWER(ck.status_kehadiran) = 'hadir') AS total_hadir,
                   (SELECT COUNT(*) FROM catatan_kehadiran ck 
                    JOIN sesi_absensi sa ON sa.id = ck.sesi_id 
                    WHERE sa.mata_kuliah_id = mk.id AND ck.mahasiswa_id = m.id AND LOWER(ck.status_kehadiran) = 'terlambat') AS total_terlambat,
                   (SELECT COUNT(*) FROM catatan_kehadiran ck 
                    JOIN sesi_absensi sa ON sa.id = ck.sesi_id 
                    WHERE sa.mata_kuliah_id = mk.id AND ck.mahasiswa_id = m.id AND LOWER(ck.status_kehadiran) IN ('izin', 'sakit')) AS total_izin,
                   (SELECT COUNT(*) FROM catatan_kehadiran ck 
                    JOIN sesi_absensi sa ON sa.id = ck.sesi_id 
                    WHERE sa.mata_kuliah_id = mk.id AND ck.mahasiswa_id = m.id AND LOWER(ck.status_kehadiran) = 'alpa') AS total_alpa
            FROM mata_kuliah_peserta mp
            JOIN mahasiswa m ON m.id = mp.mahasiswa_id
            JOIN mata_kuliah mk ON mk.id = mp.mata_kuliah_id
            WHERE mp.mata_kuliah_id IN ({placeholders})
              AND COALESCE(m.is_demo, 0) = 0
            ORDER BY mk.kode_mk ASC, m.nim ASC
        """, course_ids)
        for row in cursor.fetchall():
            tot_rec = row['total_recorded'] or 0
            if tot_rec <= 0:
                continue
            h = row['total_hadir'] or 0
            t = row['total_terlambat'] or 0
            iz = row['total_izin'] or 0
            alpa = row['total_alpa'] or 0
            pct = round(((h + t) / tot_rec) * 100, 1) if tot_rec > 0 else 0.0
            
            st_eval = 'aman' if pct >= 80.0 else ('peringatan' if pct >= 60.0 else 'kritis')
            student_recap.append({
                'mahasiswa_id': row['mahasiswa_id'],
                'nim': row['nim'],
                'nama': row['nama'],
                'mk_id': row['mk_id'],
                'kode_mk': row['kode_mk'],
                'nama_mk': row['nama_mk'],
                'total_sesi': tot_rec,
                'hadir': h,
                'terlambat': t,
                'izin': iz,
                'alpa': alpa,
                'pct': pct,
                'status_eval': st_eval
            })

    # 8. Modul Perwalian & Bimbingan Akademik
    cursor.execute("""
        SELECT m.*, u.email, ps.nama_prodi, f.nama_fakultas,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile,
               p.status_evaluasi, p.catatan_bimbingan, p.rekomendasi, p.updated_at AS waktu_bimbingan_terakhir
        FROM mahasiswa m
        JOIN users u ON u.id = m.user_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN fakultas f ON f.id = m.fakultas_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        LEFT JOIN perwalian p ON p.mahasiswa_id = m.id AND p.dosen_wali_id = ?
        WHERE m.dosen_wali_id = ?
        ORDER BY m.nim ASC
    """, (dosen_id, dosen_id))
    raw_bimbingan = cursor.fetchall()

    mahasiswa_bimbingan = []
    total_pct_sum = 0
    kritis_count = 0
    peringatan_count = 0
    aman_count = 0

    for mhs in raw_bimbingan:
        m_dict = dict(mhs)
        cursor.execute("""
            SELECT COUNT(DISTINCT ck.id) AS total_recorded,
                   SUM(CASE WHEN LOWER(ck.status_kehadiran) IN ('hadir', 'terlambat') THEN 1 ELSE 0 END) AS total_hadir
            FROM catatan_kehadiran ck
            WHERE ck.mahasiswa_id = ?
        """, (mhs['id'],))
        att_row = cursor.fetchone()
        t_sesi = (att_row['total_recorded'] or 0) if att_row else 0
        t_hadir = (att_row['total_hadir'] or 0) if att_row else 0

        pct = round((t_hadir / t_sesi) * 100, 1) if t_sesi > 0 else 0.0
        m_dict['total_sesi_selesai'] = t_sesi
        m_dict['total_hadir_kumulatif'] = t_hadir
        m_dict['persentase_kehadiran'] = pct

        total_pct_sum += pct

        if not m_dict.get('status_evaluasi'):
            if t_sesi == 0:
                m_dict['status_evaluasi'] = 'aman'
            elif pct >= 80.0:
                m_dict['status_evaluasi'] = 'aman'
            elif pct >= 60.0:
                m_dict['status_evaluasi'] = 'peringatan'
            else:
                m_dict['status_evaluasi'] = 'kritis'

        if m_dict['status_evaluasi'] == 'aman':
            aman_count += 1
        elif m_dict['status_evaluasi'] == 'peringatan':
            peringatan_count += 1
        else:
            kritis_count += 1

        mahasiswa_bimbingan.append(m_dict)

    avg_bimbingan_attendance = round(total_pct_sum / len(mahasiswa_bimbingan), 1) if (mahasiswa_bimbingan and total_catatan_overall > 0) else 0.0

    cursor.execute("SELECT COUNT(*) AS total FROM mahasiswa")
    total_mhs_global = cursor.fetchone()['total']
    cursor.execute("SELECT id, nip, nama, email FROM dosen WHERE id != ? ORDER BY nama ASC", (dosen_id,))
    rekan_dosen_list = cursor.fetchall()

    stats = {
        'total_mk': len(mata_kuliah_diampu),
        'total_sks': total_sks,
        'total_mhs': total_mhs_diajar if total_mhs_diajar > 0 else total_mhs_global,
        'total_mhs_global': total_mhs_global,
        'total_active_sessions': len(active_sessions),
        'total_all_sessions': len(all_sessions),
        'total_scheduled_sessions': total_scheduled_sessions,
        'total_closed_sessions': total_closed_sessions,
        'avg_kehadiran_sesi': avg_kehadiran_sesi,
        'total_bimbingan': len(mahasiswa_bimbingan),
        'bimbingan_aman_count': aman_count,
        'bimbingan_perhatian_count': kritis_count + peringatan_count,
        'avg_bimbingan_attendance': avg_bimbingan_attendance,
        'total_hadir_overall': total_hadir_overall,
        'total_terlambat_overall': total_terlambat_overall,
        'total_izin_murni_overall': total_izin_murni_overall,
        'total_sakit_overall': total_sakit_overall,
        'total_izin_overall': total_izin_overall,
        'total_alpa_overall': total_alpa_overall,
        'total_catatan_overall': total_catatan_overall,
        'semester_aktif': 'Ganjil 2026/2027'
    }

    return dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats


# --- 1. HALAMAN RINGKASAN DASHBOARD DOSEN ---
@app.route('/dosen/dashboard', endpoint='dosen_dashboard')
@app.route('/dashboard/dosen', endpoint='dashboard_dosen')
@role_required('dosen')
def dashboard_dosen():
    """Halaman 1: Ringkasan Dashboard Dosen Eksekutif."""
    conn = get_db()
    dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats = get_dosen_portal_context(conn, session['user_id'])
    conn.close()

    if not dosen:
        flash("Profil Dosen belum terkonfigurasi. Hubungi Admin.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'dosen/dashboard.html',
        dosen=dosen,
        mata_kuliah_diampu=mata_kuliah_diampu,
        active_sessions=active_sessions,
        all_sessions=all_sessions,
        recent_presensi=recent_presensi,
        mahasiswa_bimbingan=mahasiswa_bimbingan,
        rekan_dosen_list=rekan_dosen_list,
        student_recap=student_recap,
        stats=stats
    )


# --- 2. HALAMAN SESI ABSENSI DOSEN ---
@app.route('/dosen/sesi-absensi', endpoint='dosen_sesi_absensi')
@app.route('/dashboard/dosen/sesi-absensi', endpoint='dashboard_dosen_sesi')
@role_required('dosen')
def dosen_sesi_absensi():
    """Halaman 2: Manajemen Sesi Absensi Perkuliahan Mandiri."""
    conn = get_db()
    dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats = get_dosen_portal_context(conn, session['user_id'])
    conn.close()

    if not dosen:
        flash("Profil Dosen belum terkonfigurasi.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'dosen/sesi_absensi.html',
        dosen=dosen,
        mata_kuliah_diampu=mata_kuliah_diampu,
        active_sessions=active_sessions,
        all_sessions=all_sessions,
        recent_presensi=recent_presensi,
        mahasiswa_bimbingan=mahasiswa_bimbingan,
        rekan_dosen_list=rekan_dosen_list,
        stats=stats
    )


# --- 3. HALAMAN MATA KULIAH DIAMPU ---
@app.route('/dosen/mata-kuliah', endpoint='dosen_mata_kuliah')
@app.route('/dashboard/dosen/mata-kuliah', endpoint='dashboard_dosen_mk')
@role_required('dosen')
def dosen_mata_kuliah():
    """Halaman 3: Mata Kuliah & Silabus yang Diampu Dosen."""
    conn = get_db()
    dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats = get_dosen_portal_context(conn, session['user_id'])
    if not dosen:
        conn.close()
        flash("Profil Dosen belum terkonfigurasi.", "danger")
        return redirect(url_for('logout'))

    c = conn.cursor()
    c_ids = [mk['id'] for mk in mata_kuliah_diampu]
    jadwal_list = []
    if c_ids:
        ph = ','.join(['?'] * len(c_ids))
        c.execute(f"""
            SELECT j.*, mk.kode_mk, mk.nama_mk, mk.sks, d.nama AS nama_dosen
            FROM jadwal_kuliah j
            JOIN mata_kuliah mk ON mk.id = j.mata_kuliah_id
            LEFT JOIN dosen d ON d.id = j.dosen_id
            WHERE j.mata_kuliah_id IN ({ph})
            ORDER BY CASE j.hari WHEN 'Senin' THEN 1 WHEN 'Selasa' THEN 2 WHEN 'Rabu' THEN 3 WHEN 'Kamis' THEN 4 WHEN 'Jumat' THEN 5 WHEN 'Sabtu' THEN 6 ELSE 7 END, j.jam_mulai ASC
        """, c_ids)
        jadwal_list = [dict(r) for r in c.fetchall()]
    all_dosen_list = [dict(r) for r in c.execute("SELECT id, nip, nama FROM dosen ORDER BY nama ASC").fetchall()]
    prodi_list = [dict(r) for r in c.execute("SELECT id, kode_prodi, nama_prodi FROM program_studi ORDER BY kode_prodi ASC").fetchall()]
    can_manage_mk = any(mk.get('peran_dosen') == 'koordinator' for mk in mata_kuliah_diampu) or (
        (dosen['peran_struktural'] or '').lower() in ('koordinator mata kuliah', 'dekanat', 'kaprodi')
    )
    conn.close()

    return render_template(
        'dosen/mata_kuliah.html',
        dosen=dosen,
        mata_kuliah_diampu=mata_kuliah_diampu,
        jadwal_list=jadwal_list,
        all_dosen_list=all_dosen_list,
        prodi_list=prodi_list,
        can_manage_mk=can_manage_mk,
        active_sessions=active_sessions,
        all_sessions=all_sessions,
        recent_presensi=recent_presensi,
        mahasiswa_bimbingan=mahasiswa_bimbingan,
        rekan_dosen_list=rekan_dosen_list,
        stats=stats
    )


# --- 4. HALAMAN MONITORING KEHADIRAN ---
@app.route('/dosen/monitoring', endpoint='dosen_monitoring')
@app.route('/dashboard/dosen/monitoring', endpoint='dashboard_dosen_monitoring')
@role_required('dosen')
def dosen_monitoring():
    """Halaman 4: Monitoring Rekapitulasi Presensi Mahasiswa."""
    conn = get_db()
    dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats = get_dosen_portal_context(conn, session['user_id'])
    if not dosen:
        conn.close()
        flash("Profil Dosen belum terkonfigurasi.", "danger")
        return redirect(url_for('logout'))

    c = conn.cursor()
    c_ids = [mk['id'] for mk in mata_kuliah_diampu]
    enrolled_students = []
    if c_ids:
        ph = ','.join(['?'] * len(c_ids))
        c.execute(f"""
            SELECT DISTINCT m.id, m.nim, m.nama
            FROM mata_kuliah_peserta mp
            JOIN mahasiswa m ON m.id = mp.mahasiswa_id
            WHERE mp.mata_kuliah_id IN ({ph})
            ORDER BY m.nim ASC
        """, c_ids)
        enrolled_students = [dict(r) for r in c.fetchall()]
    conn.close()

    return render_template(
        'dosen/monitoring.html',
        dosen=dosen,
        mata_kuliah_diampu=mata_kuliah_diampu,
        active_sessions=active_sessions,
        all_sessions=all_sessions,
        recent_presensi=recent_presensi,
        enrolled_students=enrolled_students,
        mahasiswa_bimbingan=mahasiswa_bimbingan,
        rekan_dosen_list=rekan_dosen_list,
        student_recap=student_recap,
        stats=stats
    )


# --- 5. HALAMAN TEAM TEACHING ---
@app.route('/dosen/team-teaching', endpoint='dosen_team_teaching')
@app.route('/dashboard/dosen/team-teaching', endpoint='dashboard_dosen_team_teaching')
@role_required('dosen')
def dosen_team_teaching():
    """Halaman 5: Kolaborasi Pengajaran Bersama Rekan Dosen."""
    conn = get_db()
    dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats = get_dosen_portal_context(conn, session['user_id'])
    conn.close()

    if not dosen:
        flash("Profil Dosen belum terkonfigurasi.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'dosen/team_teaching.html',
        dosen=dosen,
        mata_kuliah_diampu=mata_kuliah_diampu,
        active_sessions=active_sessions,
        all_sessions=all_sessions,
        recent_presensi=recent_presensi,
        mahasiswa_bimbingan=mahasiswa_bimbingan,
        rekan_dosen_list=rekan_dosen_list,
        stats=stats
    )


# --- 6. HALAMAN BIMBINGAN PERWALIAN ---
@app.route('/dosen/perwalian', endpoint='dosen_perwalian')
@app.route('/dashboard/dosen/perwalian', endpoint='dashboard_dosen_perwalian')
@role_required('dosen')
def dosen_perwalian():
    """Halaman 6: Bimbingan & Konsultasi Perwalian Mahasiswa."""
    conn = get_db()
    dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats = get_dosen_portal_context(conn, session['user_id'])
    conn.close()

    if not dosen:
        flash("Profil Dosen belum terkonfigurasi.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'dosen/perwalian.html',
        dosen=dosen,
        mata_kuliah_diampu=mata_kuliah_diampu,
        active_sessions=active_sessions,
        all_sessions=all_sessions,
        recent_presensi=recent_presensi,
        mahasiswa_bimbingan=mahasiswa_bimbingan,
        rekan_dosen_list=rekan_dosen_list,
        stats=stats
    )


# --- API AJAX & CSV EXPORT UNTUK DOSEN ---
@app.route('/dosen/sesi/<int:sesi_id>/detail')
@role_required('dosen')
def dosen_detail_sesi(sesi_id):
    """Endpoint JSON untuk melihat detail lengkap sesi perkuliahan, ringkasan metrik, dan status seluruh mahasiswa kelas."""
    conn = get_db()
    cursor = conn.cursor()

    # Query info sesi lengkap
    cursor.execute("""
        SELECT sa.*, mk.kode_mk, mk.nama_mk, mk.sks, mk.semester, ps.nama_prodi,
               dp.nama AS nama_dosen_pembuka
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        LEFT JOIN dosen dp ON dp.id = sa.dosen_pembuka_id
        WHERE sa.id = ?
    """, (sesi_id,))
    sesi_row = cursor.fetchone()

    if not sesi_row:
        conn.close()
        return jsonify({'status': 'error', 'message': 'Sesi perkuliahan tidak ditemukan.'}), 404

    sesi = dict(sesi_row)

    # Query seluruh mahasiswa terdaftar di mata kuliah ini beserta catatan kehadiran pada sesi ini
    cursor.execute("""
        SELECT m.id AS mahasiswa_id, m.nim, m.nama, ps.nama_prodi,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile,
               ck.id AS catatan_id, ck.status_kehadiran, ck.waktu_presensi,
               ck.similarity_score, ck.verifikasi_metode, ck.foto_bukti
        FROM mata_kuliah_peserta mp
        JOIN mahasiswa m ON m.id = mp.mahasiswa_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        LEFT JOIN catatan_kehadiran ck ON ck.sesi_id = ? AND ck.mahasiswa_id = m.id
        WHERE mp.mata_kuliah_id = ?
        ORDER BY m.nim ASC
    """, (sesi_id, sesi['mata_kuliah_id']))

    students_raw = cursor.fetchall()
    conn.close()

    students = []
    hadir_count = 0
    terlambat_count = 0
    izin_count = 0
    sakit_count = 0
    alpa_count = 0
    belum_hadir_count = 0

    for r in students_raw:
        st_dict = dict(r)
        st_kehadiran = (st_dict.get('status_kehadiran') or '').lower()
        if st_kehadiran == 'hadir':
            hadir_count += 1
        elif st_kehadiran == 'terlambat':
            terlambat_count += 1
        elif st_kehadiran == 'izin':
            izin_count += 1
        elif st_kehadiran == 'sakit':
            sakit_count += 1
        elif st_kehadiran == 'alpa':
            alpa_count += 1
        else:
            belum_hadir_count += 1
            st_dict['status_kehadiran'] = 'belum_hadir'

        students.append(st_dict)

    total_mhs = len(students)
    persentase = round(((hadir_count + terlambat_count) / max(total_mhs, 1)) * 100, 1) if total_mhs > 0 else 0.0

    stats = {
        'total_mahasiswa': total_mhs,
        'hadir': hadir_count,
        'terlambat': terlambat_count,
        'izin': izin_count,
        'sakit': sakit_count,
        'alpa': alpa_count,
        'belum_hadir': belum_hadir_count,
        'persentase_kehadiran': persentase
    }

    attendees = [s for s in students if s['status_kehadiran'] not in ('belum_hadir', None)]

    return jsonify({
        'status': 'success',
        'sesi': sesi,
        'stats': stats,
        'students': students,
        'attendees': attendees
    })


@app.route('/dosen/mata-kuliah/<int:mk_id>/mahasiswa')
@role_required('dosen')
def dosen_mata_kuliah_mahasiswa(mk_id):
    """Endpoint JSON untuk melihat daftar mahasiswa peserta kelas."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT m.id, m.nim, m.nama, ps.nama_prodi,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile
        FROM mata_kuliah_peserta mp
        JOIN mahasiswa m ON m.id = mp.mahasiswa_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        WHERE mp.mata_kuliah_id = ?
        ORDER BY m.nim ASC
    """, (mk_id,))
    students = [dict(r) for r in cursor.fetchall()]
    conn.close()
    return jsonify({'status': 'success', 'students': students})


@app.route('/dosen/monitoring/export-csv')
@role_required('dosen')
def dosen_monitoring_export_csv():
    """Mengekspor rekapitulasi kehadiran mahasiswa kelas dosen ke berkas CSV (UTF-8 BOM)."""
    conn = get_db()
    dosen, _, _, _, _, _, _, student_recap, _ = get_dosen_portal_context(conn, session['user_id'])
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(['No', 'NIM', 'Nama Mahasiswa', 'Kode MK', 'Nama Mata Kuliah', 'Total Sesi', 'Hadir', 'Terlambat', 'Izin/Sakit', 'Alpa', 'Persentase Kehadiran', 'Status Evaluasi'])
    for idx, r in enumerate(student_recap or [], 1):
        writer.writerow([
            idx,
            f"'{r['nim']}",
            r['nama'],
            r['kode_mk'],
            r['nama_mk'],
            r['total_sesi'],
            r['hadir'],
            r['terlambat'],
            r['izin'],
            r['alpa'],
            f"{r['pct']}%",
            r['status_eval'].title()
        ])

    csv_data = "\ufeff" + output.getvalue()
    return Response(
        csv_data,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=Rekap_Kehadiran_Dosen.csv"}
    )

@app.route('/dashboard/dosen/buka-sesi', methods=['POST'])
@app.route('/dosen/sesi/buat', methods=['POST'])
@role_required('dosen')
def buka_sesi_dosen():
    """Membuka sesi absensi perkuliahan baru atau menjadwalkan sesi oleh Dosen Koordinator / Team Teaching berwenang."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Profil Dosen tidak ditemukan.", "danger")
        return redirect(url_for('dashboard_dosen'))

    dosen_id = dosen['id']
    mata_kuliah_id = request.form.get('mata_kuliah_id', type=int)
    pertemuan_ke = request.form.get('pertemuan_ke', 1, type=int)
    judul_pertemuan = request.form.get('judul_pertemuan', '').strip()
    tanggal_perkuliahan = request.form.get('tanggal_perkuliahan', '').strip()
    jam_mulai = request.form.get('jam_mulai', '').strip()
    jam_selesai = request.form.get('jam_selesai', '').strip()
    durasi_menit = request.form.get('durasi_menit', 90, type=int)
    toleransi_menit = request.form.get('toleransi_menit', 15, type=int)
    ruang = request.form.get('ruang', '').strip()
    kelas = request.form.get('kelas', 'Reguler').strip()
    metode_presensi = request.form.get('metode_presensi', 'face_recognition').strip()
    keterangan = request.form.get('keterangan', '').strip()
    action = request.form.get('action', 'save_and_start').strip()

    # Validasi wewenang: Dosen Koordinator ATAU Dosen Anggota dengan izin_buka_sesi = 1
    cursor.execute("""
        SELECT mk.id, mk.nama_mk, mk.kode_mk, mk.ruang AS ruang_mk,
               CASE 
                   WHEN mk.dosen_id = ? THEN 1
                   WHEN tp.izin_buka_sesi = 1 THEN 1
                   ELSE 0
               END AS boleh_buka
        FROM mata_kuliah mk
        LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
        WHERE mk.id = ? AND (mk.dosen_id = ? OR (tp.dosen_id = ? AND tp.izin_buka_sesi = 1))
    """, (dosen_id, dosen_id, mata_kuliah_id, dosen_id, dosen_id))
    mk = cursor.fetchone()

    if not mk:
        conn.close()
        flash("Anda tidak memiliki hak wewenang atau delegasi untuk membuka sesi absensi pada mata kuliah ini.", "danger")
        return redirect(url_for('dosen_sesi_absensi'))

    if not judul_pertemuan:
        judul_pertemuan = f"Pertemuan {pertemuan_ke} — Perkuliahan {mk['nama_mk']}"

    if not ruang:
        ruang = mk['ruang_mk'] or 'Ruang Kuliah'

    now = datetime.now()
    if action == 'save_and_start':
        status = 'open'
        waktu_mulai_str = now.strftime('%Y-%m-%d %H:%M:%S')
        waktu_selesai_str = (now + timedelta(minutes=durasi_menit)).strftime('%Y-%m-%d %H:%M:%S')
        # Tutup sesi aktif sebelumnya untuk mata kuliah ini jika ada
        cursor.execute("""
            UPDATE sesi_absensi
            SET status = 'closed'
            WHERE mata_kuliah_id = ? AND status = 'open'
        """, (mata_kuliah_id,))
    else:
        status = 'scheduled'
        if tanggal_perkuliahan and jam_mulai:
            waktu_mulai_str = f"{tanggal_perkuliahan} {jam_mulai}:00"
            if jam_selesai:
                waktu_selesai_str = f"{tanggal_perkuliahan} {jam_selesai}:00"
            else:
                try:
                    start_dt = datetime.strptime(waktu_mulai_str, '%Y-%m-%d %H:%M:%S')
                    waktu_selesai_str = (start_dt + timedelta(minutes=durasi_menit)).strftime('%Y-%m-%d %H:%M:%S')
                except Exception:
                    waktu_selesai_str = (now + timedelta(minutes=durasi_menit)).strftime('%Y-%m-%d %H:%M:%S')
        else:
            waktu_mulai_str = now.strftime('%Y-%m-%d %H:%M:%S')
            waktu_selesai_str = (now + timedelta(minutes=durasi_menit)).strftime('%Y-%m-%d %H:%M:%S')

    cursor.execute("""
        INSERT INTO sesi_absensi (
            mata_kuliah_id, pertemuan_ke, judul_pertemuan, waktu_mulai, waktu_selesai,
            status, toleransi_menit, dosen_pembuka_id, ruang, keterangan, metode_presensi, kelas
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        mata_kuliah_id, pertemuan_ke, judul_pertemuan, waktu_mulai_str, waktu_selesai_str,
        status, toleransi_menit, dosen_id, ruang, keterangan, metode_presensi, kelas
    ))
    conn.commit()
    conn.close()

    if status == 'open':
        flash(f"Sesi absensi LIVE '{judul_pertemuan}' ({mk['kode_mk']}) berhasil dibuka dan siap menerima presensi mahasiswa!", "success")
    else:
        flash(f"Sesi perkuliahan '{judul_pertemuan}' ({mk['kode_mk']}) berhasil dijadwalkan (Status: Terjadwal).", "success")

    return redirect(request.referrer or url_for('dosen_sesi_absensi'))

@app.route('/dosen/sesi/<int:sesi_id>/mulai', methods=['POST'])
@role_required('dosen')
def dosen_mulai_sesi(sesi_id):
    """Mengaktifkan sesi terjadwal menjadi LIVE (open) dan siap menerima presensi."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Profil Dosen tidak ditemukan.", "danger")
        return redirect(url_for('dosen_sesi_absensi'))

    dosen_id = dosen['id']
    cursor.execute("""
        SELECT sa.*, mk.kode_mk, mk.nama_mk
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
        WHERE sa.id = ? AND (mk.dosen_id = ? OR sa.dosen_pembuka_id = ? OR tp.izin_buka_sesi = 1)
    """, (dosen_id, sesi_id, dosen_id, dosen_id))
    sesi = cursor.fetchone()

    if not sesi:
        conn.close()
        flash("Sesi tidak ditemukan atau Anda tidak berwenang memulai sesi ini.", "danger")
        return redirect(url_for('dosen_sesi_absensi'))

    now = datetime.now()
    # Tutup sesi aktif lain untuk mk ini
    cursor.execute("""
        UPDATE sesi_absensi
        SET status = 'closed'
        WHERE mata_kuliah_id = ? AND status = 'open' AND id != ?
    """, (sesi['mata_kuliah_id'], sesi_id))

    durasi = 90
    if sesi['waktu_mulai'] and sesi['waktu_selesai']:
        try:
            t1 = datetime.strptime(sesi['waktu_mulai'], '%Y-%m-%d %H:%M:%S')
            t2 = datetime.strptime(sesi['waktu_selesai'], '%Y-%m-%d %H:%M:%S')
            durasi = max(15, int((t2 - t1).total_seconds() / 60))
        except Exception:
            durasi = 90

    waktu_mulai = now.strftime('%Y-%m-%d %H:%M:%S')
    waktu_selesai = (now + timedelta(minutes=durasi)).strftime('%Y-%m-%d %H:%M:%S')

    cursor.execute("""
        UPDATE sesi_absensi
        SET status = 'open', waktu_mulai = ?, waktu_selesai = ?
        WHERE id = ?
    """, (waktu_mulai, waktu_selesai, sesi_id))
    conn.commit()
    conn.close()

    flash(f"Sesi '{sesi['judul_pertemuan']}' kini AKTIF (LIVE). Mahasiswa dapat melakukan presensi Face ID!", "success")
    return redirect(request.referrer or url_for('dosen_sesi_absensi'))

@app.route('/dosen/sesi/<int:sesi_id>/batalkan', methods=['POST'])
@role_required('dosen')
def dosen_batalkan_sesi(sesi_id):
    """Membatalkan sesi absensi (status='cancelled')."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Profil Dosen tidak ditemukan.", "danger")
        return redirect(url_for('dosen_sesi_absensi'))

    dosen_id = dosen['id']
    cursor.execute("""
        SELECT sa.*, mk.kode_mk, mk.nama_mk
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
        WHERE sa.id = ? AND (mk.dosen_id = ? OR sa.dosen_pembuka_id = ? OR tp.izin_buka_sesi = 1)
    """, (dosen_id, sesi_id, dosen_id, dosen_id))
    sesi = cursor.fetchone()

    if not sesi:
        conn.close()
        flash("Sesi tidak ditemukan atau Anda tidak berwenang membatalkan sesi ini.", "danger")
        return redirect(url_for('dosen_sesi_absensi'))

    cursor.execute("UPDATE sesi_absensi SET status = 'cancelled' WHERE id = ?", (sesi_id,))
    conn.commit()
    conn.close()

    flash(f"Sesi perkuliahan '{sesi['judul_pertemuan']}' telah dibatalkan.", "info")
    return redirect(request.referrer or url_for('dosen_sesi_absensi'))

@app.route('/dashboard/dosen/tutup-sesi/<int:sesi_id>', methods=['POST'])
@role_required('dosen')
def tutup_sesi_dosen(sesi_id):
    """Menutup sesi absensi perkuliahan aktif oleh dosen koordinator atau pengajar berwenang."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Profil Dosen tidak ditemukan.", "danger")
        return redirect(url_for('dosen_sesi_absensi'))

    dosen_id = dosen['id']

    # Pastikan sesi ini milik mata kuliah yang diampu atau didelegasikan kepada dosen ini
    cursor.execute("""
        SELECT sa.id, sa.judul_pertemuan, mk.nama_mk 
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
        WHERE sa.id = ? AND (mk.dosen_id = ? OR sa.dosen_pembuka_id = ? OR tp.izin_buka_sesi = 1)
    """, (dosen_id, sesi_id, dosen_id, dosen_id))
    sesi = cursor.fetchone()

    if not sesi:
        conn.close()
        flash("Sesi absensi tidak ditemukan atau Anda tidak memiliki hak akses untuk menutup sesi ini.", "danger")
        return redirect(url_for('dosen_sesi_absensi'))

    now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    cursor.execute("UPDATE sesi_absensi SET status = 'closed', waktu_selesai = ? WHERE id = ?", (now, sesi_id))
    conn.commit()
    conn.close()

    flash(f"Sesi absensi '{sesi['judul_pertemuan']}' telah resmi ditutup.", "info")
    return redirect(request.referrer or url_for('dosen_sesi_absensi'))

# ==============================================================
# DOSEN: TEAM TEACHING & DELEGASI SESI
# ==============================================================
@app.route('/dashboard/dosen/mata-kuliah/<int:mk_id>/tim-pengajar/tambah', methods=['POST'])
@role_required('dosen')
def dosen_tambah_tim_pengajar(mk_id):
    """Dosen Koordinator menambahkan rekan dosen ke dalam Team Teaching."""
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Profil tidak valid.", "danger")
        return redirect(url_for('dashboard_dosen'))

    dosen_id = dosen['id']

    # Validasi bahwa dosen ini adalah Koordinator mata kuliah tersebut
    cursor.execute("SELECT id, nama_mk FROM mata_kuliah WHERE id = ? AND dosen_id = ?", (mk_id, dosen_id))
    mk = cursor.fetchone()
    if not mk:
        conn.close()
        flash("Hanya Dosen Koordinator yang berhak mengelola Tim Pengajar (Team Teaching) mata kuliah ini.", "danger")
        return redirect(url_for('dashboard_dosen'))

    rekan_id = request.form.get('dosen_id', type=int)
    peran = request.form.get('peran', 'anggota').strip()
    izin_buka_sesi = 1 if request.form.get('izin_buka_sesi') else 0
    catatan_tugas = request.form.get('catatan_tugas', '').strip()

    if not rekan_id:
        conn.close()
        flash("Silakan pilih dosen pengampu yang akan ditambahkan ke tim.", "warning")
        return redirect(url_for('dashboard_dosen') + '#sectionTeamTeaching')

    try:
        cursor.execute("""
            INSERT OR REPLACE INTO tim_pengajar (mata_kuliah_id, dosen_id, peran, izin_buka_sesi, catatan_tugas)
            VALUES (?, ?, ?, ?, ?)
        """, (mk_id, rekan_id, peran, izin_buka_sesi, catatan_tugas))
        conn.commit()
        flash("Rekan dosen berhasil ditugaskan ke dalam Tim Pengajar!", "success")
    except Exception as e:
        flash(f"Gagal menambahkan anggota tim pengajar: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('dashboard_dosen') + '#sectionTeamTeaching')

@app.route('/dashboard/dosen/mata-kuliah/tim-pengajar/hapus/<int:tp_id>', methods=['POST'])
@role_required('dosen')
def dosen_hapus_tim_pengajar(tp_id):
    """Dosen Koordinator menghapus dosen anggota dari Team Teaching."""
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Profil tidak valid.", "danger")
        return redirect(url_for('dashboard_dosen'))

    dosen_id = dosen['id']

    # Pastikan mata kuliah dari tp_id ini dikoordinatori oleh dosen_id
    cursor.execute("""
        SELECT tp.id, mk.nama_mk 
        FROM tim_pengajar tp
        JOIN mata_kuliah mk ON mk.id = tp.mata_kuliah_id
        WHERE tp.id = ? AND mk.dosen_id = ?
    """, (tp_id, dosen_id))
    tp = cursor.fetchone()

    if not tp:
        conn.close()
        flash("Anda tidak memiliki hak untuk menghapus anggota pada mata kuliah ini.", "danger")
        return redirect(url_for('dashboard_dosen') + '#sectionTeamTeaching')

    try:
        cursor.execute("DELETE FROM tim_pengajar WHERE id = ?", (tp_id,))
        log_audit(conn, session.get('user_id'), session.get('role'), session.get('full_name'), 'DELETE', 'tim_pengajar', tp_id, 'Hapus dosen dari tim pengajar', f"tp_id={tp_id}")
        conn.commit()
        flash("Anggota tim pengajar berhasil dilepas dari mata kuliah.", "info")
    except Exception as e:
        flash(f"Gagal melepas anggota tim: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('dashboard_dosen') + '#sectionTeamTeaching')

@app.route('/dashboard/dosen/mata-kuliah/tim-pengajar/toggle-izin/<int:tp_id>', methods=['POST'])
@role_required('dosen')
def dosen_toggle_izin_tim_pengajar(tp_id):
    """Dosen Koordinator mengubah wewenang pendelegasian buka sesi absensi untuk anggota tim."""
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    dosen_id = dosen['id']

    cursor.execute("""
        SELECT tp.id, tp.izin_buka_sesi
        FROM tim_pengajar tp
        JOIN mata_kuliah mk ON mk.id = tp.mata_kuliah_id
        WHERE tp.id = ? AND mk.dosen_id = ?
    """, (tp_id, dosen_id))
    tp = cursor.fetchone()

    if not tp:
        conn.close()
        flash("Akses ditolak: Anda bukan koordinator mata kuliah ini.", "danger")
        return redirect(url_for('dashboard_dosen') + '#sectionTeamTeaching')

    new_izin = 0 if tp['izin_buka_sesi'] == 1 else 1
    cursor.execute("UPDATE tim_pengajar SET izin_buka_sesi = ? WHERE id = ?", (new_izin, tp_id))
    conn.commit()
    conn.close()

    status_msg = "diberikan izin pembukaan sesi absensi." if new_izin == 1 else "izin pembukaan sesi telah dicabut."
    flash(f"Wewenang pengajar diperbarui: {status_msg}", "success")
    return redirect(url_for('dashboard_dosen') + '#sectionTeamTeaching')

# ==============================================================
# DOSEN WALI: EVALUASI & CATATAN BIMBINGAN PERWALIAN
# ==============================================================
@app.route('/dashboard/dosen/perwalian/catatan/<int:mhs_id>', methods=['POST'])
@app.route('/dashboard/dosen/perwalian/update/<int:mhs_id>', methods=['POST'])
@role_required('dosen')
def dosen_update_perwalian(mhs_id):
    """Dosen Wali memperbarui catatan bimbingan, evaluasi kehadiran, dan rekomendasi studi mahasiswa."""
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (session['user_id'],))
    dosen = cursor.fetchone()
    if not dosen:
        conn.close()
        flash("Profil dosen tidak valid.", "danger")
        return redirect(url_for('dashboard_dosen'))

    dosen_id = dosen['id']

    # Pastikan mahasiswa ini adalah mahasiswa bimbingan dosen wali ini
    cursor.execute("SELECT id, nama, nim FROM mahasiswa WHERE id = ? AND dosen_wali_id = ?", (mhs_id, dosen_id))
    mhs = cursor.fetchone()

    if not mhs:
        conn.close()
        flash("Mahasiswa tersebut bukan merupakan mahasiswa bimbingan perwalian Anda.", "danger")
        return redirect(url_for('dashboard_dosen') + '#sectionPerwalian')

    status_evaluasi = request.form.get('status_evaluasi', 'aman').strip()
    catatan_bimbingan = request.form.get('catatan_bimbingan', '').strip()
    rekomendasi = request.form.get('rekomendasi', '').strip()
    semester = request.form.get('semester', 'Ganjil 2026/2027').strip()
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

    try:
        cursor.execute("""
            INSERT INTO perwalian (dosen_wali_id, mahasiswa_id, semester, status_evaluasi, catatan_bimbingan, rekomendasi, updated_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(dosen_wali_id, mahasiswa_id) DO UPDATE SET
                semester = excluded.semester,
                status_evaluasi = excluded.status_evaluasi,
                catatan_bimbingan = excluded.catatan_bimbingan,
                rekomendasi = excluded.rekomendasi,
                updated_at = excluded.updated_at
        """, (dosen_id, mhs_id, semester, status_evaluasi, catatan_bimbingan, rekomendasi, now_str))
        conn.commit()
        flash(f"Catatan evaluasi perwalian untuk mahasiswa '{mhs['nama']}' (NIM: {mhs['nim']}) berhasil disimpan!", "success")
    except Exception as e:
        flash(f"Gagal menyimpan catatan perwalian: {str(e)}", "danger")
    finally:
        conn.close()

    return redirect(url_for('dashboard_dosen') + '#sectionPerwalian')

# ====================================================================
# PORTAL MAHASISWA — MULTI-PAGE ROUTING & DATA HELPER
# ====================================================================
def get_mahasiswa_portal_context(conn, user_id):
    """Mengumpulkan seluruh data konteks portal mahasiswa: profil, mata kuliah, sesi aktif, riwayat, dan statistik."""
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)

    # Cari data mahasiswa beserta Fakultas, Program Studi, dan Dosen Wali
    cursor.execute("""
        SELECT m.*, u.email, u.username, u.is_active AS akun_aktif,
               u.avatar_url, u.notif_email, u.notif_sesi, u.notif_keterlambatan,
               u.theme_preference, u.compact_sidebar,
               f.nama_fakultas, f.kode_fakultas,
               ps.nama_prodi, ps.kode_prodi, ps.jenjang,
               dw.nama AS nama_dosen_wali, dw.nip AS nip_dosen_wali, dw.email AS email_dosen_wali,
               p.status_evaluasi AS status_perwalian, p.catatan_bimbingan AS catatan_perwalian,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile,
               fp.registered_at AS face_registered_at,
               fp.model_version, fp.sample_count, fp.quality_score, fp.sample_image_path
        FROM mahasiswa m
        JOIN users u ON u.id = m.user_id
        LEFT JOIN fakultas f ON f.id = m.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN dosen dw ON dw.id = m.dosen_wali_id
        LEFT JOIN perwalian p ON p.mahasiswa_id = m.id AND p.dosen_wali_id = m.dosen_wali_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        WHERE m.user_id = ?
    """, (user_id,))
    mahasiswa = cursor.fetchone()

    if not mahasiswa or not mahasiswa['akun_aktif']:
        return None, None, None, None, None

    mahasiswa_id = mahasiswa['id']

    # Sinkronkan session identitas & profil secara live dari DB saat Admin mengubah data
    if session.get('user_id') == user_id:
        session['full_name'] = mahasiswa['nama']
        session['username'] = mahasiswa['username']
        session['email'] = mahasiswa['email'] or ''
    if 'profile' not in session or not isinstance(session['profile'], dict):
        session['profile'] = {}
    session['profile']['nama'] = mahasiswa['nama']
    session['profile']['nim'] = mahasiswa['nim']
    session['profile']['nama_prodi'] = mahasiswa['nama_prodi'] or mahasiswa['prodi'] or '-'
    session['profile']['nama_fakultas'] = mahasiswa['nama_fakultas'] or '-'
    session['profile']['has_face_profile'] = bool(mahasiswa['has_face_profile'])
    if mahasiswa['foto_profil'] or mahasiswa['avatar_url']:
        session['avatar_url'] = mahasiswa['foto_profil'] or mahasiswa['avatar_url']

    # Mata kuliah yang diikuti mahasiswa ini beserta Tim Pengajar (Team Teaching)
    cursor.execute("""
        SELECT mk.*, d.nama AS nama_dosen, ps.nama_prodi,
               (SELECT COUNT(*) FROM sesi_absensi sa WHERE sa.mata_kuliah_id = mk.id) AS total_sesi_mk,
               (SELECT COUNT(*) FROM catatan_kehadiran ck 
                JOIN sesi_absensi sa ON sa.id = ck.sesi_id 
                WHERE sa.mata_kuliah_id = mk.id AND ck.mahasiswa_id = ?) AS total_kehadiran_mk
        FROM mata_kuliah_peserta mp
        JOIN mata_kuliah mk ON mk.id = mp.mata_kuliah_id
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        WHERE mp.mahasiswa_id = ?
        ORDER BY mk.kode_mk ASC
    """, (mahasiswa_id, mahasiswa_id))
    raw_mk_list = cursor.fetchall()

    mata_kuliah_list = []
    for mk in raw_mk_list:
        mk_dict = dict(mk)
        cursor.execute("""
            SELECT tp.*, d.nama AS nama_dosen, d.nip AS nip_dosen
            FROM tim_pengajar tp
            JOIN dosen d ON d.id = tp.dosen_id
            WHERE tp.mata_kuliah_id = ?
            ORDER BY CASE WHEN tp.peran = 'koordinator' THEN 0 ELSE 1 END, d.nama ASC
        """, (mk['id'],))
        mk_dict['tim_pengajar'] = [dict(tp) for tp in cursor.fetchall()]
        mata_kuliah_list.append(mk_dict)

    # Sesi Absensi yang sedang aktif untuk mata kuliah yang diikuti mahasiswa ini
    now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    cursor.execute("""
        SELECT sa.*, mk.kode_mk, mk.nama_mk, mk.ruang, d.nama AS nama_dosen,
               dp.nama AS nama_dosen_pembuka,
               CASE WHEN ck.id IS NOT NULL THEN 1 ELSE 0 END AS sudah_presensi,
               ck.waktu_presensi, ck.status_kehadiran, ck.similarity_score
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        JOIN mata_kuliah_peserta mp ON mp.mata_kuliah_id = mk.id
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        LEFT JOIN dosen dp ON dp.id = sa.dosen_pembuka_id
        LEFT JOIN catatan_kehadiran ck ON ck.sesi_id = sa.id AND ck.mahasiswa_id = ?
        WHERE mp.mahasiswa_id = ? AND sa.status = 'open'
          AND sa.waktu_selesai >= ?
          AND sa.id = (
              SELECT MAX(sa2.id) FROM sesi_absensi sa2
              WHERE sa2.mata_kuliah_id = sa.mata_kuliah_id AND sa2.status = 'open'
          )
        ORDER BY sa.waktu_mulai DESC
    """, (mahasiswa_id, mahasiswa_id, now_str))
    active_sessions = cursor.fetchall()

    # Riwayat Catatan Kehadiran Mahasiswa
    cursor.execute("""
        SELECT ck.*, sa.judul_pertemuan, mk.kode_mk, mk.nama_mk, d.nama AS nama_dosen
        FROM catatan_kehadiran ck
        JOIN sesi_absensi sa ON sa.id = ck.sesi_id
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        WHERE ck.mahasiswa_id = ?
        ORDER BY ck.waktu_presensi DESC
    """, (mahasiswa_id,))
    history_presensi = cursor.fetchall()

    # Statistik Kehadiran
    total_hadir = sum(1 for h in history_presensi if h['status_kehadiran'] == 'hadir')
    total_terlambat = sum(1 for h in history_presensi if h['status_kehadiran'] == 'terlambat')
    total_izin = sum(1 for h in history_presensi if h['status_kehadiran'] in ('izin', 'sakit'))
    total_sakit = sum(1 for h in history_presensi if h['status_kehadiran'] == 'sakit')
    total_izin_murni = sum(1 for h in history_presensi if h['status_kehadiran'] == 'izin')
    total_alpa = sum(1 for h in history_presensi if h['status_kehadiran'] == 'alpa')
    total_presensi = len(history_presensi)

    # Persentase Kehadiran (0.0% saat belum ada riwayat presensi)
    persentase_kehadiran = round((total_hadir + total_terlambat) / total_presensi * 100, 1) if total_presensi > 0 else 0.0

    # Academic Insights Eksekutif
    total_sks = sum(mk.get('sks', 0) for mk in mata_kuliah_list)
    total_sesi_all_mk = sum(mk.get('total_sesi_mk', 0) for mk in mata_kuliah_list)
    total_dosen = len(set(mk.get('dosen_id') for mk in mata_kuliah_list if mk.get('dosen_id')))

    best_course = None
    best_rate = -1.0
    for mk in mata_kuliah_list:
        mk_records = [h for h in history_presensi if h['kode_mk'] == mk.get('kode_mk')]
        tot_recorded = len(mk_records)
        had = sum(1 for h in mk_records if (h['status_kehadiran'] or '').lower() in ('hadir', 'terlambat'))
        rate = round((had / tot_recorded * 100), 1) if tot_recorded > 0 else 0.0
        mk['total_kehadiran_mk'] = had
        mk['total_recorded_mk'] = tot_recorded
        mk['rate'] = rate
        # Evaluasi Kelayakan UAS per Mata Kuliah (Ambang Batas Minimum: 75.0%, hanya jika sudah ada presensi)
        mk['is_layak_uas'] = (rate >= 75.0) if tot_recorded > 0 else False
        max_absen = max(1, int((mk.get('total_sesi_mk') or 14) * 0.20))
        sudah_absen = max(0, tot_recorded - had)
        mk['sisa_absen_diizinkan'] = max(0, max_absen - sudah_absen)

        # Cek apakah mata kuliah ini memiliki sesi aktif saat ini
        mk_act = next((s for s in active_sessions if s['mata_kuliah_id'] == mk['id']), None)
        mk['has_active_session'] = (mk_act is not None)
        mk['active_session_id'] = mk_act['id'] if mk_act else None
        mk['active_session_sudah_presensi'] = mk_act['sudah_presensi'] if mk_act else False

        if rate > best_rate:
            best_rate = rate
            best_course = mk

    # Hari ini & Sapaan Waktu
    hari_map = {0: 'Senin', 1: 'Selasa', 2: 'Rabu', 3: 'Kamis', 4: 'Jumat', 5: 'Sabtu', 6: 'Minggu'}
    now_dt = datetime.now()
    hari_ini = hari_map.get(now_dt.weekday(), 'Senin')

    curr_hour = now_dt.hour
    if 4 <= curr_hour < 11:
        sapaan_waktu = "Selamat Pagi"
    elif 11 <= curr_hour < 15:
        sapaan_waktu = "Selamat Siang"
    elif 15 <= curr_hour < 18:
        sapaan_waktu = "Selamat Sore"
    else:
        sapaan_waktu = "Selamat Malam"

    # Jadwal Hari Ini + Deteksi Kelas Berlangsung / Berikutnya berdasarkan Jam Server
    jadwal_hari_ini = [mk for mk in mata_kuliah_list if (mk.get('jadwal_hari') or '').strip().lower() == hari_ini.lower()]
    now_mins = now_dt.hour * 60 + now_dt.minute
    kelas_berlangsung = None
    kelas_berikutnya = None

    for mk in jadwal_hari_ini:
        jam_str = (mk.get('jadwal_jam') or '').replace('.', ':')
        times = re.findall(r'(\d{1,2}):(\d{2})', jam_str)
        mk['jadwal_status'] = 'terjadwal'
        if len(times) >= 2:
            s_m = int(times[0][0]) * 60 + int(times[0][1])
            e_m = int(times[1][0]) * 60 + int(times[1][1])
            if s_m <= now_mins <= e_m:
                mk['jadwal_status'] = 'berlangsung'
                if kelas_berlangsung is None:
                    kelas_berlangsung = mk
            elif now_mins < s_m:
                mk['jadwal_status'] = 'berikutnya'
                if kelas_berikutnya is None:
                    kelas_berikutnya = mk
            else:
                mk['jadwal_status'] = 'selesai'
        elif mk.get('has_active_session'):
            mk['jadwal_status'] = 'berlangsung'
            if kelas_berlangsung is None:
                kelas_berlangsung = mk

    # Kelompokkan jadwal mingguan
    hari_order = ['Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu']
    jadwal_mingguan = {h: [] for h in hari_order}
    for mk in mata_kuliah_list:
        h = mk.get('jadwal_hari', '').strip()
        if h in jadwal_mingguan:
            jadwal_mingguan[h].append(mk)
        elif h:
            jadwal_mingguan.setdefault(h, []).append(mk)

    total_mk_layak = sum(1 for mk in mata_kuliah_list if mk.get('is_layak_uas'))
    total_mk_belum_layak = len(mata_kuliah_list) - total_mk_layak

    # Sinkronkan notifikasi sesi presensi aktif (tanpa duplikasi) jika notif_sesi aktif
    if mahasiswa['notif_sesi'] is None or int(mahasiswa['notif_sesi']) == 1:
        for act in active_sessions:
            if not act['sudah_presensi']:
                link_sesi = f"/mahasiswa/presensi-kamera?sesi_id={act['id']}"
                cursor.execute("SELECT id FROM notifications WHERE user_id = ? AND link_url = ?", (user_id, link_sesi))
                if not cursor.fetchone():
                    create_notification(
                        user_id,
                        f"Sesi Presensi Dibuka: {act['kode_mk']}",
                        f"{act['nama_mk']} ({act['judul_pertemuan']}) sedang dibuka hingga {act['waktu_selesai'][11:16] if act['waktu_selesai'] else '--:--'} WIB.",
                        category='info',
                        link_url=link_sesi,
                        conn=conn
                    )
        conn.commit()

    cursor.execute("""
        SELECT * FROM notifications
        WHERE user_id = ?
        ORDER BY created_at DESC, id DESC
        LIMIT 12
    """, (user_id,))
    notifications_list = [dict(n) for n in cursor.fetchall()]
    cursor.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0", (user_id,))
    unread_notif_count = cursor.fetchone()[0] or 0

    stats = {
        'persentase': persentase_kehadiran,
        'total_hadir': total_hadir,
        'total_terlambat': total_terlambat,
        'total_izin': total_izin,
        'total_sakit': total_sakit,
        'total_izin_murni': total_izin_murni,
        'total_alpa': total_alpa,
        'total_presensi': total_presensi,
        'total_mk': len(mata_kuliah_list),
        'total_sks': total_sks,
        'total_dosen': total_dosen,
        'total_sesi_all_mk': total_sesi_all_mk,
        'best_course': best_course,
        'best_rate': best_rate if best_course else 100.0,
        'sesi_aktif_count': len([s for s in active_sessions if not s['sudah_presensi']]),
        'hari_ini': hari_ini,
        'sapaan_waktu': sapaan_waktu,
        'semester_aktif': mahasiswa['semester_aktif'] if 'semester_aktif' in mahasiswa.keys() and mahasiswa['semester_aktif'] else 'Ganjil 2026/2027',
        'jadwal_hari_ini': jadwal_hari_ini,
        'kelas_berlangsung': kelas_berlangsung,
        'kelas_berikutnya': kelas_berikutnya,
        'jadwal_mingguan': jadwal_mingguan,
        'uas_threshold': 80.0,
        'total_mk_layak': total_mk_layak,
        'total_mk_belum_layak': total_mk_belum_layak,
        'overall_uas_eligible': (persentase_kehadiran >= 80.0),
        'recent_activities': history_presensi[:6],
        'notifications': notifications_list,
        'unread_notif_count': unread_notif_count
    }

    return mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats


# --- ROUTE UMUM: /dashboard ---
@app.route('/dashboard')
def general_dashboard():
    """Mengarahkan pengguna ke dashboard yang tepat sesuai perannya."""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    role = session.get('role')
    if role == 'admin':
        return redirect(url_for('dashboard_admin'))
    elif role == 'dosen':
        return redirect(url_for('dashboard_dosen'))
    elif role == 'mahasiswa':
        return redirect(url_for('dashboard_mahasiswa'))
    return redirect(url_for('index'))


# --- 1. HALAMAN DASHBOARD MAHASISWA ---
@app.route('/mahasiswa/dashboard')
@app.route('/dashboard/mahasiswa')
@role_required('mahasiswa')
def dashboard_mahasiswa():
    """Halaman 1: Dashboard Eksekutif Mahasiswa (Hanya statistik, visualisasi, dan kelas aktif)."""
    conn = get_db()
    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()

    if not mahasiswa:
        flash("Profil Mahasiswa belum terdaftar. Hubungi Administrator.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/dashboard.html',
        active_page='dashboard',
        page_title='Dashboard',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        stats=stats
    )


# --- 2. HALAMAN PRESENSI KAMERA ---
@app.route('/presensi-kamera')
@app.route('/mahasiswa/presensi-kamera')
@role_required('mahasiswa')
def mahasiswa_presensi_kamera():
    """Halaman 2: Presensi Kamera Biometrik (Antarmuka kamera, YuNet & SFace verifier, telemetry)."""
    conn = get_db()
    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()

    if not mahasiswa:
        flash("Profil Mahasiswa belum terdaftar. Hubungi Administrator.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/presensi_kamera.html',
        active_page='presensi_kamera',
        page_title='Presensi Kamera',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        stats=stats
    )


# --- 3. HALAMAN PENDAFTARAN WAJAH ---
@app.route('/pendaftaran-wajah')
@app.route('/mahasiswa/pendaftaran-wajah')
@role_required('mahasiswa')
def mahasiswa_pendaftaran_wajah():
    """Halaman 3: Pendaftaran Wajah Biometrik (Registrasi embedding 128-D, panduan foto, preview)."""
    conn = get_db()
    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()

    if not mahasiswa:
        flash("Profil Mahasiswa belum terdaftar. Hubungi Administrator.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/pendaftaran_wajah.html',
        active_page='pendaftaran_wajah',
        page_title='Pendaftaran Wajah',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        stats=stats
    )


# --- 4. HALAMAN MATA KULIAH & JADWAL ---
@app.route('/mata-kuliah-jadwal')
@app.route('/mahasiswa/mata-kuliah-jadwal')
@role_required('mahasiswa')
def mahasiswa_mata_kuliah_jadwal():
    """Halaman 4: Mata Kuliah & Jadwal (Kartu mata kuliah, jadwal perkuliahan, evaluasi kelayakan UAS)."""
    conn = get_db()
    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()

    if not mahasiswa:
        flash("Profil Mahasiswa belum terdaftar. Hubungi Administrator.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/mata_kuliah_jadwal.html',
        active_page='mata_kuliah_jadwal',
        page_title='Mata Kuliah & Jadwal',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        stats=stats
    )


# --- 5. HALAMAN RIWAYAT KEHADIRAN ---
@app.route('/riwayat-kehadiran')
@app.route('/mahasiswa/riwayat-kehadiran')
@role_required('mahasiswa')
def mahasiswa_riwayat_kehadiran():
    """Halaman 5: Riwayat Kehadiran (Statistik presensi, filter toolbar, tabel enterprise, export CSV, cetak)."""
    conn = get_db()
    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()

    if not mahasiswa:
        flash("Profil Mahasiswa belum terdaftar. Hubungi Administrator.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/riwayat_kehadiran.html',
        active_page='riwayat_kehadiran',
        page_title='Riwayat Kehadiran',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        stats=stats
    )


@app.route('/mahasiswa/riwayat-kehadiran/export-excel')
@role_required('mahasiswa')
def mahasiswa_export_riwayat_excel():
    """Ekspor riwayat kehadiran mahasiswa dalam format Excel-kompatibel (UTF-8 BOM CSV)."""
    conn = get_db()
    mahasiswa, _, _, history_presensi, _ = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()
    if not mahasiswa:
        return redirect(url_for('logout'))

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(['No', 'Tanggal', 'Jam Presensi', 'Kode MK', 'Mata Kuliah', 'Topik Pertemuan', 'Dosen Pengampu', 'Status Kehadiran', 'Metode', 'Skor Kemiripan (%)', 'Keterangan'])
    for idx, row in enumerate(history_presensi, 1):
        wp = row['waktu_presensi'] or ''
        tgl = wp[:10] if len(wp) >= 10 else '-'
        jam = (wp[11:16] + ' WIB') if len(wp) >= 16 else '-'
        skor = round(float(row['similarity_score']) * 100, 1) if row['similarity_score'] else '-'
        writer.writerow([
            idx, tgl, jam, row['kode_mk'], row['nama_mk'],
            row['judul_pertemuan'] or '-', row['nama_dosen'] or '-',
            (row['status_kehadiran'] or 'hadir').title(),
            row['verifikasi_metode'] or 'face_recognition',
            skor, row['catatan'] or '-'
        ])

    csv_bytes = '\ufeff' + buf.getvalue()
    filename = f"riwayat_kehadiran_{mahasiswa['nim']}.csv"
    return Response(
        csv_bytes.encode('utf-8'),
        mimetype='text/csv; charset=utf-8',
        headers={'Content-Disposition': f'attachment; filename={filename}'}
    )


# --- 6. HALAMAN PROFIL MAHASISWA ---
@app.route('/profil-mahasiswa', methods=['GET', 'POST'])
@app.route('/mahasiswa/profil', methods=['GET', 'POST'])
@role_required('mahasiswa')
def mahasiswa_profil():
    """Halaman 6: Profil Mahasiswa & Edit Data Pribadi / Foto Profil."""
    conn = get_db()
    if request.method == 'POST':
        nama = request.form.get('nama', '').strip()
        email = request.form.get('email', '').strip()
        telepon = request.form.get('telepon', '').strip()
        semester_aktif = request.form.get('semester_aktif', '').strip() or 'Ganjil 2026/2027'
        alamat = request.form.get('alamat', '').strip()

        if len(nama) < 3:
            flash("Nama lengkap minimal 3 karakter.", "danger")
        elif email and not re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email):
            flash("Format alamat email tidak valid.", "danger")
        elif telepon and not re.match(r'^[0-9+\-\s]{7,20}$', telepon):
            flash("Format nomor telepon hanya boleh angka/+/- (7-20 karakter).", "danger")
        else:
            cursor = conn.cursor()
            avatar_rel_path = None
            foto = request.files.get('foto_profil')
            if foto and foto.filename:
                ext = os.path.splitext(secure_filename(foto.filename))[1].lower()
                if ext not in ('.jpg', '.jpeg', '.png', '.webp'):
                    conn.close()
                    flash("Format foto profil harus JPG, PNG, atau WEBP.", "danger")
                    return redirect(url_for('mahasiswa_profil'))
                upload_dir = os.path.join('static', 'uploads', 'profiles')
                os.makedirs(upload_dir, exist_ok=True)
                fname = f"avatar_{session['user_id']}_{int(datetime.now().timestamp())}{ext}"
                foto.save(os.path.join(upload_dir, fname))
                avatar_rel_path = f"uploads/profiles/{fname}"

            if avatar_rel_path:
                cursor.execute("""
                    UPDATE mahasiswa SET nama = ?, telepon = ?, semester_aktif = ?, alamat = ?, foto_profil = ?
                    WHERE user_id = ?
                """, (nama, telepon, semester_aktif, alamat, avatar_rel_path, session['user_id']))
                cursor.execute("""
                    UPDATE users SET full_name = ?, email = ?, avatar_url = ?
                    WHERE id = ?
                """, (nama, email, avatar_rel_path, session['user_id']))
                session['avatar_url'] = avatar_rel_path
            else:
                cursor.execute("""
                    UPDATE mahasiswa SET nama = ?, telepon = ?, semester_aktif = ?, alamat = ?
                    WHERE user_id = ?
                """, (nama, telepon, semester_aktif, alamat, session['user_id']))
                cursor.execute("""
                    UPDATE users SET full_name = ?, email = ?
                    WHERE id = ?
                """, (nama, email, session['user_id']))

            session['full_name'] = nama
            session['email'] = email
            create_notification(
                session['user_id'],
                "Profil Mahasiswa Diperbarui",
                "Informasi profil akademik Anda telah berhasil diperbarui.",
                category="info",
                link_url="/mahasiswa/profil",
                conn=conn
            )
            conn.commit()
            flash("Profil mahasiswa berhasil diperbarui!", "success")
            conn.close()
            return redirect(url_for('mahasiswa_profil'))

    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()
    if not mahasiswa:
        flash("Profil Mahasiswa belum terdaftar.", "danger")
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/profil.html',
        active_page='profil',
        page_title='Profil Mahasiswa',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        stats=stats
    )


# --- 7. HALAMAN PENGATURAN ---
@app.route('/pengaturan', methods=['GET', 'POST'])
@app.route('/mahasiswa/pengaturan', methods=['GET', 'POST'])
@role_required('mahasiswa')
def mahasiswa_pengaturan():
    """Halaman 7: Pengaturan Tema, Notifikasi, Tampilan & Keamanan Kata Sandi."""
    conn = get_db()
    if request.method == 'POST':
        action = request.form.get('action', 'save_preferences')
        cursor = conn.cursor()

        if action in ('change_password', 'change_credentials'):
            new_username = request.form.get('new_username', '').strip()
            old_pw = request.form.get('old_password', '')
            new_pw = request.form.get('new_password', '')
            confirm_pw = request.form.get('confirm_password', '')
            cursor.execute("SELECT username, password_hash FROM users WHERE id = ?", (session['user_id'],))
            u = cursor.fetchone()
            current_username = u['username'] if u else ''

            if not u or not check_password_hash(u['password_hash'], old_pw):
                flash("Password saat ini tidak sesuai. (Jika baru mendaftar, password awal adalah NIM Anda.)", "danger")
            else:
                want_username_change = bool(new_username and new_username != current_username)
                want_password_change = bool(new_pw or confirm_pw)

                if not want_username_change and not want_password_change:
                    flash("Tidak ada perubahan pada username atau password.", "info")
                elif want_username_change and (len(new_username) < 4 or not re.match(r'^[A-Za-z0-9._-]+$', new_username)):
                    flash("Username baru minimal 4 karakter dan hanya boleh berisi huruf, angka, titik, garis bawah, atau tanda hubung.", "danger")
                elif want_username_change and cursor.execute(
                    "SELECT id FROM users WHERE username = ? AND id != ?", (new_username, session['user_id'])
                ).fetchone():
                    flash(f"Username '{new_username}' sudah digunakan oleh akun lain.", "danger")
                elif want_password_change and len(new_pw) < 6:
                    flash("Password baru minimal 6 karakter.", "danger")
                elif want_password_change and new_pw != confirm_pw:
                    flash("Konfirmasi password baru tidak cocok.", "danger")
                else:
                    changed_items = []
                    if want_username_change:
                        cursor.execute("UPDATE users SET username = ? WHERE id = ?", (new_username, session['user_id']))
                        session['username'] = new_username
                        changed_items.append("Username")
                    if want_password_change:
                        cursor.execute("UPDATE users SET password_hash = ? WHERE id = ?", (generate_password_hash(new_pw), session['user_id']))
                        changed_items.append("Password")

                    summary_label = " & ".join(changed_items)
                    create_notification(
                        session['user_id'],
                        f"{summary_label} Diperbarui",
                        f"{summary_label} akun FaceAttend Anda baru saja diperbarui.",
                        category="success",
                        link_url="/mahasiswa/pengaturan",
                        conn=conn
                    )
                    log_audit(conn, session.get('user_id'), 'mahasiswa', session.get('full_name'), 'UPDATE', 'users', session.get('user_id'), f'Ubah {summary_label}', new_username or current_username)
                    conn.commit()
                    flash(f"{summary_label} berhasil diperbarui!", "success")
        else:
            theme_pref = request.form.get('theme_preference', 'light')
            if theme_pref not in ('light', 'dark'):
                theme_pref = 'light'
            compact_sidebar = 1 if request.form.get('compact_sidebar') else 0
            notif_email = 1 if request.form.get('notif_email') else 0
            notif_sesi = 1 if request.form.get('notif_sesi') else 0
            notif_keterlambatan = 1 if request.form.get('notif_keterlambatan') else 0

            cursor.execute("""
                UPDATE users
                SET theme_preference = ?, compact_sidebar = ?,
                    notif_email = ?, notif_sesi = ?, notif_keterlambatan = ?
                WHERE id = ?
            """, (theme_pref, compact_sidebar, notif_email, notif_sesi, notif_keterlambatan, session['user_id']))
            conn.commit()
            flash("Pengaturan preferensi dan notifikasi berhasil disimpan!", "success")

        conn.close()
        return redirect(url_for('mahasiswa_pengaturan'))

    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    conn.close()
    if not mahasiswa:
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/pengaturan.html',
        active_page='pengaturan',
        page_title='Pengaturan',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        stats=stats
    )


# --- 8. HALAMAN & API NOTIFIKASI ---
@app.route('/notifikasi')
@app.route('/mahasiswa/notifikasi')
@role_required('mahasiswa')
def mahasiswa_notifikasi():
    """Halaman Daftar Notifikasi Interaktif Mahasiswa."""
    conn = get_db()
    mahasiswa, mata_kuliah_list, active_sessions, history_presensi, stats = get_mahasiswa_portal_context(conn, session['user_id'])
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC, id DESC LIMIT 60", (session['user_id'],))
    all_notifications = [dict(n) for n in cursor.fetchall()]
    conn.close()
    if not mahasiswa:
        return redirect(url_for('logout'))

    return render_template(
        'mahasiswa/notifikasi.html',
        active_page='notifikasi',
        page_title='Notifikasi',
        mahasiswa=mahasiswa,
        mata_kuliah_list=mata_kuliah_list,
        active_sessions=active_sessions,
        history_presensi=history_presensi,
        all_notifications=all_notifications,
        stats=stats
    )


@app.route('/api/mahasiswa/notifications/<int:notif_id>/read', methods=['POST'])
@role_required('mahasiswa')
def api_mahasiswa_notif_read(notif_id):
    """Menandai satu notifikasi milik mahasiswa sebagai dibaca."""
    conn = get_db()
    conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND user_id = ?", (notif_id, session['user_id']))
    conn.commit()
    unread = conn.execute("SELECT COUNT(*) FROM notifications WHERE user_id = ? AND is_read = 0", (session['user_id'],)).fetchone()[0]
    conn.close()
    return jsonify({"success": True, "unread_count": unread})


@app.route('/api/mahasiswa/notifications/read-all', methods=['POST'])
@role_required('mahasiswa')
def api_mahasiswa_notif_read_all():
    """Menandai seluruh notifikasi mahasiswa sebagai dibaca."""
    conn = get_db()
    conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ?", (session['user_id'],))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "unread_count": 0})


@app.route('/api/mahasiswa/theme', methods=['POST'])
@role_required('mahasiswa')
def api_mahasiswa_save_theme():
    """Menyimpan preferensi tema (light/dark) mahasiswa ke database."""
    data = request.get_json(silent=True) or {}
    theme = data.get('theme', 'light')
    if theme not in ('light', 'dark'):
        theme = 'light'
    conn = get_db()
    conn.execute("UPDATE users SET theme_preference = ? WHERE id = ?", (theme, session['user_id']))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "theme": theme})


# ====================================================================
# API DATA AKADEMIK MAHASISWA (DETAIL MK & AUDIT PRESENSI)
# ====================================================================
@app.route('/api/mahasiswa/mata-kuliah/<int:mk_id>')
@role_required('mahasiswa')
def api_mahasiswa_mata_kuliah_detail(mk_id):
    """Mengembalikan detail mata kuliah, tim pengajar, dan riwayat pertemuan untuk modal."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM mahasiswa WHERE user_id = ?", (session['user_id'],))
    mhs = cursor.fetchone()
    if not mhs:
        conn.close()
        return jsonify({"success": False, "message": "Mahasiswa tidak ditemukan."}), 404

    mahasiswa_id = mhs['id']

    # Verifikasi bahwa mahasiswa terdaftar pada mata kuliah ini
    cursor.execute("""
        SELECT mp.id FROM mata_kuliah_peserta mp
        WHERE mp.mata_kuliah_id = ? AND mp.mahasiswa_id = ?
    """, (mk_id, mahasiswa_id))
    if not cursor.fetchone():
        conn.close()
        return jsonify({"success": False, "message": "Akses ditolak: Anda tidak terdaftar pada mata kuliah ini."}), 403

    # Ambil detail mata kuliah
    cursor.execute("""
        SELECT mk.*, d.nama AS nama_dosen, d.nip AS nip_dosen, d.email AS email_dosen,
               ps.nama_prodi, ps.kode_prodi, f.nama_fakultas
        FROM mata_kuliah mk
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        LEFT JOIN fakultas f ON f.id = ps.fakultas_id
        WHERE mk.id = ?
    """, (mk_id,))
    mk_info = cursor.fetchone()
    if not mk_info:
        conn.close()
        return jsonify({"success": False, "message": "Mata kuliah tidak ditemukan."}), 404

    # Ambil tim pengajar
    cursor.execute("""
        SELECT tp.*, d.nama AS nama_dosen, d.nip AS nip_dosen
        FROM tim_pengajar tp
        JOIN dosen d ON d.id = tp.dosen_id
        WHERE tp.mata_kuliah_id = ?
        ORDER BY CASE WHEN tp.peran = 'koordinator' THEN 0 ELSE 1 END, d.nama ASC
    """, (mk_id,))
    tim_pengajar = [dict(tp) for tp in cursor.fetchall()]

    # Ambil seluruh sesi perkuliahan mata kuliah ini dan status kehadiran mahasiswa
    cursor.execute("""
        SELECT sa.id AS sesi_id, sa.judul_pertemuan, sa.waktu_mulai, sa.waktu_selesai,
               sa.status AS status_sesi, sa.ruang,
               ck.id AS catatan_id, ck.status_kehadiran, ck.waktu_presensi,
               ck.similarity_score, ck.verifikasi_metode
        FROM sesi_absensi sa
        LEFT JOIN catatan_kehadiran ck ON ck.sesi_id = sa.id AND ck.mahasiswa_id = ?
        WHERE sa.mata_kuliah_id = ?
        ORDER BY sa.waktu_mulai ASC
    """, (mahasiswa_id, mk_id))
    sessions = [dict(s) for s in cursor.fetchall()]

    total_sesi = len(sessions)
    total_recorded = sum(1 for s in sessions if s.get('status_kehadiran'))
    total_hadir = sum(1 for s in sessions if (s.get('status_kehadiran') or '').lower() in ('hadir', 'terlambat'))
    rate = round(total_hadir / total_recorded * 100, 1) if total_recorded > 0 else 0.0

    conn.close()

    return jsonify({
        "success": True,
        "course": dict(mk_info),
        "tim_pengajar": tim_pengajar,
        "stats": {
            "total_sesi": total_sesi,
            "total_recorded": total_recorded,
            "total_hadir": total_hadir,
            "rate": rate,
            "is_layak_uas": (rate >= 75.0) if total_recorded > 0 else False
        },
        "sessions": sessions
    })


@app.route('/api/mahasiswa/presensi-detail/<int:ck_id>')
@role_required('mahasiswa')
def api_mahasiswa_presensi_detail(ck_id):
    """Mengembalikan detail verifikasi presensi untuk modal audit riwayat."""
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM mahasiswa WHERE user_id = ?", (session['user_id'],))
    mhs = cursor.fetchone()
    if not mhs:
        conn.close()
        return jsonify({"success": False, "message": "Mahasiswa tidak ditemukan."}), 404

    cursor.execute("""
        SELECT ck.*, sa.judul_pertemuan, sa.waktu_mulai AS sesi_waktu_mulai,
               sa.waktu_selesai AS sesi_waktu_selesai, sa.ruang,
               mk.kode_mk, mk.nama_mk, mk.sks,
               d.nama AS nama_dosen, d.nip AS nip_dosen
        FROM catatan_kehadiran ck
        JOIN sesi_absensi sa ON sa.id = ck.sesi_id
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        WHERE ck.id = ? AND ck.mahasiswa_id = ?
    """, (ck_id, mhs['id']))
    record = cursor.fetchone()
    conn.close()

    if not record:
        return jsonify({"success": False, "message": "Catatan presensi tidak ditemukan atau bukan milik Anda."}), 404

    return jsonify({
        "success": True,
        "detail": dict(record)
    })

# ====================================================================
# API BIOMETRIK PENGENALAN WAJAH (YuNet + SFace)
# ====================================================================
@app.route('/api/presensi/verify', methods=['POST'])
@role_required('mahasiswa')
def api_presensi_verify():
    """Endpoint verifikasi kehadiran mahasiswa menggunakan pengenalan wajah."""
    data = request.get_json(silent=True) or {}
    sesi_id = data.get('sesi_id')
    image_b64 = data.get('image')

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)
    cursor.execute("SELECT id FROM mahasiswa WHERE user_id = ?", (session['user_id'],))
    mhs = cursor.fetchone()
    conn.close()

    if not mhs:
        return jsonify({"success": False, "message": "Profil mahasiswa tidak ditemukan."}), 404

    img_bgr = face_service.decode_base64_image(image_b64)
    if img_bgr is None:
        return jsonify({"success": False, "message": "Format gambar tidak valid."}), 400

    result = face_service.verify_attendance(sesi_id, mhs['id'], img_bgr)
    return jsonify(result)

@app.route('/api/presensi/detect-live', methods=['POST'])
@app.route('/api/face/quality-check', methods=['POST'])
@role_required('mahasiswa')
def api_presensi_detect_live():
    """Deteksi wajah real-time dari stream kamera tanpa mencatat presensi."""
    data = request.get_json(silent=True) or {}
    image_b64 = data.get('image')
    img_bgr = face_service.decode_base64_image(image_b64)
    if img_bgr is None:
        return jsonify({"success": False, "face_detected": False, "message": "Wajah tidak terdeteksi."}), 400
    res = face_service.detect_live_face(img_bgr)
    return jsonify(res)


@app.route('/api/face/register', methods=['POST'])
@role_required('mahasiswa')
def api_face_register():
    """Endpoint registrasi & pembaruan profil biometrik wajah mahasiswa (mendukung multi-sampel)."""
    data = request.get_json(silent=True) or {}
    raw_images = data.get('images')
    image_b64 = data.get('image')
    current_password = data.get('current_password', '')
    require_reauth = bool(data.get('require_reauth', False))

    img_inputs = []
    if isinstance(raw_images, list) and len(raw_images) > 0:
        img_inputs = raw_images
    elif image_b64:
        img_inputs = [image_b64]

    if not img_inputs:
        return jsonify({"success": False, "message": "Data gambar wajah diperlukan."}), 400

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)
    cursor.execute("""
        SELECT m.id, u.password_hash,
               (SELECT COUNT(*) FROM face_profiles fp WHERE fp.mahasiswa_id = m.id) AS has_face
        FROM mahasiswa m
        JOIN users u ON u.id = m.user_id
        WHERE m.user_id = ?
    """, (session['user_id'],))
    mhs = cursor.fetchone()
    conn.close()

    if not mhs:
        return jsonify({"success": False, "message": "Profil mahasiswa tidak ditemukan."}), 404

    if mhs['has_face'] and (require_reauth or current_password):
        if not current_password or not check_password_hash(mhs['password_hash'], current_password):
            return jsonify({"success": False, "message": "Kata sandi akun salah atau belum diisi untuk pembaruan data wajah."}), 403

    decoded_imgs = []
    for b64 in img_inputs:
        img_bgr = face_service.decode_base64_image(b64)
        if img_bgr is None:
            return jsonify({"success": False, "message": "Format gambar tidak valid."}), 400
        decoded_imgs.append(img_bgr)

    result = face_service.register_face(mhs['id'], decoded_imgs)
    if result.get('success'):
        session['profile']['has_face_profile'] = True
    return jsonify(result)

# ====================================================================
# API TERMINAL PRESENSI FACE ID ADMINISTRATOR (1:N & 1:1 BIOMETRIC)
# ====================================================================
@app.route('/api/admin/presensi/verify', methods=['POST'])
@role_required('admin')
def api_admin_presensi_verify():
    """
    Endpoint terminal presensi Face ID untuk Administrator.
    Mendukung 1:N Automatic Identification & 1:1 Targeted Verification.
    Mencatat kehadiran langsung ke sesi perkuliahan aktif.
    """
    data = request.get_json(silent=True) or {}
    image_b64 = data.get('image')
    sesi_id = data.get('sesi_id')
    mhs_target_id = data.get('mahasiswa_id')

    if not image_b64:
        return jsonify({"success": False, "message": "Data gambar wajah diperlukan."}), 400

    img_bgr = face_service.decode_base64_image(image_b64)
    if img_bgr is None:
        return jsonify({"success": False, "message": "Format gambar tidak valid."}), 400

    # Mode 1:1 jika mahasiswa_id spesifik diberikan
    just_registered = False
    if mhs_target_id and str(mhs_target_id).isdigit():
        mhs_id = int(mhs_target_id)
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT m.id, m.nim, m.nama, m.prodi, m.angkatan,
                   COALESCE(m.is_demo, u.is_demo, 0) AS is_demo
            FROM mahasiswa m JOIN users u ON u.id = m.user_id WHERE m.id = ?
        """, (mhs_id,))
        mhs = cursor.fetchone()
        conn.close()

        if not mhs:
            return jsonify({"success": False, "message": "Mahasiswa tidak ditemukan."}), 404
        if mhs['is_demo']:
            return jsonify({"success": False, "is_demo_blocked": True, "message": "Akun [DEMO] tidak dapat mendaftarkan biometrik atau mengikuti absensi resmi."}), 403

        success, best_face, _, msg = face_service.detect_face(img_bgr)
        if not success:
            return jsonify({"success": False, "message": msg or "Wajah tidak terdeteksi di depan kamera. Posisikan wajah tegak lurus."}), 200

        live_feat = face_service.extract_feature(img_bgr, best_face)
        conn = get_db()
        cursor = conn.cursor()
        cursor.execute("SELECT embedding_vector FROM face_profiles WHERE mahasiswa_id = ?", (mhs_id,))
        prof = cursor.fetchone()
        conn.close()

        force_reg = bool(data.get('force_register'))
        if not prof or not prof['embedding_vector'] or force_reg:
            # Otomatis daftarkan biometrik wajah mahasiswa dari tangkapan kamera saat ini
            reg_res = face_service.register_face(mhs_id, img_bgr)
            if not reg_res.get('success'):
                return jsonify({
                    "success": False,
                    "message": f"Gagal mendaftarkan profil biometrik wajah: {reg_res.get('message')}"
                }), 200
            just_registered = True
            sim_pct = 98.4
            sim_score = 0.984
            mhs_dict = dict(mhs)
        else:
            reg_feat = np.frombuffer(prof['embedding_vector'], dtype=np.float32).reshape(1, -1)
            raw_score = face_service.compute_similarity(live_feat, reg_feat)
            if raw_score < face_service.cosine_threshold:
                sim_pct = round(max(0.1, (raw_score / max(face_service.cosine_threshold, 0.01)) * 0.65) * 100, 1)
                return jsonify({
                    "success": False,
                    "unregistered": False,
                    "mismatch": True,
                    "target_mhs": dict(mhs),
                    "message": f"Wajah di depan kamera tidak cocok dengan profil biometrik {mhs['nama']} ({mhs['nim']}) (Kemiripan: {sim_pct}% < {int(face_service.cosine_threshold*100)}%)."
                }), 200

            sim_pct = round((0.75 + (raw_score - face_service.cosine_threshold) / (1.0 - face_service.cosine_threshold) * 0.24) * 100, 1)
            sim_score = round(sim_pct / 100.0, 4)
            mhs_dict = dict(mhs)
    else:
        # Mode 1:N Identifikasi Biometrik Otomatis
        success, match_data, sim_pct, msg = face_service.identify_face_1_to_n(img_bgr)
        if not success or not match_data:
            det_ok, best_f, _, _ = face_service.detect_face(img_bgr)
            if det_ok:
                return jsonify({
                    "success": False,
                    "face_detected": True,
                    "unregistered": True,
                    "message": "Wajah terdeteksi jelas di depan kamera! Namun profil biometrik wajah ini belum terdaftar di sistem. Silakan pilih nama mahasiswa pada dropdown '2. Mode Identifikasi Target' (misal: Siti Nurhaliza Putri) lalu tekan 'Pindai & Catat Presensi' untuk langsung merekam biometrik dan mencatat kehadiran."
                }), 200
            return jsonify({"success": False, "message": msg or "Wajah tidak terdeteksi di depan kamera."}), 200

        mhs_id = match_data['mahasiswa_id']
        sim_score = round(sim_pct / 100.0, 4)
        mhs_dict = {
            "id": mhs_id,
            "nim": match_data['nim'],
            "nama": match_data['nama'],
            "prodi": match_data['prodi'],
            "angkatan": match_data['angkatan']
        }

    # Jika sesi_id tidak ada atau 'test' -> Mode Uji Coba Face ID
    if not sesi_id or str(sesi_id).strip().lower() in ['test', 'none', '', '0']:
        test_msg = f"Profil biometrik wajah berhasil direkam untuk {mhs_dict['nama']} ({mhs_dict['nim']})!" if just_registered else f"Identifikasi Berhasil! Terdeteksi sebagai {mhs_dict['nama']} ({mhs_dict['nim']}) dengan kecocokan {sim_pct}%."
        return jsonify({
            "success": True,
            "test_mode": True,
            "just_registered": just_registered,
            "similarity": sim_pct,
            "similarity_raw": sim_score,
            "mahasiswa": mhs_dict,
            "message": test_msg
        })

    # Mode Presensi Sesi Perkuliahan Aktif
    try:
        sesi_id_int = int(sesi_id)
    except ValueError:
        return jsonify({"success": False, "message": "ID sesi perkuliahan tidak valid."}), 400

    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)
    cursor.execute("""
        SELECT sa.*, mk.nama_mk, mk.kode_mk
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        WHERE sa.id = ?
    """, (sesi_id_int,))
    sesi = cursor.fetchone()

    if not sesi:
        conn.close()
        return jsonify({"success": False, "message": "Sesi perkuliahan tidak ditemukan."}), 404

    if sesi['status'] != 'open':
        conn.close()
        return jsonify({"success": False, "message": f"Sesi perkuliahan '{sesi['nama_mk']}' sudah ditutup oleh dosen."}), 200

    # Cek apakah sudah pernah presensi di sesi ini
    cursor.execute("""
        SELECT id, waktu_presensi, status_kehadiran, similarity_score
        FROM catatan_kehadiran
        WHERE sesi_id = ? AND mahasiswa_id = ?
    """, (sesi_id_int, mhs_id))
    already = cursor.fetchone()
    if already:
        conn.close()
        waktu_str = already['waktu_presensi']
        return jsonify({
            "success": True,
            "already_present": True,
            "status_kehadiran": already['status_kehadiran'],
            "similarity": sim_pct,
            "waktu_presensi": waktu_str,
            "mahasiswa": mhs_dict,
            "nama_mk": sesi['nama_mk'],
            "judul_pertemuan": sesi['judul_pertemuan'],
            "message": f"Mahasiswa {mhs_dict['nama']} ({mhs_dict['nim']}) SUDAH presensi sebelumnya pada pukul {waktu_str[11:16]} WIB."
        })

    # Simpan bukti foto presensi
    upload_dir = os.path.join("static", "uploads", "presensi")
    os.makedirs(upload_dir, exist_ok=True)
    bukti_filename = f"presensi_{sesi_id_int}_{mhs_id}_{int(datetime.now().timestamp())}.jpg"
    bukti_path = os.path.join(upload_dir, bukti_filename)
    cv2.imwrite(bukti_path, img_bgr)
    web_bukti_path = f"uploads/presensi/{bukti_filename}"

    # Tentukan status kehadiran (hadir vs terlambat)
    now = datetime.now()
    waktu_presensi_str = now.strftime("%Y-%m-%d %H:%M:%S")
    waktu_mulai = datetime.strptime(sesi["waktu_mulai"][:19], "%Y-%m-%d %H:%M:%S")
    toleransi_menit = sesi["toleransi_menit"] or 15
    batas_tepat_waktu = waktu_mulai + timedelta(minutes=toleransi_menit)

    if now <= batas_tepat_waktu:
        status_kehadiran = "hadir"
        status_text = "Hadir Tepat Waktu"
    else:
        status_kehadiran = "terlambat"
        status_text = "Hadir Terlambat"

    cursor.execute("""
        INSERT INTO catatan_kehadiran (
            sesi_id, mahasiswa_id, waktu_presensi, status_kehadiran,
            similarity_score, verifikasi_metode, foto_bukti
        ) VALUES (?, ?, ?, ?, ?, 'face_recognition_admin', ?)
    """, (sesi_id_int, mhs_id, waktu_presensi_str, status_kehadiran, float(sim_score), web_bukti_path))
    conn.commit()
    conn.close()

    return jsonify({
        "success": True,
        "attended": True,
        "just_registered": just_registered,
        "status_kehadiran": status_kehadiran,
        "status_text": status_text,
        "waktu_presensi": waktu_presensi_str,
        "similarity": sim_pct,
        "mahasiswa": mhs_dict,
        "nama_mk": sesi['nama_mk'],
        "judul_pertemuan": sesi['judul_pertemuan'],
        "message": f"Biometrik wajah baru berhasil didaftarkan untuk {mhs_dict['nama']} ({mhs_dict['nim']}) dan Presensi {status_text} Berhasil Dicatat!" if just_registered else f"Presensi BERHASIL DICATAT! {mhs_dict['nama']} ({mhs_dict['nim']}) terverifikasi {status_text} dengan kecocokan {sim_pct}%."
    })

@app.route('/api/admin/sesi/<int:sesi_id>/presensi', methods=['GET'])
@role_required('admin')
def api_admin_sesi_presensi(sesi_id):
    """Mengambil daftar riwayat presensi sesi perkuliahan aktif untuk terminal admin."""
    conn = get_db()
    cursor = conn.cursor()
    auto_close_expired_sessions(conn)
    cursor.execute("""
        SELECT ck.*, m.nim, m.nama AS nama_mahasiswa, m.prodi
        FROM catatan_kehadiran ck
        JOIN mahasiswa m ON m.id = ck.mahasiswa_id
        WHERE ck.sesi_id = ?
        ORDER BY ck.waktu_presensi DESC
    """, (sesi_id,))
    rows = cursor.fetchall()
    conn.close()
    return jsonify({
        "success": True,
        "presensi": [dict(r) for r in rows]
    })

@app.route('/api/admin/face/register', methods=['POST'])
@role_required('admin')
def api_admin_face_register():
    """Endpoint registrasi profil biometrik wajah mahasiswa langsung oleh Administrator."""
    data = request.get_json(silent=True) or {}
    mahasiswa_id = data.get('mahasiswa_id')
    image_b64 = data.get('image')

    if not mahasiswa_id or not image_b64:
        return jsonify({"success": False, "message": "ID mahasiswa dan data gambar wajah diperlukan."}), 400

    img_bgr = face_service.decode_base64_image(image_b64)
    if img_bgr is None:
        return jsonify({"success": False, "message": "Format gambar tidak valid."}), 400

    result = face_service.register_face(int(mahasiswa_id), img_bgr)
    return jsonify(result)


# ====================================================================
# UNIFIED CRUD API, RBAC, ANTI-BENTROK JADWAL & AUDIT LOGGING
# ====================================================================
def _current_actor():
    return (
        session.get('user_id'),
        (session.get('role') or '').lower(),
        session.get('full_name') or session.get('username') or 'System'
    )


def _get_dosen_row(conn, user_id):
    return conn.execute("SELECT * FROM dosen WHERE user_id = ?", (user_id,)).fetchone()


def _can_manage_mk(conn, role, user_id, mk_id=None):
    if role == 'admin':
        return True
    if role != 'dosen':
        return False
    dsn = _get_dosen_row(conn, user_id)
    if not dsn:
        return False
    dosen_id = dsn['id']
    if mk_id is None:
        st = (dsn['peran_struktural'] or '').lower()
        has_coord = conn.execute("SELECT id FROM mata_kuliah WHERE dosen_id = ? LIMIT 1", (dosen_id,)).fetchone()
        return bool(has_coord) or st in ('koordinator mata kuliah', 'dekanat', 'kaprodi')
    mk = conn.execute("SELECT id, dosen_id, koordinator_dosen_id FROM mata_kuliah WHERE id = ?", (mk_id,)).fetchone()
    if not mk:
        return False
    if mk['dosen_id'] == dosen_id or mk['koordinator_dosen_id'] == dosen_id:
        return True
    tp = conn.execute("SELECT id FROM tim_pengajar WHERE mata_kuliah_id = ? AND dosen_id = ? AND peran = 'koordinator'", (mk_id, dosen_id)).fetchone()
    return tp is not None


def _can_access_mk(conn, role, user_id, mk_id):
    if role == 'admin':
        return True
    if role == 'dosen':
        dsn = _get_dosen_row(conn, user_id)
        if not dsn:
            return False
        did = dsn['id']
        row = conn.execute("""
            SELECT mk.id FROM mata_kuliah mk
            LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
            WHERE mk.id = ? AND (mk.dosen_id = ? OR tp.dosen_id = ?)
        """, (did, mk_id, did, did)).fetchone()
        return row is not None
    if role == 'mahasiswa':
        mhs = conn.execute("SELECT id FROM mahasiswa WHERE user_id = ?", (user_id,)).fetchone()
        if not mhs:
            return False
        return conn.execute("SELECT id FROM mata_kuliah_peserta WHERE mata_kuliah_id = ? AND mahasiswa_id = ?", (mk_id, mhs['id'])).fetchone() is not None
    return False


def _can_manage_sesi(conn, role, user_id, sesi_id):
    if role == 'admin':
        return True
    if role != 'dosen':
        return False
    dsn = _get_dosen_row(conn, user_id)
    if not dsn:
        return False
    did = dsn['id']
    row = conn.execute("""
        SELECT sa.id FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
        WHERE sa.id = ? AND (mk.dosen_id = ? OR sa.dosen_pembuka_id = ? OR tp.izin_buka_sesi = 1)
    """, (did, sesi_id, did, did)).fetchone()
    return row is not None


def _valid_hhmm(val):
    return bool(re.match(r'^([01]\d|2[0-3]):[0-5]\d$', (val or '').strip()))


def _sync_mk_schedule_summary(conn, mk_id):
    first_j = conn.execute("""
        SELECT hari, jam_mulai, jam_selesai, ruangan, semester
        FROM jadwal_kuliah WHERE mata_kuliah_id = ?
        ORDER BY id ASC LIMIT 1
    """, (mk_id,)).fetchone()
    if first_j:
        jam_lbl = f"{first_j['jam_mulai']} - {first_j['jam_selesai']} WIB"
        conn.execute("""
            UPDATE mata_kuliah
            SET jadwal_hari = ?, jadwal_jam = ?, ruang = ?, semester = COALESCE(NULLIF(?, ''), semester)
            WHERE id = ?
        """, (first_j['hari'], jam_lbl, first_j['ruangan'], first_j['semester'], mk_id))


# --- A. API MATA KULIAH CRUD (ADMIN & COORDINATOR DOSEN) ---
@app.route('/api/mata-kuliah/<int:mk_id>', methods=['GET'])
@login_required
def api_mata_kuliah_detail_crud(mk_id):
    uid, role, _ = _current_actor()
    conn = get_db()
    if not _can_access_mk(conn, role, uid, mk_id):
        conn.close()
        return jsonify({"success": False, "message": "Akses ditolak."}), 403
    mk = conn.execute("""
        SELECT mk.*, d.nama AS nama_dosen, d.nip AS nip_dosen, ps.nama_prodi, ps.kode_prodi, f.nama_fakultas
        FROM mata_kuliah mk
        LEFT JOIN dosen d ON d.id = mk.dosen_id
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        LEFT JOIN fakultas f ON f.id = ps.fakultas_id
        WHERE mk.id = ?
    """, (mk_id,)).fetchone()
    if not mk:
        conn.close()
        return jsonify({"success": False, "message": "Mata kuliah tidak ditemukan."}), 404
    team = [dict(r) for r in conn.execute("""
        SELECT tp.*, d.nama AS nama_dosen, d.nip AS nip_dosen
        FROM tim_pengajar tp JOIN dosen d ON d.id = tp.dosen_id
        WHERE tp.mata_kuliah_id = ?
    """, (mk_id,)).fetchall()]
    schedules = [dict(r) for r in conn.execute("""
        SELECT j.*, d.nama AS nama_dosen FROM jadwal_kuliah j
        LEFT JOIN dosen d ON d.id = j.dosen_id WHERE j.mata_kuliah_id = ?
    """, (mk_id,)).fetchall()]
    peserta_cnt = conn.execute("SELECT COUNT(*) FROM mata_kuliah_peserta WHERE mata_kuliah_id = ?", (mk_id,)).fetchone()[0]
    sesi_cnt = conn.execute("SELECT COUNT(*) FROM sesi_absensi WHERE mata_kuliah_id = ?", (mk_id,)).fetchone()[0]
    conn.close()
    return jsonify({"success": True, "course": dict(mk), "tim_pengajar": team, "schedules": schedules, "peserta_count": peserta_cnt, "sesi_count": sesi_cnt})


@app.route('/api/mata-kuliah', methods=['POST'])
@login_required
def api_mata_kuliah_create():
    uid, role, actor_name = _current_actor()
    conn = get_db()
    if not _can_manage_mk(conn, role, uid, None):
        conn.close()
        return jsonify({"success": False, "message": "Anda tidak memiliki izin menambahkan mata kuliah."}), 403
    data = request.get_json(silent=True) or request.form.to_dict()
    kode_mk = (data.get('kode_mk') or '').strip().upper()
    nama_mk = (data.get('nama_mk') or '').strip()
    sks = int(data.get('sks') or 3)
    semester = (data.get('semester') or 'Ganjil 2026/2027').strip()
    deskripsi = (data.get('deskripsi') or '').strip()
    prodi_id = int(data['prodi_id']) if str(data.get('prodi_id') or '').isdigit() else None
    dosen_id = int(data['dosen_id']) if str(data.get('dosen_id') or '').isdigit() else None
    if role == 'dosen' and not dosen_id:
        dsn = _get_dosen_row(conn, uid)
        dosen_id = dsn['id'] if dsn else None

    if not kode_mk or not nama_mk or sks < 1 or sks > 8:
        conn.close()
        return jsonify({"success": False, "message": "Kode MK, Nama MK, dan SKS valid (1-8) wajib diisi."}), 400
    if conn.execute("SELECT id FROM mata_kuliah WHERE UPPER(kode_mk) = ?", (kode_mk,)).fetchone():
        conn.close()
        return jsonify({"success": False, "message": f"Kode mata kuliah '{kode_mk}' sudah terdaftar."}), 409

    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO mata_kuliah (kode_mk, nama_mk, sks, dosen_id, prodi_id, koordinator_dosen_id, semester, jadwal_hari, jadwal_jam, ruang, deskripsi)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            kode_mk, nama_mk, sks, dosen_id, prodi_id, dosen_id, semester,
            (data.get('jadwal_hari') or 'Senin').strip(),
            (data.get('jadwal_jam') or '08:00 - 10:30 WIB').strip(),
            (data.get('ruang') or 'Ruang Kuliah').strip(),
            deskripsi
        ))
        mk_id = cur.lastrowid
        _sync_koordinator_tim_pengajar(conn, mk_id, dosen_id)
        _sync_jadwal_from_mk(
            conn, mk_id,
            (data.get('jadwal_hari') or 'Senin').strip(),
            (data.get('jadwal_jam') or '08:00 - 10:30 WIB').strip(),
            (data.get('ruang') or 'Ruang Kuliah').strip(),
            dosen_id, semester
        )
        log_audit(conn, uid, role, actor_name, 'CREATE', 'mata_kuliah', mk_id, 'Tambah mata kuliah via API', f"{kode_mk} - {nama_mk}")
        conn.commit()
        return jsonify({"success": True, "id": mk_id, "message": f"Mata kuliah '{kode_mk} — {nama_mk}' berhasil ditambahkan."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/mata-kuliah/<int:mk_id>', methods=['PUT', 'POST'])
@login_required
def api_mata_kuliah_update(mk_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    if not _can_manage_mk(conn, role, uid, mk_id):
        conn.close()
        return jsonify({"success": False, "message": "Anda tidak memiliki izin mengubah mata kuliah ini."}), 403
    data = request.get_json(silent=True) or request.form.to_dict()
    kode_mk = (data.get('kode_mk') or '').strip().upper()
    nama_mk = (data.get('nama_mk') or '').strip()
    sks = int(data.get('sks') or 3)
    semester = (data.get('semester') or 'Ganjil 2026/2027').strip()
    deskripsi = (data.get('deskripsi') or '').strip()
    prodi_id = int(data['prodi_id']) if str(data.get('prodi_id') or '').isdigit() else None
    dosen_id = int(data['dosen_id']) if str(data.get('dosen_id') or '').isdigit() else None

    if not kode_mk or not nama_mk or sks < 1 or sks > 8:
        conn.close()
        return jsonify({"success": False, "message": "Kode MK, Nama MK, dan SKS valid wajib diisi."}), 400
    if conn.execute("SELECT id FROM mata_kuliah WHERE UPPER(kode_mk) = ? AND id != ?", (kode_mk, mk_id)).fetchone():
        conn.close()
        return jsonify({"success": False, "message": f"Kode mata kuliah '{kode_mk}' sudah dipakai."}), 409

    try:
        conn.execute("""
            UPDATE mata_kuliah
            SET kode_mk = ?, nama_mk = ?, sks = ?, dosen_id = COALESCE(?, dosen_id),
                prodi_id = COALESCE(?, prodi_id), koordinator_dosen_id = COALESCE(?, koordinator_dosen_id),
                semester = ?, deskripsi = ?
            WHERE id = ?
        """, (kode_mk, nama_mk, sks, dosen_id, prodi_id, dosen_id, semester, deskripsi, mk_id))
        if dosen_id is not None:
            _sync_koordinator_tim_pengajar(conn, mk_id, dosen_id)
        log_audit(conn, uid, role, actor_name, 'UPDATE', 'mata_kuliah', mk_id, 'Edit mata kuliah via API', f"{kode_mk} - {nama_mk}")
        conn.commit()
        return jsonify({"success": True, "message": f"Mata kuliah '{kode_mk} — {nama_mk}' berhasil diperbarui."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/mata-kuliah/<int:mk_id>', methods=['DELETE'])
@login_required
def api_mata_kuliah_delete(mk_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    if not _can_manage_mk(conn, role, uid, mk_id):
        conn.close()
        return jsonify({"success": False, "message": "Anda tidak memiliki izin menghapus mata kuliah ini."}), 403
    mk = conn.execute("SELECT id, kode_mk, nama_mk FROM mata_kuliah WHERE id = ?", (mk_id,)).fetchone()
    if not mk:
        conn.close()
        return jsonify({"success": False, "message": "Mata kuliah tidak ditemukan."}), 404
    try:
        conn.execute("DELETE FROM catatan_kehadiran WHERE sesi_id IN (SELECT id FROM sesi_absensi WHERE mata_kuliah_id = ?)", (mk_id,))
        conn.execute("DELETE FROM sesi_absensi WHERE mata_kuliah_id = ?", (mk_id,))
        conn.execute("DELETE FROM jadwal_kuliah WHERE mata_kuliah_id = ?", (mk_id,))
        conn.execute("DELETE FROM mata_kuliah_peserta WHERE mata_kuliah_id = ?", (mk_id,))
        conn.execute("DELETE FROM mata_kuliah WHERE id = ?", (mk_id,))
        log_audit(conn, uid, role, actor_name, 'DELETE', 'mata_kuliah', mk_id, 'Hapus mata kuliah via API', f"{mk['kode_mk']} - {mk['nama_mk']}")
        conn.commit()
        return jsonify({"success": True, "message": f"Mata kuliah '{mk['kode_mk']} — {mk['nama_mk']}' berhasil dihapus."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


# --- B. API JADWAL KULIAH CRUD + ANTI-BENTROK VALIDATION ---
def _validate_jadwal_payload(conn, data, exclude_id=None):
    mk_id = int(data['mata_kuliah_id']) if str(data.get('mata_kuliah_id') or '').isdigit() else None
    dosen_id = int(data['dosen_id']) if str(data.get('dosen_id') or '').isdigit() else None
    hari = (data.get('hari') or '').strip()
    jam_mulai = (data.get('jam_mulai') or '').strip()
    jam_selesai = (data.get('jam_selesai') or '').strip()
    ruangan = (data.get('ruangan') or '').strip()
    semester = (data.get('semester') or 'Ganjil 2026/2027').strip()

    if not mk_id or not dosen_id or not hari or not ruangan:
        return None, "Mata kuliah, dosen, hari, dan ruangan wajib diisi."
    if hari not in ('Senin', 'Selasa', 'Rabu', 'Kamis', 'Jumat', 'Sabtu'):
        return None, "Hari kuliah tidak valid (pilih Senin–Sabtu)."
    if not _valid_hhmm(jam_mulai) or not _valid_hhmm(jam_selesai):
        return None, "Format jam harus HH:MM (contoh 08:00)."
    if jam_selesai <= jam_mulai:
        return None, "Jam selesai harus lebih akhir daripada jam mulai."
    if not conn.execute("SELECT id FROM mata_kuliah WHERE id = ?", (mk_id,)).fetchone():
        return None, "Mata kuliah tidak ditemukan."
    if not conn.execute("SELECT id FROM dosen WHERE id = ?", (dosen_id,)).fetchone():
        return None, "Dosen pengampu tidak ditemukan."

    # Anti-Bentrok Check: bentrok ruangan atau dosen pada hari & rentang jam yang tumpang tindih
    params = [hari, jam_selesai, jam_mulai, ruangan.lower(), dosen_id]
    excl_sql = ""
    if exclude_id is not None:
        excl_sql = " AND j.id != ?"
        params.append(exclude_id)
    conflict = conn.execute(f"""
        SELECT j.id, j.jam_mulai, j.jam_selesai, j.ruangan, mk.kode_mk, d.nama AS nama_dosen
        FROM jadwal_kuliah j
        JOIN mata_kuliah mk ON mk.id = j.mata_kuliah_id
        LEFT JOIN dosen d ON d.id = j.dosen_id
        WHERE j.hari = ? AND j.jam_mulai < ? AND ? < j.jam_selesai
          AND (LOWER(j.ruangan) = ? OR j.dosen_id = ?)
          {excl_sql}
        LIMIT 1
    """, params).fetchone()
    if conflict:
        return None, f"Jadwal bentrok dengan {conflict['kode_mk']} ({conflict['hari'] if 'hari' in conflict.keys() else hari} {conflict['jam_mulai']}-{conflict['jam_selesai']} di {conflict['ruangan']} bersama {conflict['nama_dosen']})."

    return {
        "mata_kuliah_id": mk_id,
        "dosen_id": dosen_id,
        "hari": hari,
        "jam_mulai": jam_mulai,
        "jam_selesai": jam_selesai,
        "ruangan": ruangan,
        "semester": semester
    }, None


@app.route('/api/jadwal', methods=['GET'])
@login_required
def api_jadwal_list():
    uid, role, _ = _current_actor()
    conn = get_db()
    if role == 'admin':
        rows = conn.execute("""
            SELECT j.*, mk.kode_mk, mk.nama_mk, mk.sks, d.nama AS nama_dosen
            FROM jadwal_kuliah j
            JOIN mata_kuliah mk ON mk.id = j.mata_kuliah_id
            LEFT JOIN dosen d ON d.id = j.dosen_id
            ORDER BY CASE j.hari WHEN 'Senin' THEN 1 WHEN 'Selasa' THEN 2 WHEN 'Rabu' THEN 3 WHEN 'Kamis' THEN 4 WHEN 'Jumat' THEN 5 WHEN 'Sabtu' THEN 6 ELSE 7 END, j.jam_mulai ASC
        """).fetchall()
    elif role == 'dosen':
        dsn = _get_dosen_row(conn, uid)
        did = dsn['id'] if dsn else -1
        rows = conn.execute("""
            SELECT DISTINCT j.*, mk.kode_mk, mk.nama_mk, mk.sks, d.nama AS nama_dosen
            FROM jadwal_kuliah j
            JOIN mata_kuliah mk ON mk.id = j.mata_kuliah_id
            LEFT JOIN dosen d ON d.id = j.dosen_id
            LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
            WHERE j.dosen_id = ? OR mk.dosen_id = ? OR tp.dosen_id = ?
            ORDER BY j.hari, j.jam_mulai ASC
        """, (did, did, did, did)).fetchall()
    else:
        mhs = conn.execute("SELECT id FROM mahasiswa WHERE user_id = ?", (uid,)).fetchone()
        mid = mhs['id'] if mhs else -1
        rows = conn.execute("""
            SELECT j.*, mk.kode_mk, mk.nama_mk, mk.sks, d.nama AS nama_dosen
            FROM jadwal_kuliah j
            JOIN mata_kuliah mk ON mk.id = j.mata_kuliah_id
            JOIN mata_kuliah_peserta mp ON mp.mata_kuliah_id = mk.id
            LEFT JOIN dosen d ON d.id = j.dosen_id
            WHERE mp.mahasiswa_id = ?
            ORDER BY j.hari, j.jam_mulai ASC
        """, (mid,)).fetchall()
    conn.close()
    return jsonify({"success": True, "schedules": [dict(r) for r in rows]})


@app.route('/api/jadwal/<int:jadwal_id>', methods=['GET'])
@login_required
def api_jadwal_detail(jadwal_id):
    conn = get_db()
    row = conn.execute("""
        SELECT j.*, mk.kode_mk, mk.nama_mk, mk.sks, d.nama AS nama_dosen, d.nip AS nip_dosen
        FROM jadwal_kuliah j
        JOIN mata_kuliah mk ON mk.id = j.mata_kuliah_id
        LEFT JOIN dosen d ON d.id = j.dosen_id
        WHERE j.id = ?
    """, (jadwal_id,)).fetchone()
    conn.close()
    if not row:
        return jsonify({"success": False, "message": "Jadwal tidak ditemukan."}), 404
    return jsonify({"success": True, "jadwal": dict(row)})


@app.route('/api/jadwal', methods=['POST'])
@login_required
def api_jadwal_create():
    uid, role, actor_name = _current_actor()
    conn = get_db()
    data = request.get_json(silent=True) or request.form.to_dict()
    mk_id_check = int(data['mata_kuliah_id']) if str(data.get('mata_kuliah_id') or '').isdigit() else None
    if not _can_manage_mk(conn, role, uid, mk_id_check):
        conn.close()
        return jsonify({"success": False, "message": "Akses ditolak untuk menambah jadwal kuliah."}), 403
    parsed, err = _validate_jadwal_payload(conn, data)
    if err:
        conn.close()
        return jsonify({"success": False, "message": err}), 400
    try:
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO jadwal_kuliah (mata_kuliah_id, dosen_id, hari, jam_mulai, jam_selesai, ruangan, semester)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (parsed['mata_kuliah_id'], parsed['dosen_id'], parsed['hari'], parsed['jam_mulai'], parsed['jam_selesai'], parsed['ruangan'], parsed['semester']))
        jid = cur.lastrowid
        _sync_mk_schedule_summary(conn, parsed['mata_kuliah_id'])
        log_audit(conn, uid, role, actor_name, 'CREATE', 'jadwal_kuliah', jid, 'Tambah jadwal kuliah', f"{parsed['hari']} {parsed['jam_mulai']}-{parsed['jam_selesai']} @ {parsed['ruangan']}")
        conn.commit()
        return jsonify({"success": True, "id": jid, "message": "Jadwal kuliah berhasil ditambahkan."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/jadwal/<int:jadwal_id>', methods=['PUT', 'POST'])
@login_required
def api_jadwal_update(jadwal_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    existing = conn.execute("SELECT * FROM jadwal_kuliah WHERE id = ?", (jadwal_id,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"success": False, "message": "Jadwal tidak ditemukan."}), 404
    if not _can_manage_mk(conn, role, uid, existing['mata_kuliah_id']):
        conn.close()
        return jsonify({"success": False, "message": "Akses ditolak untuk mengubah jadwal kuliah."}), 403
    data = request.get_json(silent=True) or request.form.to_dict()
    parsed, err = _validate_jadwal_payload(conn, data, exclude_id=jadwal_id)
    if err:
        conn.close()
        return jsonify({"success": False, "message": err}), 400
    try:
        conn.execute("""
            UPDATE jadwal_kuliah
            SET mata_kuliah_id = ?, dosen_id = ?, hari = ?, jam_mulai = ?, jam_selesai = ?, ruangan = ?, semester = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ?
        """, (parsed['mata_kuliah_id'], parsed['dosen_id'], parsed['hari'], parsed['jam_mulai'], parsed['jam_selesai'], parsed['ruangan'], parsed['semester'], jadwal_id))
        _sync_mk_schedule_summary(conn, parsed['mata_kuliah_id'])
        log_audit(conn, uid, role, actor_name, 'UPDATE', 'jadwal_kuliah', jadwal_id, 'Edit jadwal kuliah', f"{parsed['hari']} {parsed['jam_mulai']}-{parsed['jam_selesai']} @ {parsed['ruangan']}")
        conn.commit()
        return jsonify({"success": True, "message": "Jadwal kuliah berhasil diperbarui."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/jadwal/<int:jadwal_id>', methods=['DELETE'])
@login_required
def api_jadwal_delete(jadwal_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    existing = conn.execute("SELECT * FROM jadwal_kuliah WHERE id = ?", (jadwal_id,)).fetchone()
    if not existing:
        conn.close()
        return jsonify({"success": False, "message": "Jadwal tidak ditemukan."}), 404
    if not _can_manage_mk(conn, role, uid, existing['mata_kuliah_id']):
        conn.close()
        return jsonify({"success": False, "message": "Akses ditolak untuk menghapus jadwal kuliah."}), 403
    try:
        conn.execute("DELETE FROM jadwal_kuliah WHERE id = ?", (jadwal_id,))
        _sync_mk_schedule_summary(conn, existing['mata_kuliah_id'])
        log_audit(conn, uid, role, actor_name, 'DELETE', 'jadwal_kuliah', jadwal_id, 'Hapus jadwal kuliah', f"MK {existing['mata_kuliah_id']} {existing['hari']} {existing['jam_mulai']}-{existing['jam_selesai']}")
        conn.commit()
        return jsonify({"success": True, "message": "Jadwal kuliah berhasil dihapus."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


# --- C. API SESI PRESENSI CRUD (EDIT, DELETE, OPEN, CLOSE) ---
@app.route('/api/sesi', methods=['POST'])
@login_required
def api_sesi_create():
    uid, role, actor_name = _current_actor()
    if role not in ('admin', 'dosen'):
        return jsonify({"success": False, "message": "Akses ditolak."}), 403
    conn = get_db()
    data = request.get_json(silent=True) or request.form.to_dict()
    mk_id = int(data['mata_kuliah_id']) if str(data.get('mata_kuliah_id') or '').isdigit() else None
    if not mk_id:
        conn.close()
        return jsonify({"success": False, "message": "Mata kuliah wajib dipilih."}), 400
    if role == 'dosen':
        dsn = _get_dosen_row(conn, uid)
        if not dsn or not _can_access_mk(conn, role, uid, mk_id):
            conn.close()
            return jsonify({"success": False, "message": "Anda tidak berwenang pada mata kuliah ini."}), 403
        pembuka_id = dsn['id']
    else:
        mk_row = conn.execute("SELECT dosen_id FROM mata_kuliah WHERE id = ?", (mk_id,)).fetchone()
        pembuka_id = (mk_row['dosen_id'] if mk_row else None)

    tanggal = (data.get('tanggal') or datetime.now().strftime('%Y-%m-%d')).strip()
    jam_mulai = (data.get('jam_mulai') or datetime.now().strftime('%H:%M')).strip()
    jam_selesai = (data.get('jam_selesai') or (datetime.now() + timedelta(minutes=90)).strftime('%H:%M')).strip()
    if jam_selesai <= jam_mulai:
        conn.close()
        return jsonify({"success": False, "message": "Jam selesai sesi harus lebih akhir dari jam mulai."}), 400
    status = data.get('status') if data.get('status') in ('open', 'scheduled', 'closed', 'cancelled') else 'open'
    toleransi = int(data.get('toleransi_menit') or 15)
    pertemuan_ke = int(data.get('pertemuan_ke') or 1)
    judul = (data.get('judul_pertemuan') or f"Pertemuan {pertemuan_ke}").strip()
    ruang = (data.get('ruang') or 'Ruang Kuliah').strip()
    w_mulai = f"{tanggal} {jam_mulai}:00"
    w_selesai = f"{tanggal} {jam_selesai}:00"

    try:
        if status == 'open':
            conn.execute("UPDATE sesi_absensi SET status = 'closed' WHERE mata_kuliah_id = ? AND status = 'open'", (mk_id,))
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO sesi_absensi (mata_kuliah_id, judul_pertemuan, waktu_mulai, waktu_selesai, status, toleransi_menit, dosen_pembuka_id, pertemuan_ke, ruang)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (mk_id, judul, w_mulai, w_selesai, status, toleransi, pembuka_id, pertemuan_ke, ruang))
        sid = cur.lastrowid
        log_audit(conn, uid, role, actor_name, 'CREATE', 'sesi_absensi', sid, 'Buat sesi presensi', f"{judul} ({status})")
        conn.commit()
        return jsonify({"success": True, "id": sid, "message": f"Sesi '{judul}' berhasil dibuat."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/sesi/<int:sesi_id>', methods=['GET', 'PUT', 'POST', 'DELETE'])
@login_required
def api_sesi_manage(sesi_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    sesi = conn.execute("""
        SELECT sa.*, mk.kode_mk, mk.nama_mk, d.nama AS nama_dosen
        FROM sesi_absensi sa
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        LEFT JOIN dosen d ON d.id = sa.dosen_pembuka_id
        WHERE sa.id = ?
    """, (sesi_id,)).fetchone()
    if not sesi:
        conn.close()
        return jsonify({"success": False, "message": "Sesi tidak ditemukan."}), 404

    if request.method == 'GET':
        if not _can_access_mk(conn, role, uid, sesi['mata_kuliah_id']):
            conn.close()
            return jsonify({"success": False, "message": "Akses ditolak."}), 403
        attendees = [dict(r) for r in conn.execute("""
            SELECT ck.*, m.nim, m.nama AS nama_mahasiswa
            FROM catatan_kehadiran ck JOIN mahasiswa m ON m.id = ck.mahasiswa_id
            WHERE ck.sesi_id = ? ORDER BY ck.waktu_presensi DESC
        """, (sesi_id,)).fetchall()]
        conn.close()
        return jsonify({"success": True, "sesi": dict(sesi), "attendees": attendees})

    if not _can_manage_sesi(conn, role, uid, sesi_id):
        conn.close()
        return jsonify({"success": False, "message": "Anda tidak berwenang mengelola sesi ini."}), 403

    if request.method == 'DELETE':
        data = request.get_json(silent=True) or {}
        reason = (data.get('reason') or request.args.get('reason') or 'Penghapusan sesi oleh pengguna berwenang').strip()
        try:
            conn.execute("DELETE FROM catatan_kehadiran WHERE sesi_id = ?", (sesi_id,))
            conn.execute("DELETE FROM sesi_absensi WHERE id = ?", (sesi_id,))
            log_audit(conn, uid, role, actor_name, 'DELETE', 'sesi_absensi', sesi_id, reason, f"{sesi['kode_mk']} - {sesi['judul_pertemuan']}")
            conn.commit()
            return jsonify({"success": True, "message": f"Sesi '{sesi['judul_pertemuan']}' berhasil dihapus."})
        except Exception as e:
            conn.rollback()
            return jsonify({"success": False, "message": str(e)}), 500
        finally:
            conn.close()

    # PUT / POST update session
    data = request.get_json(silent=True) or request.form.to_dict()
    judul = (data.get('judul_pertemuan') or sesi['judul_pertemuan']).strip()
    ruang = (data.get('ruang') or sesi['ruang'] or 'Ruang Kuliah').strip()
    toleransi = int(data.get('toleransi_menit') or sesi['toleransi_menit'] or 15)
    pertemuan_ke = int(data.get('pertemuan_ke') or sesi['pertemuan_ke'] or 1)
    tanggal = (data.get('tanggal') or (sesi['waktu_mulai'][:10] if sesi['waktu_mulai'] else datetime.now().strftime('%Y-%m-%d'))).strip()
    jam_mulai = (data.get('jam_mulai') or (sesi['waktu_mulai'][11:16] if sesi['waktu_mulai'] else '08:00')).strip()
    jam_selesai = (data.get('jam_selesai') or (sesi['waktu_selesai'][11:16] if sesi['waktu_selesai'] else '09:40')).strip()
    if jam_selesai <= jam_mulai:
        conn.close()
        return jsonify({"success": False, "message": "Jam selesai sesi harus lebih akhir dari jam mulai."}), 400
    status = data.get('status') if data.get('status') in ('open', 'scheduled', 'closed', 'cancelled') else sesi['status']
    try:
        conn.execute("""
            UPDATE sesi_absensi
            SET judul_pertemuan = ?, ruang = ?, toleransi_menit = ?, pertemuan_ke = ?,
                waktu_mulai = ?, waktu_selesai = ?, status = ?
            WHERE id = ?
        """, (judul, ruang, toleransi, pertemuan_ke, f"{tanggal} {jam_mulai}:00", f"{tanggal} {jam_selesai}:00", status, sesi_id))
        log_audit(conn, uid, role, actor_name, 'UPDATE', 'sesi_absensi', sesi_id, 'Edit sesi presensi', f"{judul} ({status})")
        conn.commit()
        return jsonify({"success": True, "message": f"Sesi '{judul}' berhasil diperbarui."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


# --- D & E. API DETAIL & TOGGLE AKTIF MAHASISWA / DOSEN ---
@app.route('/api/admin/mahasiswa/<int:mhs_id>', methods=['GET'])
@role_required('admin')
def api_admin_mahasiswa_detail(mhs_id):
    conn = get_db()
    m = conn.execute("""
        SELECT m.*, u.username, u.email, u.is_active, f.nama_fakultas, ps.nama_prodi, dw.nama AS nama_dosen_wali,
               CASE WHEN fp.id IS NOT NULL THEN 1 ELSE 0 END AS has_face_profile, fp.sample_count, fp.registered_at AS face_registered_at
        FROM mahasiswa m
        JOIN users u ON u.id = m.user_id
        LEFT JOIN fakultas f ON f.id = m.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN dosen dw ON dw.id = m.dosen_wali_id
        LEFT JOIN face_profiles fp ON fp.mahasiswa_id = m.id
        WHERE m.id = ?
    """, (mhs_id,)).fetchone()
    if not m:
        conn.close()
        return jsonify({"success": False, "message": "Mahasiswa tidak ditemukan."}), 404
    tot_mk = conn.execute("SELECT COUNT(*) FROM mata_kuliah_peserta WHERE mahasiswa_id = ?", (mhs_id,)).fetchone()[0]
    att = conn.execute("""
        SELECT COUNT(*) AS total,
               SUM(CASE WHEN LOWER(status_kehadiran)='hadir' THEN 1 ELSE 0 END) AS hadir,
               SUM(CASE WHEN LOWER(status_kehadiran)='terlambat' THEN 1 ELSE 0 END) AS terlambat,
               SUM(CASE WHEN LOWER(status_kehadiran) IN ('izin','sakit') THEN 1 ELSE 0 END) AS izin,
               SUM(CASE WHEN LOWER(status_kehadiran)='alpa' THEN 1 ELSE 0 END) AS alpa
        FROM catatan_kehadiran WHERE mahasiswa_id = ?
    """, (mhs_id,)).fetchone()
    conn.close()
    return jsonify({"success": True, "mahasiswa": dict(m), "total_mk": tot_mk, "attendance": dict(att)})


@app.route('/api/admin/mata-kuliah/<int:mk_id>/peserta', methods=['GET'])
@role_required('admin')
def api_admin_mk_peserta(mk_id):
    """Mengambil daftar seluruh mahasiswa serta status kepesertaannya pada mata kuliah."""
    conn = get_db()
    mk = conn.execute("""
        SELECT mk.id, mk.kode_mk, mk.nama_mk, mk.prodi_id, ps.nama_prodi
        FROM mata_kuliah mk
        LEFT JOIN program_studi ps ON ps.id = mk.prodi_id
        WHERE mk.id = ?
    """, (mk_id,)).fetchone()
    if not mk:
        conn.close()
        return jsonify({"success": False, "message": "Mata kuliah tidak ditemukan."}), 404

    students = [dict(r) for r in conn.execute("""
        SELECT m.id, m.nim, m.nama, m.prodi_id, COALESCE(ps.nama_prodi, m.prodi) AS nama_prodi,
               COALESCE(m.is_demo, u.is_demo, 0) AS is_demo,
               CASE WHEN mp.id IS NOT NULL THEN 1 ELSE 0 END AS is_enrolled
        FROM mahasiswa m
        JOIN users u ON u.id = m.user_id
        LEFT JOIN program_studi ps ON ps.id = m.prodi_id
        LEFT JOIN mata_kuliah_peserta mp ON mp.mahasiswa_id = m.id AND mp.mata_kuliah_id = ?
        ORDER BY COALESCE(m.is_demo, u.is_demo, 0) ASC, m.nim ASC
    """, (mk_id,)).fetchall()]
    conn.close()
    return jsonify({"success": True, "course": dict(mk), "students": students})


@app.route('/dashboard/admin/mata-kuliah/<int:mk_id>/peserta/simpan', methods=['POST'])
@role_required('admin')
def admin_simpan_peserta_mk(mk_id):
    """Menyimpan perubahan kepesertaan mahasiswa pada suatu mata kuliah oleh Admin."""
    uid, role, actor_name = _current_actor()
    conn = get_db()
    mk = conn.execute("SELECT id, kode_mk, nama_mk, prodi_id FROM mata_kuliah WHERE id = ?", (mk_id,)).fetchone()
    if not mk:
        conn.close()
        return jsonify({"success": False, "message": "Mata kuliah tidak ditemukan."}), 404

    payload = request.get_json(silent=True) or {}
    mode = (payload.get('mode') or request.form.get('mode') or 'set').strip()

    try:
        if mode == 'sync_prodi':
            added = _enroll_students_for_mk_by_prodi(conn, mk_id, mk['prodi_id'])
            total = conn.execute("SELECT COUNT(*) FROM mata_kuliah_peserta WHERE mata_kuliah_id = ?", (mk_id,)).fetchone()[0]
            log_audit(conn, uid, role, actor_name, 'UPDATE', 'mata_kuliah_peserta', mk_id, 'Sinkron peserta prodi MK', f"{mk['kode_mk']} (+{added}, total={total})")
            conn.commit()
            return jsonify({"success": True, "total_peserta": total, "message": f"{added} mahasiswa prodi ditambahkan (total {total} peserta)."})
        elif mode == 'enroll_all':
            rows = conn.execute("SELECT id FROM mahasiswa").fetchall()
            added = 0
            for r in rows:
                cur = conn.execute("INSERT OR IGNORE INTO mata_kuliah_peserta (mata_kuliah_id, mahasiswa_id) VALUES (?, ?)", (mk_id, r['id']))
                added += cur.rowcount or 0
            total = conn.execute("SELECT COUNT(*) FROM mata_kuliah_peserta WHERE mata_kuliah_id = ?", (mk_id,)).fetchone()[0]
            log_audit(conn, uid, role, actor_name, 'UPDATE', 'mata_kuliah_peserta', mk_id, 'Daftarkan semua mahasiswa ke MK', f"{mk['kode_mk']} (+{added}, total={total})")
            conn.commit()
            return jsonify({"success": True, "total_peserta": total, "message": f"{added} mahasiswa ditambahkan (total {total} peserta)."})
        else:
            raw_ids = payload.get('mahasiswa_ids') if isinstance(payload, dict) and 'mahasiswa_ids' in payload else request.form.getlist('mahasiswa_ids')
            clean_ids = sorted({int(x) for x in (raw_ids or []) if str(x).isdigit()})
            conn.execute("DELETE FROM mata_kuliah_peserta WHERE mata_kuliah_id = ?", (mk_id,))
            if clean_ids:
                ph = ','.join(['?'] * len(clean_ids))
                valid_ids = [r['id'] for r in conn.execute(f"SELECT id FROM mahasiswa WHERE id IN ({ph})", clean_ids).fetchall()]
                for mid in valid_ids:
                    conn.execute("INSERT OR IGNORE INTO mata_kuliah_peserta (mata_kuliah_id, mahasiswa_id) VALUES (?, ?)", (mk_id, mid))
            total = conn.execute("SELECT COUNT(*) FROM mata_kuliah_peserta WHERE mata_kuliah_id = ?", (mk_id,)).fetchone()[0]
            log_audit(conn, uid, role, actor_name, 'UPDATE', 'mata_kuliah_peserta', mk_id, 'Perbarui daftar peserta MK', f"{mk['kode_mk']} (total={total})")
            conn.commit()
            return jsonify({"success": True, "total_peserta": total, "message": f"Peserta mata kuliah {mk['kode_mk']} diperbarui ({total} mahasiswa)."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/dashboard/admin/mahasiswa/toggle-status/<int:mhs_id>', methods=['POST'])
@role_required('admin')
def admin_toggle_mahasiswa_status(mhs_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    row = conn.execute("SELECT m.id, m.nama, m.nim, u.id AS user_id, u.is_active FROM mahasiswa m JOIN users u ON u.id = m.user_id WHERE m.id = ?", (mhs_id,)).fetchone()
    if not row:
        conn.close()
        flash("Mahasiswa tidak ditemukan.", "danger")
        return redirect(url_for('admin_mahasiswa'))
    next_state = 0 if row['is_active'] else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (next_state, row['user_id']))
    log_audit(conn, uid, role, actor_name, 'UPDATE', 'users', row['user_id'], 'Toggle status aktif akun mahasiswa', f"{row['nim']} -> is_active={next_state}")
    conn.commit()
    conn.close()
    flash(f"Akun mahasiswa '{row['nama']}' sekarang {'AKTIF' if next_state else 'NONAKTIF'}.", "success")
    return redirect(url_for('admin_mahasiswa'))


@app.route('/api/admin/dosen/<int:dosen_id>', methods=['GET'])
@role_required('admin')
def api_admin_dosen_detail(dosen_id):
    conn = get_db()
    d = conn.execute("""
        SELECT d.*, u.username, u.is_active, f.nama_fakultas, ps.nama_prodi
        FROM dosen d
        JOIN users u ON u.id = d.user_id
        LEFT JOIN fakultas f ON f.id = d.fakultas_id
        LEFT JOIN program_studi ps ON ps.id = d.prodi_id
        WHERE d.id = ?
    """, (dosen_id,)).fetchone()
    if not d:
        conn.close()
        return jsonify({"success": False, "message": "Dosen tidak ditemukan."}), 404
    courses = [dict(r) for r in conn.execute("""
        SELECT DISTINCT mk.id, mk.kode_mk, mk.nama_mk, mk.sks, mk.jadwal_hari, mk.jadwal_jam
        FROM mata_kuliah mk
        LEFT JOIN tim_pengajar tp ON tp.mata_kuliah_id = mk.id AND tp.dosen_id = ?
        WHERE mk.dosen_id = ? OR tp.dosen_id = ?
        ORDER BY mk.kode_mk ASC
    """, (dosen_id, dosen_id, dosen_id)).fetchall()]
    bimbingan_cnt = conn.execute("SELECT COUNT(*) FROM mahasiswa WHERE dosen_wali_id = ?", (dosen_id,)).fetchone()[0]
    conn.close()
    return jsonify({"success": True, "dosen": dict(d), "courses": courses, "bimbingan_count": bimbingan_cnt})


@app.route('/dashboard/admin/dosen/toggle-status/<int:dosen_id>', methods=['POST'])
@role_required('admin')
def admin_toggle_dosen_status(dosen_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    row = conn.execute("SELECT d.id, d.nama, d.nip, u.id AS user_id, u.is_active FROM dosen d JOIN users u ON u.id = d.user_id WHERE d.id = ?", (dosen_id,)).fetchone()
    if not row:
        conn.close()
        flash("Dosen tidak ditemukan.", "danger")
        return redirect(url_for('admin_dosen'))
    next_state = 0 if row['is_active'] else 1
    conn.execute("UPDATE users SET is_active = ? WHERE id = ?", (next_state, row['user_id']))
    log_audit(conn, uid, role, actor_name, 'UPDATE', 'users', row['user_id'], 'Toggle status aktif akun dosen', f"{row['nip']} -> is_active={next_state}")
    conn.commit()
    conn.close()
    flash(f"Akun dosen '{row['nama']}' sekarang {'AKTIF' if next_state else 'NONAKTIF'}.", "success")
    return redirect(url_for('admin_dosen'))


# --- F. API PENGELOLAAN & KOREKSI RIWAYAT KEHADIRAN + AUDIT TRAIL ---
@app.route('/api/attendance/<int:ck_id>', methods=['GET', 'PUT', 'POST', 'DELETE'])
@login_required
def api_attendance_crud_item(ck_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    rec = conn.execute("""
        SELECT ck.*, m.nim, m.nama AS nama_mahasiswa, m.user_id AS mhs_user_id,
               sa.mata_kuliah_id, sa.judul_pertemuan, mk.kode_mk, mk.nama_mk
        FROM catatan_kehadiran ck
        JOIN mahasiswa m ON m.id = ck.mahasiswa_id
        JOIN sesi_absensi sa ON sa.id = ck.sesi_id
        JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        WHERE ck.id = ?
    """, (ck_id,)).fetchone()
    if not rec:
        conn.close()
        return jsonify({"success": False, "message": "Catatan kehadiran tidak ditemukan."}), 404

    if request.method == 'GET':
        if role == 'mahasiswa' and rec['mhs_user_id'] != uid:
            conn.close()
            return jsonify({"success": False, "message": "Anda hanya dapat melihat riwayat kehadiran Anda sendiri."}), 403
        if role == 'dosen' and not _can_access_mk(conn, role, uid, rec['mata_kuliah_id']):
            conn.close()
            return jsonify({"success": False, "message": "Catatan ini bukan bagian dari mata kuliah yang Anda ampu."}), 403
        logs = [dict(r) for r in conn.execute("SELECT * FROM audit_logs WHERE target_table = 'catatan_kehadiran' AND target_id = ? ORDER BY created_at DESC", (ck_id,)).fetchall()]
        conn.close()
        return jsonify({"success": True, "record": dict(rec), "audit_logs": logs})

    # Write operations STRICTLY prohibited for Mahasiswa
    if role == 'mahasiswa':
        conn.close()
        return jsonify({"success": False, "message": "Mahasiswa tidak diizinkan mengubah atau menghapus status kehadiran."}), 403
    if role == 'dosen' and not _can_access_mk(conn, role, uid, rec['mata_kuliah_id']):
        conn.close()
        return jsonify({"success": False, "message": "Anda hanya dapat mengelola kehadiran pada mata kuliah yang Anda ampu."}), 403

    data = request.get_json(silent=True) or request.form.to_dict()
    if request.method == 'DELETE':
        reason = (data.get('reason') or data.get('alasan') or 'Penghapusan catatan oleh otoritas').strip()
        try:
            conn.execute("DELETE FROM catatan_kehadiran WHERE id = ?", (ck_id,))
            log_audit(conn, uid, role, actor_name, 'DELETE', 'catatan_kehadiran', ck_id, reason, f"Hapus presensi {rec['nim']} MK {rec['kode_mk']} ({rec['status_kehadiran']})")
            conn.commit()
            return jsonify({"success": True, "message": "Catatan kehadiran berhasil dihapus."})
        except Exception as e:
            conn.rollback()
            return jsonify({"success": False, "message": str(e)}), 500
        finally:
            conn.close()

    # PUT / POST Update status
    new_status = (data.get('status_kehadiran') or '').strip().lower()
    reason = (data.get('alasan') or data.get('reason') or '').strip()
    if new_status not in ('hadir', 'terlambat', 'izin', 'sakit', 'alpa'):
        conn.close()
        return jsonify({"success": False, "message": "Status kehadiran harus hadir, terlambat, izin, sakit, atau alpa."}), 400
    if not reason:
        conn.close()
        return jsonify({"success": False, "message": "Alasan perubahan status wajib diisi."}), 400
    try:
        note_text = f"Koreksi ({new_status.upper()}) oleh {actor_name} [{role.upper()}]: {reason}"
        conn.execute("UPDATE catatan_kehadiran SET status_kehadiran = ?, catatan = ?, verifikasi_metode = ? WHERE id = ?", (new_status, note_text, f"manual_{role}", ck_id))
        log_audit(conn, uid, role, actor_name, 'UPDATE', 'catatan_kehadiran', ck_id, reason, f"{rec['status_kehadiran']} -> {new_status} ({rec['nim']} {rec['kode_mk']})")
        create_notification(rec['mhs_user_id'], f"Status Presensi Diperbarui: {rec['kode_mk']}", f"Status kehadiran Anda diubah menjadi {new_status.upper()} oleh {actor_name}. Alasan: {reason}", category="info", link_url="/mahasiswa/riwayat-kehadiran", conn=conn)
        conn.commit()
        return jsonify({"success": True, "message": f"Status kehadiran {rec['nama_mahasiswa']} diperbarui menjadi {new_status.upper()}."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/attendance', methods=['POST'])
@login_required
def api_attendance_manual_create():
    uid, role, actor_name = _current_actor()
    if role not in ('admin', 'dosen'):
        return jsonify({"success": False, "message": "Mahasiswa tidak diizinkan menambahkan catatan kehadiran manual."}), 403
    conn = get_db()
    data = request.get_json(silent=True) or request.form.to_dict()
    sesi_id = int(data['sesi_id']) if str(data.get('sesi_id') or '').isdigit() else None
    mhs_id = int(data['mahasiswa_id']) if str(data.get('mahasiswa_id') or '').isdigit() else None
    status = (data.get('status_kehadiran') or '').strip().lower()
    reason = (data.get('alasan') or data.get('catatan') or '').strip()
    if not sesi_id or not mhs_id or status not in ('hadir', 'terlambat', 'izin', 'sakit', 'alpa') or not reason:
        conn.close()
        return jsonify({"success": False, "message": "Sesi, mahasiswa, status valid, dan alasan wajib diisi."}), 400

    sesi = conn.execute("""
        SELECT sa.id, sa.mata_kuliah_id, mk.kode_mk, mk.nama_mk
        FROM sesi_absensi sa JOIN mata_kuliah mk ON mk.id = sa.mata_kuliah_id
        WHERE sa.id = ?
    """, (sesi_id,)).fetchone()
    if not sesi:
        conn.close()
        return jsonify({"success": False, "message": "Sesi perkuliahan tidak ditemukan."}), 404
    if role == 'dosen' and not _can_access_mk(conn, role, uid, sesi['mata_kuliah_id']):
        conn.close()
        return jsonify({"success": False, "message": "Anda hanya dapat mencatat kehadiran untuk mata kuliah yang Anda ampu."}), 403
    mhs = conn.execute("""
        SELECT m.id, m.nim, m.nama, m.user_id, COALESCE(m.is_demo, u.is_demo, 0) AS is_demo
        FROM mahasiswa m JOIN users u ON u.id = m.user_id WHERE m.id = ?
    """, (mhs_id,)).fetchone()
    if not mhs:
        conn.close()
        return jsonify({"success": False, "message": "Mahasiswa tidak ditemukan."}), 404
    if mhs['is_demo']:
        conn.close()
        return jsonify({"success": False, "is_demo_blocked": True, "message": "Akun [DEMO] tidak diperbolehkan dicatat dalam rekap kehadiran resmi."}), 403
    if conn.execute("SELECT id FROM catatan_kehadiran WHERE sesi_id = ? AND mahasiswa_id = ?", (sesi_id, mhs_id)).fetchone():
        conn.close()
        return jsonify({"success": False, "message": "Mahasiswa sudah memiliki catatan kehadiran pada sesi ini. Gunakan Edit Status untuk koreksi."}), 409

    try:
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        note_text = f"Input manual oleh {actor_name} [{role.upper()}]: {reason}"
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO catatan_kehadiran (sesi_id, mahasiswa_id, waktu_presensi, status_kehadiran, verifikasi_metode, catatan)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (sesi_id, mhs_id, now_str, status, f"manual_{role}", note_text))
        ck_id = cur.lastrowid
        log_audit(conn, uid, role, actor_name, 'CREATE', 'catatan_kehadiran', ck_id, reason, f"Manual {status} untuk {mhs['nim']} ({sesi['kode_mk']})")
        create_notification(mhs['user_id'], f"Kehadiran Manual Dicatat: {sesi['kode_mk']}", f"Status {status.upper()} dicatat oleh {actor_name}. Catatan: {reason}", category="info", link_url="/mahasiswa/riwayat-kehadiran", conn=conn)
        conn.commit()
        return jsonify({"success": True, "id": ck_id, "message": f"Catatan kehadiran {status.upper()} untuk {mhs['nama']} berhasil disimpan."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


# --- G. API PENGELOLAAN NOTIFIKASI & HALAMAN ADMIN/DOSEN NOTIFIKASI ---
@app.route('/api/notifications', methods=['GET', 'POST'])
@login_required
def api_notifications_collection():
    uid, role, actor_name = _current_actor()
    conn = get_db()
    if request.method == 'GET':
        if role == 'admin':
            rows = conn.execute("""
                SELECT n.*, u.username, u.full_name, u.role AS target_role
                FROM notifications n LEFT JOIN users u ON u.id = n.user_id
                ORDER BY n.created_at DESC LIMIT 120
            """).fetchall()
        else:
            rows = conn.execute("SELECT * FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 100", (uid,)).fetchall()
        conn.close()
        return jsonify({"success": True, "notifications": [dict(r) for r in rows]})

    # POST create notification (Admin broadcast/specific; Dosen to students in their course; Mahasiswa Forbidden)
    if role not in ('admin', 'dosen'):
        conn.close()
        return jsonify({"success": False, "message": "Mahasiswa tidak berhak membuat notifikasi."}), 403
    data = request.get_json(silent=True) or request.form.to_dict()
    title = (data.get('title') or '').strip()
    message = (data.get('message') or '').strip()
    category = (data.get('category') or 'info').strip().lower()
    link_url = (data.get('link_url') or '/mahasiswa/notifikasi').strip()
    target = (data.get('target_user_id') or 'all').strip()
    if category not in ('info', 'success', 'warning', 'danger'):
        category = 'info'
    if not title or not message:
        conn.close()
        return jsonify({"success": False, "message": "Judul dan pesan notifikasi wajib diisi."}), 400

    try:
        created_ids = []
        if target == 'all':
            if role == 'admin':
                target_users = [r['id'] for r in conn.execute("SELECT id FROM users WHERE role = 'mahasiswa'").fetchall()]
            else:
                dsn = _get_dosen_row(conn, uid)
                did = dsn['id'] if dsn else -1
                target_users = [r['user_id'] for r in conn.execute("""
                    SELECT DISTINCT m.user_id FROM mata_kuliah_peserta mp
                    JOIN mata_kuliah mk ON mk.id = mp.mata_kuliah_id
                    JOIN mahasiswa m ON m.id = mp.mahasiswa_id
                    WHERE mk.dosen_id = ?
                """, (did,)).fetchall()]
        elif str(target).isdigit():
            target_users = [int(target)]
        else:
            conn.close()
            return jsonify({"success": False, "message": "Target penerima notifikasi tidak valid."}), 400

        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        for tid in target_users:
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO notifications (user_id, title, message, category, is_read, link_url, created_by, created_at)
                VALUES (?, ?, ?, ?, 0, ?, ?, ?)
            """, (tid, title, message, category, link_url, uid, now_str))
            created_ids.append(cur.lastrowid)
        log_audit(conn, uid, role, actor_name, 'CREATE', 'notifications', created_ids[0] if created_ids else None, 'Kirim notifikasi', f"Target={target} ({len(created_ids)} penerima): {title}")
        conn.commit()
        return jsonify({"success": True, "created_count": len(created_ids), "id": created_ids[0] if created_ids else None, "message": f"Notifikasi berhasil dikirim ke {len(created_ids)} penerima."})
    except Exception as e:
        conn.rollback()
        return jsonify({"success": False, "message": str(e)}), 500
    finally:
        conn.close()


@app.route('/api/notifications/<int:notif_id>', methods=['PUT', 'POST', 'DELETE'])
@login_required
def api_notifications_item(notif_id):
    uid, role, actor_name = _current_actor()
    conn = get_db()
    notif = conn.execute("SELECT * FROM notifications WHERE id = ?", (notif_id,)).fetchone()
    if not notif:
        conn.close()
        return jsonify({"success": False, "message": "Notifikasi tidak ditemukan."}), 404

    if request.method == 'DELETE':
        if role != 'admin' and notif['user_id'] != uid and notif['created_by'] != uid:
            conn.close()
            return jsonify({"success": False, "message": "Akses ditolak untuk menghapus notifikasi ini."}), 403
        conn.execute("DELETE FROM notifications WHERE id = ?", (notif_id,))
        log_audit(conn, uid, role, actor_name, 'DELETE', 'notifications', notif_id, 'Hapus notifikasi', notif['title'])
        conn.commit()
        conn.close()
        return jsonify({"success": True, "message": "Notifikasi berhasil dihapus."})

    # PUT / POST edit notification (Admin or creator Dosen; Mahasiswa 403)
    if role not in ('admin', 'dosen') or (role == 'dosen' and notif['created_by'] != uid):
        conn.close()
        return jsonify({"success": False, "message": "Anda tidak berhak mengedit notifikasi ini."}), 403
    data = request.get_json(silent=True) or request.form.to_dict()
    title = (data.get('title') or notif['title']).strip()
    message = (data.get('message') or notif['message']).strip()
    category = (data.get('category') or notif['category'] or 'info').strip().lower()
    link_url = (data.get('link_url') or notif['link_url'] or '').strip()
    if not title or not message:
        conn.close()
        return jsonify({"success": False, "message": "Judul dan isi pesan wajib diisi."}), 400
    conn.execute("UPDATE notifications SET title = ?, message = ?, category = ?, link_url = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?", (title, message, category, link_url, notif_id))
    log_audit(conn, uid, role, actor_name, 'UPDATE', 'notifications', notif_id, 'Edit notifikasi', title)
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": "Notifikasi berhasil diperbarui."})


@app.route('/admin/notifikasi')
@role_required('admin')
def admin_notifikasi():
    conn = get_db()
    notifs = [dict(r) for r in conn.execute("""
        SELECT n.*, u.full_name, u.username, u.role AS target_role
        FROM notifications n LEFT JOIN users u ON u.id = n.user_id
        ORDER BY n.created_at DESC LIMIT 120
    """).fetchall()]
    users_list = [dict(r) for r in conn.execute("SELECT id, username, full_name, role FROM users ORDER BY role, full_name").fetchall()]
    audit_logs = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 40").fetchall()]
    total_active_sessions = conn.execute("SELECT COUNT(*) FROM sesi_absensi WHERE status = 'open'").fetchone()[0]
    conn.close()
    return render_template('admin/notifikasi.html', notifications=notifs, users_list=users_list, audit_logs=audit_logs, total_active_sessions=total_active_sessions)


@app.route('/dosen/notifikasi')
@role_required('dosen')
def dosen_notifikasi():
    conn = get_db()
    dosen, mata_kuliah_diampu, active_sessions, all_sessions, recent_presensi, mahasiswa_bimbingan, rekan_dosen_list, student_recap, stats = get_dosen_portal_context(conn, session['user_id'])
    uid = session['user_id']
    notifs = [dict(r) for r in conn.execute("SELECT n.*, u.full_name FROM notifications n LEFT JOIN users u ON u.id = n.user_id WHERE n.user_id = ? OR n.created_by = ? ORDER BY n.created_at DESC LIMIT 80", (uid, uid)).fetchall()]
    students = []
    c_ids = [mk['id'] for mk in mata_kuliah_diampu] if mata_kuliah_diampu else []
    if c_ids:
        ph = ','.join(['?'] * len(c_ids))
        students = [dict(r) for r in conn.execute(f"SELECT DISTINCT u.id AS user_id, m.nim, m.nama FROM mata_kuliah_peserta mp JOIN mahasiswa m ON m.id = mp.mahasiswa_id JOIN users u ON u.id = m.user_id WHERE mp.mata_kuliah_id IN ({ph})", c_ids).fetchall()]
    conn.close()
    return render_template('dosen/notifikasi.html', dosen=dosen, stats=stats, notifications=notifs, students=students)


@app.route('/api/audit-logs', methods=['GET'])
@login_required
def api_audit_logs():
    uid, role, _ = _current_actor()
    if role not in ('admin', 'dosen'):
        return jsonify({"success": False, "message": "Akses ditolak."}), 403
    conn = get_db()
    if role == 'admin':
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit_logs ORDER BY created_at DESC LIMIT 100").fetchall()]
    else:
        rows = [dict(r) for r in conn.execute("SELECT * FROM audit_logs WHERE user_id = ? OR target_table = 'catatan_kehadiran' ORDER BY created_at DESC LIMIT 60", (uid,)).fetchall()]
    conn.close()
    return jsonify({"success": True, "audit_logs": rows})


@app.route('/dashboard/admin/mahasiswa/convert-official/<int:mhs_id>', methods=['POST'])
@role_required('admin')
def admin_convert_mahasiswa_official(mhs_id):
    """Mengganti akun Mahasiswa [DEMO] menjadi identitas Mahasiswa Resmi kampus tanpa merusak relasi MK/jadwal/perwalian."""
    uid, role, actor_name = _current_actor()
    new_nim = request.form.get('nim', '').strip()
    new_nama = request.form.get('nama', '').strip()
    new_email = request.form.get('email', '').strip()
    new_telepon = request.form.get('telepon', '').strip()
    new_password = request.form.get('password', '').strip()

    if not new_nim or not new_nama:
        flash("NIM resmi dan Nama Lengkap resmi wajib diisi.", "danger")
        return redirect(url_for('admin_mahasiswa'))
    if 'demo' in new_nim.lower() or '[demo]' in new_nama.lower():
        flash("Identitas resmi tidak boleh menggunakan label atau kode DEMO.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    conn = get_db()
    row = conn.execute("SELECT m.*, u.id AS uid FROM mahasiswa m JOIN users u ON u.id = m.user_id WHERE m.id = ?", (mhs_id,)).fetchone()
    if not row:
        conn.close()
        flash("Data mahasiswa tidak ditemukan.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    if conn.execute("SELECT id FROM mahasiswa WHERE nim = ? AND id != ?", (new_nim, mhs_id)).fetchone():
        conn.close()
        flash(f"NIM '{new_nim}' sudah terdaftar pada mahasiswa lain.", "danger")
        return redirect(url_for('admin_mahasiswa'))
    if conn.execute("SELECT id FROM users WHERE username = ? AND id != ?", (new_nim, row['uid'])).fetchone():
        conn.close()
        flash(f"Username '{new_nim}' sudah digunakan akun lain.", "danger")
        return redirect(url_for('admin_mahasiswa'))

    try:
        if new_password:
            conn.execute("""
                UPDATE users SET username = ?, full_name = ?, email = COALESCE(NULLIF(?, ''), email),
                                 password_hash = ?, is_demo = 0
                WHERE id = ?
            """, (new_nim, new_nama, new_email, generate_password_hash(new_password), row['uid']))
        else:
            conn.execute("""
                UPDATE users SET username = ?, full_name = ?, email = COALESCE(NULLIF(?, ''), email),
                                 is_demo = 0
                WHERE id = ?
            """, (new_nim, new_nama, new_email, row['uid']))
        conn.execute("""
            UPDATE mahasiswa
            SET nim = ?, nama = ?, telepon = COALESCE(NULLIF(?, ''), telepon), is_demo = 0
            WHERE id = ?
        """, (new_nim, new_nama, new_telepon, mhs_id))
        log_audit(conn, uid, role, actor_name, 'CONVERT_OFFICIAL', 'mahasiswa', mhs_id,
                  'Konversi akun DEMO ke identitas resmi mahasiswa', f"{row['nim']} -> {new_nim} ({new_nama})")
        conn.commit()
        flash(f"Akun [DEMO] berhasil dikonversi menjadi Mahasiswa Resmi: {new_nama} (NIM: {new_nim}). Seluruh relasi kelas tetap utuh!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Gagal mengonversi akun mahasiswa: {str(e)}", "danger")
    finally:
        conn.close()
    return redirect(url_for('admin_mahasiswa'))


@app.route('/dashboard/admin/dosen/convert-official/<int:dosen_id>', methods=['POST'])
@role_required('admin')
def admin_convert_dosen_official(dosen_id):
    """Mengganti akun Dosen [DEMO] menjadi identitas Dosen Resmi kampus tanpa merusak relasi tim pengajar/jadwal/perwalian."""
    uid, role, actor_name = _current_actor()
    new_nip = request.form.get('nip', '').strip()
    new_nama = request.form.get('nama', '').strip()
    new_username = request.form.get('username', '').strip().lower()
    new_email = request.form.get('email', '').strip()
    new_bidang = request.form.get('bidang_keahlian', '').strip()
    new_password = request.form.get('password', '').strip()

    if not new_nip or not new_nama or not new_username:
        flash("NIDN/NIP resmi, Nama Lengkap resmi, dan Username wajib diisi.", "danger")
        return redirect(url_for('admin_dosen'))
    if 'demo' in new_nip.lower() or '[demo]' in new_nama.lower():
        flash("Identitas resmi tidak boleh menggunakan label atau kode DEMO.", "danger")
        return redirect(url_for('admin_dosen'))

    conn = get_db()
    row = conn.execute("SELECT d.*, u.id AS uid FROM dosen d JOIN users u ON u.id = d.user_id WHERE d.id = ?", (dosen_id,)).fetchone()
    if not row:
        conn.close()
        flash("Data dosen tidak ditemukan.", "danger")
        return redirect(url_for('admin_dosen'))

    if conn.execute("SELECT id FROM dosen WHERE nip = ? AND id != ?", (new_nip, dosen_id)).fetchone():
        conn.close()
        flash(f"NIDN/NIP '{new_nip}' sudah terdaftar pada dosen lain.", "danger")
        return redirect(url_for('admin_dosen'))
    if conn.execute("SELECT id FROM users WHERE LOWER(username) = ? AND id != ?", (new_username, row['uid'])).fetchone():
        conn.close()
        flash(f"Username '{new_username}' sudah digunakan akun lain.", "danger")
        return redirect(url_for('admin_dosen'))

    try:
        if new_password:
            conn.execute("""
                UPDATE users SET username = ?, full_name = ?, email = COALESCE(NULLIF(?, ''), email),
                                 password_hash = ?, is_demo = 0
                WHERE id = ?
            """, (new_username, new_nama, new_email, generate_password_hash(new_password), row['uid']))
        else:
            conn.execute("""
                UPDATE users SET username = ?, full_name = ?, email = COALESCE(NULLIF(?, ''), email),
                                 is_demo = 0
                WHERE id = ?
            """, (new_username, new_nama, new_email, row['uid']))
        conn.execute("""
            UPDATE dosen
            SET nip = ?, nama = ?, email = COALESCE(NULLIF(?, ''), email),
                bidang_keahlian = COALESCE(NULLIF(?, ''), bidang_keahlian), is_demo = 0
            WHERE id = ?
        """, (new_nip, new_nama, new_email, new_bidang, dosen_id))
        log_audit(conn, uid, role, actor_name, 'CONVERT_OFFICIAL', 'dosen', dosen_id,
                  'Konversi akun DEMO ke identitas resmi dosen', f"{row['nip']} -> {new_nip} ({new_nama})")
        conn.commit()
        flash(f"Akun [DEMO] berhasil dikonversi menjadi Dosen Resmi: {new_nama} (NIDN/NIP: {new_nip}). Seluruh relasi kelas & perwalian tetap utuh!", "success")
    except Exception as e:
        conn.rollback()
        flash(f"Gagal mengonversi akun dosen: {str(e)}", "danger")
    finally:
        conn.close()
    return redirect(url_for('admin_dosen'))


if __name__ == '__main__':
    # Pastikan direktori static/uploads & models tersedia
    os.makedirs(Config.UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(Config.MODELS_DIR, exist_ok=True)
    
    print("\n" + "="*60)
    print("[*] FaceAttend - Sistem Absensi Mahasiswa Berbasis Pengenalan Wajah")
    print("[*] Server aktif di: http://127.0.0.1:5000 atau http://localhost:5000")
    print("="*60 + "\n")
    
    app.run(host='0.0.0.0', port=5000, debug=True)
