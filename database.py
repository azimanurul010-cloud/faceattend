import sqlite3
import os
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash
from config import Config

def get_db():
    """Mengembalikan koneksi database SQLite yang sudah dikonfigurasi dengan row factory."""
    conn = sqlite3.connect(Config.DATABASE_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn

def init_db():
    """Inisialisasi skema tabel database SQLite dan isi data awal (seed)."""
    # Pastikan direktori database ada
    db_dir = os.path.dirname(Config.DATABASE_PATH)
    if db_dir and not os.path.exists(db_dir):
        os.makedirs(db_dir, exist_ok=True)
        
    conn = get_db()
    cursor = conn.cursor()

    # 1. Tabel users
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK(role IN ('admin', 'dosen', 'mahasiswa')),
        full_name TEXT NOT NULL,
        email TEXT,
        is_active INTEGER DEFAULT 1,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # 2. Tabel mahasiswa
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mahasiswa (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER UNIQUE NOT NULL,
        nim TEXT UNIQUE NOT NULL,
        nama TEXT NOT NULL,
        prodi TEXT NOT NULL,
        angkatan TEXT DEFAULT '2022',
        foto_profil TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # 3. Tabel dosen
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS dosen (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER UNIQUE NOT NULL,
        nip TEXT UNIQUE NOT NULL,
        nama TEXT NOT NULL,
        email TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)

    # 4. Tabel mata kuliah
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mata_kuliah (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kode_mk TEXT UNIQUE NOT NULL,
        nama_mk TEXT NOT NULL,
        sks INTEGER DEFAULT 3,
        dosen_id INTEGER,
        semester TEXT DEFAULT 'Ganjil 2026/2027',
        jadwal_hari TEXT DEFAULT 'Senin',
        jadwal_jam TEXT DEFAULT '08:00 - 10:30 WIB',
        ruang TEXT DEFAULT 'Lab Komputer 3',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(dosen_id) REFERENCES dosen(id)
    )
    """)

    # 5. Tabel peserta mata kuliah
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS mata_kuliah_peserta (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mata_kuliah_id INTEGER NOT NULL,
        mahasiswa_id INTEGER NOT NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(mata_kuliah_id, mahasiswa_id),
        FOREIGN KEY(mata_kuliah_id) REFERENCES mata_kuliah(id) ON DELETE CASCADE,
        FOREIGN KEY(mahasiswa_id) REFERENCES mahasiswa(id) ON DELETE CASCADE
    )
    """)

    # 6. Tabel profil wajah
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS face_profiles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mahasiswa_id INTEGER UNIQUE NOT NULL,
        embedding_vector BLOB,
        model_version TEXT DEFAULT 'SFace_v1',
        sample_image_path TEXT,
        registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(mahasiswa_id) REFERENCES mahasiswa(id) ON DELETE CASCADE
    )
    """)

    # 7. Tabel sesi absensi
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS sesi_absensi (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mata_kuliah_id INTEGER NOT NULL,
        judul_pertemuan TEXT NOT NULL,
        waktu_mulai TIMESTAMP NOT NULL,
        waktu_selesai TIMESTAMP NOT NULL,
        status TEXT DEFAULT 'open' CHECK(status IN ('scheduled', 'open', 'closed', 'cancelled')),
        toleransi_menit INTEGER DEFAULT 15,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        dosen_pembuka_id INTEGER,
        pertemuan_ke INTEGER DEFAULT 1,
        ruang TEXT DEFAULT '',
        keterangan TEXT DEFAULT '',
        metode_presensi TEXT DEFAULT 'face_recognition',
        kelas TEXT DEFAULT 'Reguler',
        FOREIGN KEY(mata_kuliah_id) REFERENCES mata_kuliah(id) ON DELETE CASCADE
    )
    """)

    # 8. Tabel catatan kehadiran
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS catatan_kehadiran (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        sesi_id INTEGER NOT NULL,
        mahasiswa_id INTEGER NOT NULL,
        waktu_presensi TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        status_kehadiran TEXT DEFAULT 'hadir' CHECK(status_kehadiran IN ('hadir', 'terlambat', 'izin', 'sakit', 'alpa')),
        similarity_score REAL,
        verifikasi_metode TEXT DEFAULT 'face_recognition',
        foto_bukti TEXT,
        catatan TEXT,
        UNIQUE(sesi_id, mahasiswa_id),
        FOREIGN KEY(sesi_id) REFERENCES sesi_absensi(id) ON DELETE CASCADE,
        FOREIGN KEY(mahasiswa_id) REFERENCES mahasiswa(id) ON DELETE CASCADE
    )
    """)

    # ==============================================================
    # EXTENDED PRD SCHEMA: FAKULTAS, PRODI, TIM PENGAJAR & PERWALIAN
    # ==============================================================
    # 9. Tabel Fakultas
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS fakultas (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        kode_fakultas TEXT UNIQUE NOT NULL,
        nama_fakultas TEXT NOT NULL,
        dekan_nama TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # 10. Tabel Program Studi
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS program_studi (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        fakultas_id INTEGER NOT NULL,
        kode_prodi TEXT UNIQUE NOT NULL,
        nama_prodi TEXT NOT NULL,
        jenjang TEXT DEFAULT 'S1',
        kaprodi_nama TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(fakultas_id) REFERENCES fakultas(id) ON DELETE CASCADE
    )
    """)

    # 11. Tabel Tim Pengajar (Course Instructors / Team Teaching)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS tim_pengajar (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mata_kuliah_id INTEGER NOT NULL,
        dosen_id INTEGER NOT NULL,
        peran TEXT DEFAULT 'anggota' CHECK(peran IN ('koordinator', 'anggota')),
        izin_buka_sesi INTEGER DEFAULT 1,
        catatan_tugas TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(mata_kuliah_id, dosen_id),
        FOREIGN KEY(mata_kuliah_id) REFERENCES mata_kuliah(id) ON DELETE CASCADE,
        FOREIGN KEY(dosen_id) REFERENCES dosen(id) ON DELETE CASCADE
    )
    """)

    # 12. Tabel Perwalian (Academic Advising / Bimbingan Dosen Wali)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS perwalian (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        dosen_wali_id INTEGER NOT NULL,
        mahasiswa_id INTEGER NOT NULL,
        semester TEXT DEFAULT 'Ganjil 2026/2027',
        status_evaluasi TEXT DEFAULT 'aman' CHECK(status_evaluasi IN ('aman', 'peringatan', 'kritis')),
        catatan_bimbingan TEXT,
        rekomendasi TEXT,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(dosen_wali_id, mahasiswa_id),
        FOREIGN KEY(dosen_wali_id) REFERENCES dosen(id) ON DELETE CASCADE,
        FOREIGN KEY(mahasiswa_id) REFERENCES mahasiswa(id) ON DELETE CASCADE
    )
    """)

    # 13. Tabel OTP Reset Kata Sandi (Lupa Password via SMTP Email)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS password_reset_otps (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        email TEXT NOT NULL,
        otp_hash TEXT NOT NULL,
        expires_at TIMESTAMP NOT NULL,
        attempts INTEGER DEFAULT 0,
        is_used INTEGER DEFAULT 0,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_password_reset_otps_user ON password_reset_otps(user_id, is_used)")

    # 14. Tabel Notifikasi Pengguna Interaktif
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS notifications (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER NOT NULL,
        title TEXT NOT NULL,
        message TEXT NOT NULL,
        category TEXT DEFAULT 'info',
        is_read INTEGER DEFAULT 0,
        link_url TEXT,
        created_by INTEGER,
        updated_at TIMESTAMP,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications(user_id, is_read, created_at DESC)")

    # 15. Tabel Jadwal Kuliah Terstruktur (Anti-Bentrok)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS jadwal_kuliah (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        mata_kuliah_id INTEGER NOT NULL,
        dosen_id INTEGER,
        hari TEXT NOT NULL,
        jam_mulai TEXT NOT NULL,
        jam_selesai TEXT NOT NULL,
        ruangan TEXT NOT NULL DEFAULT 'Ruang Kuliah',
        semester TEXT DEFAULT 'Ganjil 2026/2027',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(mata_kuliah_id) REFERENCES mata_kuliah(id) ON DELETE CASCADE,
        FOREIGN KEY(dosen_id) REFERENCES dosen(id) ON DELETE SET NULL
    )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_jadwal_hari ON jadwal_kuliah(hari, jam_mulai, jam_selesai)")

    # 16. Tabel Audit Logs untuk Perubahan Data Penting & Koreksi Kehadiran
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS audit_logs (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        actor_role TEXT,
        actor_name TEXT,
        action TEXT NOT NULL,
        target_table TEXT NOT NULL,
        target_id INTEGER,
        reason TEXT DEFAULT '',
        details TEXT DEFAULT '',
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
    )
    """)
    cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_target ON audit_logs(target_table, target_id, created_at DESC)")

    # 17. Tabel Pengaturan Sistem & Flag Reset Transaksi
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS app_settings (
        key TEXT PRIMARY KEY,
        value TEXT,
        updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    # Migrasi Kolom Tambahan pada Tabel Eksisting (Safe ALTER TABLE)
    def add_col_if_not_exists(table, col_name, col_type):
        try:
            cursor.execute(f"ALTER TABLE {table} ADD COLUMN {col_name} {col_type}")
        except Exception:
            pass

    # Users
    add_col_if_not_exists("users", "sub_role", "TEXT DEFAULT 'umum'")
    add_col_if_not_exists("users", "fakultas_id", "INTEGER")
    add_col_if_not_exists("users", "google_id", "TEXT")
    add_col_if_not_exists("users", "avatar_url", "TEXT")
    add_col_if_not_exists("users", "notif_email", "INTEGER DEFAULT 1")
    add_col_if_not_exists("users", "notif_sesi", "INTEGER DEFAULT 1")
    add_col_if_not_exists("users", "notif_keterlambatan", "INTEGER DEFAULT 1")
    add_col_if_not_exists("users", "theme_preference", "TEXT DEFAULT 'light'")
    add_col_if_not_exists("users", "compact_sidebar", "INTEGER DEFAULT 0")
    add_col_if_not_exists("users", "is_demo", "INTEGER DEFAULT 0")

    # Dosen
    add_col_if_not_exists("dosen", "fakultas_id", "INTEGER")
    add_col_if_not_exists("dosen", "prodi_id", "INTEGER")
    add_col_if_not_exists("dosen", "peran_struktural", "TEXT DEFAULT 'dosen_pengajar'")
    add_col_if_not_exists("dosen", "bidang_keahlian", "TEXT")
    add_col_if_not_exists("dosen", "is_demo", "INTEGER DEFAULT 0")

    # Mahasiswa
    add_col_if_not_exists("mahasiswa", "fakultas_id", "INTEGER")
    add_col_if_not_exists("mahasiswa", "prodi_id", "INTEGER")
    add_col_if_not_exists("mahasiswa", "dosen_wali_id", "INTEGER")
    add_col_if_not_exists("mahasiswa", "telepon", "TEXT DEFAULT ''")
    add_col_if_not_exists("mahasiswa", "semester_aktif", "TEXT DEFAULT 'Ganjil 2026/2027'")
    add_col_if_not_exists("mahasiswa", "alamat", "TEXT DEFAULT ''")
    add_col_if_not_exists("mahasiswa", "is_demo", "INTEGER DEFAULT 0")

    # Face Profiles
    add_col_if_not_exists("face_profiles", "sample_count", "INTEGER DEFAULT 1")
    add_col_if_not_exists("face_profiles", "quality_score", "REAL DEFAULT 0.0")

    # Mata Kuliah
    add_col_if_not_exists("mata_kuliah", "prodi_id", "INTEGER")
    add_col_if_not_exists("mata_kuliah", "koordinator_dosen_id", "INTEGER")
    add_col_if_not_exists("mata_kuliah", "deskripsi", "TEXT DEFAULT ''")

    # Notifications
    add_col_if_not_exists("notifications", "created_by", "INTEGER")
    add_col_if_not_exists("notifications", "updated_at", "TIMESTAMP")

    # Sesi Absensi
    add_col_if_not_exists("sesi_absensi", "dosen_pembuka_id", "INTEGER")

    conn.commit()
    seed_demo_data(conn)
    sync_jadwal_from_mata_kuliah(conn)
    conn.close()

def seed_demo_data(conn):
    """Menyisipkan data awal (Admin, Dekanat, Dosen, Mahasiswa, Fakultas, Prodi, Tim Pengajar, Perwalian, Mata Kuliah, Sesi, dan Kehadiran)."""
    cursor = conn.cursor()

    # ==============================================================
    # A. SEED MASTER FAKULTAS & PROGRAM STUDI
    # ==============================================================
    # 1. Fakultas
    fakultas_data = [
        ('FK-01', 'Fakultas Ilmu Komputer & Teknologi Informasi', 'Prof. Dr. Eng. Muhammad Syarif, M.Sc.'),
        ('FK-02', 'Fakultas Teknik', 'Dr. Ir. Wahyudi Hartono, M.T.')
    ]
    fakultas_ids = {}
    for kode, nama, dekan in fakultas_data:
        cursor.execute("SELECT id FROM fakultas WHERE kode_fakultas = ?", (kode,))
        row = cursor.fetchone()
        if not row:
            cursor.execute("""
                INSERT INTO fakultas (kode_fakultas, nama_fakultas, dekan_nama)
                VALUES (?, ?, ?)
            """, (kode, nama, dekan))
            fakultas_ids[kode] = cursor.lastrowid
        else:
            fakultas_ids[kode] = row['id']

    fasilkom_id = fakultas_ids['FK-01']
    ft_id = fakultas_ids['FK-02']

    # 2. Program Studi
    prodi_data = [
        (fasilkom_id, 'TIF', 'Teknik Informatika', 'S1', 'Dr. Rini Anggraini, S.Kom., M.T.'),
        (fasilkom_id, 'SI', 'Sistem Informasi', 'S1', 'Bambang Haryanto, M.Kom.'),
        (ft_id, 'TE', 'Teknik Elektro', 'S1', 'Ir. Faisal Basri, M.Eng.')
    ]
    prodi_ids = {}
    for f_id, kode, nama, jenjang, kaprodi in prodi_data:
        cursor.execute("SELECT id FROM program_studi WHERE kode_prodi = ?", (kode,))
        row = cursor.fetchone()
        if not row:
            cursor.execute("""
                INSERT INTO program_studi (fakultas_id, kode_prodi, nama_prodi, jenjang, kaprodi_nama)
                VALUES (?, ?, ?, ?, ?)
            """, (f_id, kode, nama, jenjang, kaprodi))
            prodi_ids[kode] = cursor.lastrowid
        else:
            prodi_ids[kode] = row['id']

    tif_id = prodi_ids['TIF']
    si_id = prodi_ids['SI']

    # ==============================================================
    # B. SEED USERS & AKUN STRUKTURAL
    # ==============================================================
    # 1. Administrator Utama
    cursor.execute("SELECT id FROM users WHERE username = ?", ('admin',))
    if not cursor.fetchone():
        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, sub_role, fakultas_id)
            VALUES (?, ?, ?, ?, ?, 'admin_univ', ?)
        """, (
            'admin',
            generate_password_hash('admin123'),
            'admin',
            'Administrator Sistem Universitas',
            'admin@faceattend.ac.id',
            fasilkom_id
        ))

    # 2. Dekanat / Admin Fakultas Fasilkom
    cursor.execute("SELECT id FROM users WHERE username = ?", ('dekan',))
    if not cursor.fetchone():
        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, sub_role, fakultas_id)
            VALUES (?, ?, 'admin', ?, ?, 'dekanat', ?)
        """, (
            'dekan',
            generate_password_hash('dekan123'),
            'Prof. Dr. Eng. Muhammad Syarif, M.Sc.',
            'dekan@faceattend.ac.id',
            fasilkom_id
        ))

    # 3. Dosen 1: Dr. Ir. Hendra Saputra (Koordinator Mata Kuliah & Dosen Wali)
    cursor.execute("SELECT id FROM users WHERE username = ?", ('dosen',))
    dosen1_user = cursor.fetchone()
    if not dosen1_user:
        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, sub_role, fakultas_id)
            VALUES (?, ?, ?, ?, ?, 'koordinator', ?)
        """, (
            'dosen',
            generate_password_hash('dosen123'),
            'dosen',
            'Dr. Ir. Hendra Saputra, M.Kom.',
            'hendra@faceattend.ac.id',
            fasilkom_id
        ))
        dosen1_user_id = cursor.lastrowid
        cursor.execute("""
            INSERT INTO dosen (user_id, nip, nama, email, fakultas_id, prodi_id, peran_struktural, bidang_keahlian)
            VALUES (?, ?, ?, ?, ?, ?, 'koordinator', 'Kecerdasan Buatan & Computer Vision')
        """, (
            dosen1_user_id,
            '198501012010121001',
            'Dr. Ir. Hendra Saputra, M.Kom.',
            'hendra@faceattend.ac.id',
            fasilkom_id,
            tif_id
        ))
        dosen_id = cursor.lastrowid
    else:
        cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (dosen1_user['id'],))
        dosen_id = cursor.fetchone()['id']
        cursor.execute("""
            UPDATE dosen 
            SET fakultas_id = ?, prodi_id = ?, peran_struktural = 'koordinator', bidang_keahlian = 'Kecerdasan Buatan & Computer Vision'
            WHERE id = ?
        """, (fasilkom_id, tif_id, dosen_id))

    # 4. Dosen 2: Dr. Siti Sarah, M.Kom. (Dosen Pengajar / Team Teaching & Dosen Wali)
    cursor.execute("SELECT id FROM users WHERE username = ?", ('dosen2',))
    dosen2_user = cursor.fetchone()
    if not dosen2_user:
        cursor.execute("""
            INSERT INTO users (username, password_hash, role, full_name, email, sub_role, fakultas_id)
            VALUES (?, ?, 'dosen', ?, ?, 'pengampu', ?)
        """, (
            'dosen2',
            generate_password_hash('dosen123'),
            'Dr. Siti Sarah, M.Kom.',
            'siti.sarah@faceattend.ac.id',
            fasilkom_id
        ))
        dosen2_user_id = cursor.lastrowid
        cursor.execute("""
            INSERT INTO dosen (user_id, nip, nama, email, fakultas_id, prodi_id, peran_struktural, bidang_keahlian)
            VALUES (?, ?, ?, ?, ?, ?, 'dosen_pengajar', 'Rekayasa Perangkat Lunak & Sistem Terdistribusi')
        """, (
            dosen2_user_id,
            '198803152015042002',
            'Dr. Siti Sarah, M.Kom.',
            'siti.sarah@faceattend.ac.id',
            fasilkom_id,
            tif_id
        ))
        dosen2_id = cursor.lastrowid
    else:
        cursor.execute("SELECT id FROM dosen WHERE user_id = ?", (dosen2_user['id'],))
        dosen2_id = cursor.fetchone()['id']
        cursor.execute("""
            UPDATE dosen 
            SET fakultas_id = ?, prodi_id = ?, peran_struktural = 'dosen_pengajar', bidang_keahlian = 'Rekayasa Perangkat Lunak & Sistem Terdistribusi'
            WHERE id = ?
        """, (fasilkom_id, tif_id, dosen2_id))

    # 5-7. Mahasiswa bawaan tidak lagi di-seed otomatis agar Admin hanya menampilkan mahasiswa terdaftar.
    mhs1_id = None
    mhs2_id = None
    mhs3_id = None

    # ==============================================================
    # C. SEED MATA KULIAH & PRODI
    # ==============================================================
    mk_data = [
        ('TIF-301', 'Pemrograman Open Source', 3, dosen_id, tif_id, 'Ganjil 2026/2027', 'Senin', '08:00 - 10:30 WIB', 'Lab Komputer 3'),
        ('TIF-402', 'Pengolahan Citra Digital', 3, dosen_id, tif_id, 'Ganjil 2026/2027', 'Rabu', '13:00 - 15:30 WIB', 'Ruang 402'),
        ('TIF-205', 'Rekayasa Perangkat Lunak', 3, dosen2_id, tif_id, 'Ganjil 2026/2027', 'Jumat', '09:00 - 11:30 WIB', 'Ruang 204')
    ]
    mk_ids = {}
    for kode, nama, sks, d_id, p_id, sem, hari, jam, ruang in mk_data:
        cursor.execute("SELECT id FROM mata_kuliah WHERE kode_mk = ?", (kode,))
        row = cursor.fetchone()
        if not row:
            cursor.execute("""
                INSERT INTO mata_kuliah (kode_mk, nama_mk, sks, dosen_id, prodi_id, koordinator_dosen_id, semester, jadwal_hari, jadwal_jam, ruang)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (kode, nama, sks, d_id, p_id, d_id, sem, hari, jam, ruang))
            mk_ids[kode] = cursor.lastrowid
        else:
            mk_ids[kode] = row['id']
            cursor.execute("""
                UPDATE mata_kuliah 
                SET prodi_id = ?, koordinator_dosen_id = ? 
                WHERE id = ?
            """, (p_id, d_id, mk_ids[kode]))

    # ==============================================================
    # D. SEED TIM PENGAJAR (TEAM TEACHING & DELEGASI WEWENANG)
    # ==============================================================
    # TIF-301: Hendra (Koordinator), Siti Sarah (Anggota Tim Pengajar, Izin Buka Sesi = 1)
    # TIF-402: Hendra (Koordinator), Siti Sarah (Anggota Tim Pengajar, Izin Buka Sesi = 1)
    # TIF-205: Siti Sarah (Koordinator), Hendra (Anggota Tim Pengajar, Izin Buka Sesi = 1)
    team_assignments = [
        (mk_ids['TIF-301'], dosen_id, 'koordinator', 1, 'Dosen Koordinator Mata Kuliah & Pengampu Modul AI'),
        (mk_ids['TIF-301'], dosen2_id, 'anggota', 1, 'Dosen Anggota Team Teaching (Modul Praktikum & API)'),
        (mk_ids['TIF-402'], dosen_id, 'koordinator', 1, 'Dosen Koordinator Mata Kuliah'),
        (mk_ids['TIF-402'], dosen2_id, 'anggota', 1, 'Dosen Anggota Team Teaching'),
        (mk_ids['TIF-205'], dosen2_id, 'koordinator', 1, 'Dosen Koordinator Mata Kuliah RPL'),
        (mk_ids['TIF-205'], dosen_id, 'anggota', 1, 'Dosen Anggota Team Teaching')
    ]
    for mk_id, d_id, peran, izin, catatan in team_assignments:
        cursor.execute("""
            INSERT OR REPLACE INTO tim_pengajar (mata_kuliah_id, dosen_id, peran, izin_buka_sesi, catatan_tugas)
            VALUES (?, ?, ?, ?, ?)
        """, (mk_id, d_id, peran, izin, catatan))

    # ==============================================================
    # E. SEED PERWALIAN (ACADEMIC ADVISING & EVALUASI STUDI)
    # ==============================================================
    advising_records = [
        (dosen_id, mhs1_id, 'Ganjil 2026/2027', 'aman', 'Presensi dan kedisiplinan 100% tepat waktu. Siap untuk bimbingan proyek AI lanjutan.', 'Pertahankan performa akademik semester ini.'),
        (dosen_id, mhs2_id, 'Ganjil 2026/2027', 'peringatan', 'Belum merekam profil biometrik wajah. Segera daftarkan foto wajah di portal agar presensi tercatat otomatis.', 'Jadwalkan asistensi perekaman wajah sebelum evaluasi tengah semester.'),
        (dosen2_id, mhs3_id, 'Ganjil 2026/2027', 'aman', 'Kehadiran terpantau stabil dan tertib. Partisipasi kelas pemrograman baik.', 'Tingkatkan keterlibatan aktif saat diskusi kelompok.')
    ]
    for d_id, m_id, sem, status, catatan, saran in advising_records:
        if not m_id:
            continue
        cursor.execute("""
            INSERT OR REPLACE INTO perwalian (dosen_wali_id, mahasiswa_id, semester, status_evaluasi, catatan_bimbingan, rekomendasi)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (d_id, m_id, sem, status, catatan, saran))

    # ==============================================================
    # F. SEED PESERTA MATA KULIAH
    # ==============================================================
    enrollments = [
        (mk_ids['TIF-301'], mhs1_id),
        (mk_ids['TIF-402'], mhs1_id),
        (mk_ids['TIF-205'], mhs1_id),
        (mk_ids['TIF-301'], mhs2_id),
        (mk_ids['TIF-205'], mhs2_id),
        (mk_ids['TIF-301'], mhs3_id),
        (mk_ids['TIF-402'], mhs3_id),
    ]
    for mk_id, m_id in enrollments:
        if not m_id:
            continue
        cursor.execute("""
            INSERT OR IGNORE INTO mata_kuliah_peserta (mata_kuliah_id, mahasiswa_id)
            VALUES (?, ?)
        """, (mk_id, m_id))

    # ==============================================================
    # G. SEED SESI ABSENSI & CATATAN KEHADIRAN
    # ==============================================================
    now = datetime.now()
    start_today = (now - timedelta(minutes=15)).strftime('%Y-%m-%d %H:%M:%S')
    end_today = (now + timedelta(hours=2)).strftime('%Y-%m-%d %H:%M:%S')

    cursor.execute("SELECT id FROM sesi_absensi WHERE mata_kuliah_id = ? AND status = 'open'", (mk_ids['TIF-301'],))
    sesi_open = cursor.fetchone()
    if not sesi_open:
        cursor.execute("""
            INSERT INTO sesi_absensi (mata_kuliah_id, judul_pertemuan, waktu_mulai, waktu_selesai, status, toleransi_menit, dosen_pembuka_id)
            VALUES (?, ?, ?, ?, 'open', 20, ?)
        """, (
            mk_ids['TIF-301'],
            'Pertemuan 7 — Implementasi Pengenalan Wajah dengan YuNet & SFace',
            start_today,
            end_today,
            dosen_id
        ))
        sesi_open_id = cursor.lastrowid
    else:
        sesi_open_id = sesi_open['id']
        cursor.execute("UPDATE sesi_absensi SET dosen_pembuka_id = ? WHERE id = ?", (dosen_id, sesi_open_id))

    # Sesi lampau (closed) untuk TIF-301
    last_week_start = (now - timedelta(days=7, hours=2)).strftime('%Y-%m-%d %H:%M:%S')
    last_week_end = (now - timedelta(days=7)).strftime('%Y-%m-%d %H:%M:%S')
    cursor.execute("SELECT id FROM sesi_absensi WHERE mata_kuliah_id = ? AND status = 'closed'", (mk_ids['TIF-301'],))
    sesi_closed = cursor.fetchone()
    if not sesi_closed:
        cursor.execute("""
            INSERT INTO sesi_absensi (mata_kuliah_id, judul_pertemuan, waktu_mulai, waktu_selesai, status, toleransi_menit, dosen_pembuka_id)
            VALUES (?, ?, ?, ?, 'closed', 15, ?)
        """, (
            mk_ids['TIF-301'],
            'Pertemuan 6 — Arsitektur REST API & Flask Backend',
            last_week_start,
            last_week_end,
            dosen_id
        ))
        sesi_closed_id = cursor.lastrowid
    else:
        sesi_closed_id = sesi_closed['id']
        cursor.execute("UPDATE sesi_absensi SET dosen_pembuka_id = ? WHERE id = ?", (dosen_id, sesi_closed_id))

    # Catatan Kehadiran untuk sesi lampau (hanya jika sistem belum di-reset)
    cursor.execute("SELECT value FROM app_settings WHERE key = 'attendance_reset_done'")
    reset_row = cursor.fetchone()
    if not (reset_row and reset_row['value'] == '1'):
        if mhs1_id:
            cursor.execute("SELECT id FROM catatan_kehadiran WHERE sesi_id = ? AND mahasiswa_id = ?", (sesi_closed_id, mhs1_id))
            if not cursor.fetchone():
                presensi_time = (now - timedelta(days=7, hours=1, minutes=50)).strftime('%Y-%m-%d %H:%M:%S')
                cursor.execute("""
                    INSERT INTO catatan_kehadiran (sesi_id, mahasiswa_id, waktu_presensi, status_kehadiran, similarity_score, verifikasi_metode)
                    VALUES (?, ?, ?, 'hadir', 0.892, 'face_recognition')
                """, (sesi_closed_id, mhs1_id, presensi_time))

        if mhs3_id:
            cursor.execute("SELECT id FROM catatan_kehadiran WHERE sesi_id = ? AND mahasiswa_id = ?", (sesi_closed_id, mhs3_id))
            if not cursor.fetchone():
                presensi_time = (now - timedelta(days=7, hours=1, minutes=45)).strftime('%Y-%m-%d %H:%M:%S')
                cursor.execute("""
                    INSERT INTO catatan_kehadiran (sesi_id, mahasiswa_id, waktu_presensi, status_kehadiran, similarity_score, verifikasi_metode)
                    VALUES (?, ?, ?, 'hadir', 0.845, 'face_recognition')
                """, (sesi_closed_id, mhs3_id, presensi_time))

    conn.commit()


def _parse_jam_range(jam_str):
    """Mengubah string seperti '08:00 - 10:30 WIB' atau '08.00-10.30' menjadi tuple ('08:00', '10:30')."""
    import re
    matches = re.findall(r'(\d{1,2})[:.](\d{2})', str(jam_str or ''))
    if len(matches) >= 2:
        return f"{int(matches[0][0]):02d}:{matches[0][1]}", f"{int(matches[1][0]):02d}:{matches[1][1]}"
    if len(matches) == 1:
        h, m = int(matches[0][0]), int(matches[0][1])
        end_h = min(22, h + 2)
        return f"{h:02d}:{m:02d}", f"{end_h:02d}:{m:02d}"
    return "08:00", "09:40"


def sync_jadwal_from_mata_kuliah(conn):
    """Mengisi tabel jadwal_kuliah dari mata_kuliah apabila masih kosong."""
    cursor = conn.cursor()
    cnt = cursor.execute("SELECT COUNT(*) FROM jadwal_kuliah").fetchone()[0]
    if cnt > 0:
        return
    rows = cursor.execute("SELECT id, dosen_id, jadwal_hari, jadwal_jam, ruang, semester FROM mata_kuliah ORDER BY id ASC").fetchall()
    for mk in rows:
        hari = (mk['jadwal_hari'] or 'Senin').strip()
        jm, js = _parse_jam_range(mk['jadwal_jam'])
        ruang = (mk['ruang'] or 'Ruang Kuliah').strip()
        sem = (mk['semester'] or 'Ganjil 2026/2027').strip()
        cursor.execute("""
            INSERT INTO jadwal_kuliah (mata_kuliah_id, dosen_id, hari, jam_mulai, jam_selesai, ruangan, semester)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (mk['id'], mk['dosen_id'], hari, jm, js, ruang, sem))
    conn.commit()


def log_audit(conn, user_id, actor_role, actor_name, action, target_table, target_id=None, reason='', details=''):
    """Mencatat jejak audit untuk perubahan data penting, koreksi kehadiran, dan penghapusan."""
    try:
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        conn.execute("""
            INSERT INTO audit_logs (user_id, actor_role, actor_name, action, target_table, target_id, reason, details, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (user_id, actor_role, actor_name, action, target_table, target_id, reason or '', details or '', now_str))
    except Exception:
        pass


def create_notification(user_id, title, message, category='info', link_url=None, conn=None):
    """Menyimpan notifikasi baru ke tabel notifications dengan manajemen koneksi aman."""
    if not user_id:
        return None
    own_conn = conn is None
    if own_conn:
        conn = get_db()
    try:
        cursor = conn.cursor()
        now_str = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        cursor.execute("""
            INSERT INTO notifications (user_id, title, message, category, is_read, link_url, created_at)
            VALUES (?, ?, ?, ?, 0, ?, ?)
        """, (user_id, title, message, category, link_url, now_str))
        if own_conn:
            conn.commit()
        return cursor.lastrowid
    except Exception:
        return None
    finally:
        if own_conn:
            conn.close()


if __name__ == '__main__':
    init_db()
    print("Database FaceAttend SQLite berhasil diinisialisasi beserta data demo.")
