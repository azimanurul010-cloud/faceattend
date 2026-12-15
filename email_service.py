import html
import secrets
import smtplib
import ssl
from email.message import EmailMessage
from config import Config


def generate_otp_code(length=6):
    """Menghasilkan kode OTP numerik acak secara kriptografis."""
    upper_bound = 10 ** length
    return f"{secrets.randbelow(upper_bound):0{length}d}"


def build_otp_email_bodies(full_name, otp_code, expiry_minutes):
    """Menyusun isi email plain-text dan HTML untuk pengiriman kode OTP Lupa Password."""
    safe_name = html.escape(full_name or "Pengguna FaceAttend")
    safe_otp = html.escape(otp_code)

    text_body = (
        f"Halo {full_name or 'Pengguna FaceAttend'},\n\n"
        "Kami menerima permintaan reset kata sandi untuk akun FaceAttend Anda.\n"
        f"Kode OTP Anda adalah: {otp_code}\n\n"
        f"Kode OTP ini berlaku selama {expiry_minutes} menit.\n"
        "Jangan bagikan kode OTP ini kepada siapa pun termasuk pihak yang mengaku administrator.\n\n"
        "Jika Anda tidak meminta reset kata sandi, silakan abaikan email ini.\n\n"
        "Salam,\n"
        f"{Config.SMTP_SENDER_NAME}"
    )

    html_body = f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Kode OTP - Lupa Password</title>
</head>
<body style="margin:0;padding:0;background-color:#F0F5FD;font-family:'Segoe UI',Roboto,Helvetica,Arial,sans-serif;color:#0F172A;">
  <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="padding:32px 16px;">
    <tr>
      <td align="center">
        <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:18px;overflow:hidden;box-shadow:0 16px 40px rgba(15,23,42,0.08);">
          <tr>
            <td style="background:linear-gradient(135deg,#0B193D 0%,#1D4ED8 100%);padding:26px 28px;text-align:left;">
              <div style="font-size:12px;font-weight:700;letter-spacing:0.08em;text-transform:uppercase;color:#BAE6FD;margin-bottom:6px;">
                Pemulihan Akun &bull; SMTP Gmail OTP
              </div>
              <div style="font-size:22px;font-weight:800;color:#FFFFFF;letter-spacing:-0.02em;">
                Face<span style="color:#38BDF8;">Attend</span>
              </div>
            </td>
          </tr>
          <tr>
            <td style="padding:28px;">
              <h1 style="margin:0 0 12px 0;font-size:18px;font-weight:700;color:#0F172A;">
                Kode OTP - Lupa Password
              </h1>
              <p style="margin:0 0 16px 0;font-size:14px;line-height:1.6;color:#334155;">
                Halo <strong>{safe_name}</strong>, kami menerima permintaan untuk mereset kata sandi akun FaceAttend Anda. Gunakan kode verifikasi berikut pada halaman verifikasi OTP:
              </p>
              <div style="margin:22px 0;padding:20px;background:#EFF6FF;border:1.5px dashed #93C5FD;border-radius:14px;text-align:center;">
                <div style="font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:0.08em;color:#1E40AF;margin-bottom:8px;">
                  Kode OTP Anda adalah
                </div>
                <div style="font-size:34px;font-weight:800;letter-spacing:0.22em;color:#1D4ED8;font-family:'Courier New',Courier,monospace;">
                  {safe_otp}
                </div>
                <div style="font-size:12px;color:#475569;margin-top:10px;">
                  Berlaku selama <strong>{expiry_minutes} menit</strong>
                </div>
              </div>
              <p style="margin:0 0 12px 0;font-size:13px;line-height:1.55;color:#475569;">
                Demi keamanan akun Anda, <strong>jangan bagikan kode OTP ini kepada siapa pun</strong>.
              </p>
              <p style="margin:0;font-size:12px;line-height:1.55;color:#64748B;">
                Jika Anda tidak pernah meminta reset kata sandi, Anda dapat mengabaikan email ini dengan aman.
              </p>
            </td>
          </tr>
          <tr>
            <td style="padding:16px 28px;background:#F8FAFC;border-top:1px solid #E2E8F0;font-size:12px;color:#64748B;text-align:center;">
              Email ini dikirim secara otomatis oleh {html.escape(Config.SMTP_SENDER_NAME)}
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>"""

    return text_body, html_body


def send_otp_email(recipient_email, full_name, otp_code, expiry_minutes=None):
    """
    Mengirimkan kode OTP ke email pengguna menggunakan SMTP Gmail.
    Mengembalikan tuple (success: bool, message: str).
    """
    smtp_email = (Config.SMTP_EMAIL or "").strip()
    smtp_password = (Config.SMTP_PASSWORD or "").replace(" ", "").strip()
    if not smtp_email or not smtp_password:
        return False, "Konfigurasi SMTP email belum diatur pada server."

    valid_minutes = expiry_minutes or Config.OTP_EXPIRY_MINUTES
    text_body, html_body = build_otp_email_bodies(full_name, otp_code, valid_minutes)

    msg = EmailMessage()
    msg["Subject"] = "Kode OTP - Lupa Password | FaceAttend"
    msg["From"] = f"{Config.SMTP_SENDER_NAME} <{smtp_email}>"
    msg["To"] = recipient_email
    msg.set_content(text_body)
    msg.add_alternative(html_body, subtype="html")

    context = ssl.create_default_context()
    try:
        if Config.SMTP_PORT == 465 and not Config.SMTP_USE_TLS:
            with smtplib.SMTP_SSL(Config.SMTP_SERVER, Config.SMTP_PORT, timeout=15, context=context) as server:
                server.login(smtp_email, smtp_password)
                server.send_message(msg)
        else:
            with smtplib.SMTP(Config.SMTP_SERVER, Config.SMTP_PORT, timeout=15) as server:
                server.ehlo()
                if Config.SMTP_USE_TLS:
                    server.starttls(context=context)
                    server.ehlo()
                server.login(smtp_email, smtp_password)
                server.send_message(msg)
        return True, "Kode OTP berhasil dikirim ke email Anda."
    except smtplib.SMTPAuthenticationError:
        return False, "Autentikasi SMTP Gmail gagal. Periksa email dan App Password SMTP."
    except smtplib.SMTPRecipientsRefused:
        return False, "Alamat email tujuan ditolak oleh server SMTP."
    except (smtplib.SMTPException, TimeoutError, OSError) as exc:
        return False, f"Gagal terhubung ke server SMTP Gmail: {exc}"

